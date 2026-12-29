# AEGIS-005 — Identité et reprise

Le moteur utilise le tenant par défaut de siem-core et le sujet de la souscription NATS.
Un champ fourni par le message ne peut pas sélectionner le tenant. Les connecteurs
CloudTrail et M365 utilisent l’UUID source valide. Les autres événements utilisent
l’empreinte SHA-256 du contenu avant troncature. Le numéro JetStream sert au suivi.
La première version reçue fait foi. Les variantes d’un même UUID sont écartées et
comptées une fois par empreinte dans `siem_identity_collisions_total`.

Les reçus et collisions contiennent des empreintes. L’état de corrélation et le lot
d’alertes à livrer peuvent contenir des données d’événements. Ils entrent dans les
sauvegardes PostgreSQL, y compris si la livraison réussit ensuite. **Le propriétaire
a approuvé ce contenu dans les sauvegardes conservées 14 jours.** Aucune purge de
reçus ni modification de rétention prévue. Surveiller la croissance des tables et
le coût de chaque instantané.

## Rejeu et erreurs de livraison

Un rejeu identique via `siemctl replay` conserve l’identité de l’événement.
Pour simuler de nouvelles occurrences CloudTrail, le laboratoire attribue un
nouvel UUID par enregistrement. Surveiller `SiemCollisionIdentite` si une source
réutilise un UUID avec un contenu différent.

OpenSearch peut refuser un document et accepter ses voisins. Les erreurs de
mapping ou de format reconnues par document sont envoyées à `dlq.alerts`.
Un HTTP 413 provoque une division du lot jusqu’à isoler les documents trop
volumineux. Le moteur attend l’accusé JetStream pour chaque alerte, y compris
en DLQ. Seules les alertes indexées passent dans `alerts.>`. Les problèmes
d’autorisation, les statuts inconnus, les réponses incohérentes et les pannes
de transport suspendent la consommation et conservent le lot en attente.

`SiemAlerteRejetee` signale une mise en quarantaine. Le stream DLQ existant
conserve le document livré, avec son identifiant et le statut HTTP en
en-tête, selon ses plafonds existants (7 jours et 256 Mio par défaut).
Restreindre l’accès comme aux événements bruts. Examiner le mapping et le
document avant toute réindexation contrôlée avec le même identifiant et
l’index de la date de détection. Un rejeu de l’événement sera dédupliqué.
Aucune relance automatique des notifications pour les documents en DLQ.
Le moteur compare la taille JSON avec les en-têtes à la limite annoncée par
NATS (1 Mio par défaut). En cas de dépassement, `alerts.*` et `dlq.alerts`
reçoivent une version réduite avec le même identifiant, la règle, le niveau,
le tag `nats_truncated`, `siem.truncated=true` et la taille JSON initiale
`siem.original_bytes`. Les IP et ports source et destination restent intacts.
Le nom de l’hôte et le titre de la règle sont limités à 256 caractères chacun.
Vérifier le nom complet avant d’approuver une isolation d’hôte.

La version réduite garde le nom du compte s’il compte au plus 256 caractères,
sans le tronquer. Un nom plus long est omis pour éviter de cibler un compte à
partir d’un nom tronqué. Elle omet toujours `user.id` et `user.target`, donc
le compte visé ne peut pas être confondu avec le compte source. Elle omet aussi
le système de l’hôte, le processus, les enrichissements, les détails de
corrélation, les facteurs de risque, les sélections et les métadonnées
facultatives de la règle. Elle remplace le message et les tags d’origine.
Le champ `siem.source_event` vaut `null` et `siem.source_event_id` reste intact.

OpenSearch reçoit toujours le document entier. En cas de rejet d’une alerte
réduite, la DLQ ne contient donc **aucune copie intégrale** et le lot en
attente est effacé après livraison. La reconstruction nécessite les données
source encore disponibles. Si même cette version ne passe pas ou si NATS
est indisponible, la livraison reste en attente et le compteur
`siem_output_errors_total{output="nats"}` augmente.

## Mise à niveau

1. Suspendre les producteurs, vider les messages en attente et sauvegarder ensemble
   la base, les streams et le KV. Les anciens événements déjà acquittés n’ont aucun
   reçu. Un rejeu historique pourra créer des alertes avec les nouveaux identifiants.
2. Arrêter le moteur précédent. Définir un secret distinct `PG_ENGINE_PASSWORD`.
   Sur une base neuve, l’initialisation crée le rôle. Sur volume existant, démarrer
   PostgreSQL avec le nouveau montage et exécuter avant les migrations, depuis
   le projet Compose autorisé, la commande suivante.

   ```sh
   docker compose exec -T postgres sh /docker-entrypoint-initdb.d/01-comptes.sh --engine-only
   ```

3. Vérifier les droits du rôle existant et son secret. La commande ne change pas
   un mot de passe existant. Appliquer les migrations via siem-api-migrate puis
   appliquer le modèle d’index et les autorisations NATS incluant `dlq.alerts`.
   Démarrer un seul moteur et Vector. Vérifier les reçus et la livraison avant reprise.
4. Si PostgreSQL est inaccessible ou l’issue du commit incertaine, le moteur
   s’arrête. Au redémarrage, il recharge le dernier instantané validé et livre
   les alertes en attente avant de lire les messages. KV sert à la transition
   initiale. Après validation, PostgreSQL fait autorité.

## Retour arrière

Suspendre les entrées, attendre que `engine_checkpoint.pending IS NULL` et que les
acquittements soient terminés. En cas de panne, conserver le lot et rétablir les
sorties avant de revenir en arrière. Arrêter les écrivains. Restaurer les versions
compatibles du moteur, de Vector et de l’API avec la sauvegarde coordonnée de
bascule après accord sur les pertes possibles. Tester d’abord sur une copie.
Ne jamais vider les reçus indépendamment des fenêtres. La restauration en place
refuse les sauvegardes antérieures à 005. Un retour à ces versions nécessite leur
propre procédure de restauration. Réconcilier aussi OpenSearch et les notifications.

## Limites à vérifier en intégration

- Deux lignes syslog indiscernables au niveau du collecteur restent indiscernables,
  notamment à la seconde en RFC 3164. Le champ `siem.syslog_timestamp_present` indique si
  Vector fournit une heure au transformateur, y compris une heure synthétisée.
  Si elle manque, utiliser l’heure du journal nginx si disponible, sinon celle
  de réception. Deux réceptions peuvent alors produire deux identifiants.
  Le rejeu du message déjà normalisé dans NATS conserve son empreinte. Une ancienne ligne tronquée sans empreinte complète va en DLQ.
- OpenSearch réutilise le même index et le même identifiant lors d’une reprise.
  Une republication NATS hors de la fenêtre de déduplication peut être reçue deux
  fois en aval. Les consommateurs doivent conserver l’identifiant d’alerte.
- Le scénario de reprise est réservé à la pile CI jetable. Il coupe OpenSearch,
  attend le lot validé, arrête le moteur, recrée EVENTS, puis vérifie la reprise
  avec le même identifiant et les mêmes reçus. Il coupe ensuite PostgreSQL
  et vérifie la prise en charge du message à la reconnexion. Les tests
  d’ingestion couvrent un rejeu sans en-tête de déduplication et une collision répétée. Les scénarios S-03 et S-04 vérifient
  les seuils de corrélation. Utiliser uniquement des données synthétiques.
