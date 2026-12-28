# Guide de lancement

## 1. Préparation locale

Outils : Git, Claude Code, Docker avec Compose, Python, Node.js. Terraform et OCI CLI seront nécessaires lors du premier déploiement. Vérifie leurs versions et compatibilités ; ne mets pas à jour systématiquement toute la machine.

Dans le dossier du repo :
```bash
git status
ls -la
git add .
git diff --cached --stat
```
Vérifie qu'aucun secret ou fichier personnel n'est inclus, puis crée ton commit initial :
```bash
git commit -m "docs: bootstrap AEGIS engineering kit"
```
Si GitHub n'est pas encore relié, crée un dépôt privé, configure le remote et pousse manuellement. Ne pousse jamais de secrets, de journaux réels ou de fichiers d'état Terraform.

## 2. Validation avec Claude Code

```bash
claude --permission-mode plan
```
Colle [le prompt de revue](prompts/00-design-review.md). Claude doit retourner les décisions manquantes, contradictions, risques, limites OCI et un plan pour le premier sprint. Les questions qui nécessitent tes réponses sont recensées dans [owner-decisions.md](docs/planning/owner-decisions.md).

## 3. Premier sprint

- [ ] Valider le périmètre Sentinel et les ADR.
- [ ] Confirmer le budget OCI et LLM.
- [ ] Créer les issues du backlog initial.
- [ ] Valider le contrat API et les formats d'événements.
- [ ] Autoriser une première branche de développement.
- [ ] Réaliser une tranche verticale locale : health check, données fictives, ingestion authentifiée, règle déterministe, alerte, dossier incident, affichage.

Pour chaque issue, utiliser [le prompt d'implémentation](prompts/01-implement-issue.md). Ne demande pas de construire les neuf modules à la fois.

## 4. Utiliser les agents et skills

Les six agents de développement sont dans `.claude/agents/`. Les skills sont des procédures dans `.claude/skills/<nom>/SKILL.md`. Depuis Claude Code, utiliser par exemple `/plan-feature AEGIS-001`, puis `/implement-feature AEGIS-001` après validation. Les skills de revue et de déploiement n'autorisent aucune opération externe automatiquement.

Les agents de développement ne sont pas les agents opérationnels du SOC. L'application n'utilise pas ta session Claude Code comme API.

## 5. Règle de progression

Une fonctionnalité démontrable, testée et documentée vaut mieux qu'un écran vide ou une grande quantité de code. Les services supplémentaires (OpenSearch, NATS, Kubernetes, GPU, etc.) doivent être justifiés par des mesures.
