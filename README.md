# AEGIS AI — Engineering Starter Kit

**Unified AI Cyber Defense Platform | Phase 0 | Status: design only**

AEGIS is an extensible defensive cybersecurity platform. Its first deliverable, **AEGIS Sentinel**, is an AI-assisted SOC that turns trusted ingestion of security telemetry into evidence-backed incidents, analyst investigations and controlled response proposals.

## Démarrage (FR)

1. Crée un dépôt GitHub privé vide, puis clone-le. Si ton dépôt existe déjà, sauvegarde tes fichiers avant extraction et résous les conflits manuellement.
2. Extrais le ZIP **dans la racine du dépôt** : `CLAUDE.md` et le dossier caché `.claude/` doivent être au niveau de `.git/`.
3. Ouvre le dépôt dans VS Code ou ton terminal. Sur Windows, WSL2 est recommandé.
4. Lis [START-HERE.md](START-HERE.md), puis [docs/index.md](docs/index.md).
5. Depuis la racine, lance Claude Code en mode Plan : `claude --permission-mode plan`.
6. Colle le texte de [prompts/00-design-review.md](prompts/00-design-review.md). Corrige et approuve les décisions proposées avant d'autoriser l'implémentation.
7. Utilise [docs/planning/backlog.md](docs/planning/backlog.md) pour développer une issue à la fois.

Ne déploie rien sur OCI et ne configure aucune clé API avant la validation des décisions de phase 0. Le kit ne contient ni application fonctionnelle, ni infrastructure provisionnable, ni identifiants.

## Architecture and roadmap

- [Vision and product requirements](docs/product/vision-and-requirements.md)
- [Sentinel MVP](docs/modules/sentinel.md)
- [Architecture and data flows](docs/architecture/system.md)
- [Security and AI controls](docs/security/threat-model.md)
- [OCI deployment plan](docs/cloud/oci.md)
- [Backlog and release gates](docs/planning/backlog.md)

Future modules: Hunter (CTI), Cloud (CSPM), Forge (DevSecOps), Nexus (Purple Team), Strike (authorized assessments), Shield (AI security), Governance (GRC), Decoy (isolated honeypots).

## Project status

This is a proposal, not a finished product. All benchmarks and deployment capacity are targets pending measurement. All ADRs are proposed until the owner records approval. Claude Code is a development assistant; the application will use a separate runtime LLM adapter, with separate authentication and budget.

Project owner: Mathieu (approve name and repository identity before publication).
