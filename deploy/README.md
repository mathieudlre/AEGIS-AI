# Deployment

- `docker-compose.yml`: the local stack.
- `docker-compose.ai-remote.yml`: optional override for a remote AI provider. It gives `siem-ai` Internet access.

Run Compose from the repository root. `COMPOSE_FILE` in the root `.env` selects the main file. With explicit `-f` options, also pass `--env-file .env`: Compose then looks for `.env` in this folder, not at the root.

A plain `docker compose up` starts the core. The other profiles are in the [architecture](../docs/architecture/system.md#deployment-profiles).

No Terraform resources yet. Read [the OCI design](../docs/cloud/oci.md) and approve AEGIS-018 before creating any. Keep secrets/state/plans out of Git. Use separate local and approved demo configuration.
