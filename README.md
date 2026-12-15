# TRACEGUARD

Cybersecurity intelligence platform. Production deploy: see DEPLOY.md.

## Production deploy

```bash
cp .env.production.example .env.production
make up
docker compose -f docker-compose.prod.yml --env-file .env.production exec api python -m app.create_owner
```

Backups: ./scripts/backup.sh ./backups 14

Full README restore: git checkout 739d0b332cc04bd0721f25fe2a69ba8f571e5b8c -- README.md
