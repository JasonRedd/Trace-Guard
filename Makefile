.PHONY: up down logs migrate backup restore

up:
	docker compose -f docker-compose.prod.yml --env-file .env.production up -d --build

down:
	docker compose -f docker-compose.prod.yml --env-file .env.production down

logs:
	docker compose -f docker-compose.prod.yml --env-file .env.production logs -f --tail=200

migrate:
	docker compose -f docker-compose.prod.yml --env-file .env.production exec api alembic upgrade head

backup:
	./scripts/backup.sh ./backups 14

restore:
	@echo "Usage: make restore FILE=backups/traceguard_*.sql.gz"
	./scripts/restore.sh $(FILE)
