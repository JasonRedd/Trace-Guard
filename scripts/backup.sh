#!/usr/bin/env bash
# Back up the TRACEGUARD Postgres database.
# Usage: ./scripts/backup.sh [output_dir] [keep_days]
set -euo pipefail

OUTPUT_DIR="${1:-./backups}"
KEEP_DAYS="${2:-14}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
FILE="${OUTPUT_DIR}/traceguard_${TIMESTAMP}.sql.gz"

mkdir -p "${OUTPUT_DIR}"

# Read connection from env or defaults.
DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"
DB_NAME="${DB_NAME:-traceguard}"
DB_USER="${DB_USER:-traceguard}"
export PGPASSWORD="${POSTGRES_PASSWORD:-traceguard}"

echo "Backing up ${DB_NAME} to ${FILE}"
pg_dump -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}" | gzip > "${FILE}"

# Optional upload to a folder (set BACKUP_UPLOAD_DIR).
if [ -n "${BACKUP_UPLOAD_DIR:-}" ]; then
    cp "${FILE}" "${BACKUP_UPLOAD_DIR}/"
    echo "Uploaded to ${BACKUP_UPLOAD_DIR}"
fi

# Keep only the last N days of backups.
find "${OUTPUT_DIR}" -name 'traceguard_*.sql.gz' -type f -mtime +"${KEEP_DAYS}" -delete

echo "Backup done: ${FILE}"
