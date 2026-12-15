#!/usr/bin/env bash
# Restore a TRACEGUARD Postgres backup.
# Usage: ./scripts/restore.sh <backup_file.sql.gz>
set -euo pipefail

if [ $# -lt 1 ]; then
    echo "Usage: $0 <backup_file.sql.gz>" >&2
    exit 2
fi

BACKUP_FILE="$1"
if [ ! -f "${BACKUP_FILE}" ]; then
    echo "File not found: ${BACKUP_FILE}" >&2
    exit 1
fi

DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"
DB_NAME="${DB_NAME:-traceguard}"
DB_USER="${DB_USER:-traceguard}"
export PGPASSWORD="${POSTGRES_PASSWORD:-traceguard}"

echo "Restoring ${BACKUP_FILE} into ${DB_NAME}"
# Drop and recreate the database for a clean restore (optional; comment out to merge).
# psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d postgres -c "DROP DATABASE IF EXISTS ${DB_NAME};"
# psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d postgres -c "CREATE DATABASE ${DB_NAME} OWNER ${DB_USER};"

gunzip -c "${BACKUP_FILE}" | psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_USER}" -d "${DB_NAME}"

echo "Restore done."
