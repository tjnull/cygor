#!/usr/bin/env bash
set -euo pipefail

scratch=$(mktemp -d)
postgres=""
mariadb=""
cleanup() {
    if [[ -n "$postgres" ]]; then docker stop "$postgres" >/dev/null; fi
    if [[ -n "$mariadb" ]]; then docker stop "$mariadb" >/dev/null; fi
    rm -rf "$scratch"
}
trap cleanup EXIT

mkdir "$scratch/legacy"
git archive v1.1.0 cygor | tar -xf - -C "$scratch/legacy"
python -m pip install --target "$scratch/legacy-deps" 'sqlmodel==0.0.44' 'SQLAlchemy<2.1'

export CYGOR_DB_URL="sqlite+aiosqlite:///$scratch/cygor.db"
PYTHONPATH="$scratch/legacy:$scratch/legacy-deps" python packaging/check-database.py seed
python packaging/check-database.py upgrade

postgres=$(docker run --rm -d -e POSTGRES_PASSWORD=cygor-test-only -e TZ=America/New_York \
    -p 127.0.0.1::5432 postgres:16-alpine -c timezone=America/New_York)
postgres_port=$(docker port "$postgres" 5432/tcp | cut -d: -f2)
for _ in {1..30}; do
    if docker exec "$postgres" pg_isready -h 127.0.0.1 -U postgres -q; then break; fi
    sleep 1
done
export CYGOR_DB_URL="postgresql+psycopg_async://postgres:cygor-test-only@127.0.0.1:$postgres_port/postgres"
PYTHONPATH="$scratch/legacy:$scratch/legacy-deps" python packaging/check-database.py seed
python packaging/check-database.py upgrade

mariadb=$(docker run --rm -d -e MARIADB_RANDOM_ROOT_PASSWORD=yes -e MARIADB_DATABASE=cygor \
    -e MARIADB_USER=cygor -e MARIADB_PASSWORD=cygor-test-only -p 127.0.0.1::3306 mariadb:11.4)
mariadb_port=$(docker port "$mariadb" 3306/tcp | cut -d: -f2)
for _ in {1..30}; do
    if docker exec "$mariadb" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then break; fi
    sleep 1
done
export CYGOR_DB_URL="mysql+asyncmy://cygor:cygor-test-only@127.0.0.1:$mariadb_port/cygor"
python packaging/check-database.py fresh
