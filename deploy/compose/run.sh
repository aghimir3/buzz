#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

COMPOSE_FILES=(-f compose.yml)
# Creating sign-in.env turns on sign-in with Google and Microsoft, which needs
# HTTPS.
if [[ -f sign-in.env ]]; then
  BUZZ_COMPOSE_TLS=true
  relay_url="$(sed -n 's/^RELAY_URL=//p' .env 2>/dev/null || true)"
  export BUZZ_SIGN_IN_COMMUNITY="https://${relay_url#wss://}"
fi
# Creating tunnel.env serves Buzz through a Cloudflare Tunnel, behind Caddy.
if [[ -f tunnel.env ]]; then
  BUZZ_COMPOSE_TLS=true
fi
if [[ "${BUZZ_COMPOSE_TLS:-false}" == "true" ]]; then
  COMPOSE_FILES+=(-f compose.caddy.yml)
fi
if [[ "${BUZZ_COMPOSE_DEV:-false}" == "true" ]]; then
  COMPOSE_FILES+=(-f compose.dev.yml)
fi

if [[ -f sign-in.env ]]; then
  COMPOSE_FILES+=(-f compose.sign-in.yml)
fi
if [[ -f tunnel.env ]]; then
  COMPOSE_FILES+=(-f compose.tunnel.yml)
fi

compose() {
  docker compose --env-file .env "${COMPOSE_FILES[@]}" "$@"
}

require_env() {
  if [[ ! -f .env ]]; then
    cat >&2 <<'MSG'
Missing deploy/compose/.env.

Copy .env.example to .env and replace every CHANGE_ME value, or run the bootstrap
script once it lands. Do not start production with generated secrets missing.
MSG
    exit 1
  fi
  if grep -Eq '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=.*CHANGE_ME' .env; then
    cat >&2 <<'MSG'
deploy/compose/.env still contains CHANGE_ME placeholders.
Generate stable secrets first; these values must not rotate on restart.
MSG
    exit 1
  fi
}

# A tunnel puts the relay on the internet, so something must decide who gets in.
require_gate() {
  if [[ -f tunnel.env && ! -f sign-in.env ]] &&
    ! grep -q '^BUZZ_REQUIRE_RELAY_MEMBERSHIP=true$' .env; then
    cat >&2 <<'MSG'
tunnel.env is here, but anyone could join: fill in sign-in.env, or set
BUZZ_REQUIRE_RELAY_MEMBERSHIP=true in .env.
MSG
    exit 1
  fi
}

# Writes .env for a public address, with random secrets.
init() {
  local host="${1:-}"
  if [[ ! "${host}" =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ ]]; then
    echo "Usage: ./run.sh init <address>, such as buzz.example.org" >&2
    exit 1
  fi
  if [[ -e .env ]]; then
    echo "deploy/compose/.env already exists." >&2
    exit 1
  fi
  (
    umask 077
    cat > .env <<ENV
# Written by run.sh init. Keep it: the saved data needs these secrets.
BUZZ_DOMAIN=${host}
RELAY_URL=wss://${host}
BUZZ_MEDIA_BASE_URL=https://${host}/media
BUZZ_MEDIA_SERVER_DOMAIN=${host}
BUZZ_CORS_ORIGINS=https://${host}

# People need an invite. With sign-in.env, set this to false to let in everyone
# who can sign in.
BUZZ_REQUIRE_RELAY_MEMBERSHIP=true
BUZZ_REQUIRE_AUTH_TOKEN=true
BUZZ_ALLOW_NIP_OA_AUTH=true
BUZZ_AUTO_MIGRATE=true
BUZZ_PUSH_ENABLED=false
RUST_LOG=buzz_relay=info,buzz_db=info,buzz_auth=info,buzz_pubsub=info,tower_http=info

# The owner's public key, 64 hex characters. Fill in, then start.
RELAY_OWNER_PUBKEY=CHANGE_ME_OWNER_PUBKEY_HEX

BUZZ_RELAY_PRIVATE_KEY=$(openssl rand -hex 32)
BUZZ_GIT_HOOK_HMAC_SECRET=$(openssl rand -hex 32)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
REDIS_PASSWORD=$(openssl rand -hex 24)
BUZZ_S3_ACCESS_KEY=$(openssl rand -hex 10)
BUZZ_S3_SECRET_KEY=$(openssl rand -hex 24)
ENV
  )
  echo "Wrote deploy/compose/.env"
}

# The image every backup step uses; the stack already has it.
BACKUP_IMAGE=postgres:17-alpine
BACKUP_VOLUMES=(git-data minio-data sign-in-data)
SECRET_FILES=(.env sign-in.env tunnel.env)

volume_name() { echo "$(compose config --format json | sed -n 's/^  "name": "\(.*\)",$/\1/p')_buzz-$1"; }

# A finished backup is a folder named by its time; one that failed keeps its
# .partial name, so it is never taken for a good one.
backup() {
  local into="${1:?Usage: ./run.sh backup <folder> [how many to keep]}" keep="${2:-14}"
  [[ "${keep}" =~ ^[1-9][0-9]*$ ]] || { echo "Keep at least 1 backup." >&2; exit 1; }
  umask 077
  mkdir -p "${into}"
  into="$(cd "${into}" && pwd)"
  local name partial volume
  name="buzz-$(date -u +%Y%m%dT%H%M%SZ)"
  partial="${into}/${name}.partial"
  mkdir "${partial}"
  # The database first: files that arrive after it are only extra.
  compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > "${partial}/database.dump"
  for volume in "${BACKUP_VOLUMES[@]}"; do
    docker volume inspect "$(volume_name "${volume}")" >/dev/null 2>&1 || continue
    docker run --rm -v "$(volume_name "${volume}"):/from:ro" "${BACKUP_IMAGE}" \
      tar -C /from -czf - . > "${partial}/${volume}.tar.gz"
  done
  local file
  for file in "${SECRET_FILES[@]}"; do
    [[ ! -f "${file}" ]] || cp "${file}" "${partial}/"
  done
  mv "${partial}" "${into}/${name}"
  # Oldest first; names sort by time. Only finished backups count.
  local all=("${into}"/buzz-????????T??????Z)
  local extra=$((${#all[@]} - keep)) old
  if ((extra > 0)); then
    for old in "${all[@]:0:extra}"; do rm -rf -- "${old}"; done
  fi
  echo "Backed up to ${into}/${name}"
}

# Into a new stack only, so it can't overwrite one in use.
restore() {
  local from="${1:?Usage: ./run.sh restore <backup folder>}" file volume
  from="$(cd "${from}" && pwd)"
  [[ -f "${from}/database.dump" && -f "${from}/.env" ]] || { echo "${from} is not a backup." >&2; exit 1; }
  for file in "${SECRET_FILES[@]}"; do
    if [[ -e "${file}" ]]; then
      echo "deploy/compose/${file} exists. Restore into a fresh checkout." >&2
      exit 1
    fi
  done
  for file in "${SECRET_FILES[@]}"; do
    [[ ! -f "${from}/${file}" ]] || (umask 077 && cp "${from}/${file}" .)
  done
  for volume in postgres-data "${BACKUP_VOLUMES[@]}"; do
    # The environment files changed which compose files apply.
    if docker volume inspect "$(./run.sh volume "${volume}")" >/dev/null 2>&1; then
      echo "This computer already has Buzz data (volume ${volume}). Nothing was restored." >&2
      for file in "${SECRET_FILES[@]}"; do [[ ! -f "${from}/${file}" ]] || rm -f "${file}"; done
      exit 1
    fi
  done
  ./run.sh restore-data "${from}"
}

restore_data() {
  local from="$1" volume
  compose create >/dev/null
  for volume in "${BACKUP_VOLUMES[@]}"; do
    [[ -f "${from}/${volume}.tar.gz" ]] || continue
    docker run --rm -i -v "$(volume_name "${volume}"):/to" "${BACKUP_IMAGE}" \
      tar -C /to -xzf - < "${from}/${volume}.tar.gz"
  done
  compose up -d --wait postgres
  compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --exit-on-error' < "${from}/database.dump"
  echo "Restored. Run ./run.sh start once the old server is off."
}

backup_hint() {
  cat <<'MSG'
./run.sh backup <folder> saves all of this except the Caddy volumes. Back up
these before upgrades and on a regular schedule:

- deploy/compose/.env, especially BUZZ_RELAY_PRIVATE_KEY, DB/Redis/S3 secrets, and BUZZ_GIT_HOOK_HMAC_SECRET
- The owner private key if bootstrap generated one for RELAY_OWNER_PUBKEY
- Postgres data (prefer pg_dump or a quiesced volume snapshot)
- MinIO/S3 bucket contents for media and git objects
- buzz-git-data volume (BUZZ_GIT_REPO_PATH=/data/git)
- buzz-sign-in-data volume, if using sign-in.env: who owns which identity, and the signing key
- Caddy data/config volumes if using compose.caddy.yml

Keep Postgres + object/git state snapshots from the same maintenance window.
MSG
}

case "${1:-help}" in
  init)
    init "${2:-}"
    ;;
  backup)
    require_env
    backup "${@:2}"
    ;;
  restore)
    restore "${2:-}"
    ;;
  # Used by restore.
  volume)
    volume_name "$2"
    ;;
  restore-data)
    restore_data "$2"
    ;;
  start|up)
    require_env
    require_gate
    # Only the sign-in service is built here; the rest are published images.
    compose up -d --wait --build
    ;;
  stop|down)
    compose down
    ;;
  restart)
    require_env
    require_gate
    compose up -d --wait --force-recreate relay
    ;;
  pull)
    require_env
    compose pull
    ;;
  upgrade)
    require_env
    require_gate
    compose pull
    compose up -d --wait --build
    backup_hint
    ;;
  logs)
    shift || true
    compose logs -f "${@:-relay}"
    ;;
  status|ps)
    compose ps
    ;;
  config)
    require_env
    compose config
    ;;
  backup-hint)
    backup_hint
    ;;
  add-member)
    docker compose exec relay /usr/local/bin/buzz-admin add-member --pubkey "${2:?Usage: ./run.sh add-member <npub-or-hex> [--role member|admin]}" "${@:3}"
    ;;
  remove-member)
    docker compose exec relay /usr/local/bin/buzz-admin remove-member --pubkey "${2:?Usage: ./run.sh remove-member <npub-or-hex> [--role member|admin]}" "${@:3}"
    ;;
  list-members)
    docker compose exec relay /usr/local/bin/buzz-admin list-members
    ;;
  sign-in)
    compose exec sign-in node src/admin.ts "${@:2}"
    ;;
  help|-h|--help)
    cat <<'MSG'
Usage: ./run.sh <command>

Commands:
  init <address>
                Write .env for a public address, with random secrets
  start         Start Buzz with docker compose up -d --wait
  stop          Stop containers without deleting volumes
  restart       Recreate the relay after env/image changes
  pull          Pull configured images
  upgrade       After changing the BUZZ_IMAGE tag in .env, pull and restart
  logs [svc]    Follow logs (default: relay)
  status        Show compose service status
  config        Render merged compose config
  backup <folder> [keep]
                Save the database, files and secrets; keep the newest 14
  restore <backup folder>
                Load a backup into a fresh checkout on a computer with no Buzz data
  backup-hint   Print the production backup checklist

  add-member <npub-or-hex> [--role member|admin]
                Add a relay member (default role: member)
  remove-member <npub-or-hex> [--role member|admin]
                Remove a relay member
  list-members  List all relay members

  sign-in accounts|block|unblock|unlink [email]
                Manage who signs in with Google or Microsoft

  Note: when adding multiple members in a loop, add `sleep 1` between
  invocations to avoid same-second timestamp collisions in the kind:13534
  roster event. Do not use parallel adds (e.g. xargs -P).

Environment switches:
  BUZZ_COMPOSE_TLS=true   Include compose.caddy.yml for automatic HTTPS
  BUZZ_COMPOSE_DEV=true   Include compose.dev.yml for local admin ports/tools
MSG
    ;;
  *)
    echo "Unknown command: $1" >&2
    echo "Run ./run.sh help" >&2
    exit 1
    ;;
esac
