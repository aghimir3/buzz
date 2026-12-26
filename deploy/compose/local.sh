#!/usr/bin/env bash
# Run a relay for this computer only, at wss://localhost:3443, with no account.
#
# The first start writes .env with random secrets. Later starts reuse it. Caddy
# issues the certificate from its own authority, which this script adds to the
# system's trusted ones, because Buzz only connects to relays over TLS.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

PORT="${BUZZ_LOCAL_PORT:-3443}"
AUTHORITY=/data/caddy/pki/authorities/local/root.crt
CERTIFICATE=/usr/local/share/ca-certificates/buzz-local-relay.crt
export BUZZ_COMPOSE_TLS=true

write_env() {
  local origin="localhost:${PORT}"
  (
    umask 077
    cat > .env <<ENV
# Written by local.sh. Keep it: the saved data needs these secrets.
BUZZ_DOMAIN=localhost
RELAY_URL=wss://${origin}
BUZZ_MEDIA_BASE_URL=https://${origin}/media
BUZZ_MEDIA_SERVER_DOMAIN=${origin}
BUZZ_CORS_ORIGINS=https://${origin}

# Only this computer can reach the relay, so any identity on it may join.
CADDY_HTTP_PORT=127.0.0.1:$((PORT + 1))
CADDY_HTTPS_PORT=127.0.0.1:${PORT}
BUZZ_REQUIRE_AUTH_TOKEN=true
BUZZ_REQUIRE_RELAY_MEMBERSHIP=false
BUZZ_ALLOW_NIP_OA_AUTH=true
BUZZ_AUTO_MIGRATE=true
BUZZ_PUSH_ENABLED=false
RUST_LOG=buzz_relay=info,buzz_db=info,buzz_auth=info,buzz_pubsub=info,tower_http=info

BUZZ_RELAY_PRIVATE_KEY=$(openssl rand -hex 32)
BUZZ_GIT_HOOK_HMAC_SECRET=$(openssl rand -hex 32)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
REDIS_PASSWORD=$(openssl rand -hex 24)
BUZZ_S3_ACCESS_KEY=$(openssl rand -hex 10)
BUZZ_S3_SECRET_KEY=$(openssl rand -hex 24)
ENV
  )
}

local_compose() {
  docker compose --env-file .env -f compose.yml -f compose.caddy.yml "$@"
}

trust_certificate() {
  # Caddy makes its authority on the first start, a moment after it is up.
  for _ in $(seq 1 30); do
    if local_compose exec -T caddy test -s "${AUTHORITY}"; then break; fi
    sleep 1
  done
  if ! command -v update-ca-certificates >/dev/null; then
    echo "Trust Caddy's certificate yourself, then open Buzz:" >&2
    echo "  docker compose --env-file .env -f compose.yml -f compose.caddy.yml cp caddy:${AUTHORITY} ." >&2
    return
  fi
  local root
  root="$(mktemp)"
  local_compose exec -T caddy cat "${AUTHORITY}" > "${root}"
  if ! cmp -s "${root}" "${CERTIFICATE}"; then
    local as_root=()
    [[ "$(id -u)" == 0 ]] || as_root=(sudo)
    "${as_root[@]}" install -m 644 "${root}" "${CERTIFICATE}"
    "${as_root[@]}" update-ca-certificates
  fi
  rm -f "${root}"
}

case "${1:-start}" in
  start)
    if [[ ! -f .env ]]; then
      write_env
    elif ! grep -q '^BUZZ_DOMAIN=localhost$' .env; then
      echo "deploy/compose/.env configures another relay; local.sh leaves it alone." >&2
      exit 1
    fi
    ./run.sh start
    trust_certificate
    url="$(sed -n 's/^RELAY_URL=//p' .env)"
    curl -fsS --retry 10 --retry-delay 1 --retry-all-errors -o /dev/null \
      -H 'Accept: application/nostr+json' "https://${url#wss://}"
    echo "Your relay is running at ${url}"
    ;;
  stop)
    # Keeps the data; the next start brings it back.
    ./run.sh stop
    ;;
  *)
    echo "Usage: ./local.sh [start|stop]" >&2
    exit 1
    ;;
esac
