#!/usr/bin/env bash
# Tessera MVP launcher.
#   ./run.sh            build the Go server, install UI deps (first run), seed if no DB (or a
#                       DB from before sign-in), start the dev IdP :8001, the API :8000 and
#                       the UI :5173; open the UI and sign in through the dev IdP (see mvp/README.md)
#   ./run.sh --reseed   wipe and re-seed the demo database first
#   ./run.sh test       go vet + the Go test suite (includes the API parity replay)
#   ./run.sh build      build the Go server and type-check/build the frontend
#   ./run.sh seed       (re)seed the database only
#   ./run.sh audit-deps govulncheck ./... on the Go module (install: server/scripts/install-tools.sh)
#   ./run.sh backup     take an encrypted online backup now (server may be running; args go to
#                       `tessera backup create`, e.g. -dir /backups -keep 28)
#   ./run.sh restore F  verify backup F and restore it over the database (stop the server
#                       first; the current database is kept as a .pre-restore copy)
#   ./run.sh devidp     run only the dev IdP (mock OIDC issuer for local sign-in) in the foreground
#   ./run.sh bench      Go benchmarks + end-to-end latency/startup/memory of the server
#                       (set PYTHON=… PY_BACKEND=… to also measure a Python backend checkout)
#   ./run.sh bench groups  the groups scale gate: a synthetic large-university tenant, every target of
#                       the groups design section 6.7 (engine, provisioning, PIT, REST); see mvp/README.md
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
SERVER="$ROOT/server"
FRONTEND="$ROOT/frontend"
BIN="$SERVER/bin/tessera"
DEVIDP_BIN="$SERVER/bin/tessera-devidp"
DB="${TESSERA_DB:-$SERVER/tessera.db}"
# A Postgres TESSERA_DB is the owner login (migrations); requests log in as TESSERA_DB_APP (tessera_app,
# README "Postgres"). The server refuses to serve as the owner unless TESSERA_DEV_DB_ALLOW_PRIVILEGED_APP=true.
if [[ "$DB" == postgres://* || "$DB" == postgresql://* ]] && [ -z "${TESSERA_DB_APP:-}" ] \
  && [ "${TESSERA_DEV_DB_ALLOW_PRIVILEGED_APP:-}" != "true" ]; then
  echo "==> note: TESSERA_DB is Postgres and TESSERA_DB_APP is unset; serve will refuse to start (see README, Postgres)" >&2
fi
API_PORT="${API_PORT:-8000}"
UI_PORT="${UI_PORT:-5173}"
export UI_PORT
# dev IdP (mock OIDC issuer; development and tests only). DEVIDP=0 skips it.
DEVIDP_PORT="${DEVIDP_PORT:-8001}"
DEVIDP_URL="${TESSERA_DEV_IDP_URL:-http://127.0.0.1:$DEVIDP_PORT}"
# seeding creates a dev_mock IdP connection to this issuer with the dev IdP's users
# (the seeded dev_mock connections sign users in through it); the API refuses it in production (§18.4)
export TESSERA_DEV_IDP_URL="$DEVIDP_URL"
# read policies from disk so edits apply on the next request (the binary also embeds copies)
export TESSERA_POLICY_DIR="${TESSERA_POLICY_DIR:-$SERVER/policies}"
# local development: every API call needs a session; users sign in through the dev IdP
export TESSERA_ENV="${TESSERA_ENV:-dev}"
# local dev only: step-up (the "Confirm it's you" passkey prompt) is off so manual testing is not interrupted;
# the UI shows a banner and the audit trail marks the requests. TESSERA_STEPUP_BYPASS=0 ./run.sh restores
# it. The default applies only with TESSERA_ENV=dev (a test or prod launch keeps step-up unless it is set
# explicitly), and the API refuses it in production.
if [ "$TESSERA_ENV" = "dev" ]; then
  export TESSERA_STEPUP_BYPASS="${TESSERA_STEPUP_BYPASS:-1}"
fi
# dev only: an in-process fake SCIM target so Admin → Provisioning can be tried without a real
# system (the API refuses it in production). TESSERA_DEV_FAKE_TARGET=0 turns it off.
export TESSERA_DEV_FAKE_TARGET="${TESSERA_DEV_FAKE_TARGET:-1}"
# dev only: stateful fakes of the Google, Entra, Salesforce and GitHub app/grant APIs on a loopback port
# (OAUTH_FAKE_PORT, default API_PORT+2000), with the seed pointing larkspur's provider connections at them,
# so Protection → OAuth apps (sync, revoke, bulk revoke) works locally. OAUTH_FAKE=0 turns it off.
if [ "$TESSERA_ENV" = "dev" ] && [ "${OAUTH_FAKE:-1}" != "0" ]; then
  export TESSERA_DEV_OAUTH_FAKE_URL="${TESSERA_DEV_OAUTH_FAKE_URL:-http://127.0.0.1:${OAUTH_FAKE_PORT:-$((API_PORT + 2000))}}"
else
  unset TESSERA_DEV_OAUTH_FAKE_URL
fi
# the browser origin of the UI: the CSRF Origin check admits it
export TESSERA_PUBLIC_URL="${TESSERA_PUBLIC_URL:-http://localhost:$UI_PORT}"

pick_go() {
  if command -v go >/dev/null 2>&1; then command -v go; return; fi
  for p in /opt/homebrew/bin/go /usr/local/go/bin/go; do
    if [ -x "$p" ]; then echo "$p"; return; fi
  done
  echo "Go is required (see the go directive in server/go.mod)" >&2; exit 1
}
GO="$(pick_go)"

stale() {
  # true when the binary is missing or any Go source, embedded file or go.mod/go.sum is newer
  [ ! -x "$1" ] || [ -n "$(find "$SERVER" -newer "$1" \( -name '*.go' -o -name '*.yaml' -o -name '*.json' -o -name '*.html' -o -name 'go.mod' -o -name 'go.sum' \) -not -path '*/testdata/*' -not -path '*/var/*' -print -quit)" ]
}

build_server() {
  if stale "$BIN"; then
    echo "==> building Go server"
    (cd "$SERVER" && "$GO" build -trimpath -o "$BIN" ./cmd/tessera)
  fi
  if stale "$DEVIDP_BIN"; then
    echo "==> building dev IdP"
    (cd "$SERVER" && "$GO" build -trimpath -o "$DEVIDP_BIN" ./cmd/tessera-devidp)
  fi
}

# start_devidp runs the dev IdP on 127.0.0.1:$DEVIDP_PORT; its signing key lives in server/var/devidp/.
start_devidp() {
  exec "$DEVIDP_BIN" -addr "127.0.0.1:$DEVIDP_PORT" -issuer "$DEVIDP_URL" -key-dir "$SERVER/var/devidp" \
    -post-logout-redirect-uris "http://localhost:$UI_PORT/,http://127.0.0.1:$UI_PORT/" "$@"
}

setup_frontend() {
  # Install when node_modules is missing, and again whenever package-lock.json is newer than the
  # last install (npm writes node_modules/.package-lock.json), so a pulled dependency is never missing.
  local marker="$FRONTEND/node_modules/.package-lock.json"
  if [ ! -d "$FRONTEND/node_modules" ] || [ ! -f "$marker" ] || [ "$FRONTEND/package-lock.json" -nt "$marker" ]; then
    echo "==> installing frontend dependencies"
    (cd "$FRONTEND" && npm install --no-fund --no-audit && touch node_modules/.package-lock.json)
  fi
}

# `tessera seed` drops and recreates every table, so it also works over a
# database left from an older schema. Stop a running API before reseeding.
seed() {
  # the dev IdP's SAML signing certificate (derived from its key), pinned by
  # the seeded dev_mock SAML connection
  if [ "${DEVIDP:-1}" != "0" ] && [ -x "$DEVIDP_BIN" ]; then
    TESSERA_DEV_IDP_SAML_CERT="$("$DEVIDP_BIN" -print-saml-cert -issuer "$DEVIDP_URL" -key-dir "$SERVER/var/devidp")"
    export TESSERA_DEV_IDP_SAML_CERT
  fi
  "$BIN" seed -db "$DB"
}

case "${1:-}" in
  test)
    # Launcher-only defaults must not affect production-refusal tests.
    unset TESSERA_DEV_FAKE_TARGET TESSERA_DEV_OAUTH_FAKE_URL TESSERA_STEPUP_BYPASS
    cd "$SERVER"
    "$GO" vet ./...
    # the test-only session helper (internal/auth/authtest) runs only with TESSERA_ENV=test
    TESSERA_ENV=test exec "$GO" test ./...
    ;;
  build)
    build_server
    setup_frontend
    cd "$FRONTEND" && exec npm run build
    ;;
  audit-deps)
    cd "$SERVER"
    VULNCHECK="$(command -v govulncheck || echo "$("$GO" env GOPATH)/bin/govulncheck")"
    if [ ! -x "$VULNCHECK" ]; then
      echo "govulncheck is not installed; run server/scripts/install-tools.sh" >&2; exit 1
    fi
    exec "$VULNCHECK" ./...
    ;;
  seed)
    build_server
    seed
    exit 0
    ;;
  backup)
    build_server
    shift
    exec "$BIN" backup create -db "$DB" "$@"
    ;;
  restore)
    build_server
    if [ -z "${2:-}" ]; then echo "usage: ./run.sh restore <backup.tbak> [tessera backup restore flags]" >&2; exit 2; fi
    f="$2"; shift 2
    exec "$BIN" backup restore -in "$f" -db "$DB" -force "$@"
    ;;
  devidp)
    build_server
    echo "==> starting dev IdP on $DEVIDP_URL (development only; Ctrl+C to stop)"
    start_devidp
    ;;
  bench)
    if [ "${2:-}" = "groups" ]; then
      # the groups scale gate (design section 6.7): a synthetic university tenant, every target measured
      # in the engine, provisioning, PIT and (below) the REST layer. Slow: 10% takes tens of minutes.
      #   ./run.sh bench groups [-percent 10] [-samples 500] [-md out.md] [-json out.json] [-enforce]
      cd "$SERVER"
      shift 2
      echo "==> groups scale gate: engine, provisioning, point in time"
      rc=0
      "$GO" run ./cmd/tessera-bench groups "$@" || rc=$?
      percent=10
      prev=""
      for a in "$@"; do
        if [ "$prev" = "-percent" ]; then percent="$a"; fi
        prev="$a"
      done
      echo "==> groups scale gate: REST (${percent}% tenant)"
      env -u TESSERA_STEPUP_BYPASS TESSERA_ENV=test TESSERA_GROUPS_SCALE_GATE=1 TESSERA_GROUPS_SCALE_PERCENT="$percent" \
        "$GO" test -count=1 -run 'TestGroupsScaleGate_REST$' -timeout 3h -v ./internal/api || rc=$?
      exit "$rc"
    fi
    build_server
    cd "$SERVER"
    echo "==> Go benchmarks (graph and effective permissions)"
    "$GO" test -run '^$' -bench . -benchmem ./internal/graph/
    # the blast-radius preview gate (AC-8): p95 under 60 s at 10,000 identities and 50 accounts. Slow to set up
    # (a minute or more); BLAST_IDENTITIES and BLAST_ACCOUNTS resize it, BLAST_N is the number of samples.
    echo "==> Go benchmark: unified blast-radius preview (POST /api/policy/diff)"
    TESSERA_BLAST_IDENTITIES="${BLAST_IDENTITIES:-10000}" TESSERA_BLAST_ACCOUNTS="${BLAST_ACCOUNTS:-50}" \
      "$GO" test -run '^$' -bench BlastRadius -benchtime "${BLAST_N:-3}x" -timeout 60m ./internal/blast/
    echo "==> end-to-end server measurements"
    args=(-go-bin "$BIN" -port "${BENCH_PORT:-8100}" -n "${BENCH_N:-100}")
    if [ -n "${PYTHON:-}" ] && [ -n "${PY_BACKEND:-}" ]; then
      args+=(-python "$PYTHON" -py-backend "$PY_BACKEND")
    fi
    exec "$GO" run ./tools/benchcmp "${args[@]}"
    ;;
esac

build_server
setup_frontend
if [ "${1:-}" = "--reseed" ]; then
  seed
elif [[ "$DB" == postgres://* || "$DB" == postgresql://* ]]; then
  # A Postgres database is never wiped implicitly (it is not a file that may be missing);
  # `serve` seeds an empty one in dev, and --reseed wipes and reseeds it.
  :
elif [ ! -f "$DB" ]; then
  seed
elif ! "$BIN" check-db -db "$DB" >/dev/null 2>&1; then
  # a database from an older schema (before tenancy or sign-in) has no users to sign in as
  echo "==> $DB predates this server's schema (no sign-in users); reseeding the demo data"
  seed
fi

PIDS=()
trap 'echo; echo "==> stopping"; for p in ${PIDS[@]+"${PIDS[@]}"}; do kill "$p" 2>/dev/null || true; done; for p in ${PIDS[@]+"${PIDS[@]}"}; do wait "$p" 2>/dev/null || true; done' EXIT INT TERM

if [ "${DEVIDP:-1}" != "0" ]; then
  echo "==> starting dev IdP on $DEVIDP_URL (development only)"
  start_devidp &
  PIDS+=($!)
  for _ in $(seq 1 40); do
    curl -sf "$DEVIDP_URL/.well-known/openid-configuration" >/dev/null 2>&1 && break
    sleep 0.25
  done
  if ! curl -sf "$DEVIDP_URL/.well-known/openid-configuration" >/dev/null 2>&1; then
    echo "the dev IdP did not start on $DEVIDP_URL (port in use? set DEVIDP_PORT, or DEVIDP=0 to skip it)" >&2
    exit 1
  fi
fi

# internal /metrics listener (loopback); one port per instance so several dev instances coexist
export TESSERA_METRICS_ADDR="${TESSERA_METRICS_ADDR:-127.0.0.1:$((API_PORT + 1000))}"
echo "==> starting API on http://127.0.0.1:$API_PORT"
"$BIN" serve -addr "127.0.0.1:$API_PORT" -db "$DB" &
PIDS+=($!)

for _ in $(seq 1 40); do
  curl -sf "http://127.0.0.1:$API_PORT/api/health" >/dev/null 2>&1 && break
  sleep 0.25
done

echo "==> starting UI on http://localhost:$UI_PORT  (Ctrl+C to stop everything)"
echo "    sign in to larkspur through the dev IdP: e.g. Alice (tenant admin) or Pat (policy admin) with a passkey"
# vite >= 8.4 refuses a second dev server for the same project; each stack here has its own ports (--strictPort),
# so the lock only stops a second ./run.sh or the Playwright suite from the same checkout (issue #1004).
cd "$FRONTEND"
TESSERA_API="http://127.0.0.1:$API_PORT" npx vite --port "$UI_PORT" --strictPort --bypass-lock
