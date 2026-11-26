#!/bin/sh
# Countersign container entrypoint.
#
# Secrets may arrive as environment variables or as files (Docker/Compose/Swarm secrets,
# Kubernetes secret volumes). Every file in $COUNTERSIGN_SECRETS_DIR (default /run/secrets)
# is exported as an environment variable named after the file, upper-cased, unless that
# variable is already set. Example: /run/secrets/payments_api_key -> PAYMENTS_API_KEY.
# Countersign then injects them into upstream calls via ${NAME} in countersign.yaml.
set -eu

dir="${COUNTERSIGN_SECRETS_DIR:-/run/secrets}"
if [ -d "$dir" ]; then
  for f in "$dir"/*; do
    [ -f "$f" ] || continue
    name=$(basename "$f" | tr '[:lower:]-.' '[:upper:]__')
    case "$name" in
      *[!A-Z0-9_]*|[0-9]*) echo "countersign-entrypoint: skipping secret file with unusable name: $f" >&2; continue ;;
    esac
    if eval "[ -z \"\${$name:-}\" ]"; then
      value=$(cat "$f")
      export "$name=$value"
    fi
  done
fi

exec node /app/packages/server/bin/countersign.mjs "$@"
