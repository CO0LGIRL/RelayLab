#!/bin/sh
set -eu
cd "$(dirname "$0")"
export LAB_SECRET=unused
case "${1:-}" in
  up)
    LAB_SECRET=$(python3 -c 'import secrets; print(secrets.token_hex(18))')
    export LAB_SECRET
    docker compose up -d --force-recreate
    sleep 2
    docker compose cp relaylab.pyz cli:/lab/relaylab.pyz
    ;;
  run)
    shift
    docker compose exec -T cli python /lab/relaylab.pyz "$@"
    ;;
  down) docker compose down ;;
  *) echo 'Usage: sh lab.sh up | run [options] | down' >&2; exit 2 ;;
esac
