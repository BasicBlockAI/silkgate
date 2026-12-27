#!/bin/sh
# Container launcher for `silkgate-nginx`: runs executable `/docker-entrypoint.d/*.envsh`
# and `*.sh` setup hooks on daemon startup, raises the open-file soft limit, and hands off
# supervision to `silkgate nginx supervise`.
set -e

case "${1:-}" in
    nginx|nginx-debug) ;;
    *) exec "$@" ;;
esac

for flag in "$@"; do
    case "$flag" in
        -v|-V|-t|-T|-h|-\?|-s)
            exec "$@"
            ;;
    esac
done

if [ -d /docker-entrypoint.d ]; then
    saved_collate="${LC_COLLATE:-}"
    LC_COLLATE=C
    export LC_COLLATE
    for hook in /docker-entrypoint.d/*; do
        [ -f "$hook" ] && [ -x "$hook" ] || continue
        case "$hook" in
            *.envsh)
                # shellcheck disable=SC1090
                . "$hook"
                ;;
            *.sh)
                "$hook"
                ;;
        esac
    done
    if [ -n "$saved_collate" ]; then
        LC_COLLATE="$saved_collate"
        export LC_COLLATE
    else
        unset LC_COLLATE
    fi
fi

hard_limit="$(ulimit -Hn 2>/dev/null || true)"
case "$hard_limit" in
    unlimited) ulimit -Sn 524288 2>/dev/null || true ;;
    ""|*[!0-9]*) ;;
    *) ulimit -Sn "$hard_limit" 2>/dev/null || true ;;
esac

exec /usr/local/bin/silkgate nginx supervise -- "$@"
