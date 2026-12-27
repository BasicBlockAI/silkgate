#!/bin/sh
# Transparent `nginx` CLI wrapper inside `silkgate-nginx` so operator muscle-memory commands
# (`docker exec <container> nginx -t` and `docker exec <container> nginx -s reload`) automatically
# re-weave the active Nginx config into `${OUT_DIR}/nginx.conf` before invoking `/usr/sbin/nginx`.
set -e

REAL_NGINX="/usr/sbin/nginx"
if [ ! -x "$REAL_NGINX" ] && [ -x "/sbin/nginx" ]; then
    REAL_NGINX="/sbin/nginx"
fi

has_custom_conf=0
needs_weave=0
for arg in "$@"; do
    case "$arg" in
        -c) has_custom_conf=1 ;;
        -t|-T|reload|quit|stop|reopen) needs_weave=1 ;;
    esac
done

if [ "$has_custom_conf" = "0" ] && [ "$needs_weave" = "1" ]; then
    WOVEN_CONF="$(/usr/local/bin/silkgate nginx weave --print-conf)"
    exec "$REAL_NGINX" -c "$WOVEN_CONF" "$@"
fi

exec "$REAL_NGINX" "$@"
