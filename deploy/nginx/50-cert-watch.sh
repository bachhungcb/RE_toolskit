#!/bin/sh
# Reload nginx whenever certbot issues or renews the certificate (checked every minute).
cert="/etc/letsencrypt/live/$DOMAIN/fullchain.pem"
(
    last=$(stat -L -c %Y "$cert" 2>/dev/null || echo 0)
    while :; do
        sleep 60
        cur=$(stat -L -c %Y "$cert" 2>/dev/null || echo 0)
        if [ "$cur" != "$last" ] && [ "$cur" != 0 ]; then
            echo "50-cert-watch: certificate changed, reloading nginx"
            nginx -s reload || true
            last=$cur
        fi
    done
) &
