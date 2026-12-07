#!/bin/sh
# Obtains and renews the Let's Encrypt certificate for $DOMAIN using the
# webroot served by nginx. Runs forever; checks renewal twice a day.
set -u
D="${DOMAIN:-}"
case "$D" in
    "" | localhost | *.localhost | *.local | *.test)
        echo "certbot: DOMAIN='$D' is local, keeping the self-signed certificate"
        exec sleep infinity ;;
esac

if [ -n "${LETSENCRYPT_EMAIL:-}" ]; then
    account="--email $LETSENCRYPT_EMAIL"
else
    account="--register-unsafely-without-email"
fi
staging=""
[ "${LETSENCRYPT_STAGING:-0}" = "1" ] && staging="--staging"

while :; do
    if [ ! -f "/etc/letsencrypt/renewal/$D.conf" ]; then
        sleep 10 # let nginx come up with its temporary certificate
        # Drop nginx's self-signed placeholder so certbot can use the same path.
        rm -rf "/etc/letsencrypt/live/$D" "/etc/letsencrypt/archive/$D"
        if ! certbot certonly --webroot -w /var/www/certbot -d "$D" \
                $account $staging --agree-tos --non-interactive --key-type ecdsa; then
            echo "certbot: issuance failed (is DNS for $D pointing here and port 80 open?). Retrying in 10 min."
            sleep 600
            continue
        fi
    else
        certbot renew --webroot -w /var/www/certbot --non-interactive --quiet || true
    fi
    sleep 12h
done
