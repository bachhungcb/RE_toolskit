#!/bin/sh
# nginx refuses to start without a certificate. On first boot (before certbot
# has run) create a short-lived self-signed one so port 80 can serve the ACME
# challenge; certbot replaces it and 50-cert-watch.sh reloads nginx.
set -eu
: "${DOMAIN:?DOMAIN must be set}"
dir="/etc/letsencrypt/live/$DOMAIN"
if [ ! -s "$dir/fullchain.pem" ] || [ ! -s "$dir/privkey.pem" ]; then
    mkdir -p "$dir"
    openssl req -x509 -nodes -newkey rsa:2048 -days 7 \
        -keyout "$dir/privkey.pem" -out "$dir/fullchain.pem" -subj "/CN=$DOMAIN" >/dev/null 2>&1
    echo "40-ensure-cert: created temporary self-signed certificate for $DOMAIN"
fi
