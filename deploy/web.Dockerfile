# Builds the React SPA (TypeScript, Vite) and bakes it into the nginx image (TLS + static + reverse proxy).
FROM node:22-alpine AS build
WORKDIR /w
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build \
 && find dist -type f \( -name '*.js' -o -name '*.css' -o -name '*.html' \) -exec gzip -k -9 {} +

FROM nginx:stable-alpine
RUN apk add --no-cache openssl
COPY deploy/nginx/nginx.conf /etc/nginx/nginx.conf
COPY deploy/nginx/security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY deploy/nginx/templates/ /etc/nginx/templates/
COPY deploy/nginx/40-ensure-cert.sh deploy/nginx/50-cert-watch.sh /docker-entrypoint.d/
RUN chmod +x /docker-entrypoint.d/40-ensure-cert.sh /docker-entrypoint.d/50-cert-watch.sh \
 && rm -f /etc/nginx/conf.d/default.conf \
 && mkdir -p /var/www/certbot
COPY --from=build /w/dist /srv
