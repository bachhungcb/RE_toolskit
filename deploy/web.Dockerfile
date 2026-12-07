# Builds the Svelte SPA and bakes it into the Caddy image (TLS + static + reverse proxy).
FROM node:22-alpine AS build
WORKDIR /w
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM caddy:2-alpine
COPY deploy/Caddyfile /etc/caddy/Caddyfile
COPY --from=build /w/dist /srv
