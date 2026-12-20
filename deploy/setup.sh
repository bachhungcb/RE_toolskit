#!/usr/bin/env bash
# One-time setup on a fresh Ubuntu/Debian VPS (run from the repo root as a sudo user).
set -euo pipefail

if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sh
  sudo usermod -aG docker "$USER"
  echo "Docker installed. Log out and back in, then re-run this script."
  exit 0
fi

# Data folders owned by the container user (uid 10001).
sudo install -d -o 10001 -g 10001 -m 750 data data/db data/samples data/results data/tmp data/uploads data/volcache data/symbols data/work data/idausr data/idawork data/intel
# Inbox for big memory dumps copied with scp/rsync: writable by everyone, the
# API (uid 10001) moves files out of it when you import them in the web UI.
sudo install -d -o 10001 -g 10001 -m 0777 data/inbox
mkdir -p rules tools

if [ ! -f .env ]; then
  cp .env.example .env
  sed -i "s/^APP_SECRET=.*/APP_SECRET=$(openssl rand -hex 32)/" .env
  echo "Created .env with a random APP_SECRET. Edit DOMAIN in .env, then re-run."
  exit 0
fi

# Firewall: only SSH + web.
if command -v ufw >/dev/null; then
  sudo ufw allow OpenSSH
  sudo ufw allow 80/tcp
  sudo ufw allow 443/tcp
  sudo ufw --force enable
fi

docker compose up -d --build
echo
echo "Stack is up. Create your first user:"
echo "  docker compose exec api /api user add <name>"
