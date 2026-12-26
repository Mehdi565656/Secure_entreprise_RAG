#!/usr/bin/env bash
# Create .env from .env.example with a different random value for each secret.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -e .env ]; then
  echo ".env already exists, leaving it unchanged"
  exit 0
fi
umask 077
while IFS= read -r line; do
  secret=$(openssl rand -hex 24)
  case $line in
    *=change-me) echo "${line%change-me}$secret" ;;
    *) echo "$line" ;;
  esac
done < .env.example > .env.tmp
mv .env.tmp .env
echo "created .env"
