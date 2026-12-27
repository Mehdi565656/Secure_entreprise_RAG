#!/usr/bin/env bash
# Create .env from .env.example with a different random value for each secret.
# An existing .env keeps its values and only gains the settings it does not have yet.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
touch .env
if [ -n "$(tail -c 1 .env)" ]; then echo >> .env; fi
while IFS= read -r line; do
  case $line in \#* | '') continue ;; esac
  if grep -q "^${line%%=*}=" .env; then continue; fi
  case $line in
    *=change-me) echo "${line%change-me}$(openssl rand -hex 24)" >> .env ;;
    *) echo "$line" >> .env ;;
  esac
  echo "added ${line%%=*} to .env"
done < .env.example
