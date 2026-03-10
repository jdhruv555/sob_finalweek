#!/usr/bin/env bash
set -euo pipefail

shopt -s nullglob
for gz in fixtures/*.dat.gz; do
  dat="${gz%.gz}"
  if [[ ! -f "$dat" ]]; then
    echo "Decompressing $(basename "$gz")..."
    gunzip -k "$gz"
  fi
done
shopt -u nullglob

echo "Setup complete"
