#!/usr/bin/env bash
# Rigenera i lockfile con hash (uv). Eseguire dalla radice del repository dopo aver cambiato pyproject.toml
# o requirements-release.in:   scripts/update_locks.sh   (poi revisionare il diff e fare commit).
# I lock sono "universali": un solo file per ubuntu/windows/macos e Python >= 3.10 (marker di ambiente).
set -euo pipefail
cd "$(dirname "$0")/.."
UV="uv pip compile --universal --python-version 3.10 --generate-hashes --no-header --quiet"
EXTRAS="--extra yubikey --extra pq --extra mcp"
hdr() { printf '# GENERATO da scripts/update_locks.sh - non modificare a mano.\n# %s\n' "$1"; }

{ hdr "Runtime + extra yubikey, pq, mcp. Uso: pip install --require-hashes -r requirements.lock"
  $UV pyproject.toml $EXTRAS -o requirements.lock.raw; cat requirements.lock.raw; } > requirements.lock.tmp
mv requirements.lock.tmp requirements.lock

{ hdr "Come requirements.lock + extra dev (test, lint, bandit, pip-audit). Vincolato a requirements.lock."
  $UV pyproject.toml $EXTRAS --extra dev -c requirements.lock -o requirements-dev.lock.raw; cat requirements-dev.lock.raw; } > requirements-dev.lock.tmp
mv requirements-dev.lock.tmp requirements-dev.lock

{ hdr "Strumenti di release (build, cyclonedx-bom, setuptools, wheel). Uso: pip install --require-hashes -r requirements-release.lock"
  $UV requirements-release.in -o requirements-release.lock.raw; cat requirements-release.lock.raw; } > requirements-release.lock.tmp
mv requirements-release.lock.tmp requirements-release.lock
rm -f ./*.lock.raw
echo "Lockfile aggiornati."
