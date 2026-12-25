#!/usr/bin/env bash
# Removes a retired key from the master keyset file once the vault allows its destruction (T3, ADR-0002).
#   VAULT_URL=https://vault.example VAULT_ADMIN_API_KEY=... ./scripts/destroy-master-key.sh <key-id> [keyset-file]
# The keyset file defaults to $VAULT_MASTER_KEYSET_PATH. The vault must report the key as "destroyable" in
# GET /v1/admin/kek/rotate, or nothing changes. Restart the vault afterwards: it records the destruction.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  echo "usage: $0 <key-id> [keyset-file]" >&2
  exit 2
fi
key_id="$1"
keyset="${2:-${VAULT_MASTER_KEYSET_PATH:-}}"
if [ -z "$keyset" ]; then
  echo "pass the keyset file or set VAULT_MASTER_KEYSET_PATH" >&2
  exit 2
fi

classpath_file="$root/target/keyset-tool.classpath"
(cd "$root" && ./mvnw -q -B dependency:build-classpath \
  -Dmdep.outputFile="$classpath_file" -Dmdep.includeScope=runtime)

java -cp "$(cat "$classpath_file")" "$root/scripts/DestroyMasterKey.java" "$keyset" "$key_id"
