#!/usr/bin/env bash
# Adds a new key to the master keyset file and makes it the primary (T3, ADR-0002).
#   ./scripts/add-master-key.sh [keyset-file]
# The keyset file defaults to $VAULT_MASTER_KEYSET_PATH. Restart the vault afterwards, then start the rotation
# (POST /v1/admin/kek/rotate) or, if the old key may have leaked, the incident (POST /v1/admin/kek/incident).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
if [ $# -gt 1 ]; then
  echo "usage: $0 [keyset-file]" >&2
  exit 2
fi
keyset="${1:-${VAULT_MASTER_KEYSET_PATH:-}}"
if [ -z "$keyset" ]; then
  echo "pass the keyset file or set VAULT_MASTER_KEYSET_PATH" >&2
  exit 2
fi

classpath_file="$root/target/keyset-tool.classpath"
(cd "$root" && ./mvnw -q -B dependency:build-classpath \
  -Dmdep.outputFile="$classpath_file" -Dmdep.includeScope=runtime)

java -cp "$(cat "$classpath_file")" "$root/scripts/AddMasterKey.java" "$keyset"
