#!/usr/bin/env bash
# Generates a master keyset for local development in .keys/ (ignored by git), with permission 0400.
# Never use a keyset made this way outside your machine: deployed environments get theirs from the
# hosting platform's secret mount (ADR-0002).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-$root/.keys/master-keyset.json}"

if [ -e "$out" ]; then
  echo "refusing to overwrite $out: losing a keyset means losing every secret it protects" >&2
  exit 1
fi

# Tighten the directory only if this script creates it; never touch an existing one such as /tmp.
dir="$(dirname "$out")"
if [ ! -d "$dir" ]; then
  mkdir -p "$dir"
  chmod 700 "$dir"
fi

classpath_file="$root/target/keyset-tool.classpath"
(cd "$root" && ./mvnw -q -B dependency:build-classpath \
  -Dmdep.outputFile="$classpath_file" -Dmdep.includeScope=runtime)

java -cp "$(cat "$classpath_file")" "$root/scripts/GenerateKeyset.java" "$out"

echo "Master keyset written to $out (permission 0400). Point the vault at it with:"
echo "  export VAULT_MASTER_KEYSET_PATH='$out'"
