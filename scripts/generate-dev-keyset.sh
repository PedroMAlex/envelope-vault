#!/usr/bin/env bash
# Generates a keyset for local development in .keys/ (ignored by git), with permission 0400.
#   ./scripts/generate-dev-keyset.sh [master|audit] [output-file]
# "master" (the default) is the AES256_GCM master key (ADR-0002); "audit" is the HMAC_SHA256 key of the
# audit trail (ADR-0004). Never use a keyset made this way outside your machine: deployed environments get
# theirs from the hosting platform's secret mount.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
kind="${1:-master}"
case "$kind" in
  master) variable=VAULT_MASTER_KEYSET_PATH ;;
  audit) variable=VAULT_AUDIT_KEYSET_PATH ;;
  *) echo "usage: $0 [master|audit] [output-file]" >&2; exit 2 ;;
esac
out="${2:-$root/.keys/$kind-keyset.json}"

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

java -cp "$(cat "$classpath_file")" "$root/scripts/GenerateKeyset.java" "$kind" "$out"

echo "The $kind keyset was written to $out (permission 0400). Point the vault at it with:"
echo "  export $variable='$out'"
