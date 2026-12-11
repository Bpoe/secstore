#!/usr/bin/env bash
# Run as root with a staged package bin directory and DSC 3.4.0-preview.5.
set -euo pipefail

bin=$(realpath "${1:?package bin directory required}")
dsc=$(realpath "${2:?DSC executable required}")
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
export PATH="$bin:$scratch:$(dirname "$dsc"):/usr/bin:/bin"
unset DSC_RESOURCE_PATH
export SECSTORE_VAULT_DIR="$scratch/vault"
export SECSTORE_RUN_DIR="$scratch/runtime"

"$dsc" extension list 'Poe/Secstore' -o json |
    python3 -c 'import json,sys; assert json.load(sys.stdin)["type"] == "Poe/Secstore"'

# Consume the secure values without echoing their contents into DSC results.
cat > "$scratch/check.dsc.resource.json" <<'JSON'
{
  "$schema": "https://aka.ms/dsc/schemas/v3/bundled/resource/manifest.json",
  "type": "Poe.Test/SecureInput",
  "version": "0.1.0",
  "description": "Checks secure input supplied by DSC",
  "get": { "executable": "python3", "args": ["check.py"], "input": "stdin" },
  "schema": { "embedded": { "type": "object" } }
}
JSON

cat > "$scratch/check.py" <<'PY'
import json
import sys

properties = json.load(sys.stdin)
expected = {
    "first": {"secureString": "synthetic-first"},
    "updated": {"secureString": "synthetic-updated"},
    "object": {"secureObject": {"token": "synthetic-object"}},
}
if properties["value"] != expected[properties["expected"]]:
    sys.exit("DSC did not supply the expected secure representation")
print('{"matched": true}')
PY

write_config() {
    cat > "$scratch/config.yaml" <<YAML
\$schema: https://aka.ms/dsc/schemas/v3/bundled/config/document.json
resources:
- name: Check secure input
  type: Poe.Test/SecureInput
  properties:
    value: "[$1]"
    expected: "$2"
YAML
}

check_config() {
    write_config "$1" "$2"
    "$dsc" config get --file "$scratch/config.yaml" -o json |
        python3 -c 'import json,sys; result=json.load(sys.stdin); assert not result["hadErrors"]; assert result["results"][0]["result"]["actualState"] == {"matched": True}'
}

missing_config() {
    write_config "$1" first
    if "$dsc" config get --file "$scratch/config.yaml" >"$scratch/out" 2>"$scratch/error"; then
        echo "unexpectedly resolved a missing secret" >&2
        return 1
    fi
    grep -qi 'secret.*\(not found\|could not find\|could not be found\)' "$scratch/error"
}

secstore hydrate
test ! -e "$SECSTORE_RUN_DIR"
test ! -e "$SECSTORE_VAULT_DIR"
printf %s synthetic-first | secstore add --name demo/password
check_config "secret('demo/password')" first
check_config "secret('demo/password', 'secstore')" first
printf %s synthetic-updated | secstore add --name demo/password
check_config "secret('demo/password')" updated
check_config "secret('demo/password', 'secstore')" updated
printf %s '{"token":"synthetic-object"}' | secstore add --name demo/object
check_config "secret('demo/object', 'secstore')" object
missing_config "secret('demo/missing')"
missing_config "secret('demo/password', 'another-vault')"
secstore remove --name demo/password
missing_config "secret('demo/password', 'secstore')"
test ! -e "$SECSTORE_RUN_DIR"
