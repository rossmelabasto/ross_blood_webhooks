#!/usr/bin/env bash
# Tests and builds in the container, without network. Leaves out/webhook.wasm.
set -euo pipefail
cd "$(dirname "$0")"
docker image inspect ross-blood >/dev/null 2>&1 || docker build -t ross-blood .
mkdir -p out
rm -f out/webhook.wasm
docker run --rm --network none --memory 6g -v "$PWD:/work" ross-blood sh -c '
  blood test &&
  blood check && blood lint &&
  blood build webhook.root --target wasm32-unknown-unknown --emit cdylib -o out/webhook.wasm'
