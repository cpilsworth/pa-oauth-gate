#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
./node_modules/.bin/esbuild deploy/cpilsworth/prove-commerce.ts --bundle --platform=node --format=esm --outfile="$out/prove.mjs"
if [ "$#" -eq 1 ]; then
  node --env-file="$1" "$out/prove.mjs"
else
  node "$out/prove.mjs"
fi
