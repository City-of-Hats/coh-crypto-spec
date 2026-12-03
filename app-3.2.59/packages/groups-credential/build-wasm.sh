#!/bin/sh
# Builds the browser (web) and Node test bindings of the eligibility credential client.
set -eu
cd "$(dirname "$0")"
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' cargo build --profile wasm --lib --target wasm32-unknown-unknown
for t in web nodejs; do
  d=$([ "$t" = nodejs ] && echo node || echo web)
  wasm-bindgen --target "$t" --remove-name-section --remove-producers-section --out-dir "pkg/$d" target/wasm32-unknown-unknown/wasm/coh_groups_credential.wasm
done
shasum -a 256 pkg/web/coh_groups_credential_bg.wasm
