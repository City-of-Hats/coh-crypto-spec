#!/bin/sh
# Builds the browser (web) and Node test bindings. Needs the CitySSD Rust toolchain on PATH.
set -eu
cd "$(dirname "$0")"
cargo build --profile wasm --lib --target wasm32-unknown-unknown
for t in web nodejs; do
  d=$([ "$t" = nodejs ] && echo node || echo web)
  wasm-bindgen --target "$t" --remove-name-section --remove-producers-section --out-dir "pkg/$d" target/wasm32-unknown-unknown/wasm/coh_groups_mls.wasm
done
shasum -a 256 pkg/web/coh_groups_mls_bg.wasm
