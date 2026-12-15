#!/bin/sh
# Build both Wasm filters and create envoy/config-archive.zip
#   prerequisites: Rust (rustup), wasm32-wasip1 target, zip
#   input        : envoy/config-archive/etc/envoy/ca.crt (see ca.crt.example)
set -eu
cd "$(dirname "$0")"

ROOT=$(pwd)
ETC="$ROOT/envoy/config-archive/etc/envoy"
TARGET=wasm32-wasip1

if [ ! -f "$ETC/ca.crt" ]; then
  echo "error: $ETC/ca.crt not found (see ca.crt.example)" >&2
  exit 1
fi

mkdir -p "$ETC/wasm"

(cd wasm/ocsp-check && cargo test && cargo build --release --target "$TARGET")
cp -f wasm/ocsp-check/target/$TARGET/release/ocsp_check.wasm "$ETC/wasm/"

(cd wasm/simple && cargo build --release --target "$TARGET")
cp -f wasm/simple/target/$TARGET/release/simple.wasm "$ETC/wasm/"

rm -f envoy/config-archive.zip
(cd envoy/config-archive && zip -r -X ../config-archive.zip etc -x '*.example' '*/.DS_Store')
unzip -l envoy/config-archive.zip
