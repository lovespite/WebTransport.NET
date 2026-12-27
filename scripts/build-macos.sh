#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "$(uname -sm)" = "Darwin arm64" ]] || { echo "Requires an Apple Silicon Mac" >&2; exit 1; }
mkdir -p native artifacts
work=$(mktemp -d "$PWD/artifacts/msquic.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
fetch() {
  curl -fsSL --retry 4 --retry-all-errors "https://codeload.github.com/$1/tar.gz/$2" -o "$work/source.tar.gz"
  echo "$3  $work/source.tar.gz" | shasum -a 256 --check -
  mkdir -p "$4"
  tar -xzf "$work/source.tar.gz" -C "$4" --strip-components 1
}
fetch microsoft/msquic refs/tags/v2.6.5 \
  9ebc4eeca8556cf2a4ea45584abaf6db4b776bb57572ed975cb7065e2f3635e3 "$work/msquic"
fetch openssl/openssl 453eaaa9e6bb1304730abacfbb73d51868cb6ab9 \
  f385ca52efde69c4f0d0e2f8af988c28b302eac8126b3dde861a5a10a7be36f0 "$work/msquic/submodules/openssl"
cmake -S "$work/msquic" -B "$work/build" -G Ninja \
  -DQUIC_TLS_LIB=openssl -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_OSX_ARCHITECTURES=arm64 -DQUIC_BUILD_SHARED=ON \
  -DQUIC_EMBED_GIT_HASH=OFF -DQUIC_ENABLE_LOGGING=OFF \
  -DQUIC_BUILD_TOOLS=OFF -DQUIC_BUILD_TEST=OFF -DQUIC_BUILD_PERF=OFF \
  -DCMAKE_POLICY_VERSION_MINIMUM=3.5
cmake --build "$work/build" --target msquic --parallel 8
cp "$work/build/bin/Release/libmsquic.2.6.5.dylib" "$work/libmsquic.dylib"
mv "$work/libmsquic.dylib" native/
