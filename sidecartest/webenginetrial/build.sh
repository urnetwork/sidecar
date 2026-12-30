#!/bin/sh
# build.sh <work folder>
#
# Puts the engine's served files into <work folder>/engine/<version>: the trial's Worker with the package in it, as one classic
# script, and the package's own scripts and WASM as npm serves them, held against engine-sums.txt. It fetches the package once,
# held against its checksums, and runs no script of it.
#
# esbuild 0.28.2 has to be there first: npm install --ignore-scripts --save-exact esbuild@0.28.2 in <work folder>/tools.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(cd "${1:?the work folder}" && pwd)
version=0.21.0
esbuild=$work/tools/node_modules/.bin/esbuild
[ "$("$esbuild" --version)" = 0.28.2 ] || { echo "esbuild 0.28.2 is not in $work/tools" >&2; exit 1; }

package() { # name, version, address, sha256
  mkdir -p "$work/package/$1"
  [ -f "$work/package/$1-$2.tgz" ] || curl -sSfL --proto '=https' -o "$work/package/$1-$2.tgz" "$3"
  echo "$4  $work/package/$1-$2.tgz" | shasum -a 256 -c -
  [ -d "$work/package/$1/package" ] || tar -xzf "$work/package/$1-$2.tgz" -C "$work/package/$1"
}
package core "$version" "https://registry.npmjs.org/@litert-lm/core/-/core-$version.tgz" 0557df93cc1077d017378d238021fe181ec8473ce02713851518c20d00bcebd1
package utils 2.6.0 https://registry.npmjs.org/@litertjs/utils/-/utils-2.6.0.tgz 5e3c121e6cc8e1242d1a851f3a1fe44bbc05d6ebfae8babb023a596d8fc78040

out=$work/engine/$version
mkdir -p "$out"
cp "$work/package/core/package/wasm/"*_internal.js "$work/package/core/package/wasm/"*_internal.wasm "$out/"
(cd "$out" && shasum -a 256 -c "$here/engine-sums.txt")
nice "$esbuild" "$here/engine-worker.js" --bundle --format=iife --target=es2022 --log-level=warning --outfile="$out/engine-worker.js" \
  --alias:@litert-lm/core="$work/package/core/package/dist/index.js" --alias:@litertjs/utils="$work/package/utils/package/dist/index.js"
