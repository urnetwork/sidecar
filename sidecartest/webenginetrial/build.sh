#!/bin/sh
# build.sh <work folder>
# build.sh <work folder> <name> <folder with litertlm_wasm*_internal.js and .wasm> [our js/packages/core]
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

if [ $# -gt 1 ]; then
  # a build of our own beside npm's, for ?engine=<name>: its WASM with npm's JavaScript, so that only the WASM differs, or with our
  # JavaScript where the folder of its sources is given: the rows of a table are read from the browser's storage with that alone
  out=$work/engine/$2
  [ "$2" != "$version" ] || { echo "$version is npm's" >&2; exit 1; }
  mkdir -p "$out"
  rm -f "$out/"*_internal.js "$out/"*_internal.wasm
  cp "$3/"litertlm_wasm*_internal.js "$3/"litertlm_wasm*_internal.wasm "$out/"
  chmod u+w "$out/"*
  (cd "$out" && shasum -a 256 *_internal.js *_internal.wasm > sums.txt)
else
  out=$work/engine/$version
  mkdir -p "$out"
  cp "$work/package/core/package/wasm/"*_internal.js "$work/package/core/package/wasm/"*_internal.wasm "$out/"
  (cd "$out" && shasum -a 256 -c "$here/engine-sums.txt")
fi
core=$work/package/core/package/dist/index.js
own=false
if [ $# -gt 3 ]; then
  sources=$work/sources/$2
  rm -rf "$sources"
  mkdir -p "$sources"
  cp -R "$4/src" "$4/tsconfig.json" "$sources/"
  # npm's: the part that hashes a model for the package's own cache, a WASM of its own, which the trial never uses
  cp "$work/package/core/package/dist/model_cache/cpp/model_cache_wasm.js" "$sources/src/model_cache/cpp/"
  core=$sources/src/index.ts
  own=true
fi
nice "$esbuild" "$here/engine-worker.js" --bundle --format=iife --target=es2022 --log-level=warning --outfile="$out/engine-worker.js" \
  --define:OWN_JAVASCRIPT=$own \
  --alias:@litert-lm/core="$core" --alias:@litertjs/utils="$work/package/utils/package/dist/index.js"
