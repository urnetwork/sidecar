#!/bin/sh
# prepare.sh <folder> [<folder with the downloads>]: makes the folder that the session scenarios run the shipped model from
# (UR_SESSION_MODEL): ur-engine, built from this checkout, and the release's own engine and models as infer_manifest.json
# pins them, 6.0 GB from their publishers. What stands there already is checked and kept. On a Mac ur-engine is put in an
# app of its own and signed ad hoc, since it runs only in the App Sandbox, which here lets it read this folder alone.
#
# SPDX-License-Identifier: MPL-2.0
set -eu
[ $# -ge 1 ] || { echo "usage: prepare.sh <folder> [<folder with the downloads>]" >&2; exit 64; }
source=$(cd "$(dirname "$0")/../.." && pwd -P)
mkdir -p "$1"
folder=$(cd "$1" && pwd -P)
engine="$folder/ur-engine"
(cd "$source/cli" && go build -tags ur_engine -o "$folder/ur-engine" ./ur-engine)
(cd "$source" && go build -tags ur_engine -o "$folder/enginecheck" ./cmd/enginecheck)
if [ "$(uname -s)" = Darwin ]; then
	app="$folder/ur-engine.app"
	rm -rf "$app"
	mkdir -p "$app/Contents/MacOS"
	mv "$folder/ur-engine" "$app/Contents/MacOS/ur-engine"
	engine="$app/Contents/MacOS/ur-engine"
	cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>network.ur.cli.engine.session</string>
	<key>CFBundleName</key>
	<string>ur-engine</string>
	<key>CFBundleExecutable</key>
	<string>ur-engine</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSMinimumSystemVersion</key>
	<string>12.0</string>
	<key>LSUIElement</key>
	<true/>
	<key>LSBackgroundOnly</key>
	<true/>
</dict>
</plist>
PLIST
	# the release's entitlements (build/all/ur/macos/ur-engine.entitlements), with this folder in place of ur's own
	entitlements=$(mktemp)
	trap 'rm -f "$entitlements"' EXIT
	cat > "$entitlements" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<true/>
	<key>com.apple.security.cs.disable-library-validation</key>
	<true/>
	<key>com.apple.security.temporary-exception.files.absolute-path.read-only</key>
	<array>
		<string>$folder/</string>
	</array>
</dict>
</plist>
PLIST
	codesign --force --options runtime --entitlements "$entitlements" --sign - "$app"
fi
for model in gemma-4-e4b gemma-4-e2b; do
	"$folder/enginecheck" -engine "$engine" -model "$model" ${2:+-from "$2"} -files "$folder" -out "$folder/$model.txt"
done
