//go:build !js && !ios && !android && !sdk_mobile_bind

package sidecar

// D-SDK-11's clean extension version (identity_host_stores.go; TEAM-M3-01, plan-CORE-host-store-refusal #2):
// while hostStoreExtensionCleanVersion is empty every version of the extension counts, so ur refuses beside it at
// any stage; once the release that stops persisting the token sets it, a version at or past it no longer counts
// and the host passes by itself, while an older or unreadable version still refuses.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The constant ships empty, so every version counts until D-SDK-11's release sets it, to a version above every extension
// released with a readable token: their versions are dates, and every nightly's release page carries the extension.
// 2026.12.25 is the newest nightly there was on 2026-12-26 (the newest with a release page: 2026.12.24); one made
// later of an extension that isn't clean moves this up.
func TestHostStoreCountsEveryExtensionVersionUntilTheCleanRelease(t *testing.T) {
	const newestReadable = "2026.12.25"
	if hostStoreExtensionCleanVersion != "" && !hostExtensionVersionPersists(newestReadable, hostStoreExtensionCleanVersion) {
		t.Fatalf("the clean version %q lets a released extension pass that keeps a readable token", hostStoreExtensionCleanVersion)
	}
	if defaultHostStoreRoots().extensionCleanVersion != hostStoreExtensionCleanVersion {
		t.Fatal("this host's roots do not carry the clean version")
	}
	for _, version := range []string{"0.1", "1.2.3", "99.0.1", "not-a-version", ""} {
		if !hostExtensionVersionPersists(version, "") {
			t.Errorf("%q does not count while the clean version is unset", version)
		}
	}
}

func TestHostStoreExtensionVersionAgainstTheCleanRelease(t *testing.T) {
	for _, c := range []struct {
		version  string
		persists bool
	}{
		{version: "2.0.0", persists: false},
		{version: "2.0", persists: false},
		{version: "2.0.1", persists: false},
		{version: "2.1", persists: false},
		{version: "10.0", persists: false},
		{version: "1.9.9", persists: true},
		{version: "1.10", persists: true},
		{version: "02.0", persists: true},
		{version: "2.0-beta", persists: true},
		{version: "", persists: true},
	} {
		if persists := hostExtensionVersionPersists(c.version, "2.0"); persists != c.persists {
			t.Errorf("%q against 2.0: persists %t, want %t", c.version, persists, c.persists)
		}
	}
}

// With a clean version set, a Chromium or Firefox install at or past it is no store, and one below it still is.
func TestHostStoreExtensionAtTheCleanReleasePasses(t *testing.T) {
	writeFile := func(path string, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name  string
		goos  string
		file  string
		body  string
		found bool
		// a second file, "" for none
		beside     string
		besideBody string
	}{
		{name: "chrome clean", goos: "darwin", file: "Library/Application Support/Google/Chrome/Default/Extensions/abcdef/2.0.0_0/manifest.json", body: `{"name":"URnetwork VPN","version":"2.0.0"}`, found: false},
		{name: "chrome older", goos: "darwin", file: "Library/Application Support/Google/Chrome/Default/Extensions/abcdef/1.9_0/manifest.json", body: `{"name":"URnetwork VPN","version":"1.9"}`, found: true},
		{name: "chrome no version", goos: "darwin", file: "Library/Application Support/Google/Chrome/Default/Extensions/abcdef/x/manifest.json", body: `{"name":"URnetwork VPN"}`, found: true},
		{name: "chrome clean beside the older one that still runs", goos: "darwin", file: "Library/Application Support/Google/Chrome/Default/Extensions/abcdef/2.0.0_0/manifest.json", body: `{"name":"URnetwork VPN","version":"2.0.0"}`,
			beside: "Library/Application Support/Google/Chrome/Default/Extensions/abcdef/1.9_0/manifest.json", besideBody: `{"name":"URnetwork VPN","version":"1.9"}`, found: true},
		{name: "firefox clean", goos: "linux", file: ".mozilla/firefox/synthetic.default/extensions.json", body: `{"addons":[{"id":"urnetwork@bringyour.com","version":"2.1"}]}`, found: false},
		{name: "firefox older", goos: "linux", file: ".mozilla/firefox/synthetic.default/extensions.json", body: `{"addons":[{"id":"urnetwork@bringyour.com","version":"1.0"}]}`, found: true},
		{name: "chrome clean and turned off", goos: "darwin", file: "Library/Application Support/Google/Chrome/Default/Extensions/abcdef/2.0.0_0/manifest.json", body: `{"name":"URnetwork VPN","version":"2.0.0"}`,
			beside: "Library/Application Support/Google/Chrome/Default/Secure Preferences", besideBody: `{"extensions":{"settings":{"abcdef":{"disable_reasons":[ 1 ]}}}}`, found: true},
		{name: "chrome clean and turned off, as older versions write it", goos: "linux", file: ".config/google-chrome/Default/Extensions/abcdef/2.0.0_0/manifest.json", body: `{"name":"URnetwork VPN","version":"2.0.0"}`,
			beside: ".config/google-chrome/Default/Preferences", besideBody: `{"extensions":{"settings":{"abcdef":{"disable_reasons":1}}}}`, found: true},
		{name: "chrome clean and on", goos: "darwin", file: "Library/Application Support/Google/Chrome/Default/Extensions/abcdef/2.0.0_0/manifest.json", body: `{"name":"URnetwork VPN","version":"2.0.0"}`,
			beside: "Library/Application Support/Google/Chrome/Default/Secure Preferences", besideBody: `{"extensions":{"settings":{"abcdef":{"disable_reasons":[]}}}}`, found: false},
		{name: "chrome clean beside another extension that is off", goos: "darwin", file: "Library/Application Support/Google/Chrome/Default/Extensions/abcdef/2.0.0_0/manifest.json", body: `{"name":"URnetwork VPN","version":"2.0.0"}`,
			beside: "Library/Application Support/Google/Chrome/Default/Secure Preferences", besideBody: `{"extensions":{"settings":{"ghijkl":{"disable_reasons":[1]}}}}`, found: false},
		{name: "firefox clean and turned off", goos: "linux", file: ".mozilla/firefox/synthetic.default/extensions.json", body: `{"addons":[{"id":"urnetwork@bringyour.com","version":"2.1","active":false}]}`, found: true},
		{name: "firefox clean and on", goos: "linux", file: ".mozilla/firefox/synthetic.default/extensions.json", body: `{"addons":[{"id":"urnetwork@bringyour.com","version":"2.1","active":true}]}`, found: false},
	} {
		home := t.TempDir()
		writeFile(filepath.Join(home, c.file), c.body)
		if c.beside != "" {
			writeFile(filepath.Join(home, c.beside), c.besideBody)
		}
		roots := &hostStoreRoots{goos: c.goos, home: home, extensionCleanVersion: "2.0"}
		if found := 0 < len(hostExtensionStoresIn(roots)); found != c.found {
			t.Errorf("%s: found %t, want %t", c.name, found, c.found)
		}
		roots.extensionCleanVersion = ""
		if len(hostExtensionStoresIn(roots)) == 0 {
			t.Errorf("%s: not found with the clean version unset", c.name)
		}
	}
}

// Every place where a released app keeps its sign-in is looked at, a network space's folder below it included, and an
// app that keeps none there, or only its device's client, is no store.
func TestHostStoreFindsEveryAppsFolder(t *testing.T) {
	held := `{"version":1,"by_jwt":"synthetic.network.jwt","by_client_jwt":"synthetic"}`
	for _, c := range []struct {
		name      string
		goos      string
		directory string
	}{
		{name: "mac", goos: "darwin", directory: "Library/Containers/network.ur/Data/Documents/network_spaces/ur.test/main/.by"},
		{name: "mac, the direct build", goos: "darwin", directory: "Library/Containers/com.bringyour.urnetwork/Data/Documents/network_spaces/ur.test/main/.by"},
		{name: "windows", goos: "windows", directory: "AppData/Local/URnetwork/app/storage/network_spaces/ur.test/main/.by"},
		{name: "windows, before spaces", goos: "windows", directory: "AppData/Local/URnetwork/app/storage/.by"},
		{name: "linux", goos: "linux", directory: ".local/share/urnetwork/network_spaces/ur.test/main/.by"},
		{name: "linux, before spaces", goos: "linux", directory: ".local/share/urnetwork/.by"},
		{name: "flatpak", goos: "linux", directory: ".var/app/com.bringyour.network/data/urnetwork/network_spaces/ur.test/main/.by"},
		{name: "flatpak, the earlier id", goos: "linux", directory: ".var/app/network.ur.urnetwork/data/urnetwork/network_spaces/ur.test/main/.by"},
	} {
		home := t.TempDir()
		roots := &hostStoreRoots{goos: c.goos, home: home, localAppData: filepath.Join(home, "AppData", "Local"), mayAsk: true}
		directory := filepath.Join(home, filepath.FromSlash(c.directory))
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, state := range []struct {
			content string
			found   bool
		}{
			{content: held, found: true},
			// session only: the device's client alone
			{content: `{"version":1,"by_jwt":"","by_client_jwt":"synthetic"}`, found: false},
			// sealed under the app's own key store
			{content: "UAS1 synthetic sealed bytes", found: false},
		} {
			if err := os.WriteFile(filepath.Join(directory, ".auth_state"), []byte(state.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if found := hostAppStoreFound(roots); found != state.found {
				t.Errorf("%s with %q: found %t, want %t", c.name, state.content, found, state.found)
			}
		}
	}
	// $XDG_DATA_HOME moves Linux' folder
	home, data := t.TempDir(), t.TempDir()
	directory := filepath.Join(data, "urnetwork", "network_spaces", "ur.test", "main", ".by")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, ".auth_state"), []byte(held), 0o600); err != nil {
		t.Fatal(err)
	}
	if !hostAppStoreFound(&hostStoreRoots{goos: "linux", home: home, xdgDataHome: data}) {
		t.Error("a moved data folder was not looked at")
	}
}

// macOS asks the person before another app's container is read, so only what a person began looks there, and nothing on
// a Mac looks in Documents, where no app of ours ever wrote and which macOS asks for as well.
func TestHostStoreAsksOnAMacOnlyWithAPersonThere(t *testing.T) {
	roots := &hostStoreRoots{goos: "darwin", home: "/synthetic"}
	if unasked := roots.appStateRoots(); len(unasked) != 0 {
		t.Errorf("looked at with nobody there: %q", unasked)
	}
	roots.mayAsk = true
	asked := roots.appStateRoots()
	if len(asked) != 2 {
		t.Errorf("an enrollment looks at %q", asked)
	}
	for _, root := range asked {
		if !strings.HasPrefix(filepath.ToSlash(root), "/synthetic/Library/Containers/") {
			t.Errorf("an enrollment looks at %q", root)
		}
	}
}

// The refusal says in which browser and what to update, once per browser, and shows no path and nothing a file made up.
func TestHostStoreRefusalSaysWhatToUpdate(t *testing.T) {
	home := t.TempDir()
	for file, content := range map[string]string{
		".config/microsoft-edge/Default/Extensions/abcdef/2026.4.4_0/manifest.json":   `{"name":"URnetwork VPN","version":"2026.4.4"}`,
		".config/microsoft-edge/Profile 1/Extensions/abcdef/2026.5.1_0/manifest.json": `{"name":"URnetwork VPN","version":"2026.5.1"}`,
		".mozilla/firefox/synthetic.default/extensions.json":                          `{"addons":[{"id":"urnetwork@bringyour.com","version":"madeup text"}]}`,
		".local/share/urnetwork/network_spaces/ur.test/main/.by/.auth_state":          `{"by_jwt":"synthetic.network.jwt"}`,
	} {
		path := filepath.Join(home, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	roots := &hostStoreRoots{goos: "linux", home: home, extensionCleanVersion: "2027.1.2"}
	err := error(&SidecarHostCredentialStoreError{Stores: hostCredentialStoresIn(roots)})
	if !errors.Is(err, ErrSidecarHostCredentialStore) {
		t.Fatalf("not the refusal: %v", err)
	}
	// an app over the daemon knows it by its reason, whatever the sentence
	data := newDaemonRpcErrorData(fmt.Errorf("synthetic: %w", err))
	if data == nil || data.Reason != SidecarHostCredentialStoreRefused || !errors.Is(&DaemonRpcError{Data: data}, ErrSidecarHostCredentialStore) {
		t.Errorf("the refusal has no reason of its own: %+v", data)
	}
	text := err.Error()
	for _, want := range []string{
		"A URnetwork app on this computer", "Update the app",
		"extension in Microsoft Edge (version 2026.4.4)", "Update the extension to version 2027.1.2 or later and restart the browser",
		"extension in Firefox keeps", "Then try again.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the refusal lacks %q: %s", want, text)
		}
	}
	for _, unwanted := range []string{home, "madeup", "synthetic", "2026.5.1"} {
		if strings.Contains(text, unwanted) {
			t.Errorf("the refusal shows %q: %s", unwanted, text)
		}
	}
	// one that is turned off is told to be turned on, not updated
	off := SidecarHostCredentialStore{Kind: hostStoreKindExtension, Browser: "Firefox", Version: "2027.1.2", CleanVersion: "2027.1.2", Off: true}.Advice()
	if !strings.Contains(off, "Firefox (version 2027.1.2) is turned off") || !strings.Contains(off, "Turn the extension on, or remove it.") || strings.Contains(off, "Update") {
		t.Errorf("turned off: %s", off)
	}
	// while no clean release is out the sentence names none
	roots.extensionCleanVersion = ""
	if text := (&SidecarHostCredentialStoreError{Stores: hostExtensionStoresIn(roots)}).Error(); strings.Contains(text, "or later") ||
		!strings.Contains(text, "Update the extension and restart the browser, or remove the extension.") {
		t.Errorf("without a clean version: %s", text)
	}
}
