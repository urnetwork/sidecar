//go:build !js && !ios && !android && !sdk_mobile_bind

// D-TRUST-3's host check (§5.6, plan-CORE-host-store-refusal): by state rather than any signal, whatever the stage,
// `ur` refuses to enroll, and an enrolled daemon alarms at each start and each SyncRefetchInterval, while a store on
// this host holds a readable network by_jwt, an admin credential a same-user agent could read. A store counts only if
// this user can read it and it holds a token (QD-183): an app's .by/.auth_state whose JSON by_jwt is not empty, or a
// non-empty legacy .by/.by_jwt, in an app's data (%LOCALAPPDATA%\URnetwork, $XDG_DATA_HOME/urnetwork and the same in our
// Flatpak's own data, $XDG_STATE_HOME/urnetwork, ~/Documents but on a Mac, and the Documents of the macOS containers
// network.ur and com.bringyour.urnetwork), itself or in a network space's folder below; or the URnetwork extension in a Chrome,
// Chromium, Edge or Brave profile, or Firefox's, at a version below hostStoreExtensionCleanVersion, D-SDK-11's first
// release that stops persisting the token, which stays empty until that release ships, so every version counts, or at any
// version while it is turned off: browsers update such an extension too, and what erases the old token runs only in one
// that is on. The app's releases need no such constant: one that stops persisting leaves no store, and the host passes by itself, as
// stage 2 asks (TEAM-M3-01). No extension's storage is opened. A value is read only to see that it is not empty: it
// is never copied, logged or sent, and nothing here reports a path.
//
// macOS asks the person before a program reads another app's container, and again after each start of the program. So
// only an enrollment looks there, which a person began; the alarm, `ur status` and `ur doctor` do not. A file that
// can't be read, as where the person said no, is no store.
//
// Desktop hosts running ur only: a phone, a page and the Mac's apps are their own host and look nowhere
// (identity_host_stores_other.go).

package sidecar

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// The format values the check reads (sdk/local_state_auth.go, extension's manifests, Firefox's extensions.json).
const (
	hostStoreAuthStateName  = ".auth_state"
	hostStoreLegacyJwtName  = ".by_jwt"
	hostStoreStateDirectory = ".by"
	// sdk/network_space.go keeps each space at network_spaces/<host>/<environment>/.by
	hostStoreSpacesDirectory = "network_spaces"
	// sdk's own bound on an .auth_state file
	hostStoreMaxByteCount = 1024 * 1024
	// a browser's own files, which hold every extension of a profile
	hostStoreMaxProfileByteCount = 64 * 1024 * 1024
	hostStoreExtensionName       = "urnetwork"
	hostStoreFirefoxAddonId      = "urnetwork@bringyour.com"
	// D-SDK-11's first extension release that persists no readable by_jwt, as dotted numbers: an extension at or
	// past it holds none. Empty until that release ships, so every version counts (plan-CORE-host-store-refusal
	// #2). The extension's version is its release's date (2026.12.20), so the number is known only once that release
	// is out: it is set then, before ur is built (plan's RELEASE-ORDER 5.7), and with it ur stops refusing beside the
	// extension. Not the version in the extension's repository, which a release overwrites.
	hostStoreExtensionCleanVersion = ""
)

// Where one host keeps its stores: its home and the environment's directories, for this OS.
type hostStoreRoots struct {
	goos string
	home string
	// Windows: %LOCALAPPDATA% and %APPDATA%
	localAppData string
	appData      string
	// Linux: $XDG_DATA_HOME, $XDG_STATE_HOME and $XDG_CONFIG_HOME, each defaulted as the base directory spec has it
	xdgDataHome   string
	xdgStateHome  string
	xdgConfigHome string
	// hostStoreExtensionCleanVersion, which a test sets
	extensionCleanVersion string
	// a person waits, so the system may ask them for a store (the file's header)
	mayAsk bool
}

// This host's roots.
func defaultHostStoreRoots() *hostStoreRoots {
	home, _ := os.UserHomeDir()
	roots := &hostStoreRoots{
		goos:          runtime.GOOS,
		home:          home,
		localAppData:  os.Getenv("LOCALAPPDATA"),
		appData:       os.Getenv("APPDATA"),
		xdgDataHome:   os.Getenv("XDG_DATA_HOME"),
		xdgStateHome:  os.Getenv("XDG_STATE_HOME"),
		xdgConfigHome: os.Getenv("XDG_CONFIG_HOME"),

		extensionCleanVersion: hostStoreExtensionCleanVersion,
	}
	return roots
}

// The stores on this host holding a readable network credential, by kind, with no path, which `ur status` names: those
// that can be read without the system asking the person.
func HostCredentialStores() []SidecarHostCredentialStore {
	return hostCredentialStoresAsking(false)
}

// The same, with those that the system may ask the person for where mayAsk. Enrollment refuses while there is one
// (D-TRUST-3).
func hostCredentialStoresAsking(mayAsk bool) []SidecarHostCredentialStore {
	roots := defaultHostStoreRoots()
	roots.mayAsk = mayAsk
	return hostCredentialStoresIn(roots)
}

// The stores under roots.
func hostCredentialStoresIn(roots *hostStoreRoots) []SidecarHostCredentialStore {
	stores := []SidecarHostCredentialStore{}
	if hostAppStoreFound(roots) {
		stores = append(stores, SidecarHostCredentialStore{Kind: hostStoreKindApp})
	}
	return append(stores, hostExtensionStoresIn(roots)...)
}

// The directories an app's data may sit in (hostAppStateDirectories looks below each).
func (self *hostStoreRoots) appStateRoots() []string {
	roots := []string{}
	add := func(parts ...string) {
		for _, part := range parts {
			if part == "" {
				return
			}
		}
		roots = append(roots, filepath.Join(parts...))
	}
	if self.home != "" && self.goos != "darwin" {
		// the Mac's apps have always been sandboxed, so none wrote there
		add(self.home, "Documents")
	}
	switch self.goos {
	case "windows":
		add(self.localAppData, "URnetwork")
	case "darwin":
		if self.mayAsk {
			for _, container := range []string{"network.ur", "com.bringyour.urnetwork"} {
				add(self.home, "Library", "Containers", container, "Data", "Documents")
			}
		}
	default:
		stateHome := self.xdgStateHome
		if stateHome == "" && self.home != "" {
			stateHome = filepath.Join(self.home, ".local", "state")
		}
		add(stateHome, "urnetwork")
		dataHome := self.xdgDataHome
		if dataHome == "" && self.home != "" {
			dataHome = filepath.Join(self.home, ".local", "share")
		}
		add(dataHome, "urnetwork")
		// our Flatpak's own XDG_DATA_HOME, under its id and the one it had until 2026-08-20
		for _, appId := range []string{"com.bringyour.network", "network.ur.urnetwork"} {
			add(self.home, ".var", "app", appId, "data", "urnetwork")
		}
	}
	return roots
}

// The directories below directory, a link to one included (a browser's profile may be one), and none when it can't be
// listed.
func hostChildDirectories(directory string) []string {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil
	}
	children := []string{}
	for _, entry := range entries {
		child := filepath.Join(directory, entry.Name())
		isDirectory := entry.IsDir()
		if entry.Type()&os.ModeSymlink != 0 {
			info, err := os.Stat(child)
			isDirectory = err == nil && info.IsDir()
		}
		if isDirectory && entry.Name() != hostStoreStateDirectory {
			children = append(children, child)
		}
	}
	return children
}

// Where an app's .by may sit below one root: the root, each directory in it (Windows' app\storage is one deeper), and
// each network space's directory of any of those.
func hostAppStateDirectories(root string) []string {
	homes := append([]string{root}, hostChildDirectories(root)...)
	homes = append(homes, filepath.Join(root, "app", "storage"))
	directories := append([]string{}, homes...)
	for _, home := range homes {
		for _, host := range hostChildDirectories(filepath.Join(home, hostStoreSpacesDirectory)) {
			directories = append(directories, hostChildDirectories(host)...)
		}
	}
	return directories
}

// Whether an app's .by under any root holds a token.
func hostAppStoreFound(roots *hostStoreRoots) bool {
	for _, root := range roots.appStateRoots() {
		for _, directory := range hostAppStateDirectories(root) {
			stateDirectory := filepath.Join(directory, hostStoreStateDirectory)
			if hostAuthStateHoldsToken(filepath.Join(stateDirectory, hostStoreAuthStateName)) ||
				hostLegacyJwtHoldsToken(filepath.Join(stateDirectory, hostStoreLegacyJwtName)) {
				return true
			}
		}
	}
	return false
}

// A regular file's bytes, at most hostStoreMaxByteCount, or false when it cannot be read or is larger.
func readHostStoreFile(path string) ([]byte, bool) {
	return readHostStoreFileUpTo(path, hostStoreMaxByteCount)
}

// A plain file's content, false for a link, a directory, a file that is too big and one that doesn't read.
func readHostStoreFileUpTo(path string, maxByteCount int64) ([]byte, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || maxByteCount < info.Size() {
		return nil, false
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, maxByteCount+1))
	if err != nil || maxByteCount < int64(len(content)) {
		clear(content)
		return nil, false
	}
	return content, true
}

// Whether an .auth_state's by_jwt is not empty. Every .auth_state holds the key, an empty one included
// (sdk/local_state_auth.go:33), so only a value counts.
func hostAuthStateHoldsToken(path string) bool {
	content, ok := readHostStoreFile(path)
	if !ok {
		return false
	}
	defer clear(content)
	var state struct {
		ByJwt string `json:"by_jwt"`
	}
	if json.Unmarshal(content, &state) != nil {
		return false
	}
	holds := strings.TrimSpace(state.ByJwt) != ""
	state.ByJwt = ""
	return holds
}

// Whether a legacy .by_jwt is not empty.
func hostLegacyJwtHoldsToken(path string) bool {
	content, ok := readHostStoreFile(path)
	if !ok {
		return false
	}
	defer clear(content)
	return len(bytes.TrimSpace(content)) != 0
}

// One Chromium-family browser's user data directory, and its name as a person knows it.
type hostBrowserData struct {
	browser   string
	directory string
}

// The Chromium-family user data directories on this host.
func (self *hostStoreRoots) chromiumUserDataDirectories() []hostBrowserData {
	// the parts below one root, in this order of browsers
	named := func(root string, tail []string, parts ...[]string) []hostBrowserData {
		if root == "" {
			return nil
		}
		data := []hostBrowserData{}
		for i, browser := range []string{"Google Chrome", "Chromium", "Microsoft Edge", "Brave"} {
			path := append(append([]string{root}, parts[i]...), tail...)
			data = append(data, hostBrowserData{browser: browser, directory: filepath.Join(path...)})
		}
		return data
	}
	switch self.goos {
	case "windows":
		return named(self.localAppData, []string{"User Data"},
			[]string{"Google", "Chrome"}, []string{"Chromium"}, []string{"Microsoft", "Edge"}, []string{"BraveSoftware", "Brave-Browser"})
	case "darwin":
		if self.home == "" {
			return nil
		}
		return named(filepath.Join(self.home, "Library", "Application Support"), nil,
			[]string{"Google", "Chrome"}, []string{"Chromium"}, []string{"Microsoft Edge"}, []string{"BraveSoftware", "Brave-Browser"})
	default:
		configHome := self.xdgConfigHome
		if configHome == "" && self.home != "" {
			configHome = filepath.Join(self.home, ".config")
		}
		return named(configHome, nil,
			[]string{"google-chrome"}, []string{"chromium"}, []string{"microsoft-edge"}, []string{"BraveSoftware", "Brave-Browser"})
	}
}

// The Firefox profiles directories on this host.
func (self *hostStoreRoots) firefoxProfilesDirectories() []string {
	switch self.goos {
	case "windows":
		if self.appData != "" {
			return []string{filepath.Join(self.appData, "Mozilla", "Firefox", "Profiles")}
		}
	case "darwin":
		if self.home != "" {
			return []string{filepath.Join(self.home, "Library", "Application Support", "Firefox", "Profiles")}
		}
	default:
		if self.home != "" {
			return []string{filepath.Join(self.home, ".mozilla", "firefox")}
		}
	}
	return nil
}

// The URnetwork extension in each browser that has it at a version that persists a readable by_jwt, once per browser: a
// Chromium profile's Extensions/<id>/<version>/manifest.json naming URnetwork, or a Firefox profile's extensions.json
// naming its add-on id.
func hostExtensionStoresIn(roots *hostStoreRoots) []SidecarHostCredentialStore {
	stores := []SidecarHostCredentialStore{}
	add := func(browser string, version string, off bool) {
		stores = append(stores, SidecarHostCredentialStore{
			Kind: hostStoreKindExtension, Browser: browser, Version: hostStoreVersionShown(version), CleanVersion: roots.extensionCleanVersion, Off: off,
		})
	}
	for _, data := range roots.chromiumUserDataDirectories() {
		if version, off, ok := hostChromiumExtensionVersion(data.directory, roots.extensionCleanVersion); ok {
			add(data.browser, version, off)
		}
	}
	for _, profiles := range roots.firefoxProfilesDirectories() {
		for _, profile := range hostChildDirectories(profiles) {
			if version, off, ok := hostFirefoxExtensionVersion(filepath.Join(profile, "extensions.json"), roots.extensionCleanVersion); ok {
				add("Firefox", version, off)
				break
			}
		}
	}
	return stores
}

// A version as a line of ours may show it: dotted numbers, else "", since a file on this host wrote it.
func hostStoreVersionShown(version string) string {
	if _, ok := hostStoreVersionNumbers(version); !ok || 32 < len(version) {
		return ""
	}
	return version
}

// The version of URnetwork's extension in the first profile of one browser that has it at a version that persists the
// token, or turned off at one that doesn't, and whether it is the latter.
func hostChromiumExtensionVersion(userData string, cleanVersion string) (version string, off bool, found bool) {
	for _, profile := range hostChildDirectories(userData) {
		for _, extension := range hostChildDirectories(filepath.Join(profile, "Extensions")) {
			version, ok := hostExtensionVersionIn(extension)
			if !ok {
				continue
			}
			if hostExtensionVersionPersists(version, cleanVersion) {
				return version, false, true
			}
			if hostChromiumExtensionOff(profile, filepath.Base(extension)) {
				return version, true, true
			}
		}
	}
	return "", false, false
}

// Whether a Chromium profile's settings give a reason why an extension is off, one that waits for the person to accept a
// new permission included. The reasons are a list of numbers, and were one number before
// (chromium's extensions/browser/extension_prefs.cc, kPrefDisableReasons, read on 2026-12-25). Which of the two files
// holds the extensions' settings depends on the system. A profile without either says nothing.
func hostChromiumExtensionOff(profile string, extensionId string) bool {
	for _, name := range []string{"Secure Preferences", "Preferences"} {
		content, ok := readHostStoreFileUpTo(filepath.Join(profile, name), hostStoreMaxProfileByteCount)
		if !ok {
			continue
		}
		var preferences struct {
			Extensions struct {
				Settings map[string]struct {
					DisableReasons json.RawMessage `json:"disable_reasons"`
				} `json:"settings"`
			} `json:"extensions"`
		}
		err := json.Unmarshal(content, &preferences)
		clear(content)
		if err != nil {
			continue
		}
		switch string(bytes.Join(bytes.Fields(preferences.Extensions.Settings[extensionId].DisableReasons), nil)) {
		case "", "null", "0", "[]":
		default:
			return true
		}
	}
	return false
}

// The oldest version of URnetwork's extension under one Chromium extension id's directory, or false when the id is
// another extension's. A browser installs an update beside the version that still runs, whose token is still stored,
// and removes the older directory at a later start. One whose version does not read counts first, so a doubt refuses.
func hostExtensionVersionIn(extension string) (string, bool) {
	oldest, found := "", false
	for _, directory := range hostChildDirectories(extension) {
		version, ok := hostManifestExtensionVersion(filepath.Join(directory, "manifest.json"))
		if !ok {
			continue
		}
		if _, read := hostStoreVersionNumbers(version); !read {
			return version, true
		}
		if !found || hostStoreVersionLess(version, oldest) {
			oldest, found = version, true
		}
	}
	return oldest, found
}

// Whether an extension at version still persists a readable by_jwt: every version while cleanVersion is empty,
// else one below it. A version that does not read as dotted numbers counts, so a doubt refuses.
func hostExtensionVersionPersists(version string, cleanVersion string) bool {
	if cleanVersion == "" {
		return true
	}
	_, ok := hostStoreVersionNumbers(version)
	_, cleanOk := hostStoreVersionNumbers(cleanVersion)
	return !ok || !cleanOk || hostStoreVersionLess(version, cleanVersion)
}

// A version's dotted numbers, or false.
func hostStoreVersionNumbers(version string) ([]int, bool) {
	parts := strings.Split(version, ".")
	numbers := make([]int, 0, len(parts))
	for _, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 || part != strconv.Itoa(number) {
			return nil, false
		}
		numbers = append(numbers, number)
	}
	return numbers, true
}

// Whether version a is older than b, both dotted numbers, a missing one read as 0.
func hostStoreVersionLess(a string, b string) bool {
	aNumbers, _ := hostStoreVersionNumbers(a)
	bNumbers, _ := hostStoreVersionNumbers(b)
	for i := range max(len(aNumbers), len(bNumbers)) {
		aNumber, bNumber := 0, 0
		if i < len(aNumbers) {
			aNumber = aNumbers[i]
		}
		if i < len(bNumbers) {
			bNumber = bNumbers[i]
		}
		if aNumber != bNumber {
			return aNumber < bNumber
		}
	}
	return false
}

// The version of a Chromium manifest whose name or short name is URnetwork's, or false for another extension's.
func hostManifestExtensionVersion(path string) (string, bool) {
	content, ok := readHostStoreFile(path)
	if !ok {
		return "", false
	}
	var manifest struct {
		Name      string `json:"name"`
		ShortName string `json:"short_name"`
		Version   string `json:"version"`
	}
	if json.Unmarshal(content, &manifest) != nil {
		return "", false
	}
	return manifest.Version, strings.Contains(strings.ToLower(manifest.Name), hostStoreExtensionName) ||
		strings.Contains(strings.ToLower(manifest.ShortName), hostStoreExtensionName)
}

// The version of URnetwork's add-on in a Firefox profile's extensions.json, when it persists the token or is turned off
// at one that doesn't, and whether it is the latter.
func hostFirefoxExtensionVersion(path string, cleanVersion string) (version string, off bool, found bool) {
	content, ok := readHostStoreFileUpTo(path, hostStoreMaxProfileByteCount)
	if !ok {
		return "", false, false
	}
	var extensionList struct {
		Addons []struct {
			Id      string `json:"id"`
			Version string `json:"version"`
			Active  *bool  `json:"active"`
		} `json:"addons"`
	}
	if json.Unmarshal(content, &extensionList) != nil {
		return "", false, false
	}
	for _, addon := range extensionList.Addons {
		if addon.Id != hostStoreFirefoxAddonId {
			continue
		}
		if hostExtensionVersionPersists(addon.Version, cleanVersion) {
			return addon.Version, false, true
		}
		if addon.Active != nil && !*addon.Active {
			return addon.Version, true, true
		}
	}
	return "", false, false
}
