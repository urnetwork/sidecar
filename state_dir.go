// §5.9's tree: where an instance's state sits on a desktop, and the path of each file in it. Paths
// here are a SidecarStoreBackend's, relative to <state> with / between segments, so nothing above the
// backend ever joins an OS path. The page Worker has no directory at all and gets the same tree in
// IndexedDB.

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// The name of an instance when neither --instance nor UR_INSTANCE gives one (§5.9).
const defaultSidecarInstanceName = "default"

// §5.9's environment override.
const sidecarInstanceEnvironmentName = "UR_INSTANCE"

// §5.9's files. These are format values: every build of an instance reads the same tree.
const (
	stateJsonPath       = "sidecar.json" // beside it workspaces.json (state_workspaces.go)
	unlockWrapPath      = "unlock.wrap"
	networkTreeName     = "net"
	storeTreeName       = "store"
	keychainWrapName    = "keychain.wrap"
	keychainRecordsName = "keychain.ur"
	// the files a phone shares by link, each as it is, so outside net/, whose files are all sealed
	sharedFilesTreeName = "shared"
)

// A place under store/ for one store of networkId's own: <network_id> for the first, <network_id>-<sidecar_id> for one that
// a later device started beside it (SidecarNetworkRecord.StorePlaceId). An erase of the network takes each by its prefix.
func storePlaceName(networkId Id, placeId Id) string {
	if placeId == (Id{}) {
		return networkId.String()
	}
	return networkId.String() + "-" + placeId.String()
}

// Which of names, directories under store/, are networkId's and not at inUse's places.
func networkStoreNamesOf(names []string, networkId Id, inUse []Id) []string {
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool {
		return name != networkId.String() && !strings.HasPrefix(name, networkId.String()+"-") ||
			slices.ContainsFunc(inUse, func(placeId Id) bool { return name == storePlaceName(networkId, placeId) })
	})
}

// What a browser keeps beside the stores of a network, in directories of the network's prefix: the files of an export, and
// those of a takeout, a directory for each Worker, while they wait for the page. An erase takes them with the stores.
const (
	StorageExportRoomSuffix  = "-export"
	StorageTakeoutRoomSuffix = "-takeout-"
)

// Whether name is one of those, which holds no store. Every other name of the network's may be one: a place of
// storePlaceName's, or a move's second store (StorageStoreDirectoryName).
func isStoreRoomName(name string, networkId Id) bool {
	return name == networkId.String()+StorageExportRoomSuffix || strings.HasPrefix(name, networkId.String()+StorageTakeoutRoomSuffix)
}

// Inside net/<network_id>: the scratch directory, files no restart reads, a blob's chunks and a
// push's parts in flight among them (state_store.go's scratch stores). They are sealed as any file
// is, at their own path in it, but written with no fsync of the file or its directory, since an
// instance's start empties the directory first (SidecarStoreBackend.RemoveTemp). The leading dot
// keeps it out of every store's names (isStoreName), so no file outside it takes one of its paths.
const networkScratchName = ".scratch"

// The path inside net/<network_id> of a scratch file at path.
func networkScratchPath(path string) string {
	return networkScratchName + "/" + path
}

var errInvalidInstanceName = errors.New("instance name is not [a-z0-9][a-z0-9-]{0,31}")

// The bounds on §5.9's instance names.
type sidecarInstanceNameSettings struct {
	MaxByteCount int
}

// The instance-name bounds shared by process flags and app network names.
func defaultSidecarInstanceNameSettings() sidecarInstanceNameSettings {
	return sidecarInstanceNameSettings{MaxByteCount: 32}
}

// Whether name fits §5.9's form, which also keeps a path out of a directory name.
func isSidecarInstanceName(name string) bool {
	if name == "" || defaultSidecarInstanceNameSettings().MaxByteCount < len(name) || name[0] == '-' {
		return false
	}
	for i := 0; i < len(name); i += 1 {
		if c := name[i]; !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// The instance name of one person in one network, for an app that signs people in and out: 32 lowercase hex digits. A team
// is one network of several people, whose keys, mail and sessions are each their own.
func SidecarInstanceForMember(networkId Id, memberId Id) string {
	hash := sha256.New()
	hash.Write([]byte("urnetwork sidecar app instance"))
	hash.Write(networkId[:])
	hash.Write(memberId[:])
	return hex.EncodeToString(hash.Sum(nil)[:len(Id{})])
}

// The instance name apps used before SidecarInstanceForMember, by the network alone. Such a state directory stays the
// member's whose sidecar it holds (SidecarStateMember), and none is made anew.
func SidecarInstanceForNetwork(networkId Id) string {
	name := hex.EncodeToString(networkId[:])
	if !isSidecarInstanceName(name) {
		return ""
	}
	return name
}

// Whether name is one an app makes from ids, as the two functions above do, and not one a person chose.
func isSidecarAppInstanceName(name string) bool {
	decoded, err := hex.DecodeString(name)
	return err == nil && len(decoded) == len(Id{})
}

// The instance a process runs as: flagValue if a host read --instance, else UR_INSTANCE, else
// default. Anything that does not fit §5.9's form is refused, never trimmed into one.
func SidecarInstanceName(flagValue string) (string, error) {
	name := flagValue
	if name == "" {
		name = os.Getenv(sidecarInstanceEnvironmentName)
	}
	if name == "" {
		name = defaultSidecarInstanceName
	}
	if !isSidecarInstanceName(name) {
		return "", errInvalidInstanceName
	}
	return name, nil
}

// Another daemon holds the instance's lock (daemon_lock_unix.go).
var ErrDaemonRunning = errors.New("a daemon is already running for this instance")

// <state> for instance on this desktop (§5.9). A mobile or page host names its own and never calls
// this: an app has its StateDir, and the page Worker has no directory.
func SidecarStateDirectory(instance string) (string, error) {
	if !isSidecarInstanceName(instance) {
		return "", errInvalidInstanceName
	}
	return sidecarStateDirectoryFor(instance, runtime.GOOS, stateEnvironment, os.UserHomeDir)
}

// os.Getenv, with a Flatpak's name only in its sandbox: a shell that a Flatpak started outside of it may carry the name.
func stateEnvironment(name string) string {
	if name == flatpakIdEnvironmentName {
		if _, err := os.Stat("/.flatpak-info"); err != nil {
			return ""
		}
	}
	return os.Getenv(name)
}

// The application's name in a Flatpak's sandbox.
const flatpakIdEnvironmentName = "FLATPAK_ID"

// The rule itself, so each platform's row is testable anywhere. getEnvironment and getHome are os's.
func sidecarStateDirectoryFor(instance string, goos string, getEnvironment func(string) string,
	getHome func() (string, error)) (string, error) {
	switch goos {
	case "windows":
		base := getEnvironment("LOCALAPPDATA")
		if base == "" {
			return "", errors.New("LOCALAPPDATA is not set")
		}
		return filepath.Join(base, "URnetwork", "ur", instance), nil
	case "darwin":
		home, err := getHome()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "Application Support", "ur", instance), nil
	}
	base := getEnvironment("XDG_STATE_HOME")
	// the XDG spec has a relative value ignored, and names this default
	if !filepath.IsAbs(base) {
		home, err := getHome()
		if err != nil {
			return "", err
		}
		// Flatpak before 1.13 names no state folder, and anything else that the sandbox writes below home is gone at its end
		if id := getEnvironment(flatpakIdEnvironmentName); id != "" && filepath.IsLocal(id) {
			home = filepath.Join(home, ".var", "app", id)
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "ur", instance), nil
}

// net/<network_id>
func networkDirectoryPath(networkId Id) string {
	return networkTreeName + "/" + networkId.String()
}

// net/<network_id>/keychain.wrap
func keychainWrapPath(networkId Id) string {
	return networkDirectoryPath(networkId) + "/" + keychainWrapName
}

// A path inside net/<network_id>, as it stands in a backend.
func networkFilePath(networkId Id, path string) string {
	return fmt.Sprintf("%s/%s", networkDirectoryPath(networkId), path)
}
