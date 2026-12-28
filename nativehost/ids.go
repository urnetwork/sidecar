package nativehost

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The host's name, which the extension's connectNative names: lowercase letters, digits, dots and underscores, as Chrome
// requires.
const HostName = "network.ur.ur"

//go:embed ids.json
var idsJson []byte

// What a Chromium extension id is: 32 letters from a to p.
var chromeIdPattern = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^[a-p]{32}$`) })

// What a Firefox add-on id is: an email-like id or a braced uuid.
var firefoxIdPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^([A-Za-z0-9._+-]+@[A-Za-z0-9.-]+|\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\})$`)
})

// URnetwork's extension ids, the only callers a manifest names.
type Ids struct {
	// Chromium's family: Chrome, Chromium, Edge, Brave.
	Chrome  []string `json:"chrome"`
	Firefox []string `json:"firefox"`
}

// The published extension's ids: in Chrome's store, in Edge's and in Firefox's, which a store gives once and never changes.
func PublishedIds() (*Ids, error) {
	return ParseIds(idsJson)
}

// The ids data holds, every one well formed.
func ParseIds(data []byte) (*Ids, error) {
	ids := &Ids{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(ids); err != nil {
		return nil, fmt.Errorf("the native host's extension ids: %w", err)
	}
	if decoder.More() {
		return nil, fmt.Errorf("the native host's extension ids: more than one value")
	}
	for _, id := range ids.Chrome {
		if !chromeIdPattern().MatchString(id) {
			return nil, fmt.Errorf("the native host's extension ids: %q is not a Chromium extension id", id)
		}
	}
	for _, id := range ids.Firefox {
		if !firefoxIdPattern().MatchString(id) {
			return nil, fmt.Errorf("the native host's extension ids: %q is not a Firefox add-on id", id)
		}
	}
	return ids, nil
}

// What Chromium's family puts before an extension's id, as its origin.
const chromeOriginPrefix = "chrome-extension://"

// The extension that a browser started this host for, by its arguments, "" where it is none of ids': Chromium's family
// passes chrome-extension://<id>/, and Firefox the manifest's path and the add-on's id.
func (self *Ids) Caller(arguments []string) string {
	for _, argument := range arguments {
		if rest, ok := strings.CutPrefix(argument, chromeOriginPrefix); ok {
			if id := strings.TrimSuffix(rest, "/"); slices.Contains(self.Chrome, id) {
				return id
			}
			return ""
		}
	}
	if 2 <= len(arguments) && strings.HasSuffix(arguments[0], ".json") && slices.Contains(self.Firefox, arguments[1]) {
		return arguments[1]
	}
	return ""
}

// Whether arguments are what a browser starts a host with, whichever extension asks. A Mac app's program is started with
// nothing else, since a manifest names a program and no arguments.
func StartedByBrowser(arguments []string) bool {
	if len(arguments) == 0 {
		return false
	}
	return strings.HasPrefix(arguments[0], chromeOriginPrefix) || 2 <= len(arguments) && path.Base(arguments[0]) == HostName+".json"
}

// A manifest, as each browser family reads it: the browser starts Path for the extensions that it names and no other.
type ManifestFile struct {
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Path              string   `json:"path"`
	Type              string   `json:"type"`
	AllowedOrigins    []string `json:"allowed_origins,omitempty"`
	AllowedExtensions []string `json:"allowed_extensions,omitempty"`
}

// The manifest that names program for ids, in Firefox's form or in Chromium's.
func Manifest(ids *Ids, program string, firefox bool) ([]byte, error) {
	named := &ManifestFile{
		Name:        HostName,
		Description: "URnetwork: the sidecar daemon, for URnetwork's extension",
		Path:        program,
		Type:        "stdio",
	}
	if firefox {
		named.AllowedExtensions = slices.Clone(ids.Firefox)
	} else {
		for _, id := range ids.Chrome {
			named.AllowedOrigins = append(named.AllowedOrigins, chromeOriginPrefix+id+"/")
		}
	}
	encoded, err := json.MarshalIndent(named, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// A browser on macOS: its name, its own folder under the home folder, and whether it is of Firefox's family.
type MacBrowser struct {
	Name    string
	Folder  string
	Firefox bool
}

// Where the browser reads this host's manifest, under the home folder.
func (self *MacBrowser) ManifestPath() string {
	return path.Join(self.Folder, "NativeMessagingHosts", HostName+".json")
}

// The browsers on macOS that a manifest is written for.
func MacBrowsers() []*MacBrowser {
	const support = "Library/Application Support/"
	return []*MacBrowser{
		{Name: "Google Chrome", Folder: support + "Google/Chrome"},
		{Name: "Chromium", Folder: support + "Chromium"},
		{Name: "Microsoft Edge", Folder: support + "Microsoft Edge"},
		{Name: "Brave", Folder: support + "BraveSoftware/Brave-Browser"},
		{Name: "Firefox", Folder: support + "Mozilla", Firefox: true},
	}
}
