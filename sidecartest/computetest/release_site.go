//go:build !js

// computetest.FakeReleaseSite (INTEGRATION.md §10.8 item 16; owner decision 1149): the hosts `ur update`, install.sh and
// uninstall.sh read, on one FakeFileSite (file_site.go), which logs every request and holds the faults:
//
//	github.com      the sidecar repository's releases: every file a release publishes at download/v<version>/<name>, and
//	                the newest one's at latest/download/<name> too, each a redirect on the way to the object host, as
//	                GitHub answers
//	object host     the files themselves
//	ur.io           the install and uninstall scripts, and the key it publishes, which neither ur nor install.sh reads
//
// A test makes releases (release.go), promotes them in the order it wants and replays an older one: every release
// promoted stays at its own address, and only which one is Latest moves. What a host might do wrong is a fault:
//
//	replay          Replay(older)                       expire       NewFakeRelease with an Expires that has passed
//	withhold        Fault(name, FakeFileWithheld)       break        Fault(name, FakeFileBroken), or a FakeReleaseBreak
//	send without end  Fault(name, FakeFileEndless)      swap         Fault(name, FakeFileSwapped) with other bytes
//
// CheckAnonymous holds UPD-8's rule over everything received: a GET of a public file with User-Agent ur, no cookie, no
// query and no header beyond the ones it names.
//
// Safe for concurrent use.

package computetest

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/connect/releasesig"
)

const (
	// The addresses a release build reads, cmd_update.go's and install.sh's own (identifiers).
	FakeReleaseBaseUrl      = "https://github.com/urnetwork/sidecar/releases"
	FakeReleaseLatestUrl    = FakeReleaseBaseUrl + "/latest/download"
	FakeReleaseStatementUrl = FakeReleaseLatestUrl + "/" + FakeReleaseStatementName
	FakeReleaseArtifactUrl  = FakeReleaseBaseUrl + "/download"
	FakeReleaseScriptUrl    = "https://ur.io/app"
	// Where the stand-in GitHub sends a download, in place of GitHub's object store.
	FakeReleaseObjectUrl = "https://release-assets.example/ur"

	// A release's statement, and its signature that install.sh reads, by their files' names (identifiers).
	FakeReleaseStatementName        = "ur-release.json"
	FakeReleaseInstallSignatureName = "SHA256SUMS.sshsig"
)

var (
	// A request that says who made it.
	ErrFakeReleaseNamesSomeone = errors.New("computetest: a request about a release names someone or something")
	// install.sh's text is not the form its pin is written into.
	ErrFakeReleaseScript = errors.New("computetest: install.sh pins no one release key to change")
)

// See the file header.
type FakeReleaseSite struct {
	*FakeFileSite

	releaseLock sync.Mutex
	// the releases promoted, by version
	releases map[string]*FakeRelease
	// the one GitHub calls Latest
	latest *FakeRelease
}

// Starts the hosts with no release published: the newest one's statement answers 404.
func NewFakeReleaseSite(args *FakeFileSiteArgs) (*FakeReleaseSite, error) {
	site, err := NewFakeFileSite(args)
	if err != nil {
		return nil, err
	}
	for _, prefix := range []string{FakeReleaseScriptUrl + "/", FakeReleaseBaseUrl + "/", FakeReleaseObjectUrl + "/"} {
		if err := site.Absent(prefix); err != nil {
			site.Close()
			return nil, err
		}
	}
	return &FakeReleaseSite{FakeFileSite: site, releases: map[string]*FakeRelease{}}, nil
}

// Publishes release under its own tag and makes it the Latest, as factury/release does.
func (self *FakeReleaseSite) Promote(release *FakeRelease) error {
	if release == nil {
		return fmt.Errorf("%w: no release", ErrFakeReleaseArgs)
	}
	files := fakeReleaseSiteFiles(release)
	// a release of this version promoted before may have had one that this one lacks
	for _, name := range []string{releasesig.SigName, FakeReleaseInstallSignatureName} {
		if files[name] == nil {
			self.Remove(FakeReleaseArtifactUrl + "/v" + release.Version + "/" + name)
			self.Remove(FakeReleaseObjectUrl + "/v" + release.Version + "/" + name)
		}
	}
	for name, content := range files {
		object := FakeReleaseObjectUrl + "/v" + release.Version + "/" + name
		if err := self.PutBytes(object, content); err != nil {
			return err
		}
		if err := self.Redirect(FakeReleaseArtifactUrl+"/v"+release.Version+"/"+name, object); err != nil {
			return err
		}
	}
	for _, name := range []string{"uninstall.sh", "uninstall.ps1"} {
		if content := release.Files[name]; content != nil {
			if err := self.PutScript(name, content); err != nil {
				return err
			}
		}
	}
	self.releaseLock.Lock()
	self.releases[release.Version] = release
	self.releaseLock.Unlock()
	return self.point(release)
}

// Makes release the Latest, whose files alone are the ones at latest/download.
func (self *FakeReleaseSite) point(release *FakeRelease) error {
	files := fakeReleaseSiteFiles(release)
	self.releaseLock.Lock()
	previous := self.latest
	self.latest = release
	self.releaseLock.Unlock()
	if previous != nil {
		for name := range fakeReleaseSiteFiles(previous) {
			if files[name] == nil {
				self.Remove(FakeReleaseLatestUrl + "/" + name)
			}
		}
	}
	for name := range files {
		if err := self.Redirect(FakeReleaseLatestUrl+"/"+name, FakeReleaseArtifactUrl+"/v"+release.Version+"/"+name); err != nil {
			return err
		}
	}
	return nil
}

// Every file a release's page on GitHub has, by its name.
func fakeReleaseSiteFiles(release *FakeRelease) map[string][]byte {
	files := release.Published()
	maps.Copy(files, release.Files)
	return files
}

// Makes version the Latest again, everything about it still signed: the replay that whoever controls the repository, and
// no key, can do.
func (self *FakeReleaseSite) Replay(version string) error {
	self.releaseLock.Lock()
	release := self.releases[version]
	self.releaseLock.Unlock()
	if release == nil {
		return fmt.Errorf("%w: %s was never promoted", ErrFakeReleaseArgs, version)
	}
	return self.point(release)
}

// The release GitHub calls Latest now, nil before the first.
func (self *FakeReleaseSite) Latest() *FakeRelease {
	self.releaseLock.Lock()
	defer self.releaseLock.Unlock()
	return self.latest
}

// Publishes pair's Ed25519 key as ur.io shows the release key, release-key.pub. Neither ur nor install.sh reads it, so a
// test puts an attacker's here and nothing changes.
func (self *FakeReleaseSite) PublishKey(pair *FakeReleasePair) error {
	line, err := pair.InstallKeyLine()
	if err != nil {
		return err
	}
	return self.PutBytes(FakeReleaseScriptUrl+"/release-key.pub", []byte(line+" "+FakeInstallNamespace+"\n"))
}

// Serves a script at https://ur.io/app/<name> as text.
func (self *FakeReleaseSite) PutScript(name string, content []byte) error {
	return self.Put(FakeReleaseScriptUrl+"/"+name, &FakeFile{Body: content, ContentType: "text/plain; charset=utf-8"})
}

// The one line of install.sh that pins the release key, empty before there was one.
var fakeInstallPinPattern = regexp.MustCompile(`(?m)^    release_signer='[^'\n]*'$`)

// install.sh with pair's key as its pin, and nothing else changed: the script a visitor would be served were pair the
// release keys.
func FakeInstallScript(script []byte, pair *FakeReleasePair) ([]byte, error) {
	pins := fakeInstallPinPattern.FindAll(script, -1)
	if len(pins) != 1 {
		return nil, fmt.Errorf("%w: it has %d", ErrFakeReleaseScript, len(pins))
	}
	line, err := pair.InstallSignerLine()
	if err != nil {
		return nil, err
	}
	return bytes.Replace(script, pins[0], []byte("    release_signer='"+line+"'"), 1), nil
}

// The address the bytes of one of the Latest release's files are served at, by its name alone, on the object host. Before
// the first release it is where the statement is asked for.
func (self *FakeReleaseSite) Address(name string) string {
	latest := self.Latest()
	if latest == nil {
		return FakeReleaseStatementUrl
	}
	return FakeReleaseObjectUrl + "/v" + latest.Version + "/" + name
}

// How many of the requests since the first index of them asked which release is the Latest, as one check does once.
func (self *FakeReleaseSite) StatementsAsked(index int) int {
	count := 0
	for _, request := range self.RequestsSince(index) {
		if request.Address() == FakeReleaseStatementUrl {
			count += 1
		}
	}
	return count
}

// The names of the files that the requests since the first index of them read or found absent, in order, with no request
// that a redirect alone answered.
func (self *FakeReleaseSite) FilesRead(index int) []string {
	names := []string{}
	for _, request := range self.RequestsSince(index) {
		if request.Status != http.StatusFound {
			names = append(names, path.Base(request.Path))
		}
	}
	return names
}

// Adds a fault of kind on the file Address names, on every request; one with a count, a place, a padding or other bytes
// is the caller's own, added with AddFault.
func (self *FakeReleaseSite) Fault(name string, kind FakeFileFaultKind) (*FakeFileFault, error) {
	return self.AddFault(&FakeFileFault{Kind: kind, Address: self.Address(name)})
}

// The headers a check may send, by their canonical names.
var fakeReleaseHeaderNames = []string{"Accept", "Accept-Encoding", "Connection", "Referer", "User-Agent"}

// Nil when no request since the first index of them names who asked: each a GET with User-Agent ur, no cookie, no query
// and no other header, and none of names anywhere in it. A Referer is Go's own on a redirect, and must hold only the
// release's address. curl's requests, for install.sh, carry curl's User-Agent and are for the caller to leave out.
func (self *FakeReleaseSite) CheckAnonymous(index int, names ...string) error {
	problems := []error{}
	for _, request := range self.RequestsSince(index) {
		problem := func(format string, args ...any) {
			problems = append(problems, fmt.Errorf("%w: %s %s: %s", ErrFakeReleaseNamesSomeone, request.Method, request.Address(), fmt.Sprintf(format, args...)))
		}
		if request.Method != http.MethodGet {
			problem("not a GET")
		}
		if request.RawQuery != "" {
			problem("a query, %q", request.RawQuery)
		}
		if agent := request.Header.Get("User-Agent"); agent != "ur" {
			problem("User-Agent %q", agent)
		}
		for header, values := range request.Header {
			if !slices.Contains(fakeReleaseHeaderNames, header) {
				problem("the header %s", header)
			}
			for _, value := range values {
				if header == "Referer" && !strings.HasPrefix(value, FakeReleaseBaseUrl+"/") {
					problem("Referer %q", value)
				}
				for _, name := range names {
					if name != "" && strings.Contains(value, name) {
						problem("%s holds %q", header, name)
					}
				}
			}
		}
		for _, name := range names {
			if name != "" && strings.Contains(request.Path, name) {
				problem("its path holds %q", name)
			}
		}
	}
	return errors.Join(problems...)
}
