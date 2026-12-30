//go:build !js

// computetest.FakeReleaseSite (INTEGRATION.md §10.8 item 16; owner decision 1149): the hosts `ur update`, install.sh and
// uninstall.sh read, on one FakeFileSite (file_site.go), which logs every request and holds the faults:
//
//	github.com   the sidecar repository's releases: every file of a release by its tag, and those of the release marked
//	             Latest at releases/latest/download/<name> too, each a redirect on the way to the object host, as GitHub
//	             answers
//	object host  the files themselves
//	ur.io        the install and uninstall scripts and the published key
//
// A test makes releases (release.go), promotes them in the order it wants and replays an older one: every release
// promoted stays at its own tag, and what is marked Latest alone moves. What a host might do wrong is a fault:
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
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/connect/releasesig"
)

const (
	// The addresses a release build reads, cmd_update.go's and install.sh's own (identifiers).
	FakeReleaseUrl = "https://github.com/urnetwork/sidecar/releases"
	// The newest release's statement. Every other file of that release is beside it.
	FakeReleaseLatestUrl   = FakeReleaseUrl + "/latest/download/ur-release.json"
	FakeReleaseArtifactUrl = FakeReleaseUrl + "/download"
	FakeReleaseScriptUrl   = "https://ur.io/app"
	// Where the stand-in GitHub sends a download, in place of GitHub's object store.
	FakeReleaseObjectUrl = "https://release-assets.example/ur"
)

var (
	// A request that says who made it.
	ErrFakeReleaseNamesSomeone = errors.New("computetest: a request about a release names someone or something")
	// install.sh's text holds no one line that pins the release key.
	ErrFakeReleaseScript = errors.New("computetest: install.sh has no release key's pin to replace")
)

// See the file header.
type FakeReleaseSite struct {
	*FakeFileSite

	releaseLock sync.Mutex
	// the releases promoted, by version
	releases map[string]*FakeRelease
	// the one marked Latest
	latest *FakeRelease
}

// Starts the hosts with nothing promoted: the newest release's statement answers 404.
func NewFakeReleaseSite(args *FakeFileSiteArgs) (*FakeReleaseSite, error) {
	site, err := NewFakeFileSite(args)
	if err != nil {
		return nil, err
	}
	for _, prefix := range []string{FakeReleaseScriptUrl + "/", FakeReleaseUrl + "/", FakeReleaseObjectUrl + "/"} {
		if err := site.Absent(prefix); err != nil {
			site.Close()
			return nil, err
		}
	}
	return &FakeReleaseSite{FakeFileSite: site, releases: map[string]*FakeRelease{}}, nil
}

// Puts release at its own tag and marks it Latest, as the release channel does.
func (self *FakeReleaseSite) Promote(release *FakeRelease) error {
	if release == nil {
		return fmt.Errorf("%w: no release", ErrFakeReleaseArgs)
	}
	files := fakeReleaseSiteFiles(release)
	// what one made for the tag before held and this one does not is not published any more
	for _, name := range []string{releasesig.SigName, releasesig.SigsName, FakeReleaseSshsigName} {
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

// Marks release Latest: its files alone are the ones at releases/latest/download.
func (self *FakeReleaseSite) point(release *FakeRelease) error {
	const latestUrl = FakeReleaseUrl + "/latest/download/"
	files := fakeReleaseSiteFiles(release)
	self.releaseLock.Lock()
	previous := self.latest
	self.latest = release
	self.releaseLock.Unlock()
	if previous != nil {
		for name := range fakeReleaseSiteFiles(previous) {
			if files[name] == nil {
				self.Remove(latestUrl + name)
			}
		}
	}
	for name := range files {
		if err := self.Redirect(latestUrl+name, FakeReleaseArtifactUrl+"/v"+release.Version+"/"+name); err != nil {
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

// Marks version Latest again, everything about it still signed: the replay an attacker with GitHub's place, and no key,
// can do.
func (self *FakeReleaseSite) Replay(version string) error {
	self.releaseLock.Lock()
	release := self.releases[version]
	self.releaseLock.Unlock()
	if release == nil {
		return fmt.Errorf("%w: %s was never promoted", ErrFakeReleaseArgs, version)
	}
	return self.point(release)
}

// The release marked Latest now, nil before the first.
func (self *FakeReleaseSite) Latest() *FakeRelease {
	self.releaseLock.Lock()
	defer self.releaseLock.Unlock()
	return self.latest
}

// Publishes pair's public key as ur.io shows it, release-key.pub. ur and install.sh never read it, so a test puts an
// attacker's here and nothing changes.
func (self *FakeReleaseSite) PublishKey(pair *FakeReleasePair) error {
	return self.PutBytes(FakeReleaseScriptUrl+"/release-key.pub", []byte(pair.PublicLine()+"\n"))
}

// Serves a script at https://ur.io/app/<name> as text.
func (self *FakeReleaseSite) PutScript(name string, content []byte) error {
	return self.Put(FakeReleaseScriptUrl+"/"+name, &FakeFile{Body: content, ContentType: "text/plain; charset=utf-8"})
}

// install.sh's pin of the release key.
var fakeInstallPinPattern = regexp.MustCompile(`(?m)^    release_signer='[^'\n]*'$`)

// install.sh with pair's key in the place of the one it pins, and nothing else changed.
func FakeInstallScript(script []byte, pair *FakeReleasePair) ([]byte, error) {
	if len(fakeInstallPinPattern.FindAllIndex(script, -1)) != 1 {
		return nil, fmt.Errorf("%w: %s", ErrFakeReleaseScript, fakeInstallPinPattern)
	}
	return fakeInstallPinPattern.ReplaceAllLiteral(script, []byte("    release_signer='"+pair.SignerLine()+"'")), nil
}

// The address the bytes of one of the Latest release's files are served at, by its name alone: ur-release.json,
// SHA256SUMS, a signature file or an artifact, each on the object host.
func (self *FakeReleaseSite) Address(name string) string {
	version := ""
	if latest := self.Latest(); latest != nil {
		version = latest.Version
	}
	return FakeReleaseObjectUrl + "/v" + version + "/" + name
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
// release's address. A person's own curl says its own name (CheckFakeReleaseCurl), so its requests are for the caller to
// leave out.
func (self *FakeReleaseSite) CheckAnonymous(index int, names ...string) error {
	return checkFakeReleaseRequests(self.RequestsSince(index), "ur", names)
}

// What curl calls itself where nobody told it otherwise: its name and its version.
var fakeReleaseCurlPattern = regexp.MustCompile(`^curl/[0-9]+(\.[0-9]+)+$`)

// Nil when requests are what one curl of a person's sent for a script of ur.io's, its own and those in the script: each
// with the one name that curl calls itself, and otherwise held as CheckAnonymous holds ur's.
func CheckFakeReleaseCurl(requests []*FakeFileRequest, names ...string) error {
	if len(requests) == 0 {
		return nil
	}
	agent := requests[0].Header.Get("User-Agent")
	if !fakeReleaseCurlPattern.MatchString(agent) {
		return fmt.Errorf("%w: %s: User-Agent %q is not curl's own", ErrFakeReleaseNamesSomeone, requests[0].Address(), agent)
	}
	return checkFakeReleaseRequests(requests, agent, names)
}

func checkFakeReleaseRequests(requests []*FakeFileRequest, wantAgent string, names []string) error {
	problems := []error{}
	for _, request := range requests {
		problem := func(format string, args ...any) {
			problems = append(problems, fmt.Errorf("%w: %s %s: %s", ErrFakeReleaseNamesSomeone, request.Method, request.Address(), fmt.Sprintf(format, args...)))
		}
		if request.Method != http.MethodGet {
			problem("not a GET")
		}
		if request.RawQuery != "" {
			problem("a query, %q", request.RawQuery)
		}
		if agent := request.Header.Get("User-Agent"); agent != wantAgent {
			problem("User-Agent %q", agent)
		}
		for header, values := range request.Header {
			if !slices.Contains(fakeReleaseHeaderNames, header) {
				problem("the header %s", header)
			}
			for _, value := range values {
				if header == "Referer" && !strings.HasPrefix(value, FakeReleaseUrl+"/") {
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
