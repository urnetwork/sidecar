//go:build !js

// computetest.FakeReleaseSite (INTEGRATION.md §10.8 item 16): the hosts `ur update`, install.sh and uninstall.sh read,
// on one FakeFileSite (file_site.go), which logs every request and holds the faults:
//
//	ur.io           /app/ur/latest.json, /app/ur/<version>/SHA256SUMS with its two signatures, the key statements
//	                /app/ur/keys/release-keys-<n>.json, the published keys, and the install and uninstall scripts
//	github.com      the build repository's release downloads, each a redirect to the object host, as GitHub answers
//	object host     the archives and packages themselves
//
// A test makes releases (release.go), promotes them in the order it wants and replays an older one: every release
// promoted stays at its own address, and latest.json alone moves. What a host might do wrong is a fault:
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
	"net/http"
	"slices"
	"strings"
	"sync"
)

const (
	// The addresses a release build reads, cmd_update.go's and install.sh's own (identifiers).
	FakeReleaseStatementUrl = "https://ur.io/app/ur"
	FakeReleaseScriptUrl    = "https://ur.io/app"
	FakeReleaseArtifactUrl  = "https://github.com/urnetwork/build/releases/download"
	// Where the stand-in GitHub sends a download, in place of GitHub's object store.
	FakeReleaseObjectUrl = "https://release-assets.example/ur"
)

var (
	// A request that says who made it.
	ErrFakeReleaseNamesSomeone = errors.New("computetest: a request about a release names someone or something")
	// install.sh's text is not the form its pins are written into.
	ErrFakeReleaseScript = errors.New("computetest: install.sh has no empty pin to fill")
)

// See the file header.
type FakeReleaseSite struct {
	*FakeFileSite

	releaseLock sync.Mutex
	// the releases promoted, by version
	releases map[string]*FakeRelease
	// what latest.json is
	latest *FakeRelease
}

// Starts the hosts with nothing promoted: latest.json answers 404, as every key statement does.
func NewFakeReleaseSite(args *FakeFileSiteArgs) (*FakeReleaseSite, error) {
	site, err := NewFakeFileSite(args)
	if err != nil {
		return nil, err
	}
	for _, prefix := range []string{FakeReleaseScriptUrl + "/", FakeReleaseArtifactUrl + "/", FakeReleaseObjectUrl + "/"} {
		if err := site.Absent(prefix); err != nil {
			site.Close()
			return nil, err
		}
	}
	return &FakeReleaseSite{FakeFileSite: site, releases: map[string]*FakeRelease{}}, nil
}

// Puts release at its own addresses and points latest.json at it, as ur-promote.zsh does.
func (self *FakeReleaseSite) Promote(release *FakeRelease) error {
	if release == nil {
		return fmt.Errorf("%w: no release", ErrFakeReleaseArgs)
	}
	base := FakeReleaseStatementUrl + "/" + release.Version + "/"
	for name, content := range map[string][]byte{
		"SHA256SUMS": release.Sums, "SHA256SUMS.sig": release.RsaSignature, "SHA256SUMS.mldsa": release.MldsaSignature,
	} {
		if content == nil {
			self.Remove(base + name)
			continue
		}
		if err := self.PutBytes(base+name, content); err != nil {
			return err
		}
	}
	for name, content := range release.Files {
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

func (self *FakeReleaseSite) point(release *FakeRelease) error {
	self.releaseLock.Lock()
	self.latest = release
	self.releaseLock.Unlock()
	return self.PutBytes(FakeReleaseStatementUrl+"/latest.json", release.Statement)
}

// Serves version's statement as latest.json again, everything about it still signed: the replay an attacker with
// ur.io's place, and no key, can do.
func (self *FakeReleaseSite) Replay(version string) error {
	self.releaseLock.Lock()
	release := self.releases[version]
	self.releaseLock.Unlock()
	if release == nil {
		return fmt.Errorf("%w: %s was never promoted", ErrFakeReleaseArgs, version)
	}
	return self.point(release)
}

// The release latest.json names now, nil before the first.
func (self *FakeReleaseSite) Latest() *FakeRelease {
	self.releaseLock.Lock()
	defer self.releaseLock.Unlock()
	return self.latest
}

// Publishes the key statement announcing pair number under seed's keys, signed by the pair before it and its own.
func (self *FakeReleaseSite) Announce(seed string, number int) error {
	pair, err := NewFakeReleasePair(seed, number)
	if err != nil {
		return err
	}
	previous, err := NewFakeReleasePair(seed, number-1)
	if err != nil {
		return err
	}
	statement, err := NewFakeKeyStatement(&FakeKeyStatementArgs{Pair: pair, Previous: previous})
	if err != nil {
		return err
	}
	return self.PutKeyStatement(number, statement)
}

// Publishes statement as release-keys-<number>.json, whatever it holds; nil withholds the one there is.
func (self *FakeReleaseSite) PutKeyStatement(number int, statement []byte) error {
	address := self.Address(fmt.Sprintf("release-keys-%d.json", number))
	if statement == nil {
		self.Remove(address)
		return nil
	}
	return self.PutBytes(address, statement)
}

// Publishes pair's public keys as ur.io shows them, release-key.pub and release-key.mldsa. ur never reads them, so a
// test puts an attacker's here and nothing changes.
func (self *FakeReleaseSite) PublishKeys(pair *FakeReleasePair) error {
	if err := self.PutBytes(FakeReleaseScriptUrl+"/release-key.pub", []byte(pair.RsaLine()+" ur-release\n")); err != nil {
		return err
	}
	return self.PutBytes(FakeReleaseScriptUrl+"/release-key.mldsa", []byte(pair.MldsaLine()+" ur-release\n"))
}

// Serves a script at https://ur.io/app/<name> as text.
func (self *FakeReleaseSite) PutScript(name string, content []byte) error {
	return self.Put(FakeReleaseScriptUrl+"/"+name, &FakeFile{Body: content, ContentType: "text/plain; charset=utf-8"})
}

// install.sh with pair's keys in its two empty pins, and nothing else changed: the script a visitor would be served
// once pair were the release keys.
func FakeInstallScript(script []byte, pair *FakeReleasePair) ([]byte, error) {
	for _, pin := range []struct{ empty, filled string }{
		{"    release_signer=''\n", "    release_signer='" + pair.SignerLine() + "'\n"},
		{"    release_mldsa_fingerprint=''\n", "    release_mldsa_fingerprint='" + pair.MldsaFingerprint() + "'\n"},
	} {
		if bytes.Count(script, []byte(pin.empty)) != 1 {
			return nil, fmt.Errorf("%w: %q", ErrFakeReleaseScript, strings.TrimSpace(pin.empty))
		}
		script = bytes.Replace(script, []byte(pin.empty), []byte(pin.filled), 1)
	}
	return script, nil
}

// The address one of the release's files is read at, by its name alone: latest.json, release-keys-<n>.json, SHA256SUMS
// and its signatures of the newest release promoted, or one of its artifacts on the object host.
func (self *FakeReleaseSite) Address(name string) string {
	version := ""
	if latest := self.Latest(); latest != nil {
		version = latest.Version
	}
	switch {
	case name == "latest.json":
		return FakeReleaseStatementUrl + "/" + name
	case strings.HasPrefix(name, "release-keys-"):
		return FakeReleaseStatementUrl + "/keys/" + name
	case strings.HasPrefix(name, "SHA256SUMS"):
		return FakeReleaseStatementUrl + "/" + version + "/" + name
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
				if header == "Referer" && !strings.HasPrefix(value, FakeReleaseArtifactUrl+"/") {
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
