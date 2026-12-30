//go:build !js

// computetest.FakeRelease (INTEGRATION.md §10.8 item 16; DESIGN §4.10, DESIGN-COMPUTE §45.7; owner decision 1149): one
// release of `ur` as factury/release's ur-github channel publishes it, under a test key pair (release_keys.go):
//
//	artifacts          every file build's all/ur/artifacts.txt lists, by name, and the uninstall scripts and browser files
//	                   that go with every release; what a test installs is real (release_packages.go), the rest stand-ins a
//	                   line long, so the statement and the sums always list a whole release
//	ur-release.json    the statement: version, commit, artifacts, sizes, signed, expires
//	SHA256SUMS         `shasum -a 256`'s lines over the artifacts and ur-release.json, sorted by name
//	SHA256SUMS.sig     the Ed25519 key's signature over the sums
//	SHA256SUMS.sigs    both keys' signatures over them, each with its key's id (connect's releasesig)
//	SHA256SUMS.sshsig  the Ed25519 key's again in ssh-keygen's form, for install.sh alone
//
// A release broken one way (FakeReleaseBreak) is a good one with that one thing wrong, so what refuses it refuses it
// for that. release_site.go serves releases.
//
// A release does not change once made, so it is safe for concurrent use.

package computetest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// What is wrong with a release (identifiers).
type FakeReleaseBreak string

const (
	// The sums are published without one of the two signature files ur reads.
	FakeReleaseNoSig  FakeReleaseBreak = "no-ed25519-signature-file"
	FakeReleaseNoSigs FakeReleaseBreak = "no-signatures-file"
	// SHA256SUMS.sigs holds no ML-DSA-87 signature.
	FakeReleaseNoMldsaSignature FakeReleaseBreak = "no-mldsa-signature"
	// One kind's signatures are another pair's, whole and valid under its own key.
	FakeReleaseOtherEd25519Key FakeReleaseBreak = "ed25519-signature-by-another-key"
	FakeReleaseOtherMldsaKey   FakeReleaseBreak = "mldsa-signature-by-another-key"
	// The ML-DSA-87 signature is the right key's under another context.
	FakeReleaseOtherMldsaContext FakeReleaseBreak = "mldsa-signature-under-another-context"
	// One kind's signatures are over other bytes.
	FakeReleaseEd25519OverOtherBytes FakeReleaseBreak = "ed25519-signature-over-other-bytes"
	FakeReleaseMldsaOverOtherBytes   FakeReleaseBreak = "mldsa-signature-over-other-bytes"
	// The signature for install.sh is the right key's under another namespace. ur never reads that one, and takes the release.
	FakeReleaseOtherInstallNamespace FakeReleaseBreak = "install-signature-under-another-namespace"
	// The signed sums' line for ur-release.json is not the served statement's.
	FakeReleaseOtherStatement FakeReleaseBreak = "statement-not-the-one-listed"
	// The signed sums hold no line for ur-release.json.
	FakeReleaseUnlistedStatement FakeReleaseBreak = "statement-not-listed"
	// Every artifact served is one byte off the one the signed sums list, its size unchanged.
	FakeReleaseOtherArtifacts FakeReleaseBreak = "artifacts-not-the-ones-listed"
)

// Every way a release can be broken, for a test that serves each in turn.
func FakeReleaseBreaks() []FakeReleaseBreak {
	return []FakeReleaseBreak{
		FakeReleaseNoSig, FakeReleaseNoSigs, FakeReleaseNoMldsaSignature, FakeReleaseOtherEd25519Key, FakeReleaseOtherMldsaKey,
		FakeReleaseOtherMldsaContext, FakeReleaseEd25519OverOtherBytes, FakeReleaseMldsaOverOtherBytes, FakeReleaseOtherInstallNamespace,
		FakeReleaseOtherStatement, FakeReleaseUnlistedStatement, FakeReleaseOtherArtifacts,
	}
}

// How a release is made (QD-702).
type FakeReleaseSettings struct {
	// How long a statement holds from its signing: 60 days, as factury/release's urStatementLife.
	Lifetime time.Duration
	// The files that go with every release beside artifacts.txt's: the uninstall scripts and the browser files.
	OtherArtifactNames []string
}

// The defaults, the only place one is set.
func DefaultFakeReleaseSettings() *FakeReleaseSettings {
	return &FakeReleaseSettings{
		Lifetime: 60 * 24 * time.Hour,
		OtherArtifactNames: []string{
			"uninstall.sh", "uninstall.ps1", "index.html", "loader.js", "worker.js", "sidecar.wasm", "sidecar-store.wasm",
			"sidecar-proof.wasm", "sidecar-tuning.wasm", "sidecar-cloud.wasm", "sidecar-whole.wasm", "cloud-return.html", "cloud-return.js",
		},
	}
}

// The form an artifact takes (identifiers).
type FakeReleaseForm string

const (
	// install.sh's and the macOS archive.
	FakeReleaseTarGz FakeReleaseForm = "tar.gz"
	// macOS's installer.
	FakeReleasePkg FakeReleaseForm = "pkg"
	// Debian's, Fedora's and Arch's packages.
	FakeReleaseDeb    FakeReleaseForm = "deb"
	FakeReleaseRpm    FakeReleaseForm = "rpm"
	FakeReleasePacman FakeReleaseForm = "pacman"
	// Windows' archive.
	FakeReleaseZip FakeReleaseForm = "zip"
)

// The file name of version's artifact of a form for a system and a Go architecture, as artifacts.txt spells it; empty
// for one no release holds.
func FakeReleaseArtifactName(version string, form FakeReleaseForm, goos string, goarch string) string {
	machine := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[goarch]
	if machine == "" {
		return ""
	}
	switch goos + " " + string(form) {
	case "linux tar.gz", "darwin tar.gz", "darwin pkg", "windows zip":
		return fmt.Sprintf("ur-%s-%s-%s.%s", version, goos, goarch, form)
	case "linux deb":
		return fmt.Sprintf("ur_%s_%s.deb", version, goarch)
	case "linux rpm":
		return fmt.Sprintf("ur-%s.%s.rpm", version, machine)
	case "linux pacman":
		return fmt.Sprintf("ur-%s-%s.pkg.tar.zst", version, machine)
	}
	return ""
}

// Every artifact artifacts.txt lists for version, sorted.
func FakeReleaseArtifactNames(version string) []string {
	names := []string{}
	for _, goarch := range []string{"amd64", "arm64"} {
		for _, form := range []FakeReleaseForm{FakeReleaseTarGz, FakeReleaseDeb, FakeReleaseRpm, FakeReleasePacman} {
			names = append(names, FakeReleaseArtifactName(version, form, "linux", goarch))
		}
		names = append(names, FakeReleaseArtifactName(version, FakeReleaseTarGz, "darwin", goarch),
			FakeReleaseArtifactName(version, FakeReleasePkg, "darwin", goarch),
			FakeReleaseArtifactName(version, FakeReleaseZip, "windows", goarch))
	}
	slices.Sort(names)
	return names
}

// A version a release is named by, yyyy.m.d-code: ur's checks take no other form.
var fakeReleaseVersionPattern = regexp.MustCompile(`^[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,2}-[0-9]{1,19}$`)

const (
	// The statement's name in a release and in its sums.
	fakeReleaseStatementName = "ur-release.json"
	// The sums' signature in ssh-keygen's form, which install.sh checks.
	FakeReleaseSshsigName = "SHA256SUMS.sshsig"
)

// The commit a release says it was built from, where a test names none.
const fakeReleaseCommit = "0123456789abcdef0123456789abcdef01234567"

// What NewFakeRelease makes.
type FakeReleaseArgs struct {
	// Nil takes DefaultFakeReleaseSettings.
	Settings *FakeReleaseSettings
	// yyyy.m.d-code: 2026.12.1-1. Required.
	Version string
	// The pair that signs. Required.
	Pair *FakeReleasePair
	// When it signs. Required: a release has no default time.
	Signed time.Time
	// When the statement stops holding; zero is Lifetime after Signed.
	Expires time.Time
	// The artifacts a test fetches, by name: an archive or a package (release_packages.go), or one of the other files.
	// Each name not here gets a stand-in's one line.
	Files map[string][]byte
	// What is wrong with it, empty for a good release.
	Break FakeReleaseBreak
}

// See the file header. Every field is what is served; a nil signature file is one not published.
type FakeRelease struct {
	Version string
	Signed  time.Time
	Expires time.Time
	Pair    *FakeReleasePair
	Break   FakeReleaseBreak

	// The artifacts by name.
	Files map[string][]byte
	// ur-release.json's bytes.
	Statement []byte
	Sums      []byte
	// SHA256SUMS.sig, SHA256SUMS.sigs and SHA256SUMS.sshsig.
	Sig    []byte
	Sigs   []byte
	Sshsig []byte
}

// ur-release.json as build's ursums and the release channel write it, its fields in their order.
type fakeReleaseStatement struct {
	Version   string           `json:"version"`
	Commit    string           `json:"commit"`
	Artifacts []string         `json:"artifacts"`
	Sizes     map[string]int64 `json:"sizes"`
	Signed    string           `json:"signed"`
	Expires   string           `json:"expires"`
}

// A signed release. A Break it does not know is refused, since a release made whole would pass for a broken one.
func NewFakeRelease(args *FakeReleaseArgs) (*FakeRelease, error) {
	if args == nil || args.Pair == nil || args.Signed.IsZero() || !fakeReleaseVersionPattern.MatchString(args.Version) {
		return nil, fmt.Errorf("%w: a release needs a version such as 2026.12.1-1, a key pair and a signing time", ErrFakeReleaseArgs)
	}
	if args.Break != "" && !slices.Contains(FakeReleaseBreaks(), args.Break) {
		return nil, fmt.Errorf("%w: no release is broken by %q", ErrFakeReleaseArgs, args.Break)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakeReleaseSettings()
	}
	expires := args.Expires
	if expires.IsZero() {
		expires = args.Signed.Add(settings.Lifetime)
	}
	release := &FakeRelease{
		Version: args.Version,
		Signed:  args.Signed.UTC().Truncate(time.Second),
		Expires: expires.UTC().Truncate(time.Second),
		Pair:    args.Pair,
		Break:   args.Break,
		Files:   map[string][]byte{},
	}
	names := append(FakeReleaseArtifactNames(args.Version), settings.OtherArtifactNames...)
	slices.Sort(names)
	for name, content := range args.Files {
		if !slices.Contains(names, name) {
			return nil, fmt.Errorf("%w: release %s has no artifact %q", ErrFakeReleaseArgs, args.Version, name)
		}
		if len(content) == 0 {
			return nil, fmt.Errorf("%w: the artifact %q is empty", ErrFakeReleaseArgs, name)
		}
	}
	for _, name := range names {
		if content := args.Files[name]; content != nil {
			release.Files[name] = content
			continue
		}
		release.Files[name] = []byte("a stand-in for " + name + " of " + args.Version + "\n")
	}
	sizes := map[string]int64{}
	for name, content := range release.Files {
		sizes[name] = int64(len(content))
	}
	statement, err := json.MarshalIndent(&fakeReleaseStatement{
		Version:   release.Version,
		Commit:    fakeReleaseCommit,
		Artifacts: names,
		Sizes:     sizes,
		Signed:    release.Signed.Format(time.RFC3339),
		Expires:   release.Expires.Format(time.RFC3339),
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	release.Statement = append(statement, '\n')
	release.sum()
	return release, release.sign()
}

// Writes the sums as Break leaves them.
func (self *FakeRelease) sum() {
	sums := map[string][]byte{}
	for name, content := range self.Files {
		sums[name] = content
	}
	switch self.Break {
	case FakeReleaseOtherStatement:
		sums[fakeReleaseStatementName] = append(bytes.Clone(self.Statement), ' ')
	case FakeReleaseUnlistedStatement:
	default:
		sums[fakeReleaseStatementName] = self.Statement
	}
	names := make([]string, 0, len(sums))
	for name := range sums {
		names = append(names, name)
	}
	slices.Sort(names)
	lines := &strings.Builder{}
	for _, name := range names {
		digest := sha256.Sum256(sums[name])
		fmt.Fprintf(lines, "%s  %s\n", hex.EncodeToString(digest[:]), name)
	}
	self.Sums = []byte(lines.String())
	if self.Break == FakeReleaseOtherArtifacts {
		for name, content := range self.Files {
			changed := bytes.Clone(content)
			changed[len(changed)-1] ^= 1
			self.Files[name] = changed
		}
	}
}

// Signs the sums as Break leaves it.
func (self *FakeRelease) sign() error {
	edPair, mldsaPair := self.Pair, self.Pair
	mldsaContext, sshNamespace := releasesig.ReleaseContext, FakeInstallNamespace
	edMessage, mldsaMessage := self.Sums, self.Sums
	otherMessage := append([]byte("other "), self.Sums...)
	if self.Break == FakeReleaseOtherEd25519Key || self.Break == FakeReleaseOtherMldsaKey {
		// a pair no build pins
		other, err := NewFakeReleasePair("another holder", 1)
		if err != nil {
			return err
		}
		if self.Break == FakeReleaseOtherEd25519Key {
			edPair = other
		} else {
			mldsaPair = other
		}
	}
	switch self.Break {
	case FakeReleaseOtherMldsaContext:
		mldsaContext = "urnetwork-policy-1"
	case FakeReleaseOtherInstallNamespace:
		sshNamespace = "ur-compute-policy"
	case FakeReleaseEd25519OverOtherBytes:
		edMessage = otherMessage
	case FakeReleaseMldsaOverOtherBytes:
		mldsaMessage = otherMessage
	}
	lines := []releasesig.SigLine{edPair.ed25519Line(edMessage)}
	if self.Break != FakeReleaseNoMldsaSignature {
		line, err := mldsaPair.mldsaLine(mldsaContext, mldsaMessage)
		if err != nil {
			return err
		}
		lines = append(lines, line)
	}
	sshsig, err := edPair.SignSsh(sshNamespace, edMessage)
	if err != nil {
		return err
	}
	self.Sig, self.Sigs, self.Sshsig = edPair.SignEd25519(edMessage), releasesig.RenderSigs(lines), sshsig
	switch self.Break {
	case FakeReleaseNoSig:
		self.Sig = nil
	case FakeReleaseNoSigs:
		self.Sigs = nil
	}
	return nil
}

// The same artifacts signed at another time, by the same pair or another: a statement for ur's checks of its times. A
// published release itself is never signed again.
func (self *FakeRelease) Refresh(signed time.Time, pair *FakeReleasePair) (*FakeRelease, error) {
	if pair == nil {
		pair = self.Pair
	}
	return NewFakeRelease(&FakeReleaseArgs{
		Version: self.Version, Pair: pair, Signed: signed, Files: self.Files,
		Settings: &FakeReleaseSettings{
			Lifetime:           self.Expires.Sub(self.Signed),
			OtherArtifactNames: DefaultFakeReleaseSettings().OtherArtifactNames,
		},
	})
}

// The statement, the sums and the signature files published, by name: what a release holds beside its artifacts.
func (self *FakeRelease) Published() map[string][]byte {
	published := map[string][]byte{fakeReleaseStatementName: self.Statement, releasesig.Sha256SumsName: self.Sums}
	for name, content := range map[string][]byte{releasesig.SigName: self.Sig, releasesig.SigsName: self.Sigs, FakeReleaseSshsigName: self.Sshsig} {
		if content != nil {
			published[name] = content
		}
	}
	return published
}
