//go:build !js

// computetest.FakeRelease (INTEGRATION.md §10.8 item 16; DESIGN §4.10, DESIGN-COMPUTE §45.7): one release of `ur` as
// build's release and its two holders make it, under a test key pair (release_keys.go):
//
//	artifacts       every file all/ur/artifacts.txt lists, by name, and the two uninstall scripts and the browser
//	                bundle a promotion requires; what a test installs is real (release_packages.go), the rest stand-ins
//	                a line long, so the statement and the sums always list a whole release
//	latest.json     ur-release.json's exact form: version, artifacts, signed, expires, sizes
//	SHA256SUMS      `shasum -a 256`'s lines over the artifacts and ur-release.json, sorted by name
//	SHA256SUMS.sig  the Ed25519 key's signature, base64; SHA256SUMS.sigs both keys' with their keys' ids, connect's
//	                releasesig form; SHA256SUMS.sshsig the Ed25519 key's again for install.sh (owner decision 1149)
//
// RsaSignature and MldsaSignature are the two signatures of before that decision. FakeReleaseSite still serves them under
// the names they had, SHA256SUMS.sig and SHA256SUMS.mldsa, and no `ur` reads them any more.
//
// A release broken one way (FakeReleaseBreak) is a good one with that one thing wrong, so what refuses it refuses it
// for that. release_site.go serves releases.
//
// A release does not change once made, so it is safe for concurrent use.

package computetest

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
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
	// The sums are published without one of their signatures.
	FakeReleaseNoRsaSignature   FakeReleaseBreak = "no-rsa-signature"
	FakeReleaseNoMldsaSignature FakeReleaseBreak = "no-mldsa-signature"
	// One signature is another pair's, whole and valid under its own key.
	FakeReleaseOtherRsaKey   FakeReleaseBreak = "rsa-signature-by-another-key"
	FakeReleaseOtherMldsaKey FakeReleaseBreak = "mldsa-signature-by-another-key"
	// One signature is the right key's under another namespace or context.
	FakeReleaseOtherRsaNamespace FakeReleaseBreak = "rsa-signature-under-another-namespace"
	FakeReleaseOtherMldsaContext FakeReleaseBreak = "mldsa-signature-under-another-context"
	// One signature is over other bytes.
	FakeReleaseRsaOverOtherBytes   FakeReleaseBreak = "rsa-signature-over-other-bytes"
	FakeReleaseMldsaOverOtherBytes FakeReleaseBreak = "mldsa-signature-over-other-bytes"
	// The signed sums' line for ur-release.json is not latest.json's.
	FakeReleaseOtherStatement FakeReleaseBreak = "statement-not-the-one-listed"
	// The signed sums hold no line for ur-release.json.
	FakeReleaseUnlistedStatement FakeReleaseBreak = "statement-not-listed"
	// Every artifact served is one byte off the one the signed sums list, its size unchanged.
	FakeReleaseOtherArtifacts FakeReleaseBreak = "artifacts-not-the-ones-listed"
)

// Every way a release can be broken, for a test that serves each in turn.
func FakeReleaseBreaks() []FakeReleaseBreak {
	return []FakeReleaseBreak{
		FakeReleaseNoRsaSignature, FakeReleaseNoMldsaSignature, FakeReleaseOtherRsaKey, FakeReleaseOtherMldsaKey,
		FakeReleaseOtherRsaNamespace, FakeReleaseOtherMldsaContext, FakeReleaseRsaOverOtherBytes,
		FakeReleaseMldsaOverOtherBytes, FakeReleaseOtherStatement, FakeReleaseUnlistedStatement, FakeReleaseOtherArtifacts,
	}
}

// How a release is made (QD-702).
type FakeReleaseSettings struct {
	// How long a statement holds from its signing: 60 days, as build/all/ur/statement.py's lifetime.
	Lifetime time.Duration
	// The files a promotion requires beside artifacts.txt's: the uninstall scripts and the browser bundle.
	OtherArtifactNames []string
}

// The defaults, the only place one is set.
func DefaultFakeReleaseSettings() *FakeReleaseSettings {
	return &FakeReleaseSettings{
		Lifetime:           60 * 24 * time.Hour,
		OtherArtifactNames: []string{"uninstall.sh", "uninstall.ps1", "index.html", "loader.js", "worker.js", "sidecar.wasm"},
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

// A version a release is named by: install.sh takes no other form.
var fakeReleaseVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+$`)

// What NewFakeRelease makes.
type FakeReleaseArgs struct {
	// Nil takes DefaultFakeReleaseSettings.
	Settings *FakeReleaseSettings
	// yyyy.m.d-code, or any three numbers and a code: 0.4.2-1. Required.
	Version string
	// The pair whose holders sign. Required.
	Pair *FakeReleasePair
	// When they sign. Required: a release has no default time.
	Signed time.Time
	// When the statement stops holding; zero is Lifetime after Signed.
	Expires time.Time
	// The artifacts a test fetches, by name: an archive or a package (release_packages.go), or one of the other files.
	// Each name not here gets a stand-in's one line.
	Files map[string][]byte
	// What is wrong with it, empty for a good release.
	Break FakeReleaseBreak
}

// See the file header. Every field is what is served; a nil signature is one not published.
type FakeRelease struct {
	Version string
	Signed  time.Time
	Expires time.Time
	Pair    *FakeReleasePair
	Break   FakeReleaseBreak

	// The artifacts by name.
	Files map[string][]byte
	// latest.json's bytes, ur-release.json's in the sums.
	Statement      []byte
	Sums           []byte
	RsaSignature   []byte
	MldsaSignature []byte
	// SHA256SUMS.sig, SHA256SUMS.sigs and SHA256SUMS.sshsig.
	Signature        []byte
	Signatures       []byte
	InstallSignature []byte
}

// ur-release.json as build's ursums and statement.py write it, its fields in their order.
type fakeReleaseStatement struct {
	Version   string           `json:"version"`
	Artifacts []string         `json:"artifacts"`
	Sizes     map[string]int64 `json:"sizes"`
	Signed    string           `json:"signed"`
	Expires   string           `json:"expires"`
}

// A signed release. A Break it does not know is refused, since a release made whole would pass for a broken one.
func NewFakeRelease(args *FakeReleaseArgs) (*FakeRelease, error) {
	if args == nil || args.Pair == nil || args.Signed.IsZero() || !fakeReleaseVersionPattern.MatchString(args.Version) {
		return nil, fmt.Errorf("%w: a release needs a version such as 0.4.2-1, a key pair and a signing time", ErrFakeReleaseArgs)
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
		sums["ur-release.json"] = append(bytes.Clone(self.Statement), ' ')
	case FakeReleaseUnlistedStatement:
	default:
		sums["ur-release.json"] = self.Statement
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

// Signs the sums as Break leaves it. What is wrong with the RSA key's signature is wrong with the Ed25519 key's too,
// whose raw one has no namespace: that break is in the one for install.sh alone.
func (self *FakeRelease) sign() error {
	rsaPair, mldsaPair := self.Pair, self.Pair
	rsaNamespace, mldsaContext := FakeReleaseContext, FakeReleaseContext
	installNamespace, releaseContext := FakeInstallNamespace, releasesig.ReleaseContext
	rsaMessage, mldsaMessage := self.Sums, self.Sums
	otherMessage := append([]byte("other "), self.Sums...)
	if self.Break == FakeReleaseOtherRsaKey || self.Break == FakeReleaseOtherMldsaKey {
		// a pair no build pins and no key statement announces
		other, err := NewFakeReleasePair("another holder", 1)
		if err != nil {
			return err
		}
		if self.Break == FakeReleaseOtherRsaKey {
			rsaPair = other
		} else {
			mldsaPair = other
		}
	}
	switch self.Break {
	case FakeReleaseOtherRsaNamespace:
		rsaNamespace, installNamespace = "ur-compute-policy", "ur-compute-policy"
	case FakeReleaseOtherMldsaContext:
		mldsaContext, releaseContext = "ur-compute-policy", "ur-compute-policy"
	case FakeReleaseRsaOverOtherBytes:
		rsaMessage = otherMessage
	case FakeReleaseMldsaOverOtherBytes:
		mldsaMessage = otherMessage
	}
	rsaSignature, err := rsaPair.SignRsa(rsaNamespace, rsaMessage)
	if err != nil {
		return err
	}
	mldsaSignature, err := mldsaPair.SignMldsa(mldsaContext, mldsaMessage)
	if err != nil {
		return err
	}
	installSignature, err := rsaPair.SignInstall(installNamespace, rsaMessage)
	if err != nil {
		return err
	}
	mldsaLine, err := mldsaPair.mldsaLine(releaseContext, mldsaMessage)
	if err != nil {
		return err
	}
	sigLines := []releasesig.SigLine{}
	if self.Break != FakeReleaseNoRsaSignature {
		ed25519Line := rsaPair.ed25519Line(rsaMessage)
		self.RsaSignature, self.InstallSignature = rsaSignature, installSignature
		self.Signature = []byte(base64.StdEncoding.EncodeToString(ed25519Line.Signature) + "\n")
		sigLines = append(sigLines, ed25519Line)
	}
	if self.Break != FakeReleaseNoMldsaSignature {
		self.MldsaSignature = mldsaSignature
		sigLines = append(sigLines, mldsaLine)
	}
	self.Signatures = releasesig.RenderSigs(sigLines)
	return nil
}

// The same artifacts signed again at another time, by the same pair or a newer one, as the holders' refresh does.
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

// The published files `ur release verify` and install.sh read, by name, for a folder of a release.
func (self *FakeRelease) Published() map[string][]byte {
	published := map[string][]byte{"ur-release.json": self.Statement, releasesig.Sha256SumsName: self.Sums, releasesig.SigsName: self.Signatures}
	if self.Signature != nil {
		published[releasesig.SigName], published["SHA256SUMS.sshsig"] = self.Signature, self.InstallSignature
	}
	return published
}
