//go:build !js

// computetest.FakeReleaseUr (INTEGRATION.md §10.8 items 15 and 16): the real `ur`, built once, that a test turns into
// the `ur` of any test release in a moment and with no Go toolchain, inside the test worker too.
//
// What a release's `ur` believes about itself is written into its source by the release and the key ceremony: its
// version, the release keys it pins, its signed list of featured skills and its local models. A build from this tree has
// no version, and pins our own keys, which no test signs with. BuildFakeReleaseUr builds the same source with those
// declarations alone read from one region of the binary (go build -overlay, so no file of the tree changes, and it fails
// with ErrFakeReleaseUrSource when a declaration is not where it was); Program writes the region:
//
//	Version    sidecar.Version, spelled as a binary carries it, 2026.12.1+1
//	Pair       the release keys, in the place of releasesig.ReleaseKeys wherever ur checks with them: its updates
//	           (cli/cmd_update.go), the compute policy (attest_policy_verify.go) and an enclave's release
//	           (cloud_enclave_release.go). Our own until the region names some, so it refuses every test release
//	Featured   program_import_featured.go's embedded list and its reserved names (featured.go)
//	Models     infer_manifest.json, the engines and local models the release offers
//	Goos       the system it takes itself to be on where it finds its state, its socket and its unit, where it asks who
//	           updates it and where ur install looks for harnesses, for a computer laid out as another system's (package
//	           computer's Macos, FakeHomeWindows)
//	Harnesses  settings_mcp.go's InstallHarnesses, the harnesses ur install offers
//	Lacks      acl_compute_features.go's registrations, the authorization features an older release does not implement
//	GrokTui    cmd_install_find.go's switch for the entries of Grok Build's TUI
//	ChromeIds  nativehost/ids.json's extension ids, which the native host's manifests name and it serves. cli/commands.go
//	           gets them, since the root package, which has the region, cannot import nativehost
//
// Everything else is the build's own code. The region is in the binary, so a release's signed sums cover it, as they
// cover a real release's pins.
//
// The build runs where the Go toolchain is, by sidecartest/cmd/releaseur; a test in the worker names the file it made
// in FakeReleaseUrVariable. Safe for concurrent use.

package computetest

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// The variable naming the built file, for a test that needs a real `ur` of a test release.
const FakeReleaseUrVariable = "UR_E2E_RELEASE_UR"

var (
	// No built `ur` is named, or the file named is not one.
	ErrFakeReleaseUrAbsent = errors.New("computetest: " + FakeReleaseUrVariable +
		" names no ur built for test releases: build one with sidecartest/cmd/releaseur")
	// The source no longer holds a declaration the overlay replaces.
	ErrFakeReleaseUrSource = errors.New("computetest: the source does not hold a declaration a test release's ur replaces")
)

const (
	// What the region starts with, found in the binary to write it.
	fakeReleaseRegionMagic = "ur computetest release region 02"
	// The region: the magic, eight bytes of length and the JSON, zeros after it. Room for a featured list of every
	// reserved name.
	fakeReleaseRegionByteCount = 1024 * 1024
	// ur's program, in cli.
	fakeReleaseProgram = "ur"
)

// The region's JSON, which the overlay's own type repeats.
type fakeReleaseRegion struct {
	Version    string            `json:"version"`
	Ed25519    [][]byte          `json:"ed25519,omitempty"`
	Mldsa      [][]byte          `json:"mldsa,omitempty"`
	Featured   json.RawMessage   `json:"featured,omitempty"`
	Identities map[string]string `json:"identities,omitempty"`
	Models     json.RawMessage   `json:"models,omitempty"`
	Goos       string            `json:"goos,omitempty"`
	Harnesses  []string          `json:"harnesses,omitempty"`
	GrokTui    bool              `json:"grokTui,omitempty"`
	ChromeIds  []string          `json:"chromeIds,omitempty"`
	Lacks      []string          `json:"lacks,omitempty"`
}

// The file the overlay adds to the root package.
const fakeReleaseRegionSource = `package sidecar

import (
	"crypto/mldsa"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/connect/releasesig"
)

//go:embed zz_computetest_release_region.bin
var computetestReleaseRegionData []byte

type ComputetestReleaseRegion struct {
	Version     string
	Ed25519     [][]byte
	Mldsa       [][]byte
	Featured    json.RawMessage
	Identities  map[string]string
	Goos        string
	Harnesses   []string
	GrokTui     bool
	ChromeIds   []string
	Lacks       []string
}

func computetestLacks(feature AuthFeature) bool {
	return slices.Contains(ComputetestRelease().Lacks, feature.String())
}

func ComputetestNativeHostIds() []byte {
	if ComputetestRelease().ChromeIds == nil {
		return nil
	}
	ids, err := json.Marshal(map[string][]string{"chrome": ComputetestRelease().ChromeIds, "firefox": {}})
	if err != nil {
		panic(err)
	}
	return ids
}

func ComputetestReleaseKeys(shipped releasesig.Keys) releasesig.Keys {
	if ComputetestRelease().Ed25519 == nil {
		return shipped
	}
	keys := releasesig.Keys{}
	for _, key := range ComputetestRelease().Ed25519 {
		keys.Ed25519 = append(keys.Ed25519, key)
	}
	for _, data := range ComputetestRelease().Mldsa {
		key, err := mldsa.NewPublicKey(mldsa.MLDSA87(), data)
		if err != nil {
			panic(err)
		}
		keys.MlDsa87 = append(keys.MlDsa87, key)
	}
	return keys
}

func computetestHarnesses(shipped []string) []string {
	if ComputetestRelease().Harnesses == nil {
		return shipped
	}
	return ComputetestRelease().Harnesses
}

var ComputetestRelease = sync.OnceValue(func() *ComputetestReleaseRegion {
	region := &ComputetestReleaseRegion{}
	data := computetestReleaseRegionData[32:]
	if length := binary.BigEndian.Uint64(data); length != 0 {
		if err := json.Unmarshal(data[8:8+length], region); err != nil {
			panic(err)
		}
	}
	return region
})

func ComputetestGoos(goos string) string {
	if named := ComputetestRelease().Goos; named != "" {
		return named
	}
	return goos
}

func computetestFeatured(shipped []byte) []byte {
	if featured := ComputetestRelease().Featured; featured != nil {
		return featured
	}
	return shipped
}

func computetestIdentities(shipped map[string]featuredIdentity) map[string]featuredIdentity {
	if ComputetestRelease().Identities == nil {
		return shipped
	}
	identities := map[string]featuredIdentity{}
	for name, value := range ComputetestRelease().Identities {
		repo, category, _ := strings.Cut(value, "\n")
		identities[name] = featuredIdentity{repo: repo, category: category}
	}
	return identities
}

func computetestModels(shipped []byte) []byte {
	region := struct{ Models json.RawMessage }{}
	data := computetestReleaseRegionData[32:]
	if length := binary.BigEndian.Uint64(data); length != 0 {
		if err := json.Unmarshal(data[8:8+length], &region); err != nil {
			panic(err)
		}
	}
	if region.Models == nil {
		return shipped
	}
	return region.Models
}
`

// One declaration the overlay replaces, matched exactly once.
type fakeReleaseReplacement struct {
	file    string
	pattern *regexp.Regexp
	with    string
}

var fakeReleaseReplacements = []*fakeReleaseReplacement{
	{"sidecar.go", regexp.MustCompile(`(?m)^var Version string = ".*"$`), `var Version string = ComputetestRelease().Version`},
	{"cli/cmd_update.go", regexp.MustCompile(`(?m)^(\t\treleaseKeys: +)releasesig\.ReleaseKeys,$`), `${1}sidecar.ComputetestReleaseKeys(releasesig.ReleaseKeys),`},
	{"attest_policy_verify.go", regexp.MustCompile(`(?m)^(\treturn newComputePolicyVerifierOfBoth\(settings, )releasesig\.ReleaseKeys,`),
		`${1}ComputetestReleaseKeys(releasesig.ReleaseKeys),`},
	{"cloud_enclave_release.go", regexp.MustCompile(`(?m)^\treturn &releasesig\.ReleaseKeys$`), "\tkeys := ComputetestReleaseKeys(releasesig.ReleaseKeys)\n\treturn &keys"},
	{"program_import_featured.go", regexp.MustCompile(`(?m)^var programFeaturedRelease \[\]byte$`),
		"var programFeaturedReleaseShipped []byte\n\nvar programFeaturedRelease = computetestFeatured(programFeaturedReleaseShipped)"},
	{"program_import_featured.go", regexp.MustCompile(`(?ms)^var featuredIdentities = (map\[string\]featuredIdentity\{\n.*?\n\})$`),
		`var featuredIdentities = computetestIdentities(${1})`},
	{"infer_manifest.go", regexp.MustCompile(`(?m)^var inferManifestJson \[\]byte$`),
		"var inferManifestJsonShipped []byte\n\nvar inferManifestJson = computetestModels(inferManifestJsonShipped)"},
	{"state_dir.go", regexp.MustCompile(`(?m)^(\treturn sidecarStateDirectoryFor\(instance, )runtime\.GOOS,`), `${1}ComputetestGoos(runtime.GOOS),`},
	{"daemon_first_sign_in.go", regexp.MustCompile(`(?m)^(\t\tdirectory, err := sidecarStateDirectoryFor\(self\.settings\.Instance, )runtime\.GOOS,`),
		`${1}ComputetestGoos(runtime.GOOS),`},
	{"daemon_socket_unix.go", regexp.MustCompile(`(?m)^(\treturn daemonSocketPathFor\(instance, )runtime\.GOOS,`), `${1}ComputetestGoos(runtime.GOOS),`},
	{"cli/cmd_update.go", regexp.MustCompile(`(?m)^(\t\tgoos: +)runtime\.GOOS,$`), `${1}sidecar.ComputetestGoos(runtime.GOOS),`},
	{"cli/unit_linux.go", regexp.MustCompile(`(?m)^(\t\tgoos: +)"linux",$`), `${1}sidecar.ComputetestGoos("linux"),`},
	{"cli/unit_linux.go", regexp.MustCompile(`(?m)^package cli$`), "package cli\n\nimport \"os/exec\""},
	{"cli/unit_linux.go", regexp.MustCompile(`(?m)^(\t\thome: +)home,$`), "${1}home,\n\t\tnativeHostRegistry: computetestRegistry{},"},
	{"cli/unit_linux.go", regexp.MustCompile(`(?m)^// The gateway's sockets systemd passed this daemon, none`), `// The registry of a test's computer laid out as a Windows account, through its stand-in for reg.exe.
type computetestRegistry struct{}

func (computetestRegistry) setDefault(path string, value string) error {
	return exec.Command("/Windows/System32/reg", "add", "HKCU\\"+path, "/ve", "/t", "REG_SZ", "/d", value, "/f").Run()
}

func (computetestRegistry) remove(path string) error {
	return exec.Command("/Windows/System32/reg", "delete", "HKCU\\"+path, "/f").Run()
}

// The gateway's sockets systemd passed this daemon, none`},
	{"cli/system_tools.go", regexp.MustCompile(`(?m)^package cli$`), "package cli\n\nimport \"github.com/urnetwork/sidecar\""},
	{"cli/system_tools.go", regexp.MustCompile(`(?m)^(\tnames: urSystemToolNames\[)runtime\.GOOS\]`), `${1}sidecar.ComputetestGoos(runtime.GOOS)]`},
	{"cli/system_tools_unix.go", regexp.MustCompile(`(?m)^package cli$`), "package cli\n\nimport \"github.com/urnetwork/sidecar\""},
	{"cli/system_tools_unix.go", regexp.MustCompile(`(?m)^func urSystemToolFolders\(\) \[\]string \{ return urSystemToolFoldersOf\(runtime\.GOOS\) \}$`),
		"func urSystemToolFolders() []string {\n\tif sidecar.ComputetestGoos(runtime.GOOS) == \"windows\" {\n\t\treturn []string{\"/Windows/System32\"}\n\t}\n" +
			"\treturn urSystemToolFoldersOf(sidecar.ComputetestGoos(runtime.GOOS))\n}"},
	{"settings_mcp.go", regexp.MustCompile(`(?m)^(\t+InstallHarnesses:\s+)(\[\]string\{.*\}),$`), `${1}computetestHarnesses(${2}),`},
	{"cli/cmd_install_find.go", regexp.MustCompile(`(?m)^(\tsettings := &urInstallSettings\{system: )runtime\.GOOS,`),
		`${1}sidecar.ComputetestGoos(runtime.GOOS), grokTui: sidecar.ComputetestRelease().GrokTui,`},
	{"acl_compute_features.go", regexp.MustCompile(`(?m)^(func registerAuthFeature\(feature AuthFeature, fragment \[\]byte\) \{)$`),
		"${1}\n\tif computetestLacks(feature) {\n\t\treturn\n\t}"},
	{"cli/commands.go", regexp.MustCompile(`(?m)^(\t+nativeHostIds:\s+)embeddedNativeHostIds,$`),
		"${1}func() (*nativeHostIds, error) {\n\t\t\tif ids := sidecar.ComputetestNativeHostIds(); ids != nil {\n\t\t\t\treturn parseNativeHostIds(ids)\n\t\t\t}\n" +
			"\t\t\treturn embeddedNativeHostIds()\n\t\t},"},
}

// What BuildFakeReleaseUr builds.
type FakeReleaseUrBuildArgs struct {
	// The sidecar repository's checkout. Required.
	Source string
	// Where the binary goes. Required.
	Output string
	// The system and architecture it is for; empty takes linux and the machine's.
	Goos   string
	Goarch string
	// The go command; empty is go on PATH.
	Go string
	// Further replacements for the overlay, each a source file's path to the file that stands for it: a test's own
	// table of hosts (api_hosts_v1.json).
	Replace map[string]string
}

// Builds the binary; what the go command says goes to log.
func BuildFakeReleaseUr(ctx context.Context, args *FakeReleaseUrBuildArgs, log io.Writer) error {
	source, err := filepath.Abs(args.Source)
	if err != nil {
		return err
	}
	// the go command knows its files by their folder's real path, and passes over an overlay that names another
	if source, err = filepath.EvalSymlinks(source); err != nil {
		return err
	}
	output, err := filepath.Abs(args.Output)
	if err != nil {
		return err
	}
	directory, err := os.MkdirTemp("", "ur-test-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	replace, err := fakeReleaseOverlay(source, directory)
	if err != nil {
		return err
	}
	for name, stand := range args.Replace {
		if !filepath.IsAbs(name) {
			name = filepath.Join(source, name)
		}
		if replace[name], err = filepath.Abs(stand); err != nil {
			return err
		}
	}
	overlay, err := json.Marshal(map[string]any{"Replace": replace})
	if err != nil {
		return err
	}
	overlayPath := filepath.Join(directory, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		return err
	}
	program := args.Go
	if program == "" {
		program = "go"
	}
	goos := args.Goos
	if goos == "" {
		goos = "linux"
	}
	command := exec.CommandContext(ctx, program, "build", "-trimpath", "-ldflags=-s -w", "-overlay", overlayPath, "-o", output, "./"+fakeReleaseProgram)
	command.Dir = filepath.Join(source, "cli")
	command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOWORK=off")
	if args.Goarch != "" {
		command.Env = append(command.Env, "GOARCH="+args.Goarch)
	}
	command.Stdout, command.Stderr = log, log
	if err := command.Run(); err != nil {
		return fmt.Errorf("building a test release's ur: %w", err)
	}
	_, err = OpenFakeReleaseUr(output)
	return err
}

// Writes the overlay's files into directory, answering which file each stands for.
func fakeReleaseOverlay(source string, directory string) (map[string]string, error) {
	contents := map[string][]byte{}
	for _, replacement := range fakeReleaseReplacements {
		content := contents[replacement.file]
		if content == nil {
			var err error
			if content, err = os.ReadFile(filepath.Join(source, filepath.FromSlash(replacement.file))); err != nil {
				return nil, err
			}
		}
		if len(replacement.pattern.FindAllIndex(content, -1)) != 1 {
			return nil, fmt.Errorf("%w: %s in %s", ErrFakeReleaseUrSource, replacement.pattern, replacement.file)
		}
		contents[replacement.file] = replacement.pattern.ReplaceAll(content, []byte(replacement.with))
	}
	contents["zz_computetest_release_region.go"] = []byte(fakeReleaseRegionSource)
	region := make([]byte, fakeReleaseRegionByteCount)
	copy(region, fakeReleaseRegionMagic)
	contents["zz_computetest_release_region.bin"] = region
	replace := map[string]string{}
	for name, content := range contents {
		stand := filepath.Join(directory, strings.ReplaceAll(name, "/", "_"))
		if err := os.WriteFile(stand, content, 0o600); err != nil {
			return nil, err
		}
		replace[filepath.Join(source, filepath.FromSlash(name))] = stand
	}
	return replace, nil
}

// A built `ur`, held in memory. See the file header.
type FakeReleaseUr struct {
	binary []byte
	// Where the region starts.
	offset int
	// The folder it was opened in, which may hold the site's scripts too.
	folder string
}

// The binary at path; ErrFakeReleaseUrAbsent where it holds no region.
func OpenFakeReleaseUr(path string) (*FakeReleaseUr, error) {
	binary, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFakeReleaseUrAbsent, err)
	}
	magic := []byte(fakeReleaseRegionMagic)
	offset := bytes.Index(binary, magic)
	if offset < 0 || len(binary) < offset+fakeReleaseRegionByteCount || bytes.Contains(binary[offset+1:], magic) {
		return nil, fmt.Errorf("%w: %s holds no release region", ErrFakeReleaseUrAbsent, path)
	}
	return &FakeReleaseUr{binary: binary, offset: offset, folder: filepath.Dir(path)}, nil
}

// The binary FakeReleaseUrVariable names. A test that has none is not run, and says so with this error.
func FindFakeReleaseUr() (*FakeReleaseUr, error) {
	path := os.Getenv(FakeReleaseUrVariable)
	if path == "" {
		return nil, ErrFakeReleaseUrAbsent
	}
	return OpenFakeReleaseUr(path)
}

// A script ur.io serves, install.sh or uninstall.sh, from beside the binary, where releaseur's -scripts put it.
func (self *FakeReleaseUr) Script(name string) ([]byte, error) {
	script, err := os.ReadFile(filepath.Join(self.folder, filepath.Base(name)))
	if err != nil {
		return nil, fmt.Errorf("%w: its scripts: %w", ErrFakeReleaseUrAbsent, err)
	}
	return script, nil
}

// Which release a `ur` is.
type FakeReleaseUrArgs struct {
	// The release, 2026.12.1-1; empty is a build from source.
	Version string
	// The pair it pins; nil keeps our own keys, which sign no test release.
	Pair *FakeReleasePair
	// The spare it pins beside Pair, either of whose keys signs in the place of Pair's of its kind; nil pins none.
	Spare *FakeReleasePair
	// The featured skills it carries; nil carries the tree's own list.
	Featured *FakeFeaturedRelease
	// infer_manifest.json as the release writes it, for a ur that offers local models; nil keeps the tree's, which has none.
	Models []byte
	// The system it takes itself to be on, darwin for a computer laid out as a Mac and windows for a home laid out as
	// Windows'; empty is the one it was built for.
	Goos string
	// The harnesses ur install offers, as a later release's; nil keeps the tree's.
	Harnesses []string
	// ur install grok writes the entries of Grok Build's TUI too, as a release that turned them on.
	GrokTui bool
	// The authorization features the release does not implement yet, by name (sidecar.AuthFeature.Names), as an older
	// release's: a network's log that turns one on holds it there until an update. Nil implements all the tree does.
	Lacks []string
	// The Chromium extension ids the release was given, whose native host manifests ur install-daemon writes; nil keeps
	// the tree's list.
	ChromeIds []string
}

// The release's two programs: this `ur` as args has it, and a stand-in for ur-engine, which needs an engine's build.
func (self *FakeReleaseUr) Program(args *FakeReleaseUrArgs) (*FakeReleaseProgram, error) {
	region := &fakeReleaseRegion{Version: FakeReleaseBinaryVersion(args.Version), Goos: args.Goos, Harnesses: args.Harnesses, GrokTui: args.GrokTui,
		ChromeIds: args.ChromeIds, Lacks: args.Lacks}
	if args.Pair == nil && args.Spare != nil {
		return nil, fmt.Errorf("%w: a spare pair beside no pair", ErrFakeReleaseArgs)
	}
	for _, pair := range []*FakeReleasePair{args.Pair, args.Spare} {
		if pair != nil {
			region.Ed25519 = append(region.Ed25519, pair.ed25519Public())
			region.Mldsa = append(region.Mldsa, pair.MldsaKey.PublicKey().Bytes())
		}
	}
	if args.Featured != nil {
		region.Featured, region.Identities = args.Featured.Json, map[string]string{}
		for name, identity := range args.Featured.Identities {
			region.Identities[name] = identity.Repo + "\n" + identity.Category
		}
	}
	region.Models = args.Models
	data, err := json.Marshal(region)
	if err != nil {
		return nil, err
	}
	start := len(fakeReleaseRegionMagic) + 8
	if fakeReleaseRegionByteCount-start < len(data) {
		return nil, fmt.Errorf("%w: a featured list of %d bytes", ErrFakeReleaseArgs, len(data))
	}
	stamped := bytes.Clone(self.binary)
	written := stamped[self.offset : self.offset+fakeReleaseRegionByteCount]
	clear(written[len(fakeReleaseRegionMagic):])
	binary.BigEndian.PutUint64(written[len(fakeReleaseRegionMagic):], uint64(len(data)))
	copy(written[start:], data)
	return &FakeReleaseProgram{Ur: stamped, Engine: []byte("#!/bin/sh\nexit 0\n")}, nil
}
