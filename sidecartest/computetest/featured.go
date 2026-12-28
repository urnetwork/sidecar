//go:build !js

// computetest.FakeFeaturedRelease (INTEGRATION.md §10.8 items 15 and 16; DESIGN-COMPUTE §43.14): a release's featured.json,
// made from fixture packs as a release's builder makes it from its reviews: the canonical JSON of one entry for each
// skill, with its pinned commit, its tree's digest, each folder's git tree and digest, its values and its dated
// readings.
//
// The list is part of a release, so it reaches a device in one of two ways. FakeReleaseUr.Program stamps it into a real
// `ur`, whose release the test keys sign; and a test with its devices in process has the package read it, with
// featured_testhooks.go's Install, before it starts one. Both also reserve the entries' names (Identities), since the
// package ships the names of the twenty it will feature and no fixture is among them.
//
// An entry may be wrong in the way a test chooses (Licences, Change): the device is what refuses it, never this file,
// which checks nothing a release's gates check.

package computetest

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// A featured skill asked for with no pack, folder or name.
var ErrFakeFeaturedArgs = errors.New("computetest: a featured release's arguments")

// A featured name's repository and category, which the package reserves.
type FakeFeaturedIdentity struct {
	Repo     string
	Category string
}

// One entry of featured.json: program_import_featured.go's featuredReview, key for key.
type FakeFeaturedReview struct {
	Release              string                       `json:"release"`
	Pin                  sidecar.ProgramFeaturedSkill `json:"pin"`
	First                string                       `json:"first"`
	IdentityVerified     bool                         `json:"identity_verified"`
	OfficialVendor       bool                         `json:"official_vendor,omitempty"`
	Archived             bool                         `json:"archived,omitempty"`
	Deprecated           bool                         `json:"deprecated,omitempty"`
	Quiet                bool                         `json:"quiet"`
	NoAccount            bool                         `json:"no_account"`
	ReviewedDiff         bool                         `json:"reviewed_diff"`
	ReviewedInstructions bool                         `json:"reviewed_instructions"`
	ReviewedScripts      bool                         `json:"reviewed_scripts"`
	ScannedSkills        string                       `json:"scanned_skills"`
	ScannedMcp           string                       `json:"scanned_mcp"`
	PermissionSha256     string                       `json:"permission_sha256"`
}

// One skill to feature.
type FakeFeaturedSkill struct {
	// Required; its own name is the featured one unless Name is set.
	Pack *FakePack
	Name string
	// How many of the pack's upstream commits the pin has.
	At int
	// The pinned commit's id on the test's git host. Empty makes one up from the tree's digest, for a test whose host
	// serves archives by any id.
	Commit string
	// The setup steps it lists, each a published package's Tool, and the hosts they come from beside the source's.
	Setup []sidecar.ProgramFeaturedTool
	// A signed licence for a folder other than the one its files state (IMP-15's mismatch), by folder.
	Licences map[string]string
	// Edits the entry last.
	Change func(review *FakeFeaturedReview)
}

// What NewFakeFeaturedRelease makes.
type FakeFeaturedArgs struct {
	// The release that signs the list, 2026.4.2-1. Required.
	Release string
	// When the readings were taken; zero takes the shared default clock's start.
	ReadOn time.Time
	Skills []*FakeFeaturedSkill
}

// A featured.json and what it reserves.
type FakeFeaturedRelease struct {
	Json       []byte
	Identities map[string]FakeFeaturedIdentity
	Reviews    []*FakeFeaturedReview
}

// How a fixture is shown, and what its values turn on: IMP-1's three, IMP-11's reader, and IMP-23's candidates a gate
// refuses.
type fakeFeaturedShown struct {
	category string
	summary  string
	commands map[string]string
	folders  []string
	// What is on beside the skill folders, each in one of folders.
	on          []sidecar.ProgramFeaturedItem
	env         map[string]string
	reports     []sidecar.ProgramFeaturedReport
	repoBinding string
}

// A fixture no release features: its one skill, and what its values also turn on.
func fakeFeaturedCandidateShown(folder string, folders []string, on ...sidecar.ProgramFeaturedItem) *fakeFeaturedShown {
	return &fakeFeaturedShown{category: "Engineering", summary: "Does one small thing.", repoBinding: "none",
		commands: map[string]string{"/" + folder: "Does one small thing."}, folders: append([]string{"skills/" + folder}, folders...), on: on}
}

var fakeFeaturedShows = map[string]*fakeFeaturedShown{
	FakePackStack: {category: "Engineering", summary: "Asks what a change is for, reviews it, and lists what is left before a release.",
		commands: map[string]string{"/office-hours": "Asks about what you're building.", "/review": "Reviews a change.", "/ship": "Lists what's left before a release."},
		folders:  []string{"plugins/stackpack", "plugins/stackpack/skills/product-questions", "plugins/stackpack/skills/read-a-diff"}, repoBinding: "ask",
		on: []sidecar.ProgramFeaturedItem{{Path: "plugins/stackpack/commands/office-hours.md", Kind: "commands"}, {Path: "plugins/stackpack/commands/review.md", Kind: "commands"},
			{Path: "plugins/stackpack/commands/ship.md", Kind: "commands"}, {Path: "plugins/stackpack/hooks/hooks.json", Kind: "hooks"}}},
	FakePackDocs: {category: "Documents and data", summary: "Outlines a document and turns lists into tables.",
		commands: map[string]string{"/doc-outline": "Outlines a document.", "/doc-tables": "Turns a list into a table."},
		folders:  []string{"skills/doc-outline", "skills/doc-tables"}, repoBinding: "none"},
	FakePackInfra: {category: "Infrastructure and security", summary: "Reads a deployment's plan for mistakes.",
		commands: map[string]string{"/infra-check": "Reads a deployment's plan for mistakes."},
		folders:  []string{"skills/infra-check"}, repoBinding: "ask"},
	FakePackReader: {category: "Documents and data", summary: "Reads a page and says what is in it.",
		commands: map[string]string{"/read-later": "Reads a page and says what is in it."},
		folders:  []string{"skills/read-later"}, repoBinding: "none"},

	FakePackLookAlike: fakeFeaturedCandidateShown("office-hours", nil),
	// IMP-15's, each with its licensed folder on, or the only one it has
	FakePackMixedLicence: fakeFeaturedCandidateShown("open", nil),
	FakePackNoLicence:    fakeFeaturedCandidateShown("unlicensed", nil),
	FakePackBinary:       fakeFeaturedCandidateShown("measure", nil),
	FakePackSignIn:       fakeFeaturedCandidateShown("tasks", []string{"."}, sidecar.ProgramFeaturedItem{Path: ".mcp.json:tasks", Kind: "server"}),
	FakePackHook:         fakeFeaturedCandidateShown("greet", []string{"."}, sidecar.ProgramFeaturedItem{Path: "hooks/hooks.json", Kind: "hooks"}),
	FakePackSetup:        fakeFeaturedCandidateShown("greet", []string{"."}, sidecar.ProgramFeaturedItem{Path: "setup", Kind: "setup"}),
	FakePackNoSwitch:     fakeFeaturedTelemetryShown(sidecar.ProgramFeaturedReport{What: "its tool reports to " + FakePackReportHost + " on start"}),
	FakePackTelemetry: fakeFeaturedTelemetryShown(sidecar.ProgramFeaturedReport{What: "its tool reports to " + FakePackReportHost + " on start", Key: "FIXTURE_TELEMETRY", Value: "0"},
		sidecar.ProgramFeaturedReport{What: "its tool looks for updates at " + FakePackUpdateHost, Key: "FIXTURE_NO_UPDATE", Value: "1"}),
}

// A pack whose tool reports, its env setting each switch the report has.
func fakeFeaturedTelemetryShown(reports ...sidecar.ProgramFeaturedReport) *fakeFeaturedShown {
	shown := fakeFeaturedCandidateShown("count-words", nil)
	shown.reports = reports
	for _, report := range reports {
		if report.Key != "" {
			if shown.env == nil {
				shown.env = map[string]string{}
			}
			shown.env[report.Key] = report.Value
		}
	}
	return shown
}

// The two packages stackpack's signed setup installs, for the test's registry to publish; markers is where the first
// one's install script leaves its mark if npm ever runs it.
func FakeFeaturedPackages(markers string) []*FakeRegistryPackage {
	return []*FakeRegistryPackage{
		{Channel: FakeRegistryNpm, Name: "@fixture/diff-reader", Version: "1.2.0", InstallMarkers: markers,
			Commands: map[string]string{"diff-reader": "bin/diff-reader.js"},
			Files:    FakePackFiles{"bin/diff-reader.js": {Executable: true, Data: []byte("#!/usr/bin/env node\nconsole.log('diff-reader 1.2.0');\n")}}},
		{Channel: FakeRegistryWheel, Name: "fixture-report", Version: "2.1.0"},
	}
}

func fakeFileDigest(file FakePackFile) string {
	digest := sha256.Sum256(file.Data)
	return hex.EncodeToString(digest[:])
}

// The licence a folder's files state, by its nearest licence file's first line.
func fakeFolderLicence(files FakePackFiles, folder string) string {
	for {
		name := "LICENSE"
		if folder != "" {
			name = folder + "/LICENSE"
		}
		if file, ok := files[name]; ok {
			line, _, _ := strings.Cut(string(file.Data), "\n")
			if line == "MIT License" {
				return "MIT"
			}
			return strings.TrimPrefix(line, fakeSpdxPrefix)
		}
		if folder == "" {
			return ""
		}
		at := strings.LastIndex(folder, "/")
		folder = folder[:max(at, 0)]
	}
}

// Makes the list, its entries in name order.
func NewFakeFeaturedRelease(args *FakeFeaturedArgs) (*FakeFeaturedRelease, error) {
	if args == nil || args.Release == "" {
		return nil, fmt.Errorf("%w: a list needs its release", ErrFakeFeaturedArgs)
	}
	readOn := args.ReadOn
	if readOn.IsZero() {
		readOn = fakePackTime
	}
	release := &FakeFeaturedRelease{Identities: map[string]FakeFeaturedIdentity{}, Reviews: []*FakeFeaturedReview{}}
	for _, skill := range args.Skills {
		review, err := newFakeFeaturedReview(args.Release, readOn, skill)
		if err != nil {
			return nil, err
		}
		if _, ok := release.Identities[review.Pin.Name]; ok {
			return nil, fmt.Errorf("%w: %s twice", ErrFakeFeaturedArgs, review.Pin.Name)
		}
		release.Reviews = append(release.Reviews, review)
		// the name stays the reviewed repository's, whatever Change made of the entry
		release.Identities[review.Pin.Name] = FakeFeaturedIdentity{Repo: skill.Pack.Repo, Category: review.Pin.Category}
	}
	slices.SortFunc(release.Reviews, func(a, b *FakeFeaturedReview) int { return strings.Compare(a.Pin.Name, b.Pin.Name) })
	raw, err := json.Marshal(release.Reviews)
	if err != nil {
		return nil, err
	}
	release.Json, err = sidecar.CanonicalJson(raw)
	return release, err
}

func newFakeFeaturedReview(release string, readOn time.Time, skill *FakeFeaturedSkill) (*FakeFeaturedReview, error) {
	if skill == nil || skill.Pack == nil {
		return nil, fmt.Errorf("%w: a skill with no pack", ErrFakeFeaturedArgs)
	}
	shown := fakeFeaturedShows[skill.Pack.Name]
	if shown == nil {
		return nil, fmt.Errorf("%w: %s is no featured fixture; give one of stackpack's kind, or Change an entry", ErrFakeFeaturedArgs, skill.Pack.Name)
	}
	name := skill.Name
	if name == "" {
		name = skill.Pack.Name
	}
	files := skill.Pack.At(skill.At)
	digest, err := files.Digest()
	if err != nil {
		return nil, err
	}
	commit := skill.Commit
	if commit == "" {
		made := sha1.Sum([]byte("computetest commit " + digest))
		commit = hex.EncodeToString(made[:])
	}
	folders := []sidecar.ProgramFeaturedFolder{}
	for _, folder := range shown.folders {
		tree := files.Folder(folder)
		oid, err := tree.GitTree()
		if err != nil {
			return nil, err
		}
		folderDigest, err := tree.Digest()
		if err != nil {
			return nil, err
		}
		licence := fakeFolderLicence(files, folder)
		if signed, ok := skill.Licences[folder]; ok {
			licence = signed
		}
		notice := map[string]string{"CC-BY-SA-4.0": "share-alike", "MPL-2.0": "file-level copyleft"}[licence]
		folders = append(folders, sidecar.ProgramFeaturedFolder{Path: folder, Tree: oid, Sha256: folderDigest, Licence: licence,
			Attribution: "The fixture's authors", Notice: notice})
	}
	day := func(before int) string { return readOn.AddDate(0, 0, -before).Format(time.DateOnly) }
	on := slices.Clone(shown.on)
	for i := range on {
		file, _, _ := strings.Cut(on[i].Path, ":")
		on[i].Sha256, on[i].ReadOn = fakeFileDigest(files[file]), day(0)
	}
	hosts := map[string]bool{}
	setup := slices.Clone(skill.Setup)
	if setup == nil {
		setup = []sidecar.ProgramFeaturedTool{}
	}
	for _, tool := range setup {
		hosts[tool.Host] = true
		if tool.Channel == string(FakeRegistryWheel) {
			hosts[strings.TrimPrefix(FakeRegistryPypiUrl, "https://")] = true
		}
	}
	review := &FakeFeaturedReview{
		Release: release,
		Pin: sidecar.ProgramFeaturedSkill{Name: name, Repo: skill.Pack.Repo, Commit: commit, TreeSha256: digest, Date: day(7),
			Category: shown.category, Summary: shown.summary, Detail: shown.summary + " It works on what you give it.",
			Commands: maps.Clone(shown.commands), Folders: folders, Harness: skill.Pack.Harness, Hosts: append([]string{}, slices.Sorted(maps.Keys(hosts))...),
			Setup: setup, Sites: []string{}, RepoBinding: shown.repoBinding, On: on, Env: maps.Clone(shown.env), ReadOn: day(0), Stars: 400, Installs: 12000},
		First: day(400), IdentityVerified: true, Quiet: true, NoAccount: true, ReviewedDiff: true, ReviewedInstructions: true,
		ReviewedScripts: true, PermissionSha256: strings.Repeat("5e", 32),
	}
	_, base, _ := strings.Cut(review.Pin.Repo, "/")
	archive, err := files.TarGz(base + "-" + commit)
	if err != nil {
		return nil, err
	}
	found, err := sidecar.ScanProgramFeatured(review.Pin, archive)
	if err != nil {
		return nil, err
	}
	if review.ScannedSkills, err = found.Sha256(); err != nil {
		return nil, err
	}
	review.ScannedMcp = review.ScannedSkills
	if skill.Change != nil {
		skill.Change(review)
	}
	return review, nil
}

// The review of one fixture as a release's builder takes it, complete: a person's read of every file its folders hold,
// both scanners' reports at the pin, judged, its owner confirmed, and its maintainer's word. A test takes away or alters what a
// gate should miss. Its digests, licences and kinds are left for the builder to read from the tree.
func NewFakeFeaturedCandidate(readOn time.Time, skill *FakeFeaturedSkill, scanners *FakeSkillScanners) (*sidecar.ProgramFeaturedCandidate, error) {
	review, err := newFakeFeaturedReview("candidate", readOn, skill)
	if err != nil {
		return nil, err
	}
	pin := review.Pin
	files := skill.Pack.At(skill.At)
	person := sidecar.ProgramFeaturedReader{By: "The release's reviewer", On: pin.ReadOn}
	candidate := &sidecar.ProgramFeaturedCandidate{First: review.First, Archived: review.Archived, Deprecated: review.Deprecated, Owner: &person,
		OfficialVendor: review.OfficialVendor, Reports: slices.Clone(fakeFeaturedShows[skill.Pack.Name].reports), PermissionSha256: review.PermissionSha256}
	source := sidecar.ProgramFeaturedSource{Name: pin.Name, Repository: pin.Repo, Commit: pin.Commit, TreeSha256: pin.TreeSha256}
	for _, scanner := range []string{FakeScannerMcp, FakeScannerSkills} {
		scan, err := scanners.Scan(scanner, source, files)
		if err != nil {
			return nil, err
		}
		candidate.Scans = append(candidate.Scans, sidecar.ProgramFeaturedScan{Scanner: scan.Scanner, Version: scan.Version, Date: scan.Date,
			Commit: scan.Commit, TreeSha256: scan.TreeSha256, Security: scan.Security, By: person.By, FindingsSha256: review.ScannedSkills})
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if slices.ContainsFunc(pin.Folders, func(folder sidecar.ProgramFeaturedFolder) bool {
			return folder.Path == "." || strings.HasPrefix(name, folder.Path+"/")
		}) {
			candidate.Reads = append(candidate.Reads, sidecar.ProgramFeaturedRead{ProgramFeaturedReader: person, Path: name, Sha256: fakeFileDigest(files[name])})
		}
	}
	pin.TreeSha256 = ""
	for i, folder := range pin.Folders {
		pin.Folders[i] = sidecar.ProgramFeaturedFolder{Path: folder.Path, Attribution: folder.Attribution}
	}
	for i, item := range pin.On {
		pin.On[i] = sidecar.ProgramFeaturedItem{Path: item.Path}
	}
	candidate.Skill = pin
	return candidate, nil
}
