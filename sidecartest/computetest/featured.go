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
	ScannedSkills        bool                         `json:"scanned_skills"`
	ScannedMcp           bool                         `json:"scanned_mcp"`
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
	// The release that signs the list, 0.4.2-1. Required.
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

// How a fixture is shown: IMP-1's three, IMP-11's reader, and the folders each turns on.
type fakeFeaturedShown struct {
	category    string
	summary     string
	commands    map[string]string
	folders     []string
	repoBinding string
}

var fakeFeaturedShows = map[string]*fakeFeaturedShown{
	FakePackStack: {category: "Engineering", summary: "Asks what a change is for, reviews it, and lists what is left before a release.",
		commands: map[string]string{"/office-hours": "Asks about what you're building.", "/review": "Reviews a change.", "/ship": "Lists what's left before a release."},
		folders:  []string{"plugins/stackpack/skills/product-questions", "plugins/stackpack/skills/read-a-diff"}, repoBinding: "ask"},
	FakePackDocs: {category: "Documents and data", summary: "Outlines a document and turns lists into tables.",
		commands: map[string]string{"/doc-outline": "Outlines a document.", "/doc-tables": "Turns a list into a table."},
		folders:  []string{"skills/doc-outline", "skills/doc-tables"}, repoBinding: "none"},
	FakePackInfra: {category: "Infrastructure and security", summary: "Reads a deployment's plan for mistakes.",
		commands: map[string]string{"/infra-check": "Reads a deployment's plan for mistakes."},
		folders:  []string{"skills/infra-check"}, repoBinding: "ask"},
	FakePackReader: {category: "Documents and data", summary: "Reads a page and says what is in it.",
		commands: map[string]string{"/read-later": "Reads a page and says what is in it."},
		folders:  []string{"skills/read-later"}, repoBinding: "none"},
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
	day := func(before int) string { return readOn.AddDate(0, 0, -before).Format(time.DateOnly) }
	review := &FakeFeaturedReview{
		Release: release,
		Pin: sidecar.ProgramFeaturedSkill{Name: name, Repo: skill.Pack.Repo, Commit: commit, TreeSha256: digest, Date: day(7),
			Category: shown.category, Summary: shown.summary, Detail: shown.summary + " It works on what you give it.",
			Commands: maps.Clone(shown.commands), Folders: folders, Harness: skill.Pack.Harness, Hosts: append([]string{}, slices.Sorted(maps.Keys(hosts))...),
			Setup: setup, Sites: []string{}, RepoBinding: shown.repoBinding, ReadOn: day(0), Stars: 400, Installs: 12000},
		First: day(400), IdentityVerified: true, Quiet: true, NoAccount: true, ReviewedDiff: true, ReviewedInstructions: true,
		ReviewedScripts: true, ScannedSkills: true, ScannedMcp: true, PermissionSha256: strings.Repeat("5e", 32),
	}
	if skill.Change != nil {
		skill.Change(review)
	}
	return review, nil
}
