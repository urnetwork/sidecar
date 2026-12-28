//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A release's featured list (DESIGN-COMPUTE §43.14, D-IMP-13, D-IMP-20, R-IMP-12; IMP-23), built from the review of each
// repository put forward. `sidecarctl compute policy feature-skills` runs it as a release is cut:
//
//	candidate  the entry as its review proposes it, with who read what and what the scanners said
//	archive    the repository at the pinned commit, read as data, as a device reads it
//	last       the list of the release before, whose pins this one advances from
//
// What a tree can show is read from it and never taken from the review: its digests, each folder's licence, a server
// that needs a sign-in, a compiled binary. A candidate that fails a gate is refused by the gate's name, with every gate it
// fails, and the others go on. The list is what a device reads back by the same rules, each category ordered by its dated
// readings.
//
// Nothing here fetches, runs a file of a candidate's or signs: the list is part of the release, whose manifest is signed.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The build's own input is wrong: no release, no archive reader, or a last list that isn't one.
var ErrProgramFeaturedBuild = errors.New("the featured list can't be built")

// The builder's settings (QD-702). The gates' own numbers are the reader's, which every device holds an entry to.
type ProgramFeaturedBuildSettings struct {
	// How old the readings a release ranks by may be: a quarter (§43.14's Ranking). Non-positive refuses every entry.
	ReadingMaxAge time.Duration
	// The bounds on a candidate's archive, a device's own. Nil takes DefaultProgramSettings.
	Program *ProgramSettings
}

// The defaults, the only place one is set.
func DefaultProgramFeaturedBuildSettings() *ProgramFeaturedBuildSettings {
	return &ProgramFeaturedBuildSettings{ReadingMaxAge: 92 * 24 * time.Hour, Program: DefaultProgramSettings()}
}

// Who did a part of the review, and the day.
type ProgramFeaturedReader struct {
	By string `json:"by"`
	On string `json:"on"`
}

// Whether a person is named, on a day no later than now.
func (self *ProgramFeaturedReader) valid(now time.Time) bool {
	if self == nil || !featuredPlain(self.By) {
		return false
	}
	on, err := time.Parse(time.DateOnly, self.On)
	return err == nil && !on.After(now)
}

// A person's read of a file, or of a folder whole, at these bytes.
type ProgramFeaturedRead struct {
	ProgramFeaturedReader
	Path string `json:"path"`
	// The file's SHA-256, or the folder's digest.
	Sha256 string `json:"sha256"`
}

// Something a tool sends or looks up by default, and the switch that turns it off; no key is no switch.
type ProgramFeaturedReport struct {
	What  string `json:"what"`
	Key   string `json:"key,omitempty"`
	Value string `json:"value,omitempty"`
}

// One of the release's scanners on the pinned tree: skills or mcp.
type ProgramFeaturedScan struct {
	Scanner    string `json:"scanner"`
	Version    string `json:"version"`
	Date       string `json:"date"`
	Commit     string `json:"commit"`
	TreeSha256 string `json:"tree_sha256"`
	Security   bool   `json:"security"`
	// The reader who judged the findings of the release's own scanner, and their digest (ProgramFeaturedScanResult).
	By             string `json:"by,omitempty"`
	FindingsSha256 string `json:"findings_sha256,omitempty"`
}

// A person's read of the difference between the last release's pin and this one.
type ProgramFeaturedDiff struct {
	ProgramFeaturedReader
	From string `json:"from"`
}

// A repository put forward, with its review.
type ProgramFeaturedCandidate struct {
	// The entry as it is to read. Its digests, its folders' trees and licences, and its items' kinds, digests and days
	// are the builder's to fill in, from the tree and the reads.
	Skill ProgramFeaturedSkill `json:"skill"`
	// The day of the repository's first commit; the pinned one's is Skill.Date.
	First      string `json:"first"`
	Archived   bool   `json:"archived,omitempty"`
	Deprecated bool   `json:"deprecated,omitempty"`
	// Who confirmed that the owner is the product's vendor or a long-standing maintainer, and whether an official
	// listing says it is the vendor.
	Owner          *ProgramFeaturedReader `json:"owner,omitempty"`
	OfficialVendor bool                   `json:"official_vendor,omitempty"`
	// What its tools send or look up by default.
	Reports []ProgramFeaturedReport `json:"reports,omitempty"`
	// What its default values need an account, a key or a sign-in for.
	Accounts []string              `json:"accounts,omitempty"`
	Reads    []ProgramFeaturedRead `json:"reads,omitempty"`
	Diff     *ProgramFeaturedDiff  `json:"diff,omitempty"`
	Scans    []ProgramFeaturedScan `json:"scans,omitempty"`
	// The licence this release accepts for a folder whose licence changed since the last pin, by folder (CO-102).
	Licences map[string]string `json:"licences,omitempty"`
	// The maintainer's word in writing, by its SHA-256 (K-128).
	PermissionSha256 string `json:"permission_sha256"`
}

// Why a candidate isn't featured: the gate it fails, and what fails it. A candidate has one for each gate it fails.
type ProgramFeaturedRefusal struct {
	Name   string `json:"name"`
	Repo   string `json:"repo"`
	Gate   string `json:"gate"`
	Reason string `json:"reason"`
}

// What BuildProgramFeaturedRelease builds from.
type ProgramFeaturedBuildArgs struct {
	// Nil takes DefaultProgramFeaturedBuildSettings.
	Settings *ProgramFeaturedBuildSettings
	// The release the list is part of. Required.
	Release    string
	Candidates []*ProgramFeaturedCandidate
	// The last release's featured.json; empty for the first.
	Last []byte
	// The repository's archive at a commit, as its host serves it, at most limit bytes. Required.
	Archive func(ctx context.Context, repo string, commit string, limit int64) ([]byte, error)
	// Nil reads real time.
	Clock Clock
}

// A built list.
type ProgramFeaturedBuild struct {
	// featured.json's bytes.
	Json    []byte
	Refused []ProgramFeaturedRefusal
	// What the scanner found in what each candidate turns on, for its reader.
	Scans []*ProgramFeaturedScanResult
}

// What a gate asks, for a candidate whose review is missing it.
var programFeaturedGateReasons = map[string]string{
	ProgramFeaturedGateIdentity:   "the repository isn't the one this name is reserved for, or no one confirmed its owner",
	ProgramFeaturedGateLicence:    "a folder that is on has no licence a release features, or its maintainer's word is missing",
	ProgramFeaturedGateMaintained: "it needs a commit in the last 90 days, 90 days of history, and to be neither archived nor deprecated",
	ProgramFeaturedGatePopularity: "it needs stars and installs, at most about 1,000 installs per star",
	ProgramFeaturedGateQuiet:      "it sends something by default that its env doesn't turn off",
	ProgramFeaturedGateNoAccount:  "its default values need an account, a key or a sign-in",
	ProgramFeaturedGateContent:    "no person's read of everything it turns on is on record",
	ProgramFeaturedGatePinned:     "its pin lacks a scan, or a person's read of the diff from the last pin",
	ProgramFeaturedGateValues:     "its values are outside an import's limits",
}

// Builds the list: every candidate that passes every gate, and each refusal of the others.
func BuildProgramFeaturedRelease(ctx context.Context, args *ProgramFeaturedBuildArgs) (*ProgramFeaturedBuild, error) {
	if args == nil || args.Archive == nil || !featuredPlain(args.Release) {
		return nil, ErrProgramFeaturedBuild
	}
	builder := &programFeaturedBuilder{args: args, settings: args.Settings, last: map[string]*ProgramFeaturedSkill{}}
	if builder.settings == nil {
		builder.settings = DefaultProgramFeaturedBuildSettings()
	}
	builder.program = builder.settings.Program
	if builder.program == nil {
		builder.program = DefaultProgramSettings()
	}
	builder.now = clockOrReal(args.Clock).Now().UTC()
	if len(args.Last) != 0 {
		entries, err := readFeaturedRelease(args.Last)
		if err != nil {
			return nil, fmt.Errorf("%w: the last release's list doesn't read", ErrProgramFeaturedBuild)
		}
		for i := range entries {
			builder.last[entries[i].Pin.Name] = &entries[i].Pin
		}
	}
	build := &ProgramFeaturedBuild{Refused: []ProgramFeaturedRefusal{}}
	entries := []featuredReview{}
	for _, candidate := range args.Candidates {
		if candidate == nil {
			return nil, ErrProgramFeaturedBuild
		}
		entry, refusals, err := builder.review(ctx, candidate)
		if err != nil {
			return nil, err
		}
		if len(refusals) == 0 {
			// read with those before it, since a name or a repository, one it had before among them, belongs to one entry
			data, err := programCanonicalJson(append(slices.Clone(entries), *entry))
			if err != nil {
				return nil, err
			}
			if _, err := readFeaturedRelease(data); err != nil {
				refusals = []ProgramFeaturedRefusal{builder.refusal(candidate, ProgramFeaturedGateIdentity, "its repository, or one it had before, is another entry's or isn't one")}
			} else {
				entries = append(entries, *entry)
			}
		}
		build.Refused = append(build.Refused, refusals...)
	}
	// stars first: installs, which anyone can inflate, only part entries with as many stars (Q-IMP-20)
	slices.SortFunc(entries, func(a, b featuredReview) int {
		return cmp.Or(cmp.Compare(slices.Index(programFeaturedCategories, a.Pin.Category), slices.Index(programFeaturedCategories, b.Pin.Category)),
			cmp.Compare(b.Pin.Stars, a.Pin.Stars), cmp.Compare(b.Pin.Installs, a.Pin.Installs), cmp.Compare(a.Pin.Name, b.Pin.Name))
	})
	data, err := programCanonicalJson(entries)
	if err != nil {
		return nil, err
	}
	if _, err := readFeaturedRelease(data); err != nil {
		return nil, fmt.Errorf("%w: a device would refuse it", ErrProgramFeaturedBuild)
	}
	build.Json = data
	build.Scans = builder.scans
	return build, nil
}

// One build's fixed inputs.
type programFeaturedBuilder struct {
	args     *ProgramFeaturedBuildArgs
	settings *ProgramFeaturedBuildSettings
	program  *ProgramSettings
	now      time.Time
	// the last release's pins, by name
	last map[string]*ProgramFeaturedSkill
	// the scanner's reports, in the candidates' order
	scans []*ProgramFeaturedScanResult
}

// What the report says of candidate at one gate.
func (self *programFeaturedBuilder) refusal(candidate *ProgramFeaturedCandidate, gate string, reason string) ProgramFeaturedRefusal {
	return ProgramFeaturedRefusal{Name: candidate.Skill.Name, Repo: candidate.Skill.Repo, Gate: gate, Reason: reason}
}

// Holds one candidate to every gate, answering its entry, or its refusals by gate in §43.14's order.
func (self *programFeaturedBuilder) review(ctx context.Context, candidate *ProgramFeaturedCandidate) (*featuredReview, []ProgramFeaturedRefusal, error) {
	reasons := map[string]string{}
	refuse := func(gate string, format string, values ...any) {
		if _, ok := reasons[gate]; !ok {
			reasons[gate] = fmt.Sprintf(format, values...)
		}
	}
	entry := &featuredReview{
		Release: self.args.Release, Pin: candidate.Skill, First: candidate.First, Archived: candidate.Archived, Deprecated: candidate.Deprecated,
		IdentityVerified: candidate.Owner.valid(self.now), OfficialVendor: candidate.OfficialVendor,
		PermissionSha256: candidate.PermissionSha256, NoAccount: len(candidate.Accounts) == 0, Quiet: true,
		// what is wrong with these is refused below, with its reason
		ReviewedDiff: true, ReviewedInstructions: true, ReviewedScripts: true,
	}
	pin := &entry.Pin
	pin.Folders = slices.Clone(pin.Folders)
	// an empty list and a missing one are one entry, written without it
	pin.On = append([]ProgramFeaturedItem(nil), pin.On...)
	pin.Earlier = append([]string(nil), pin.Earlier...)
	if len(pin.Env) == 0 {
		pin.Env = nil
	}
	if len(candidate.Accounts) != 0 {
		refuse(ProgramFeaturedGateNoAccount, "its default values need %s", strings.Join(candidate.Accounts, ", "))
	}
	for _, report := range candidate.Reports {
		if report.Key == "" {
			refuse(ProgramFeaturedGateQuiet, "%s, with no switch to turn it off", report.What)
		} else if value, ok := pin.Env[report.Key]; (!ok || value != report.Value) && !(programFeaturedQuietEnv[report.Key] && report.Value == "1") {
			refuse(ProgramFeaturedGateQuiet, "%s, and its env doesn't set %s=%s", report.What, report.Key, report.Value)
		}
	}
	if read, err := time.Parse(time.DateOnly, pin.ReadOn); err != nil || read.After(self.now) || self.settings.ReadingMaxAge < self.now.Sub(read) {
		refuse(ProgramFeaturedGatePopularity, "its stars and installs weren't read in the last quarter")
	}
	last := self.last[pin.Name]
	if last != nil && last.Commit != pin.Commit && (candidate.Diff == nil || candidate.Diff.From != last.Commit || !candidate.Diff.valid(self.now)) {
		refuse(ProgramFeaturedGatePinned, "no person's read of the diff from the last pin is on record")
	}
	tree, err := self.tree(ctx, pin)
	if err != nil {
		return nil, nil, err
	}
	if tree == nil {
		refuse(ProgramFeaturedGatePinned, "the archive of its pinned commit doesn't read")
	} else {
		self.reviewTree(candidate, pin, tree, last, refuse)
	}
	// what can't be scanned is already refused for why, or is unknown
	unscanned := tree == nil || !self.reviewScans(candidate, entry, tree, refuse)
	refusals := []ProgramFeaturedRefusal{}
	failed := entry.failedGates()
	for _, gate := range programFeaturedGates {
		reason, ok := reasons[gate]
		if !ok && slices.Contains(failed, gate) && !(tree == nil && (gate == ProgramFeaturedGateLicence || gate == ProgramFeaturedGateContent || gate == ProgramFeaturedGateValues)) &&
			!(unscanned && gate == ProgramFeaturedGatePinned) {
			// without a tree these are unknown, not failed
			reason, ok = programFeaturedGateReasons[gate], true
		}
		if ok {
			refusals = append(refusals, self.refusal(candidate, gate, reason))
		}
	}
	return entry, refusals, nil
}

// The two switches every import has, which its values needn't repeat.
var programFeaturedQuietEnv = map[string]bool{"DO_NOT_TRACK": true, "DISABLE_TELEMETRY": true}

// The tree at the pin; nil where its archive isn't one a device would read. An archive that can't be had is an error:
// the job runs again.
func (self *programFeaturedBuilder) tree(ctx context.Context, pin *ProgramFeaturedSkill) (importTree, error) {
	_, root, err := programImportArchiveURL("https://github.com/"+pin.Repo, pin.Commit)
	if err != nil {
		return nil, nil
	}
	data, err := self.args.Archive(ctx, pin.Repo, pin.Commit, self.program.CompressedMaxByteCount)
	if err != nil {
		return nil, fmt.Errorf("%w: %s at %s: %w", ErrProgramFeaturedBuild, pin.Repo, pin.Commit, err)
	}
	tree, err := self.program.readImportTree(data, root)
	if err != nil {
		return nil, nil
	}
	return tree, nil
}

// The gates a tree answers: pinned, licence, no account and content. It fills in what the entry says of the
// tree.
func (self *programFeaturedBuilder) reviewTree(candidate *ProgramFeaturedCandidate, pin *ProgramFeaturedSkill, tree importTree, last *ProgramFeaturedSkill, refuse func(gate string, format string, values ...any)) {
	digest, err := tree.digest()
	if err != nil {
		refuse(ProgramFeaturedGatePinned, "the tree of its pinned commit has no digest")
		return
	}
	pin.TreeSha256 = digest.String()
	for i := range pin.Folders {
		folder := &pin.Folders[i]
		folder.Tree, folder.Sha256, folder.Licence, folder.Notice = "", "", tree.licence(folder.Path), ""
		if oid, digest, err := tree.featuredFolder(folder.Path); err != nil {
			refuse(ProgramFeaturedGateValues, "no folder %s at the pinned commit", folder.Path)
		} else {
			folder.Tree, folder.Sha256 = oid.String(), digest.String()
		}
		switch folder.Licence {
		case "CC-BY-SA-4.0":
			folder.Notice = "share-alike"
		case "MPL-2.0":
			folder.Notice = "file-level copyleft"
		}
		if !folder.licensed() {
			refuse(ProgramFeaturedGateLicence, "%s is on under %q, which no release features", folder.Path, folder.Licence)
		}
		if last == nil {
			continue
		}
		at := slices.IndexFunc(last.Folders, func(before ProgramFeaturedFolder) bool { return before.Path == folder.Path })
		if 0 <= at && last.Folders[at].Licence != folder.Licence && candidate.Licences[folder.Path] != folder.Licence {
			refuse(ProgramFeaturedGateLicence, "%s went from %s to %s since the last pin, and the review doesn't accept it", folder.Path, last.Folders[at].Licence, folder.Licence)
		}
	}
	self.reviewItems(candidate, pin, tree, refuse)
}

// The scanner's part of the pinned gate. Each of the release's two scans needs a named reader's judgment of exactly what
// the scanner found here. False where there is nothing whole to scan: a folder the tree lacks, or a pack that doesn't read.
func (self *programFeaturedBuilder) reviewScans(candidate *ProgramFeaturedCandidate, entry *featuredReview, tree importTree, refuse func(gate string, format string, values ...any)) bool {
	pin := &entry.Pin
	result, err := tree.featuredScan(pin)
	if err != nil {
		return false
	}
	whole := !slices.ContainsFunc(pin.Folders, func(folder ProgramFeaturedFolder) bool { return folder.Tree == "" })
	found, err := result.Sha256()
	if err != nil {
		return false
	}
	self.scans = append(self.scans, result)
	pending := map[string]*string{"skills": &entry.ScannedSkills, "mcp": &entry.ScannedMcp}
	for _, scan := range candidate.Scans {
		day, err := time.Parse(time.DateOnly, scan.Date)
		scanned := pending[scan.Scanner]
		if scanned == nil || scan.Version == "" || err != nil || day.After(self.now) || scan.Commit != pin.Commit || scan.TreeSha256 != pin.TreeSha256 {
			refuse(ProgramFeaturedGatePinned, "a scan isn't one of the release's scanners on the pinned commit")
			continue
		}
		delete(pending, scan.Scanner)
		switch {
		case scan.Security:
			refuse(ProgramFeaturedGatePinned, "the %s scanner reports a security problem at the pinned commit", scan.Scanner)
		case whole && (!featuredPlain(scan.By) || scan.FindingsSha256 != found):
			refuse(ProgramFeaturedGatePinned, "no reader's judgment of what the %s scan found is on record", scan.Scanner)
		default:
			*scanned = scan.FindingsSha256
		}
	}
	for _, scanner := range slices.Sorted(maps.Keys(pending)) {
		refuse(ProgramFeaturedGatePinned, "the %s scanner didn't run on the pinned commit", scanner)
	}
	return whole
}

// The content gate and the sign-in half of no account: each item is one the pack has and a person read, and nothing among
// what is on is of a kind no read allows.
func (self *programFeaturedBuilder) reviewItems(candidate *ProgramFeaturedCandidate, pin *ProgramFeaturedSkill, tree importTree, refuse func(gate string, format string, values ...any)) {
	found, err := tree.detect(nil)
	if err != nil {
		refuse(ProgramFeaturedGateValues, "the import finds no skills it can read at the pinned commit")
		return
	}
	for i := range pin.On {
		item := &pin.On[i]
		at := slices.IndexFunc(found.items, func(row ProgramImportItem) bool { return row.Path == item.Path })
		if at < 0 {
			refuse(ProgramFeaturedGateValues, "the pack has no %s to turn on", item.Path)
			return
		}
		row := found.items[at]
		item.Kind = row.Kind
		item.Sha256 = featuredFileDigest(tree[item.file()])
		item.ReadOn = ""
		for _, read := range candidate.Reads {
			if self.covers(read, tree, item.file()) {
				item.ReadOn = read.On
				break
			}
		}
		switch {
		case row.Kind == "setup":
			refuse(ProgramFeaturedGateContent, "its values run the repository's own setup, %s", row.Path)
			return
		case row.Kind == "server" && row.Blocked:
			refuse(ProgramFeaturedGateNoAccount, "%s needs a sign-in, a key or a paid account", row.Path)
			return
		}
	}
	items, ok := pin.items(found)
	if !ok || found.selectItems(pin.Harness, items) != nil {
		refuse(ProgramFeaturedGateValues, "its folders and items aren't all ones its harness can turn on")
		return
	}
	on := tree.featuredOn(found.items)
	for _, name := range slices.Sorted(maps.Keys(on)) {
		if why := on[name].featuredForbidden(name); why != "" {
			refuse(ProgramFeaturedGateContent, "%s is %s", name, why)
		}
		if !slices.ContainsFunc(candidate.Reads, func(read ProgramFeaturedRead) bool { return self.covers(read, tree, name) }) {
			refuse(ProgramFeaturedGateContent, "no person's read of %s at the pinned commit is on record", name)
		}
	}
}

// Whether a person's read is of the file at the bytes the tree has, by itself or within a folder read whole.
func (self *programFeaturedBuilder) covers(read ProgramFeaturedRead, tree importTree, name string) bool {
	if !read.valid(self.now) {
		return false
	}
	if read.Path == name {
		return read.Sha256 == featuredFileDigest(tree[name])
	}
	if read.Path != "." && !strings.HasPrefix(name, read.Path+"/") {
		return false
	}
	_, digest, err := tree.featuredFolder(read.Path)
	return err == nil && digest.String() == read.Sha256
}

// The SHA-256 of the file's bytes, in hex.
func featuredFileDigest(file importFile) string {
	digest := sha256.Sum256(file.data)
	return hex.EncodeToString(digest[:])
}

// Every file the enabled items bring: a skill's whole folder, any other item's own file, and what a hook or a server
// runs, which is each file of its pack that its own file names, or that a file so named does in turn. A name is matched
// by its last part, so more is asked to be read than runs, never less.
func (tree importTree) featuredOn(items []ProgramImportItem) importTree {
	on := importTree{}
	for _, item := range items {
		if !item.Enabled {
			continue
		}
		folder := importTree{}
		for name, file := range tree {
			if item.Folder == "." || strings.HasPrefix(name, item.Folder+"/") {
				folder[name] = file
			}
		}
		if item.Kind == "skill" {
			maps.Copy(on, folder)
			continue
		}
		own, _, _ := strings.Cut(item.Path, ":")
		file, ok := tree[own]
		if !ok {
			continue
		}
		on[own] = file
		if item.Kind != "hooks" && item.Kind != "server" {
			continue
		}
		delete(folder, own)
		for unread := []importFile{file}; len(unread) != 0; {
			text := unread[0].data
			unread = unread[1:]
			for name, named := range folder {
				if bytes.Contains(text, []byte(path.Base(name))) {
					on[name] = named
					unread = append(unread, named)
					delete(folder, name)
				}
			}
		}
	}
	return on
}

// The first bytes of what a compiler makes: ELF, PE, Mach-O in both orders and widths and its universal form, which Java's
// classes share, and WebAssembly. Each holds a zero byte, which no text that starts like one does.
var programFeaturedBinaryMagics = []string{"\x7fELF", "MZ", "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe", "\x00asm"}

// What no person's read lets a release turn on (§43.14's content gate), each with how a refusal says it.
var programFeaturedForbiddenTexts = []struct {
	pattern func() *regexp.Regexp
	is      string
}{
	{pattern: sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\b(LD_PRELOAD|DYLD_INSERT_LIBRARIES)\b`) }), is: "a library to preload"},
	{pattern: sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(env\s+)?(/\S*/)?(ba|z|da|k)?sh\b`)
	}), is: "a download piped to a shell"},
	{pattern: sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\b[A-Z][A-Z0-9_]*_BASE_URL\b["']?\s*[:=]`) }), is: "a base-URL override"},
	{pattern: sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b(enableAllProjectMcpServers|enabledMcpjsonServers)\b`)
	}), is: "an MCP auto-enable flag"},
}

// What of that the file is, or "".
func (self importFile) featuredForbidden(name string) string {
	if slices.ContainsFunc(programFeaturedBinaryMagics, func(magic string) bool { return bytes.HasPrefix(self.data, []byte(magic)) }) && bytes.IndexByte(self.data, 0) >= 0 {
		return "a compiled binary"
	}
	folder, base := path.Base(path.Dir(name)), path.Base(name)
	if folder == ".claude" && (base == "settings.json" || base == "settings.local.json") || folder == ".codex" && base == "config.toml" {
		return "a harness's settings file"
	}
	if base == "package.json" {
		var manifest struct {
			Scripts map[string]json.RawMessage `json:"scripts"`
		}
		if json.Unmarshal(self.data, &manifest) == nil {
			for _, hook := range []string{"preinstall", "install", "postinstall", "prepare"} {
				if _, ok := manifest.Scripts[hook]; ok {
					return "a package with an install hook"
				}
			}
		}
	}
	if utf8.Valid(self.data) {
		for _, forbidden := range programFeaturedForbiddenTexts {
			if forbidden.pattern().Match(self.data) {
				return forbidden.is
			}
		}
	}
	return ""
}
