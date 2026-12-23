//go:build !ios_extension && !sidecar_http

// A change is reviewed against the installed pin. It is not a continuation
// of a branch lookup, a launch instruction, or an earlier approval.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The expected licence changed, so the previous review cannot be reused.
var ErrProgramImportLicence = errors.New("the licence changed and needs a fresh review")

// A release featured another commit and signed a licence that commit's files don't carry. No review can accept it, and the
// installed commit stays.
var ErrProgramImportUpdateLicence = errors.New("This update doesn't match its reviewed licence, so it wasn't installed.")

// The update is published and runs. Only the end of the enclave it replaced failed, so nothing is to be tried again.
var ErrProgramImportReplaced = errors.New("The update is installed, but the enclave it replaced could not be ended and may still run. Stop it under Enclaves.")

// A public comparison of the two exact Git commits. The device displays
// upstream text as untrusted data and never follows instructions in it.
type ProgramImportCommit struct {
	Commit  string `json:"commit"`
	Author  string `json:"author"`
	Message string `json:"message"`
	Date    string `json:"date"`
}

// The review inventory contains no file content. A detail request opens one
// pair of immutable blobs by these same digests.
type ProgramImportFileChange struct {
	Path   string `json:"path"`
	Area   string `json:"area"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// Each folder independently gains, loses or changes its expected licence.
type ProgramImportLicenceChange struct {
	Folder string `json:"folder"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// One host the setup may reach, or names without being let through, that the installed commit did not have or no longer
// has. A link import's new host stays closed until the person keeps it with "host:" and its name (§43.16).
type ProgramImportHostChange struct {
	Host    string `json:"host"`
	Added   bool   `json:"added"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

// The review's digest covers the previous incarnation, all values, the new
// commit and every public change, including unselected scripts and hooks.
type ProgramImportUpdate struct {
	File               *ProgramImportFilePreview    `json:"file,omitempty"`
	EntryId            string                       `json:"entry_id,omitempty"`
	Before             *ProgramImportReference      `json:"before"`
	After              *ProgramPackReview           `json:"after"`
	Commits            []ProgramImportCommit        `json:"commits"`
	Files              []ProgramImportFileChange    `json:"files"`
	Hosts              []ProgramImportHostChange    `json:"hosts"`
	Licences           []ProgramImportLicenceChange `json:"licences"`
	NeedsLicenceReview bool                         `json:"needs_licence_review"`
	// What a link import's changed licence stops the update on. Empty where nothing stops it.
	Stop   string        `json:"stop,omitempty"`
	Digest ProgramSha256 `json:"digest"`
}

// Each request is for the member's installed name. Archive and site updates
// read the old snapshot locally, even after the upstream address has changed.
type ProgramImportUpdateReader interface {
	ProgramImportHost
	InstalledSource(ctx context.Context, enclave string, snapshot string, limit int64) ([]byte, error)
	ImportCommits(ctx context.Context, source, previous, next string) ([]ProgramImportCommit, error)
}

// Classify setup, hook and MCP definitions first, irrespective of whether
// they will run. The exact file mode is part of every comparison.
func importChangeArea(name string) string {
	switch path.Base(name) {
	case "setup", "setup.sh", "install.sh":
		return "setup"
	case "hooks.json":
		return "hooks"
	case "mcp.json", ".mcp.json":
		return "server"
	}
	return "file"
}

// Include the executable bit so a mode change is visible in the review.
func importFileDigest(file importFile, ok bool) string {
	if !ok {
		return ""
	}
	mode := "100644"
	if file.executable {
		mode = "100755"
	}
	sum := sha256.Sum256(file.data)
	return mode + " " + hex.EncodeToString(sum[:])
}

// List every changed path in deterministic order, including removals.
func importChanges(before, after importTree) []ProgramImportFileChange {
	paths := map[string]bool{}
	for name := range before {
		paths[name] = true
	}
	for name := range after {
		paths[name] = true
	}
	changes := []ProgramImportFileChange{}
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		a, oldOK := before[name]
		old := importFileDigest(a, oldOK)
		b, newOK := after[name]
		next := importFileDigest(b, newOK)
		if old == next {
			continue
		}
		changes = append(changes, ProgramImportFileChange{Path: name, Area: importChangeArea(name), Before: old, After: next})
	}
	slices.SortStableFunc(changes, func(a, b ProgramImportFileChange) int {
		if (a.Area == "file") == (b.Area == "file") {
			return 0
		}
		if a.Area == "file" {
			return 1
		}
		return -1
	})
	return changes
}

// Compare licences folder by folder across the two reviewed trees.
func importLicenceChanges(before, after []*protocol.ImportLicence) []ProgramImportLicenceChange {
	index := map[string]ProgramImportLicenceChange{}
	for _, entry := range before {
		index[entry.Path] = ProgramImportLicenceChange{Folder: entry.Path, Before: entry.Spdx}
	}
	for _, entry := range after {
		row := index[entry.Path]
		row.Folder = entry.Path
		row.After = entry.Spdx
		index[entry.Path] = row
	}
	var result []ProgramImportLicenceChange
	for _, name := range slices.Sorted(maps.Keys(index)) {
		if row := index[name]; row.Before != row.After {
			result = append(result, row)
		}
	}
	return result
}

// Say what each distinct change is, once, however many folders share it.
func importLicenceStop(changes []ProgramImportLicenceChange) string {
	var lines []string
	for _, change := range changes {
		line := "The licence changed: " + change.Before + " to " + change.After + "."
		switch {
		case change.Before == "":
			line = "New folder " + change.Folder + " has the licence " + change.After + "."
		case change.After == "":
			line = "The folder " + change.Folder + ", licence " + change.Before + ", is gone."
		}
		if !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, " ")
}

// The hosts a setup script's own text downloads from. This is display and a bound on Keep, never a grant: a script
// can still build a name from parts, and the setup's proxy refuses whatever the review didn't allow.
var importSetupAddress = regexp.MustCompile(`https?://([A-Za-z0-9.-]+)`)

// Every public host the setup files name in an address, in lowercase.
func (self importTree) namedSetupHosts() map[string]bool {
	hosts := map[string]bool{}
	for name, file := range self {
		if importChangeArea(name) != "setup" {
			continue
		}
		for _, match := range importSetupAddress.FindAllSubmatch(file.data, -1) {
			if host := strings.ToLower(string(match[1])); importPublicHost(host, false) {
				hosts[host] = true
			}
		}
	}
	return hosts
}

// Compare what the setups may reach and what they name. An unrecognized host is shown even while it stays closed.
func importHostChanges(before *protocol.ImportFields, old, next importTree, after *ProgramPackReview) []ProgramImportHostChange {
	allowed := after.Reference.Fields.SetupHosts
	was, is := old.namedSetupHosts(), next.namedSetupHosts()
	known := map[string]bool{}
	for _, hosts := range [][]string{before.SetupHosts, allowed, slices.Collect(maps.Keys(was)), slices.Collect(maps.Keys(is))} {
		for _, host := range hosts {
			known[host] = true
		}
	}
	changes := []ProgramImportHostChange{}
	for _, host := range slices.Sorted(maps.Keys(known)) {
		held := slices.Contains(before.SetupHosts, host)
		open := slices.Contains(allowed, host)
		added := !held && (open || is[host] && !was[host])
		if !added && (open || !held && (is[host] || !was[host])) {
			continue
		}
		change := ProgramImportHostChange{Host: host, Added: added, Allowed: open, Reason: after.Hosts[host]}
		if !open && is[host] {
			change.Reason = "the setup names it"
		}
		changes = append(changes, change)
	}
	return changes
}

// The setup's hosts on the new commit. A recognized host needs no choice. Another host the person allowed before stays
// open while the setup is the same, or still names it, and a new one opens only by its own Keep on a setup that is on.
func (self *importCheckout) updateHosts(prior *ProgramImportReference, unchanged, on bool, kept []string) ([]string, error) {
	recognized := self.setupHosts()
	named := self.tree.namedSetupHosts()
	open := maps.Clone(recognized)
	for _, host := range prior.Fields.SetupHosts {
		if on && (unchanged || named[host]) {
			open[host] = cmp.Or(open[host], "person's choice")
		}
	}
	for _, host := range kept {
		if _, exists := open[host]; exists || !on || !named[host] {
			return nil, ErrProgramImportChanged
		}
		open[host] = "person's choice"
	}
	if len(open) == len(recognized) {
		return nil, nil
	}
	return slices.Sorted(maps.Keys(open)), nil
}

// A new or modified privileged item stays off until an explicit Keep.
// Unknown or deleted choices never become instructions for another path.
func (self *importCheckout) updateOptions(ctx context.Context, prior *ProgramImportReference, old importTree, policy ProgramImportPolicy, keep []string) (ProgramImportOptions, error) {
	found, err := self.detect(policy.ImageSkills(ctx))
	if err != nil {
		return ProgramImportOptions{}, err
	}
	choices := prior.options()
	choices.Items = map[string]bool{}
	choices.SetupHosts = nil
	requested := map[string]bool{}
	var hosts []string
	for _, name := range keep {
		if name == "" || requested[name] {
			return ProgramImportOptions{}, ErrProgramImportChanged
		}
		if host, ok := strings.CutPrefix(name, "host:"); ok {
			if slices.Contains(hosts, host) {
				return ProgramImportOptions{}, ErrProgramImportChanged
			}
			hosts = append(hosts, host)
			continue
		}
		requested[name] = true
	}
	setupOn, setupUnchanged := false, false
	for _, item := range found.items {
		wasOn := slices.Contains(prior.Fields.On, item.Path)
		on := wasOn
		switch item.Kind {
		case "setup", "hooks", "server":
			name, _, _ := strings.Cut(item.Path, ":")
			a, oldOK := old[name]
			b, newOK := self.tree[name]
			unchanged := oldOK && newOK && a.executable == b.executable && bytes.Equal(a.data, b.data)
			on = wasOn && unchanged
			if requested[item.Path] && wasOn && !unchanged {
				on = true
				delete(requested, item.Path)
			}
			if item.Kind == "setup" {
				setupOn, setupUnchanged = on, unchanged
			}
		}
		choices.Items[item.Path] = on
	}
	if len(requested) != 0 {
		return ProgramImportOptions{}, ErrProgramImportChanged
	}
	choices.SetupHosts, err = self.updateHosts(prior, setupUnchanged, setupOn, hosts)
	return choices, err
}

// Never accept a client-supplied digest of its own settings. A fresh
// comparison has to produce this same value before a single-use update.
func (self *ProgramImportUpdate) digest() (ProgramSha256, error) {
	if self == nil || self.Before == nil || self.After == nil || self.After.Reference == nil {
		return ProgramSha256{}, ErrProgramImportChanged
	}
	value := *self
	value.Digest = ProgramSha256{}
	value.File = nil
	before, err := self.Before.reviewIdentity()
	if err != nil {
		return ProgramSha256{}, err
	}
	after, err := self.After.Reference.reviewIdentity()
	if err != nil {
		return ProgramSha256{}, err
	}
	data, err := json.Marshal(struct {
		Before  ProgramSha256        `json:"before"`
		After   ProgramSha256        `json:"after"`
		Display *ProgramImportUpdate `json:"display"`
	}{Before: before, After: after, Display: &value})
	if err != nil {
		return ProgramSha256{}, ErrProgramImportChanged
	}
	data, err = CanonicalJson(data)
	if err != nil {
		return ProgramSha256{}, ErrProgramImportChanged
	}
	return sha256.Sum256(data), nil
}

// A public Git history is tied to this exact update, in upstream order.
// Archive and site revisions are digests and do not invent commit messages.
func validImportCommitList(commits []ProgramImportCommit, source *importSource, prior, current string) bool {
	if source.kind != "git" {
		return len(commits) == 0
	}
	if len(commits) == 0 || commits[len(commits)-1].Commit != current {
		return false
	}
	seen := map[string]bool{prior: true}
	for _, entry := range commits {
		if !importCommit(entry.Commit) || seen[entry.Commit] || !featuredPlain(entry.Author) || !programPlainText(entry.Message, true) {
			return false
		}
		if _, err := time.Parse(time.DateOnly, entry.Date); err != nil {
			return false
		}
		seen[entry.Commit] = true
	}
	return true
}

// The current default branch is resolved once per comparison. A featured
// name always comes from a verified release, even if its old pin is pulled.
func (self *ProgramSettings) reviewImportUpdate(ctx context.Context, host ProgramImportUpdateReader, prior *ProgramImportReference, keep []string, file *ProgramImportFilePreview) (*ProgramImportUpdate, error) {
	if self == nil || host == nil || prior == nil || prior.Removed || prior.Task != "build" || prior.Enclave == "" || prior.Snapshot == "" ||
		CheckCanonicalActionDetail5(nil, prior.detail()) != nil {
		return nil, ErrProgramImportChanged
	}
	fields := prior.Fields
	oldArchive, err := host.InstalledSource(ctx, prior.Enclave, prior.Snapshot, self.CompressedMaxByteCount)
	if err != nil || int64(len(oldArchive)) > self.CompressedMaxByteCount {
		return nil, ErrProgramImportChanged
	}
	old, err := self.readImportTree(oldArchive, "")
	if err != nil {
		return nil, err
	}
	previous, err := old.digest()
	if err != nil || !bytes.Equal(fields.TreeSha256, previous[:]) {
		return nil, ErrProgramImportChanged
	}
	source, err := parseImportSource(fields.Source)
	if err != nil {
		return nil, err
	}
	source.ref = fields.Ref
	pin := ""
	var featured *featuredReview
	if fields.Featured != nil {
		if fields.Featured.Name != prior.Name || len(keep) != 0 {
			return nil, errFeaturedInvalid
		}
		featured, err = currentFeaturedReview(host, prior.Name)
		if err != nil {
			return nil, err
		}
		if fields.Source != "https://github.com/"+featured.Pin.Repo || fields.Ref != "" {
			return nil, errFeaturedInvalid
		}
		pin = featured.Pin.Commit
	}
	checkout, err := self.fetchImport(ctx, host, source, pin)
	if err != nil {
		return nil, err
	}
	if checkout.commit == fields.Commit {
		return nil, ErrProgramImportChanged
	}
	options, err := checkout.updateOptions(ctx, prior, old, host, keep)
	if err != nil {
		return nil, err
	}
	review, err := checkout.reviewEntry(ctx, source, host, options, featured)
	if errors.Is(err, ErrProgramFeaturedLicence) {
		return nil, ErrProgramImportUpdateLicence
	}
	if err != nil {
		return nil, err
	}
	review.Reference.Fields.UpdateOf = fields.Commit
	if CheckCanonicalActionDetail5(nil, review.Reference.detail()) != nil {
		return nil, ErrProgramImportChanged
	}
	if err := review.quote(ctx, host); err != nil {
		return nil, err
	}
	update := &ProgramImportUpdate{
		Before: &ProgramImportReference{Name: prior.Name, Task: prior.Task, Fields: proto.Clone(fields).(*protocol.ImportFields), Enclave: prior.Enclave, Snapshot: prior.Snapshot},
		After:  review, Files: importChanges(old, checkout.tree), Hosts: importHostChanges(fields, old, checkout.tree, review),
		Licences: importLicenceChanges(fields.Licences, review.Reference.Fields.Licences),
	}
	update.NeedsLicenceReview = featured == nil && len(update.Licences) > 0
	if update.NeedsLicenceReview {
		update.Stop = importLicenceStop(update.Licences)
	}
	if source.kind == "git" {
		update.Commits, err = host.ImportCommits(ctx, fields.Source, fields.Commit, checkout.commit)
		if err != nil {
			return nil, err
		}
	}
	if !validImportCommitList(update.Commits, source, fields.Commit, checkout.commit) {
		return nil, ErrProgramImportChanged
	}
	if file != nil {
		if err := file.read(update.Files, old, checkout.tree); err != nil {
			return nil, err
		}
	}
	update.Digest, err = update.digest()
	if err != nil {
		return nil, err
	}
	return update, nil
}

// An update reservation is local to a single signed program version. The
// host compares the full previous reference under its write lock, rechecks
// before publishing, and discards the new enclave on error. It never writes
// a pending result over the live snapshot.
type ProgramImportUpdateHost interface {
	ProgramImportUpdateReader
	ReplaceImport(ctx context.Context, previous *ProgramImportReference, install func() (*ProgramImportProgress, error)) error
}

// A user can inspect the change without filing or accepting anything.
func (self *ProgramSettings) ReviewPackUpdate(ctx context.Context, name string, keep []string) (*ProgramImportUpdate, error) {
	return self.packUpdate(ctx, name, keep, nil)
}

// Reopen the installed version and compare the proposed pin and retained files.
func (self *ProgramSettings) packUpdate(ctx context.Context, name string, keep []string, file *ProgramImportFilePreview) (*ProgramImportUpdate, error) {
	if self == nil || name == "" {
		return nil, ErrProgramImportUnavailable
	}
	host, ok := self.ImportHost.(ProgramImportUpdateReader)
	if !ok {
		return nil, ErrProgramImportUnavailable
	}
	entries, err := self.InstalledPacks(ctx, name)
	if err != nil {
		return nil, err
	}
	if entries[0].Phase != "ready" {
		return nil, ErrProgramImportChanged
	}
	version, err := self.importVersion(ctx, entries[0].Reference)
	if err != nil {
		return nil, err
	}
	update, err := self.reviewImportUpdate(ctx, host, entries[0].Reference, keep, file)
	if err != nil {
		return nil, err
	}
	if version != nil {
		update.EntryId = version.EntryId.String()
		update.Digest, err = update.digest()
	}
	return update, err
}

// A person must review the licence again on this exact diff. A success
// only follows the fresh kind 19 decision and completed replacement.
func (self *ProgramSettings) UpdatePack(ctx context.Context, name string, keep []string, reviewed ProgramSha256, licenceReviewed, confirmed bool) (*ProgramImportProgress, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if self == nil || reviewed == (ProgramSha256{}) {
		return nil, ErrProgramImportChanged
	}
	host, ok := self.ImportHost.(ProgramImportUpdateHost)
	if !ok {
		return nil, ErrProgramImportUnavailable
	}
	update, err := self.ReviewPackUpdate(ctx, name, keep)
	if err != nil {
		return nil, err
	}
	if reviewed != update.Digest || update.After.Reference.Fields.UpdateOf != update.Before.Fields.Commit {
		return nil, ErrProgramImportChanged
	}
	if update.NeedsLicenceReview && !licenceReviewed {
		return nil, ErrProgramImportLicence
	}
	return self.replacePack(ctx, host, update.Before, update.After, update.EntryId)
}

// Runs the approval and the four phases of after, and puts what they made in the place of before, the installed version
// entryId names where the person's store holds it.
func (self *ProgramSettings) replacePack(ctx context.Context, host ProgramImportUpdateHost, before *ProgramImportReference, after *ProgramPackReview, entryId string) (result *ProgramImportProgress, resultErr error) {
	ctx, release, err := self.reserveImport(ctx, before)
	if err != nil {
		return nil, err
	}
	defer release()
	if follower, ok := self.ImportHost.(programImportSetupHost); ok && after.Offer != nil {
		track := &programImportSetupTrack{}
		ended := follower.followImportSetup(after.Reference, *after.Offer, track, true)
		defer func() { ended(ctx, result, resultErr) }()
		ctx = context.WithValue(ctx, programImportTrackKey{}, track)
	}
	var state *ProgramImportProgress
	called := false
	err = host.ReplaceImport(ctx, before, func() (*ProgramImportProgress, error) {
		if called {
			return nil, ErrProgramImportChanged
		}
		called = true
		version, lookupErr := self.importVersion(ctx, before)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if version != nil && version.EntryId.String() != entryId {
			return nil, ErrProgramImportChanged
		}
		if after.Offer == nil {
			return nil, ErrProgramImportChanged
		}
		gate := &reviewedImportGate{ProgramImportGate: host, shown: *after.Offer}
		fresh, createErr := self.getProgramImport(ctx, gate, host, after.Reference, before)
		if createErr != nil {
			return nil, createErr
		}
		if version != nil {
			if err := self.importStore.replaceImport(ctx, version, fresh); err != nil {
				return nil, err
			}
		}
		state = fresh
		return fresh, nil
	})
	if err != nil {
		return nil, err
	}
	if state == nil || state.Phase != "ready" || state.Reference == nil ||
		state.Reference.Enclave == before.Enclave || !proto.Equal(state.Reference.detail(), after.Reference.detail()) {
		return nil, ErrProgramImportChanged
	}
	return state, nil
}
