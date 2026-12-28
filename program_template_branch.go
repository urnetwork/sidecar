//go:build !ios_extension && !sidecar_http

// The branch of a template's run (DESIGN-COMPUTE §41.8's deliver row, §41.12), built here and never in the guest:
//
//	read      the guest answers one object of its repository by id, and the bytes are held to that id, so the base
//	          commit the host names fixes every tree below it whatever the guest says
//	take up   the program's own open branch, or one kept from an unanswered run, merged with the default branch file
//	          by file; a conflict, or a change to a check's own files, takes nothing up
//	commit    the changed files alone over the base commit's tree, each blob the text the checks read
//	keep      the commit's new objects as one pack for the member's repository, the branch moved only from the head
//	          this read, so a branch another writer moved is left as it is
//
// None of this reaches the git host. The push and the pull request wait for the person (program_template_delivery.go).
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The run's work met the program's own open branch and the two change the same lines.
var errTemplateBranchConflict = errors.New("the program's open branch and the default branch change the same lines")

// The optional capability of an opened ProgramTemplateGuest that delivery needs. A guest without it keeps its work
// private, and the run says that nothing could be delivered.
type ProgramTemplateRepositoryGuest interface {
	// One object of the checkout's repository by its hex id, "commit", "tree" or "blob" with its bytes. The caller
	// holds the bytes to the id.
	TemplateObject(ctx context.Context, checkout ProgramTemplateCheckout, oid string) (kind string, content []byte, err error)
	// Stores the pack in the member's own EVS repository and moves the branch from Old to Head, or refuses where the
	// branch stands anywhere else. Repeating the same call is no second change.
	KeepTemplateBranch(ctx context.Context, checkout ProgramTemplateCheckout, branch *ProgramTemplateBranch) error
}

// A branch ready to be kept. Nothing in it is a permission to push.
type ProgramTemplateBranch struct {
	// ur/guardrails/20261214
	Name string
	// The head it moves from, "" for a branch that isn't there yet.
	Old  string
	Head string
	// A version 2 pack of whole objects: the new commit and the trees and blobs it adds.
	Pack []byte
}

// Bounds of what a run may deliver.
type ProgramTemplateDeliverySettings struct {
	// Findings one pull request fixes (§41.12's small row).
	FindingMaxCount int
	// Lines one pull request adds and removes together.
	LineMaxCount int
	// Attempts one run gives its agent, the one after a failed review among them (§41.8, §49.8).
	AttemptMaxCount int
	// Characters of the agent's own summary in the description.
	SummaryMaxCharCount int
	// Bytes of one object read from the checkout, and of the pack a branch adds.
	ObjectMaxByteCount int
	PackMaxByteCount   int
	// Commits one branch may gather while nobody answers. Past them the next run begins again from the default branch.
	UnpushedMaxCount int
	// Files that a parked install's request names beside its title, of those its preview didn't list.
	UnlistedMaxCount int
	// Bytes of what those files change that the request shows.
	DifferenceMaxByteCount int
	// How long a run waits for the repository's CI on its draft before the draft is left for the next run (K-116).
	CiWaitTimeout time.Duration
	// How often it looks.
	CiPollInterval time.Duration
	// How long a proposed quarantine lasts before the test holds the gate again (§41.15).
	QuarantineTimeout time.Duration
}

// The limits §41.12, §41.15 and K-116 name.
func DefaultProgramTemplateDeliverySettings() *ProgramTemplateDeliverySettings {
	return &ProgramTemplateDeliverySettings{
		FindingMaxCount:        20,
		LineMaxCount:           400,
		AttemptMaxCount:        3,
		SummaryMaxCharCount:    500,
		ObjectMaxByteCount:     32 * 1024 * 1024,
		PackMaxByteCount:       32 * 1024 * 1024,
		UnpushedMaxCount:       12,
		UnlistedMaxCount:       5,
		DifferenceMaxByteCount: 2 * 1024,
		CiWaitTimeout:          6 * time.Hour,
		CiPollInterval:         time.Minute,
		QuarantineTimeout:      14 * 24 * time.Hour,
	}
}

// The delivery's bounds, §41.12's own where the owner set none.
func (self *ProgramSettings) templateDelivery() *ProgramTemplateDeliverySettings {
	if self.TemplateDelivery == nil {
		return DefaultProgramTemplateDeliverySettings()
	}
	return self.TemplateDelivery
}

// The checkout's objects, each held to the id it was asked by. Safe for one run's serial use.
type templateObjects struct {
	guest    ProgramTemplateRepositoryGuest
	checkout ProgramTemplateCheckout
	settings *ProgramTemplateDeliverySettings
	// Reads the suppressions of what is taken up, nil for the usual ones.
	guard *templateGuard
}

var _ EvsGitObjectSource = (*templateObjects)(nil)

// Reads one object and refuses bytes that are not the id's.
func (self *templateObjects) ReadGitObject(ctx context.Context, oid EvsGitOid) (string, []byte, error) {
	kind, content, err := self.guest.TemplateObject(ctx, self.checkout, oid.String())
	if err != nil {
		return "", nil, err
	}
	if self.settings.ObjectMaxByteCount < len(content) || kind != evsGitCommitKind && kind != evsGitTreeKind && kind != evsGitBlobKind ||
		evsGitObjectOid(kind, content) != oid {
		return "", nil, fmt.Errorf("%w: object %s of the checkout", ErrEvsGitObjectInvalid, oid.String())
	}
	return kind, content, nil
}

// A commit's tree, the commit named as the host and the records write it.
func (self *templateObjects) tree(ctx context.Context, commit string) (EvsGitOid, EvsGitOid, error) {
	oid, err := evsGitOidDecodeHex([]byte(commit))
	if err != nil {
		return EvsGitOid{}, EvsGitOid{}, err
	}
	kind, content, err := self.ReadGitObject(ctx, oid)
	if err != nil {
		return EvsGitOid{}, EvsGitOid{}, err
	}
	if kind != evsGitCommitKind {
		return EvsGitOid{}, EvsGitOid{}, ErrEvsGitObjectInvalid
	}
	tree, _, err := EvsGitCommitGraph(content)
	return oid, tree, err
}

// A file's text by its blob.
func (self *templateObjects) blob(ctx context.Context, oid EvsGitOid) (string, error) {
	kind, content, err := self.ReadGitObject(ctx, oid)
	if err == nil && kind != evsGitBlobKind {
		err = ErrEvsGitObjectInvalid
	}
	return string(content), err
}

// The tree a run starts from when the program's own branch is taken up: files, which is base's complete tree, with
// what the branch changed since fork, the default branch's commit it was last brought up to. The person's guard stays
// the base's: a branch that touches a check's own files is never taken up.
func (self *templateObjects) takeUp(ctx context.Context, files map[string]string, fork, head string, controlled func(string) bool) (map[string]string, error) {
	_, forkTree, err := self.tree(ctx, fork)
	if err != nil {
		return nil, err
	}
	_, headTree, err := self.tree(ctx, head)
	if err != nil {
		return nil, err
	}
	changes, err := evsGitNetChange(ctx, self, &forkTree, headTree)
	if err != nil {
		return nil, err
	}
	merged := maps.Clone(files)
	guard := self.guard
	if guard == nil {
		guard = &templateGuard{}
	}
	for _, change := range changes {
		written := change.Kind == protocol.EvsEntryKind_EVS_ENTRY_FILE
		stood := change.Stood == protocol.EvsEntryKind_EVS_ENTRY_FILE
		if !written && !stood {
			// a directory's own change, its files listed beside it
			continue
		}
		if change.Path == templateScorePath {
			// the Harness's own count (§41.16): the default branch's stands, and this run writes its own
			continue
		}
		if !templatePath(change.Path) || controlled(change.Path) {
			return nil, fmt.Errorf("%w: %s", errTemplateBranchConflict, change.Path)
		}
		before, after := "", ""
		if stood {
			if before, err = self.blob(ctx, change.StoodOid); err != nil {
				return nil, err
			}
		}
		if written {
			if after, err = self.blob(ctx, change.Oid); err != nil {
				return nil, err
			}
		}
		current, exists := files[change.Path]
		switch {
		case exists == written && current == after:
			// the default branch has the same change by now
		case exists == stood && current == before:
			if written {
				merged[change.Path] = after
			} else {
				delete(merged, change.Path)
			}
		case exists && stood && written:
			text := gitMergeText(&gitMergeTextArgs{Base: []byte(before), Ours: []byte(current), Theirs: []byte(after), Settings: DefaultGitSettings()})
			if len(text.Regions) != 0 {
				return nil, fmt.Errorf("%w: %s", errTemplateBranchConflict, change.Path)
			}
			merged[change.Path] = string(text.Content)
		default:
			return nil, fmt.Errorf("%w: %s", errTemplateBranchConflict, change.Path)
		}
		if guard.restores(before, after, current, merged[change.Path]) {
			// the branch only moved a suppression that the default branch has dropped since
			return nil, fmt.Errorf("%w: %s", errTemplateBranchConflict, change.Path)
		}
	}
	if !templateGuestPaths(merged) {
		return nil, ErrProgramInvalid
	}
	return merged, nil
}

// One commit to build.
type templateCommit struct {
	branch string
	// The branch's head to go on from, "" for a new branch.
	old string
	// The commits up to old that the host doesn't have, oldest first, which the pack carries again.
	unpushed []string
	// The default branch's commit the files are read against, and the files it holds.
	base  string
	files map[string]string
	// The complete finished tree.
	candidate map[string]string
	// Whether old already holds base, so no second parent is needed.
	contained bool
	message   string
	// The template's name and this device's client, which the member's repository requires of a committer.
	name     string
	clientId Id
	now      time.Time
}

// What the build came to.
type templateBuilt struct {
	branch ProgramTemplateBranch
	// The paths it changes against the default branch, sorted.
	files []string
	// Every commit the host lacks, oldest first, the new one last.
	commits []string
	// The branch's pack, which a push writes again.
	pack *EvsGitPackWriter
}

// A commit's changes to one directory: files by name, and the changes below each child directory.
type templateTreeChange struct {
	files       map[string]*string
	directories map[string]*templateTreeChange
}

// Adds path's new text, nil for a file that goes.
func (self *templateTreeChange) add(path string, text *string) {
	at := self
	parts := strings.Split(path, "/")
	for _, name := range parts[:len(parts)-1] {
		if at.directories == nil {
			at.directories = map[string]*templateTreeChange{}
		}
		if at.directories[name] == nil {
			at.directories[name] = &templateTreeChange{}
		}
		at = at.directories[name]
	}
	if at.files == nil {
		at.files = map[string]*string{}
	}
	at.files[parts[len(parts)-1]] = text
}

// The new objects of one commit, whole and in memory: a delivery is at most a few hundred lines.
type templatePack struct {
	spool  *templatePackSpool
	writer *EvsGitPackWriter
	seen   map[EvsGitOid]bool
	limit  int
}

// The pack's bytes as they are added.
type templatePackSpool struct {
	content []byte
}

// Writes at an offset, growing the spool to it.
func (self *templatePackSpool) WriteAt(p []byte, offset int64) (int, error) {
	end := int(offset) + len(p)
	if len(self.content) < end {
		self.content = slices.Grow(self.content, end-len(self.content))[:end]
	}
	return copy(self.content[offset:], p), nil
}

// Reads at an offset.
func (self *templatePackSpool) ReadAt(p []byte, offset int64) (int, error) {
	return bytes.NewReader(self.content).ReadAt(p, offset)
}

// Cuts the spool back.
func (self *templatePackSpool) Truncate(size int64) error {
	self.content = self.content[:size]
	return nil
}

// An empty pack of at most limit bytes.
func newTemplatePack(limit int) *templatePack {
	spool := &templatePackSpool{}
	return &templatePack{spool: spool, writer: NewEvsGitPackWriter(spool), seen: map[EvsGitOid]bool{}, limit: limit}
}

// Adds an object once.
func (self *templatePack) add(kind string, content []byte) (EvsGitOid, error) {
	oid := evsGitObjectOid(kind, content)
	if self.seen[oid] {
		return oid, nil
	}
	self.seen[oid] = true
	if _, err := self.writer.Add(kind, bytes.NewReader(content), int64(len(content))); err != nil {
		return EvsGitOid{}, err
	}
	if int64(self.limit) < self.writer.ByteCount() {
		return EvsGitOid{}, fmt.Errorf("%w: a branch of more than %d bytes", ErrProgramInvalid, self.limit)
	}
	return oid, nil
}

// The whole pack.
func (self *templatePack) bytes() ([]byte, error) {
	out := &bytes.Buffer{}
	_, err := self.writer.WriteTo(out)
	return out.Bytes(), err
}

// The tree stood with change made, nil where nothing is left in it. Every other entry stays as the commit has it, a
// link and a submodule among them.
func (self *templateObjects) write(ctx context.Context, pack *templatePack, stood *EvsGitOid, change *templateTreeChange) (*EvsGitOid, error) {
	rows := []EvsGitRawEntry{}
	if stood != nil && *stood != EvsGitEmptyTreeOid {
		kind, content, err := self.ReadGitObject(ctx, *stood)
		if err != nil {
			return nil, err
		}
		if kind != evsGitTreeKind {
			return nil, ErrEvsGitObjectInvalid
		}
		if rows, err = EvsGitTreeRead(content); err != nil {
			return nil, err
		}
	}
	entries := map[string]EvsGitTreeEntry{}
	for _, row := range rows {
		entries[string(row.Name)] = EvsGitTreeEntry{Mode: row.CanonMode, Name: row.Name, Oid: row.Oid}
	}
	for name, text := range change.files {
		entry, exists := entries[name]
		if exists && entry.Mode != EvsGitModeFile && entry.Mode != EvsGitModeExecutable && entry.Mode != EvsGitModeFileGroupWritable {
			return nil, fmt.Errorf("%w: a change to %s, which is no ordinary file", ErrProgramInvalid, name)
		}
		if text == nil {
			delete(entries, name)
			continue
		}
		oid, err := pack.add(evsGitBlobKind, []byte(*text))
		if err != nil {
			return nil, err
		}
		if !exists {
			entry = EvsGitTreeEntry{Mode: EvsGitModeFile, Name: []byte(name)}
		}
		entry.Oid = oid
		entries[name] = entry
	}
	for name, below := range change.directories {
		var child *EvsGitOid
		if entry, exists := entries[name]; exists {
			if entry.Mode != EvsGitModeDirectory {
				return nil, fmt.Errorf("%w: a change below %s, which is no directory", ErrProgramInvalid, name)
			}
			child = &entry.Oid
		}
		oid, err := self.write(ctx, pack, child, below)
		if err != nil {
			return nil, err
		}
		if oid == nil {
			delete(entries, name)
			continue
		}
		entries[name] = EvsGitTreeEntry{Mode: EvsGitModeDirectory, Name: []byte(name), Oid: *oid}
	}
	if len(entries) == 0 {
		return nil, nil
	}
	tree := &EvsGitTree{}
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		tree.Entries = append(tree.Entries, entries[name])
	}
	content, err := tree.Encode()
	if err != nil {
		return nil, err
	}
	oid, err := pack.add(evsGitTreeKind, content)
	return &oid, err
}

// Builds the commit. The text of a file this changes must be what the base commit holds, so a guest that showed the
// checks another tree delivers nothing.
func (self *templateObjects) build(ctx context.Context, args *templateCommit) (*templateBuilt, error) {
	if !templateGuestPaths(args.files, args.candidate) || args.message == "" || args.old == "" && 0 < len(args.unpushed) ||
		0 < len(args.unpushed) && args.unpushed[len(args.unpushed)-1] != args.old {
		return nil, ErrProgramInvalid
	}
	baseOid, baseTree, err := self.tree(ctx, args.base)
	if err != nil {
		return nil, err
	}
	paths := maps.Clone(args.files)
	maps.Copy(paths, args.candidate)
	root := &templateTreeChange{}
	built := &templateBuilt{}
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		before, stood := args.files[name]
		after, stands := args.candidate[name]
		if stood == stands && before == after {
			continue
		}
		oid, exists, err := self.file(ctx, baseTree, name)
		if err != nil {
			return nil, err
		}
		if exists != stood || stood && gitBlobOid([]byte(before)) != oid {
			return nil, fmt.Errorf("%w: %s isn't what the base commit holds", ErrProgramStandingNotCovered, name)
		}
		built.files = append(built.files, name)
		if stands {
			root.add(name, &after)
		} else {
			root.add(name, nil)
		}
	}
	if len(built.files) == 0 {
		return nil, fmt.Errorf("%w: a branch that changes nothing", ErrProgramInvalid)
	}
	pack := newTemplatePack(self.settings.PackMaxByteCount)
	tree, err := self.write(ctx, pack, &baseTree, root)
	if err != nil {
		return nil, err
	}
	if tree == nil {
		return nil, fmt.Errorf("%w: a branch that removes every file", ErrProgramInvalid)
	}
	who, err := (&EvsGitIdent{Name: []byte(args.name), Email: []byte(SidecarCommitterEmail(args.clientId)), TimeSeconds: args.now.Unix(), TimeZone: "+0000"}).Encode()
	if err != nil {
		return nil, err
	}
	commit := &EvsGitCommit{TreeOid: *tree, Author: who, Committer: who, Message: []byte(strings.TrimRight(args.message, "\n") + "\n")}
	// a branch nobody answered, with nothing to add, stays at the head it has
	same := false
	if args.old != "" {
		old, oldTree, err := self.tree(ctx, args.old)
		if err != nil {
			return nil, err
		}
		commit.ParentOids = append(commit.ParentOids, old)
		same = args.contained && oldTree == *tree && len(args.unpushed) != 0
	}
	if args.old == "" || !args.contained {
		commit.ParentOids = append(commit.ParentOids, baseOid)
	}
	for _, earlier := range args.unpushed {
		if err := self.addCommit(ctx, pack, earlier); err != nil {
			return nil, err
		}
		built.commits = append(built.commits, earlier)
	}
	head := args.old
	if !same {
		content, err := commit.Encode()
		if err != nil {
			return nil, err
		}
		oid, err := pack.add(evsGitCommitKind, content)
		if err != nil {
			return nil, err
		}
		head = oid.String()
		built.commits = append(built.commits, head)
	}
	raw, err := pack.bytes()
	if err != nil {
		return nil, err
	}
	built.branch = ProgramTemplateBranch{Name: args.branch, Old: args.old, Head: head, Pack: raw}
	built.pack = pack.writer
	return built, nil
}

// Adds an earlier commit of the branch, with what its tree has that none of its parents' trees have. The parents are
// the default branch's commits, which the host holds, and the branch's own earlier ones, which came before it.
func (self *templateObjects) addCommit(ctx context.Context, pack *templatePack, commit string) error {
	oid, err := evsGitOidDecodeHex([]byte(commit))
	if err != nil {
		return err
	}
	kind, content, err := self.ReadGitObject(ctx, oid)
	if err != nil {
		return err
	}
	if kind != evsGitCommitKind {
		return ErrEvsGitObjectInvalid
	}
	tree, parents, err := EvsGitCommitGraph(content)
	if err != nil {
		return err
	}
	known := []EvsGitOid{}
	for _, parent := range parents {
		_, parentTree, err := self.tree(ctx, parent.String())
		if err != nil {
			return err
		}
		known = append(known, parentTree)
	}
	tally := &evsGitTreeTally{settings: DefaultEvsGitTreeSettings(), refusal: ErrProgramInvalid}
	if err := self.addTree(ctx, pack, tally, "", tree, known); err != nil {
		return err
	}
	_, err = pack.add(kind, content)
	return err
}

// Adds the tree whose folder is at prefix and all below it but what one of the known trees holds under the same name. A
// tree goes into the pack after what is below it, so the pack's own bound doesn't end a walk down the guest's folders: the
// tally does.
func (self *templateObjects) addTree(ctx context.Context, pack *templatePack, tally *evsGitTreeTally, prefix string, tree EvsGitOid, known []EvsGitOid) error {
	if pack.seen[tree] || slices.Contains(known, tree) {
		return nil
	}
	trees := []*EvsGitOid{&tree}
	for _, each := range known {
		trees = append(trees, &each)
	}
	content := []byte{}
	sides, err := tally.openTrees(len(prefix), func(oid EvsGitOid) ([]EvsGitRawEntry, error) {
		if oid != tree {
			return evsGitSortedEntries(ctx, self, &oid)
		}
		kind, held, err := self.ReadGitObject(ctx, oid)
		if err != nil {
			return nil, err
		}
		if kind != evsGitTreeKind {
			return nil, ErrEvsGitObjectInvalid
		}
		content = held
		return EvsGitTreeRead(held)
	}, trees...)
	if err != nil {
		return err
	}
	defer tally.leave()
	stood := map[string][]EvsGitRawEntry{}
	for _, entries := range sides[1:] {
		for _, entry := range entries {
			stood[string(entry.Name)] = append(stood[string(entry.Name)], entry)
		}
	}
	for _, row := range sides[0] {
		same := stood[string(row.Name)]
		if row.CanonMode == EvsGitModeGitlink || slices.ContainsFunc(same, func(entry EvsGitRawEntry) bool { return entry.Oid == row.Oid }) {
			continue
		}
		if row.CanonMode != EvsGitModeDirectory {
			kind, content, err := self.ReadGitObject(ctx, row.Oid)
			if err != nil {
				return err
			}
			if kind != evsGitBlobKind {
				return ErrEvsGitObjectInvalid
			}
			if _, err := pack.add(kind, content); err != nil {
				return err
			}
			continue
		}
		below := []EvsGitOid{}
		for _, entry := range same {
			if entry.CanonMode == EvsGitModeDirectory {
				below = append(below, entry.Oid)
			}
		}
		if err := self.addTree(ctx, pack, tally, prefix+string(row.Name)+"/", row.Oid, below); err != nil {
			return err
		}
	}
	_, err = pack.add(evsGitTreeKind, content)
	return err
}

// The blob a tree holds at path, false where no file is there.
func (self *templateObjects) file(ctx context.Context, tree EvsGitOid, path string) (EvsGitOid, bool, error) {
	parts := strings.Split(path, "/")
	at := tree
	for i, name := range parts {
		rows, err := evsGitSortedEntries(ctx, self, &at)
		if err != nil {
			return EvsGitOid{}, false, err
		}
		index := slices.IndexFunc(rows, func(row EvsGitRawEntry) bool { return string(row.Name) == name })
		if index < 0 {
			return EvsGitOid{}, false, nil
		}
		directory := rows[index].CanonMode == EvsGitModeDirectory
		if directory == (i == len(parts)-1) {
			return EvsGitOid{}, false, nil
		}
		at = rows[index].Oid
	}
	return at, true, nil
}

var _ EvsGitPackSpool = (*templatePackSpool)(nil)
