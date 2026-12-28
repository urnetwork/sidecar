//go:build !ios_extension && !sidecar_http

// A template's reads and writes of the member's repositories (DESIGN-COMPUTE §41.6, §41.29), on evs or on a git host
// (program_template_native_place.go). Each is one scratch git repository of this process, its history fetched from where
// the last read stopped and its blobs left where they are until one is asked for:
//
//	read      the tip of the default branch, or an approved commit that its history still holds
//	texts     a file's bytes are fetched only where the caller names it
//	publish   on evs alone, one commit whose tree is the base's with the named files written over it, on a branch under the
//	          template's own prefix; never main, and never moved except forward
//
// Nothing here runs, checks out or executes anything of the repository's, and what a run commits is marked tainted,
// since each run in an enclave has read untrusted input (§7.8).
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
)

// A reason the provider can give a person in place of the general one. It never carries a path of this device, a
// host's answer or a credential.
type programTemplateRefusal struct {
	reason string
	// Passes with time: a way out, a restart or a busy branch. The first run tries again within its limit.
	passing bool
	cause   error
	// What an app says of it, nil where the reason is no choice of the person's (program_template_refusal.go).
	refused *ProgramTemplateRefusedError
}

// The reason in the product's words.
func (self *programTemplateRefusal) Error() string {
	return self.reason
}

// Every refusal is the unavailable provider's, so a caller that tests for that one needs no other case.
func (self *programTemplateRefusal) Unwrap() []error {
	errs := []error{ErrProgramTemplateUnavailable}
	if self.refused != nil {
		errs = append(errs, self.refused)
	}
	if self.cause != nil {
		errs = append(errs, self.cause)
	}
	return errs
}

// A refusal that stays until a person changes something.
func templateRefusal(cause error, format string, args ...any) error {
	return &programTemplateRefusal{reason: fmt.Sprintf(format, args...), cause: cause}
}

// A refusal that another try can clear.
func templatePassing(cause error, format string, args ...any) error {
	return &programTemplateRefusal{reason: fmt.Sprintf(format, args...), cause: cause, passing: true}
}

// The provider's own reason where there is one, else the general answer: a lower layer's words never reach a person.
func templateRefused(err error) error {
	var refusal *programTemplateRefusal
	if errors.As(err, &refusal) {
		return refusal
	}
	return ErrProgramTemplateUnavailable
}

// The copy passed its bound.
var errTemplateBound = errors.New("past the template's byte bound")

// Refuses the write that would pass remaining, so no file is taken in part.
type templateBoundedWriter struct {
	writer    io.Writer
	remaining int64
}

// Writes all of data or none of it.
func (self *templateBoundedWriter) Write(data []byte) (int, error) {
	if self.remaining < int64(len(data)) {
		return 0, errTemplateBound
	}
	self.remaining -= int64(len(data))
	return self.writer.Write(data)
}

// One commit's files, none of their bytes. Immutable once built.
type programTemplateTree struct {
	base string
	root EvsGitOid
	// Each file and link by its path. A submodule is absent, as it is in a clone without them.
	entries map[string]EvsGitRawEntry
}

// The names, sorted.
func (self *programTemplateTree) names() []string {
	return slices.Sorted(maps.Keys(self.entries))
}

// What a program's own branch gets: the base's tree with files written over it.
type programTemplatePublish struct {
	// On evs.
	Place programTemplatePlace
	// Under the template's prefix, ur/<template>/.
	Branch string
	Base   string
	Files  map[string]string
	// The commit's message, whole.
	Message string
}

// The member's repositories as templates read them. Safe for concurrent use.
type programTemplateRepositories struct {
	// The enrolled member's client now, nil where there is none.
	evs      func() *EvsClient
	settings *ProgramSettings
	// Where a hosted repository's unanswered branches are kept, sealed. nil keeps none.
	kept func() (SidecarStore, error)

	stateLock sync.Mutex
	closed    bool
	opened    map[programTemplatePlaceKey]*programTemplateRepository
}

// One scratch repository. Its lock covers a whole read or write, which git's own state needs.
type programTemplateRepository struct {
	settings *ProgramSettings

	stateLock sync.Mutex
	place     programTemplatePlace
	kept      SidecarStore
	dir       string
	client    *EvsClient
	closeFs   func() error
	git       *GitRepository
	// The last commits read, newest last.
	trees []*programTemplateTree
}

// A reader over the client the function answers at each use.
func newProgramTemplateRepositories(evs func() *EvsClient, settings *ProgramSettings) *programTemplateRepositories {
	return &programTemplateRepositories{evs: evs, settings: settings, opened: map[programTemplatePlaceKey]*programTemplateRepository{}}
}

// Removes every scratch repository. A read in progress ends first.
func (self *programTemplateRepositories) Close() error {
	self.stateLock.Lock()
	self.closed = true
	opened := self.opened
	self.opened = map[programTemplatePlaceKey]*programTemplateRepository{}
	self.stateLock.Unlock()
	var err error
	for _, repository := range opened {
		repository.stateLock.Lock()
		err = errors.Join(err, repository.drop())
		repository.stateLock.Unlock()
	}
	return err
}

// The repository's scratch, with its lock held until release. A client of another enrollment starts a new one.
func (self *programTemplateRepositories) open(ctx context.Context, place programTemplatePlace) (*programTemplateRepository, func(), error) {
	client := self.evs()
	if client == nil && place.host == nil {
		return nil, nil, templateRefusal(nil, "This device is not connected to its repositories.")
	}
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		return nil, nil, ErrProgramTemplateUnavailable
	}
	repository := self.opened[place.key()]
	if repository == nil {
		repository = &programTemplateRepository{settings: self.settings}
		self.opened[place.key()] = repository
	}
	self.stateLock.Unlock()
	repository.stateLock.Lock()
	release := repository.stateLock.Unlock
	// a hosted one is read as its connection stands now
	repository.place = place
	if repository.git != nil && repository.client != client {
		if err := repository.drop(); err != nil {
			release()
			return nil, nil, err
		}
	}
	if repository.git == nil {
		if place.host != nil && self.kept != nil {
			kept, err := self.kept()
			if err != nil {
				release()
				return nil, nil, err
			}
			repository.kept = kept
		}
		if err := repository.init(ctx, client); err != nil {
			release()
			return nil, nil, err
		}
	}
	// a close that took the map before this lock was taken must not leave a new directory behind
	self.stateLock.Lock()
	closed := self.closed
	self.stateLock.Unlock()
	if closed {
		err := errors.Join(ErrProgramTemplateUnavailable, repository.drop())
		release()
		return nil, nil, err
	}
	return repository, release, nil
}

// Makes the empty scratch repository, every blob deferred. The caller holds the lock.
func (self *programTemplateRepository) init(ctx context.Context, client *EvsClient) error {
	dir, err := os.MkdirTemp("", "ur-template-")
	if err != nil {
		return err
	}
	fileSystem, closeFs, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		return errors.Join(err, os.RemoveAll(dir))
	}
	self.dir, self.closeFs, self.client = dir, closeFs, client
	if self.place.host != nil {
		repository, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: fileSystem, Branch: string(EvsMainRefName)})
		if err != nil {
			return errors.Join(err, self.drop())
		}
		repository.objects.promisor = &programTemplateHostPromisor{repository: self}
		self.git = repository
		if err := self.restoreKept(); err != nil {
			return errors.Join(err, self.drop())
		}
		return nil
	}
	url := (&GitRemoteUrl{Network: client.args.NetworkId.String(), RepoId: self.place.repoId}).String()
	repository, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: fileSystem, Remote: url, Branch: string(EvsMainRefName)})
	if err == nil {
		repository.state.Lazy = true
		// Nothing is judged here, since no byte is trusted: a template reads these files as untrusted input, and its
		// run and each push of its own are tainted whoever wrote the history.
		trust := func(ctx context.Context, signerSidecarId Id, provenance *EvsPushProvenance) bool { return true }
		err = repository.Connect(&GitEvsArgs{Evs: client, Trust: trust})
	}
	if err != nil {
		return errors.Join(err, self.drop())
	}
	self.git = repository
	return nil
}

// Forgets the scratch repository and removes its directory. The caller holds the lock.
func (self *programTemplateRepository) drop() error {
	var err error
	if self.closeFs != nil {
		err = self.closeFs()
	}
	if self.dir != "" {
		err = errors.Join(err, os.RemoveAll(self.dir))
	}
	self.git, self.client, self.kept, self.closeFs, self.dir, self.trees = nil, nil, nil, nil, "", nil
	return err
}

// The default branch's tip now, nil for a repository without a commit. The caller holds the lock.
func (self *programTemplateRepository) tip(ctx context.Context) (*EvsGitOid, error) {
	if self.place.host == nil {
		return self.fetch(ctx, string(EvsMainRefName))
	}
	tip, err := self.place.host.tip(ctx)
	if err != nil || tip == nil {
		return nil, err
	}
	return tip, self.fetchHosted(ctx, []EvsGitOid{*tip}, false, 1)
}

// Whether the default branch, whose tip was just read, holds the commit. The caller holds the lock.
func (self *programTemplateRepository) published(ctx context.Context, tip, commit EvsGitOid) (bool, error) {
	if self.place.host == nil || tip == commit {
		return self.holds(ctx, tip, commit)
	}
	return self.place.host.published(ctx, commit)
}

// The branch's tip as evs holds it now, nil for none. The caller holds the lock.
func (self *programTemplateRepository) fetch(ctx context.Context, branch string) (*EvsGitOid, error) {
	fetched, err := self.git.Fetch(ctx, []string{branch})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, templatePassing(err, "The repository could not be read.")
	}
	ref := fetched.Refs[0]
	if len(ref.Refused) != 0 {
		return nil, templateRefusal(ErrGitPushRefStopped, "The repository holds a version that this device refused.")
	}
	if ref.Missing {
		return nil, nil
	}
	return ref.Tip, nil
}

// Whether tip's history holds the commit, within the settings' bound. The caller holds the lock.
func (self *programTemplateRepository) holds(ctx context.Context, tip, commit EvsGitOid) (bool, error) {
	seen := map[EvsGitOid]bool{tip: true}
	queue := []EvsGitOid{tip}
	for 0 < len(queue) && len(seen) <= self.settings.TemplateHistoryMaxCount {
		next := queue[0]
		queue = queue[1:]
		if next == commit {
			return true, nil
		}
		view, err := self.git.objects.ReadCommit(ctx, next)
		if err != nil {
			return false, err
		}
		for _, parent := range view.ParentOids {
			if !seen[parent] {
				seen[parent] = true
				queue = append(queue, parent)
			}
		}
	}
	return slices.Contains(queue, commit), nil
}

// The commit's files, read once. The caller holds the lock.
func (self *programTemplateRepository) read(ctx context.Context, commit EvsGitOid) (*programTemplateTree, error) {
	base := commit.String()
	for _, tree := range self.trees {
		if tree.base == base {
			return tree, nil
		}
	}
	view, err := self.git.objects.ReadCommit(ctx, commit)
	if err != nil {
		return nil, err
	}
	tree := &programTemplateTree{base: base, root: view.TreeOid, entries: map[string]EvsGitRawEntry{}}
	settings := DefaultEvsGitTreeSettings()
	settings.FolderCount = self.settings.TemplateTreeFileMaxCount
	tally := &evsGitTreeTally{settings: settings}
	readTree := func(oid EvsGitOid) ([]EvsGitRawEntry, error) { return self.git.objects.ReadTree(ctx, oid) }
	var walk func(oid EvsGitOid, prefix string) error
	walk = func(oid EvsGitOid, prefix string) error {
		sides, err := tally.openTrees(len(prefix), readTree, &oid)
		if errors.Is(err, ErrEvsGitTreeTooLarge) {
			return templateRepositoryRefusal(err, ProgramTemplateRefusedLarge, nil, "The repository has more folders, or folders deeper inside one another, than a template reads.")
		}
		if err != nil {
			return err
		}
		defer tally.leave()
		for _, entry := range sides[0] {
			name := prefix + string(entry.Name)
			switch entry.CanonMode {
			case EvsGitModeDirectory:
				if err := walk(entry.Oid, name+"/"); err != nil {
					return err
				}
				continue
			case EvsGitModeGitlink:
				continue
			}
			if !templatePath(name) {
				return templateRefusal(nil, "The repository has a file name that a template's checks can't take.")
			}
			if self.settings.TemplateTreeFileMaxCount <= len(tree.entries) {
				return templateRepositoryRefusal(nil, ProgramTemplateRefusedLarge, nil, "The repository has more than %d files, the most a template reads.", self.settings.TemplateTreeFileMaxCount)
			}
			tree.entries[name] = entry
		}
		return ctx.Err()
	}
	if err := walk(view.TreeOid, ""); err != nil {
		return nil, err
	}
	// an approved commit and main's tip are read in turn by one preview
	if self.trees = append(self.trees, tree); 2 < len(self.trees) {
		self.trees = slices.Delete(self.trees, 0, 1)
	}
	return tree, nil
}

// The files at an approved commit, which the default branch must still hold, or at its tip where at is "".
func (self *programTemplateRepositories) tree(ctx context.Context, place programTemplatePlace, at string) (*programTemplateTree, error) {
	repository, release, err := self.open(ctx, place)
	if err != nil {
		return nil, err
	}
	defer release()
	tip, err := repository.tip(ctx)
	if err != nil {
		return nil, err
	}
	if tip == nil {
		return nil, templateRepositoryRefusal(nil, ProgramTemplateRefusedEmpty, nil, "The repository has no main branch yet.")
	}
	commit := *tip
	if at != "" {
		if commit, err = evsGitOidDecodeHex([]byte(at)); err != nil {
			return nil, err
		}
		held, err := repository.published(ctx, *tip, commit)
		if err != nil {
			return nil, err
		}
		if !held {
			return nil, templateRefusal(nil, "The commit that this install was approved for is no longer on main.")
		}
	}
	return repository.read(ctx, commit)
}

// The bytes of the named files of a tree, together within the settings' bound.
func (self *programTemplateRepositories) texts(ctx context.Context, place programTemplatePlace, tree *programTemplateTree, names []string) (map[string]string, error) {
	repository, release, err := self.open(ctx, place)
	if err != nil {
		return nil, err
	}
	defer release()
	oids := make([]EvsGitOid, 0, len(names))
	for _, name := range names {
		entry, ok := tree.entries[name]
		if !ok {
			return nil, ErrProgramInvalid
		}
		oids = append(oids, entry.Oid)
	}
	if place.host != nil {
		err = repository.fetchHosted(ctx, oids, true, 1)
	} else {
		err = repository.git.objects.FetchPromised(ctx, oids)
	}
	var refusal *programTemplateRefusal
	if errors.As(err, &refusal) {
		return nil, err
	}
	if err != nil {
		return nil, templatePassing(err, "The repository's files could not be read.")
	}
	texts := map[string]string{}
	remaining := self.settings.TemplateTreeMaxByteCount
	for i, name := range names {
		var text strings.Builder
		size, err := repository.git.objects.CopyBlob(ctx, oids[i], &templateBoundedWriter{writer: &text, remaining: remaining})
		if errors.Is(err, errTemplateBound) {
			return nil, templateRepositoryRefusal(nil, ProgramTemplateRefusedLarge, nil, "The repository is larger than %d MB, the most a template reads.", self.settings.TemplateTreeMaxByteCount/1024/1024)
		}
		if err != nil {
			return nil, err
		}
		remaining -= size
		texts[name] = text.String()
	}
	return texts, nil
}

// One object of the repository by its id, for a caller that holds the bytes to it.
func (self *programTemplateRepositories) object(ctx context.Context, place programTemplatePlace, oid string) (string, []byte, error) {
	id, err := evsGitOidDecodeHex([]byte(oid))
	if err != nil {
		return "", nil, err
	}
	repository, release, err := self.open(ctx, place)
	if err != nil {
		return "", nil, err
	}
	defer release()
	if place.host != nil {
		// a run reads its history commit by commit, so one request brings the next ones too
		if err := repository.fetchHosted(ctx, []EvsGitOid{id}, false, self.settings.TemplateFetchCommitCount); err != nil {
			return "", nil, err
		}
	}
	return repository.git.objects.ReadGitObject(ctx, id)
}

// A branch's tip and its commit, nil where evs holds no such branch.
func (self *programTemplateRepositories) branch(ctx context.Context, place programTemplatePlace, name string) (*GitCommitView, error) {
	if place.host != nil {
		return nil, ErrProgramTemplateUnavailable
	}
	repository, release, err := self.open(ctx, place)
	if err != nil {
		return nil, err
	}
	defer release()
	tip, err := repository.fetch(ctx, name)
	if err != nil || tip == nil {
		return nil, err
	}
	return repository.git.objects.ReadCommit(ctx, *tip)
}

// Whether name is a branch a template owns: ur/<template>/<rest>, never one of a device's own refs.
func templateOwnBranch(name string) bool {
	parts := strings.Split(name, "/")
	if len(parts) < 3 || parts[0] != "ur" || !templatePath(name) || GitCheckRefName(GitBranchPrefix+name) != nil {
		return false
	}
	_, owned := EvsOwnedRefOwner([]byte(name))
	return !owned
}

// Whether name is a branch of this one template's.
func templateBranchOf(template, name string) bool {
	return template != "" && strings.HasPrefix(name, "ur/"+template+"/") && templateOwnBranch(name)
}

// Commits the publication on its branch and answers the commit. A branch that stands already moves forward: its new
// commit has the old tip and the base as parents, and the base's tree with the files over it, so nothing a former
// install left stays in the files. The same publication again changes nothing and answers the standing commit.
func (self *programTemplateRepositories) publish(ctx context.Context, args *programTemplatePublish) (EvsGitOid, error) {
	if args.Place.host != nil || !templateOwnBranch(args.Branch) || args.Message == "" || !templateGuestPaths(args.Files) {
		return EvsGitOid{}, ErrProgramInvalid
	}
	repository, release, err := self.open(ctx, args.Place)
	if err != nil {
		return EvsGitOid{}, err
	}
	defer release()
	base, err := evsGitOidDecodeHex([]byte(args.Base))
	if err != nil {
		return EvsGitOid{}, err
	}
	objects := repository.git.objects
	view, err := objects.ReadCommit(ctx, base)
	if err != nil {
		return EvsGitOid{}, err
	}
	standing, err := repository.read(ctx, base)
	if err != nil {
		return EvsGitOid{}, err
	}
	root := view.TreeOid
	for _, name := range slices.Sorted(maps.Keys(args.Files)) {
		if standing.entries[name].CanonMode == EvsGitModeSymlink {
			// written, its text would become the link's target
			return EvsGitOid{}, templateRefusal(nil, "%s is a link in the repository, which a template doesn't write.", name)
		}
		names, err := evsPathNames(name)
		if err != nil {
			return EvsGitOid{}, err
		}
		content := args.Files[name]
		if root, err = gitTreeWithPath(ctx, objects, root, names, &EvsWriteAtTipArgs{Content: strings.NewReader(content)}); err != nil {
			return EvsGitOid{}, err
		}
	}
	tip, err := repository.fetch(ctx, args.Branch)
	if err != nil {
		return EvsGitOid{}, err
	}
	message := []byte(strings.TrimRight(args.Message, "\n") + "\n")
	parents := []EvsGitOid{base}
	if tip != nil {
		stands, err := objects.ReadCommit(ctx, *tip)
		if err != nil {
			return EvsGitOid{}, err
		}
		if stands.TreeOid == root && stands.Commit != nil && bytes.Equal(stands.Commit.Message, message) {
			return *tip, nil
		}
		held, err := repository.holds(ctx, *tip, base)
		if err != nil {
			return EvsGitOid{}, err
		}
		if parents = []EvsGitOid{*tip}; !held {
			parents = append(parents, base)
		}
	}
	identity := repository.client.args.Identity()
	if identity == nil {
		return EvsGitOid{}, ErrProgramTemplateUnavailable
	}
	ident, err := (&EvsGitIdent{
		Name: []byte("UR template"), Email: []byte(SidecarCommitterEmail(identity.ClientId)),
		TimeSeconds: repository.client.clock.Now().Unix(), TimeZone: "+0000",
	}).Encode()
	if err != nil {
		return EvsGitOid{}, err
	}
	commit, err := objects.WriteCommit(&EvsGitCommit{TreeOid: root, ParentOids: parents, Author: ident, Committer: ident, Message: message})
	if err != nil {
		return EvsGitOid{}, err
	}
	return commit, repository.push(ctx, args.Branch, commit)
}

// Moves the branch to a commit of the scratch repository, forward from where the last fetch left it. The caller holds
// the lock.
func (self *programTemplateRepository) push(ctx context.Context, branch string, commit EvsGitOid) error {
	if err := self.git.refs.Set(GitBranchPrefix+branch, commit); err != nil {
		return err
	}
	_, err := self.git.push(ctx, &GitPushArgs{Branch: branch, RemoteBranch: branch, RunTainted: true}, false)
	var rejected *GitPushRejectedError
	if errors.As(err, &rejected) {
		return templatePassing(err, "The branch %s moved while the run was writing it.", branch)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return templatePassing(err, "The branch %s could not be saved.", branch)
	}
	return nil
}
