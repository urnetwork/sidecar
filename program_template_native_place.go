//go:build !ios_extension && !sidecar_http

// Where a template's repository is (DESIGN-COMPUTE §41.7, §41.29): the member's own on evs, named by its id, or one on
// a git host, named as its host names it, acme/api, and read through one connection of the person's. Both are read the
// same way, as one scratch repository of this process (program_template_native_repository.go). They differ in what
// writes them:
//
//	evs    a commit moves a branch of the template's own, as any member's push does
//	host   nothing here writes to it. A branch leaves only as a pull request's, under the approval that covers it
//	       (program_template_pull.go), and one no person has answered for is kept sealed on the runner
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

// A repository on a git host through one connection. Its methods are for one goroutine at a time.
type programTemplateGitHost interface {
	// The connection's entry.
	connection() Id
	// The repository as its host names it, acme/api.
	name() string
	// Whether the host runs the workflows a template writes.
	actions() bool
	// Refuses, in the product's words, a repository that a branch and its pull request can't be sent to.
	writable(ctx context.Context) error
	// The default branch's head now, nil for a repository without a commit.
	tip(ctx context.Context) (*EvsGitOid, error)
	// Whether the default branch holds the commit.
	published(ctx context.Context, commit EvsGitOid) (bool, error)
	// Takes objects with what is below them into the store, through a file of its own in dir.
	fetch(ctx context.Context, dir string, args *programTemplateHostFetch) error
}

// What one request to a host asks for.
type programTemplateHostFetch struct {
	store serviceGitStore
	wants []EvsGitOid
	// The wants are files' own bytes.
	files bool
	// How many commits back it goes from a commit asked for, one for the commit alone.
	depth int
}

// One of the two. The zero place is none.
type programTemplatePlace struct {
	repoId Id
	host   programTemplateGitHost
}

// A place's identity, the same for two reads of one repository.
type programTemplatePlaceKey struct {
	repoId     Id
	connection Id
	name       string
}

// See programTemplatePlaceKey.
func (self programTemplatePlace) key() programTemplatePlaceKey {
	if self.host == nil {
		return programTemplatePlaceKey{repoId: self.repoId}
	}
	return programTemplatePlaceKey{connection: self.host.connection(), name: self.host.name()}
}

// The connection a hosted repository is read through, zero for one on evs.
func (self programTemplatePlace) connection() Id {
	if self.host == nil {
		return Id{}
	}
	return self.host.connection()
}

// Whether name is a repository as a git host names it: owner/name, each part of what hosts allow in one.
func templateHostedName(name string) bool {
	owner, repository, ok := strings.Cut(name, "/")
	part := func(text string) bool {
		return text != "" && text != "." && text != ".." && !strings.HasPrefix(text, "-") && !strings.HasSuffix(text, ".git") &&
			strings.IndexFunc(text, func(c rune) bool {
				return !(c == '-' || c == '_' || c == '.' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z')
			}) < 0
	}
	return ok && len(name) <= 255 && part(owner) && part(repository)
}

// The repository a template names: a member's own by its id, as every other surface writes it, else one on a git host.
func (self *programTemplateNative) place(ctx context.Context, repository string) (programTemplatePlace, error) {
	if id, err := ParseId(repository); err == nil && id != (Id{}) && id.String() == repository {
		return programTemplatePlace{repoId: id}, nil
	}
	if !templateHostedName(repository) {
		return programTemplatePlace{}, templateRepositoryRefusal(nil, ProgramTemplateRefusedName, nil, "Name a repository of yours by its id, or one on your git host by its owner and name, as in acme/api.")
	}
	host, err := self.hosted(ctx, repository)
	if err != nil {
		return programTemplatePlace{}, err
	}
	return programTemplatePlace{host: host}, nil
}

// The objects of a hosted repository that its scratch doesn't hold are the host's to give. What comes is held to its id
// as it is written, so a host can hold back an object and never replace one.
type programTemplateHostPromisor struct {
	repository *programTemplateRepository
}

var _ gitPromisor = (*programTemplateHostPromisor)(nil)

// Any object may be the host's.
func (self *programTemplateHostPromisor) promised(oid EvsGitOid) bool {
	return true
}

// See gitPromisor.
func (self *programTemplateHostPromisor) fetch(ctx context.Context, store *GitObjectStore, oids []EvsGitOid) error {
	return self.repository.fetchHosted(ctx, oids, false, 1)
}

// Asks the host for the objects the scratch lacks. The caller holds the lock.
func (self *programTemplateRepository) fetchHosted(ctx context.Context, oids []EvsGitOid, files bool, depth int) error {
	wants := []EvsGitOid{}
	for _, oid := range oids {
		if !self.git.objects.Local(oid) && !slices.Contains(wants, oid) {
			wants = append(wants, oid)
		}
	}
	if len(wants) == 0 {
		return nil
	}
	if err := self.place.host.fetch(ctx, self.dir, &programTemplateHostFetch{store: self.git.objects, wants: wants, files: files, depth: max(depth, 1)}); err != nil {
		return err
	}
	for _, oid := range wants {
		if !self.git.objects.Local(oid) {
			return ErrEvsGitObjectMissing
		}
	}
	return nil
}

// A branch of a hosted repository that no person has answered for yet, as the runner keeps it.
type programTemplateKeptBranch struct {
	Name string `json:"name"`
	Head string `json:"head"`
	// The packs that made it, oldest first, each holding only what the one before and the host lack.
	Packs [][]byte `json:"packs"`
}

// The kept branches of one hosted repository, the least recently kept first.
type programTemplateKeptBranches struct {
	Branches []programTemplateKeptBranch `json:"branches"`
}

// The sealed store's name for a repository's kept branches, which says nothing of the repository.
func (self programTemplatePlaceKey) keptName() string {
	digest := sha256.Sum256([]byte("ur template branches\x00" + self.connection.String() + "\x00" + self.name))
	return hex.EncodeToString(digest[:])
}

// The repository's kept branches, none for a file that isn't there. One that doesn't read is as good as gone: each
// branch in it was unsent work, which the next run makes again.
func (self *programTemplateRepository) readKept() (*programTemplateKeptBranches, error) {
	kept := &programTemplateKeptBranches{}
	if self.kept == nil {
		return kept, nil
	}
	reader, err := self.kept.Open(self.place.key().keptName())
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return kept, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, 2*self.settings.TemplateTreeMaxByteCount+1))
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(data, kept) != nil {
		return &programTemplateKeptBranches{}, nil
	}
	return kept, nil
}

// Puts the objects of the kept branches back into a new scratch repository.
func (self *programTemplateRepository) restoreKept() error {
	kept, err := self.readKept()
	if err != nil {
		return err
	}
	for _, branch := range kept.Branches {
		for _, pack := range branch.Packs {
			if err := templateReadPack(pack, self.settings.templateDelivery(), func(kind string, content []byte) error {
				_, err := self.git.objects.WriteGitObject(kind, content)
				return err
			}); err != nil {
				// the next run finds the branch gone and starts over
				break
			}
		}
	}
	return nil
}

// Keeps a branch of a hosted repository on this runner, sealed, from its Old head to its new one. The caller holds the
// lock. Nothing of it reaches the host before the person's answer, and the oldest gives way past the settings' count.
func (self *programTemplateRepository) keepHosted(ctx context.Context, branch *ProgramTemplateBranch, head EvsGitOid) error {
	if self.kept == nil {
		return templateRefusal(nil, "A branch of a repository on a git host is kept in the agents' enclave alone.")
	}
	branches, err := self.readKept()
	if err != nil {
		return err
	}
	index := slices.IndexFunc(branches.Branches, func(kept programTemplateKeptBranch) bool { return kept.Name == branch.Name })
	next := programTemplateKeptBranch{Name: branch.Name, Head: branch.Head}
	if 0 <= index {
		stands := branches.Branches[index]
		if stands.Head == branch.Head {
			return nil
		}
		if stands.Head != branch.Old {
			return templatePassing(nil, "The branch %s moved while the run was working.", branch.Name)
		}
		next.Packs = stands.Packs
		branches.Branches = slices.Delete(branches.Branches, index, index+1)
	}
	if err := templateReadPack(branch.Pack, self.settings.templateDelivery(), func(kind string, content []byte) error {
		_, err := self.git.objects.WriteGitObject(kind, content)
		return err
	}); err != nil {
		return err
	}
	view, err := self.git.objects.ReadCommit(ctx, head)
	if err != nil {
		return err
	}
	if branch.Old != "" && !slices.ContainsFunc(view.ParentOids, func(parent EvsGitOid) bool { return parent.String() == branch.Old }) {
		return templateRefusal(nil, "The branch %s only moves forward.", branch.Name)
	}
	next.Packs = append(slices.Clone(next.Packs), slices.Clone(branch.Pack))
	branches.Branches = append(branches.Branches, next)
	if over := len(branches.Branches) - max(self.settings.TemplateKeptBranchMaxCount, 1); 0 < over {
		branches.Branches = slices.Delete(branches.Branches, 0, over)
	}
	data, err := json.Marshal(branches)
	if err != nil {
		return err
	}
	if self.settings.TemplateTreeMaxByteCount < int64(len(data)) {
		return templateRefusal(nil, "The branches kept for this repository are larger than %d MB. Answer the pull requests that wait for you.", self.settings.TemplateTreeMaxByteCount/1024/1024)
	}
	writer, err := self.kept.Create(self.place.key().keptName())
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}
