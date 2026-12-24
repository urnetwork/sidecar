//go:build !ios_extension && !sidecar_http

// A worktree whose one remote is a repository on an outside git host (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner
// decision 1146): clone, fetch, and the files a clone left to be read later. The rest of the bundled git doesn't know
// the difference.
//
//	connect   a command's caller hands over what gitHostOpen needs (GitHostRemoteArgs), and nothing is dialed until a
//	          command needs the host. Without them a worktree with an outside remote doesn't open
//	store     the repository's own store on this device, found by its name, which every worktree of it borrows
//	          (git_borrow.go). A device that can keep none can't use outside repositories
//	fetch     one session a fetch: the refs, then one pack, with the history alone. In order: the pack stands, the files
//	          to read later are noted, the worktree's tips are registered, then its refs move, so an app that ends in
//	          between leaves what the next fetch finds or takes away
//	files     read in one session for all that a command needs, each by an id one of this repository's trees names
//	taint     gitHostOpen taints the run before the host's first byte, and the worktree is marked before anything of
//	          it stands, so a later run that reads the worktree is tainted too

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// A device, or a worktree, that can't keep an outside repository.
var ErrGitHostNoStore = errors.New("git: this device can't keep repositories from outside hosts")

// Work of an outside repository that its host doesn't have: a push there is the person's to approve, so nothing saves it
// by itself.
var ErrGitHostUnpushed = errors.New("git: work for an outside git host isn't pushed yet")

// A command run where the person's outside hosts aren't reached.
var ErrGitHostNone = errors.New("git: repositories on outside git hosts can't be used here")

// How a command reaches a worktree's outside remote.
type GitHostRemoteArgs struct {
	// What gitHostOpen works with, the program and the push left out.
	open gitHostOpenArgs
	// The repository's name (GitHostAddress.Name), and the outside repositories the run's session has opened.
	name string
	read func() ([]string, error)
	// Where this repository's store is on this device, nil for nowhere.
	place gitStorePlace
	// The worktree's directory on this host, absolute, and whether it goes with an agent's workspace.
	directory string
	temporary bool
	// Asks the person where the run may not open the repository yet, and answers once it may. Called before each session,
	// so a command that needs nothing of the host asks nothing.
	permit func(ctx context.Context) error
	// Marks the worktree as holding what outsiders wrote, before anything of it stands.
	mark func() error
	// Taints the run for an object of the store that no history of the worktree reaches; nil refuses it.
	taint GitFetchTaint
}

// How the name of an outside repository's store begins, among the network's own.
const gitHostStorePrefix = "outside-"

// The name of an outside repository's store: of its whole name, so two repositories never share one.
func gitHostStoreName(name string) string {
	sum := sha256.Sum256([]byte(name))
	return gitHostStorePrefix + hex.EncodeToString(sum[:16])
}

// Whether a worktree's remote is a repository on an outside host.
func gitHostRemote(remote string) bool {
	return remote != "" && !strings.HasPrefix(remote, gitRemoteScheme)
}

// A worktree's remote in its one written form.
func gitRemoteWritten(remote string) (string, error) {
	if gitHostRemote(remote) {
		// ConnectHost and the grammar hold it to its form
		return remote, nil
	}
	parsed, err := ParseGitRemoteUrl(remote)
	if err != nil {
		return "", err
	}
	return parsed.String(), nil
}

// The directory a clone of an outside address makes, as stock git names it: the last part of its path. "" for none a
// directory may be called.
func gitHostDirectory(address string) string {
	name := strings.TrimSuffix(strings.TrimRight(address, "/"), ".git")
	if at := strings.LastIndexAny(name, "/:"); 0 <= at {
		name = name[at+1:]
	}
	if gitCheckPath(name, 0) != nil {
		return ""
	}
	return name
}

// The address as a worktree keeps it: the short form where it says everything.
func (self *GitHostAddress) Url() string {
	if self.Port == 0 && !strings.HasPrefix(self.Path, "/") {
		return self.User + "@" + self.Host + ":" + self.Path
	}
	return "ssh://" + self.User + "@" + self.HostName() + "/" + strings.TrimPrefix(self.Path, "/")
}

// Connects the repository to its outside remote for this command's fetches and the files left to read.
func (self *GitRepository) ConnectHost(args *GitHostRemoteArgs) error {
	if args == nil || args.open.Address != self.state.Remote {
		return ErrGitNotConnected
	}
	if args.place == nil {
		return ErrGitHostNoStore
	}
	self.host = args
	return self.borrowAt(args.place, args.directory, args.temporary, args.taint)
}

// Lists the remote's refs, the person asked first where they are to be.
func (self *GitRepository) listHostRefs(ctx context.Context) (*gitHostRefs, error) {
	if err := self.host.permit(ctx); err != nil {
		return nil, err
	}
	return gitHostListRefs(ctx, &self.host.open)
}

// Takes the store for a command that writes, which an outside remote's worktree can't do without.
func (self *GitRepository) holdHostStore(ctx context.Context) (func(), error) {
	borrows, release, err := self.holdStore(ctx)
	if err != nil {
		return nil, err
	}
	if !borrows {
		release()
		return nil, ErrGitHostNoStore
	}
	return release, nil
}

// The commits this worktree has from its remote, for the host to send what is new. Of a ref whose history the store lost,
// everything is asked for again.
func (self *GitRepository) hostHave(ctx context.Context) ([]EvsGitOid, error) {
	tracked, err := self.refs.List(GitRemotePrefix)
	if err != nil {
		return nil, err
	}
	have := []EvsGitOid{}
	for _, ref := range tracked {
		if slices.Contains(self.borrow.state.Refill, ref.Name) {
			continue
		}
		if held, err := self.objects.lent.has(ref.Oid); err != nil {
			return nil, err
		} else if held && !slices.Contains(have, ref.Oid) {
			have = append(have, ref.Oid)
		}
	}
	return have, nil
}

// Reads the branches named from the outside remote: nil for those the worktree follows, or for the host's own first
// branch where it follows none.
func (self *GitRepository) fetchHost(ctx context.Context, branches []string) (*GitFetchResult, error) {
	if self.host == nil {
		return nil, ErrGitNotConnected
	}
	// the store's lock is not held while a person is waited for
	if err := self.host.permit(ctx); err != nil {
		return nil, err
	}
	if err := self.settle(ctx); err != nil {
		return nil, err
	}
	release, err := self.holdHostStore(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if branches == nil {
		if branches, err = self.followedBranches(); err != nil {
			return nil, err
		}
	}
	for _, branch := range branches {
		if err := GitCheckRefName(GitBranchPrefix + branch); err != nil {
			return nil, err
		}
	}
	have, err := self.hostHave(ctx)
	if err != nil {
		return nil, err
	}
	if err := self.host.mark(); err != nil {
		return nil, err
	}
	first := len(branches) == 0
	empty := false
	taken := &gitHostTaken{}
	fetched, err := gitHostFetch(ctx, &self.host.open, func(listed *gitHostRefs) (*gitHostWant, error) {
		want := &gitHostWant{Have: have, WithoutFiles: self.state.Lazy}
		if first && listed.Head != "" {
			branches = []string{strings.TrimPrefix(listed.Head, GitBranchPrefix)}
		}
		if empty = len(listed.Refs) == 0; empty {
			return want, nil
		}
		if len(branches) == 0 {
			// a host whose own branch isn't there: the person names one
			return nil, ErrGitHostNoRef
		}
		for _, branch := range branches {
			want.Refs = append(want.Refs, GitBranchPrefix+branch)
		}
		return want, nil
	}, nil, func(pack io.Reader, fetched *gitHostFetched) (err error) {
		taken, err = self.objects.lent.takeHostPack(ctx, self.host.open.Settings, pack, fetched)
		return err
	})
	if err != nil {
		return nil, err
	}
	for _, oid := range taken.files {
		if err := self.promises.record(&EvsGitBlobLocator{Oid: oid, Version: gitHostPromiseVersion}); err != nil {
			return nil, err
		}
	}
	if err := self.promises.finish(self.objects.here); err != nil {
		return nil, err
	}
	result := &GitFetchResult{Tainted: true}
	tips := []EvsGitOid{}
	for _, branch := range branches {
		moved := &GitFetchedRef{Branch: branch, Missing: empty}
		if moved.OldTip, err = self.refs.Read(GitRemotePrefix + branch); err != nil {
			return nil, err
		}
		if moved.Tip = fetched.Listed.Oid(GitBranchPrefix + branch); moved.Tip != nil {
			tips = append(tips, *moved.Tip)
		}
		result.Refs = append(result.Refs, moved)
	}
	if err := self.registerPushed(ctx, tips); err != nil {
		return nil, err
	}
	testHookBarrier("git.host_fetch_registered", "")
	refilled := []string{}
	for _, moved := range result.Refs {
		if moved.Tip == nil {
			continue
		}
		refilled = append(refilled, GitRemotePrefix+moved.Branch)
		if gitOidEqual(moved.Tip, moved.OldTip) {
			continue
		}
		self.objects.admission.add(*moved.Tip)
		if err := self.refs.Update(GitRemotePrefix+moved.Branch, *moved.Tip, moved.OldTip); err != nil {
			return nil, err
		}
	}
	return result, self.refilled(refilled)
}

// What marks a file an outside host is to be asked for, where an evs push's version stands: the ids name everything.
const gitHostPromiseVersion = 1

// Reads the files among oids that were left on the host, all in one session.
func (self *GitRepository) fetchHostFiles(ctx context.Context, store *GitObjectStore, oids []EvsGitOid) error {
	wanted, asked := []EvsGitOid{}, map[EvsGitOid]struct{}{}
	for _, oid := range oids {
		if _, twice := asked[oid]; !twice && !store.here(oid) && self.promises.promised(oid) {
			asked[oid] = struct{}{}
			wanted = append(wanted, oid)
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	if self.host == nil {
		return ErrGitNotConnected
	}
	if err := self.host.permit(ctx); err != nil {
		return err
	}
	release, err := self.holdHostStore(ctx)
	if err != nil {
		return err
	}
	defer release()
	if _, err := gitHostFetch(ctx, &self.host.open, func(*gitHostRefs) (*gitHostWant, error) {
		return &gitHostWant{Files: wanted}, nil
	}, self.promises.promised, func(pack io.Reader, fetched *gitHostFetched) error {
		_, err := store.lent.takeHostPack(ctx, self.host.open.Settings, pack, fetched)
		return err
	}); err != nil {
		return err
	}
	for _, oid := range wanted {
		if !store.here(oid) {
			return fmt.Errorf("%w: a file the host was asked for", ErrEvsGitObjectMissing)
		}
	}
	return nil
}
