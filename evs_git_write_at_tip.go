//go:build !ios_extension && !sidecar_http

// WriteAtTip with no local tier (Appendix D's §11.11 row, CA-63; §16.2's evs_write and evs_delete on a git-mode ref;
// owner decisions 81, 141; D-EVS-22; GIT-M13-03): head mode, and a desktop daemon with no system git, commit the one
// path on the ref's tip through the bundled git and publish it, where §16.2 had them answer EVS_GIT_REF:
//
//	store    a scratch repository under the client's temporary directory, made for the try and removed after it: the
//	         ref fetched into it with every blob deferred, so only trees and commits are rebuilt and no file's content
//	         is read. Nothing of it reaches the run, which is answered the push's id and versions alone, so the fetch
//	         judges no push's provenance and taints nothing
//	check    each try only while the path's newest version on evs is still base_version, 0 for a path that does not
//	         stand, so a write never lands over a change it did not see (ErrEvsPathMoved)
//	commit   the tip's tree with the one path written or removed (a file in the way of a directory replaced, as
//	         git's update-index --replace does, and a directory left empty dropped), built through the strict codecs
//	         on the tip: author and committer the agent label as name and <client_id>@ur.invalid as email, so the
//	         commit is one of this sidecar's new commits by 8.2.3's rule, dated by the client's clock, as the local
//	         tier's commit is (evs_local_write.go); the file's blob streamed into the store from the content's reader,
//	         its size checked against ReceiveBlobMaxByteCount before a byte is read, never held whole (owner decision
//	         815)
//	publish  the bundled git's push (git_push.go), the publish's core under the tip CAS, its sealed provenance the
//	         writing run's tainted bit and agent
//	answers  ok: the version Lookup then finds; the tip moved: the commit built again on the newer one, at most
//	         WriteAtTipTryCount tries in all, then ErrEvsGitWriteRefused wrapping ErrEvsGitTipMoved; an attempt whose
//	         outcome the try could not learn: ErrEvsGitOutcomePending; anything else ErrEvsGitWriteRefused wrapping
//	         the refusal
//
// Only a shared branch is written so, as the local tier's: an owned ref answers from its queue, and a tag takes no
// update past its creation. Each try replays the ref's history into its scratch store: a store kept per repo across
// calls, on the device's storage (QD-641), is not built (incomplete). The scratch store lives in EvsClientArgs'
// TemporaryDirectory, which is the instance's own and is emptied as it opens, so a killed try leaves nothing: one over
// the client's sealed store is not built (incomplete). A refusal names no path or content (I-13).
//
// On every leg but the forwarding role's and the page Worker's (GIT-M13-08 brings the page leg). Safe for concurrent
// use: the tip CAS orders tries against every other publisher of the ref.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

// A git-mode write whose commit would change nothing: the path holds that content already, or a removal names a
// path the tip's tree lacks.
var ErrEvsGitWriteUnchanged = errors.New("evs: a git-mode write that changes nothing")

// The refs only the daemon names, never a client: no write and no client's update (plan-EVS1-ref-name-bytes#3(2)).
var evsGitReservedBranchNames = [][]byte{[]byte("erasure"), []byte("ur/index"), []byte("ur/lfs")}

// What every WriteAtTip refuses before anything is read, the ref's name bytes it writes, main for none: a write's
// fields, and a ref that is reserved, owned or a tag's.
func evsCheckWriteAtTip(settings *EvsSettings, args *EvsWriteAtTipArgs) ([]byte, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no write", ErrEvsWriteInvalid)
	}
	if _, err := evsPathNames(args.Path); err != nil {
		return nil, err
	}
	switch {
	case args.Remove && args.Content != nil:
		return nil, fmt.Errorf("%w: a removal with content", ErrEvsWriteInvalid)
	case !args.Remove && args.Content == nil:
		return nil, fmt.Errorf("%w: a write with no content", ErrEvsWriteInvalid)
	case args.Content != nil && args.Content.Size() < 0:
		return nil, fmt.Errorf("%w: content of a negative size", ErrEvsWriteInvalid)
	case args.Content != nil && settings.ReceiveBlobMaxByteCount < args.Content.Size():
		// by the content's size alone, before a byte of it is read
		return nil, fmt.Errorf("%w: content past the largest file", ErrEvsWriteInvalid)
	case args.Mode != 0 && !evsFileModeValid(args.Mode):
		return nil, fmt.Errorf("%w: mode %o is no file's", ErrEvsWriteInvalid, args.Mode)
	}
	refName := args.RefName
	if refName == nil {
		refName = EvsMainRefName
	}
	for _, reserved := range evsGitReservedBranchNames {
		if bytes.Equal(refName, reserved) {
			return nil, fmt.Errorf("%w: a ref only the daemon names", ErrEvsWriteInvalid)
		}
	}
	if _, owned := EvsOwnedRefOwner(refName); owned || bytes.HasPrefix(refName, []byte(evsOwnedRefPrefix)) {
		return nil, fmt.Errorf("%w: an owned ref answers from its queue before evs", ErrEvsWriteNotBuilt)
	}
	if strings.HasPrefix(EvsGitRefOfName(refName), evsGitTagPrefix) {
		return nil, fmt.Errorf("%w: a tag takes no write", ErrEvsWriteInvalid)
	}
	return refName, nil
}

// Whether git takes label as a committer's name: not empty, no mark or line break, no space at either end.
func evsGitCommitterNameValid(label string) bool {
	return label != "" && !strings.ContainsAny(label, "<>\n\x00") && strings.TrimSpace(label) == label
}

// Whether the path's newest version on the ref, a standing file's or its removal's, 0 for a path never written, is the
// one the write was made on, by the push the write names, if any: what a try holds to its base version.
func (self *EvsRepo) pathAtBase(ctx context.Context, refName []byte, args *EvsWriteAtTipArgs) (bool, error) {
	history, err := self.History(ctx, &EvsReadArgs{RefName: refName, Path: args.Path, Fresh: true})
	if errors.Is(err, ErrEvsPathAbsent) {
		return args.BaseVersion == 0, nil
	}
	if err != nil {
		return false, err
	}
	if len(history.Versions) == 0 {
		return args.BaseVersion == 0, nil
	}
	newest := history.Versions[0]
	return newest.Version == args.BaseVersion && (args.BasePushId == nil || *args.BasePushId == newest.PushId), nil
}

// Commits a path's write or removal on a shared git-mode ref's tip through the bundled git: see the file header.
func (self *EvsRepo) writeAtTipBundled(ctx context.Context, args *EvsWriteAtTipArgs) (*EvsWriteAtTipResult, error) {
	refName, err := evsCheckWriteAtTip(self.client.settings, args)
	if err != nil {
		return nil, err
	}
	if !evsGitCommitterNameValid(args.AgentLabel) {
		return nil, fmt.Errorf("%w: an agent label git takes as no committer name", ErrEvsWriteInvalid)
	}
	if err := GitCheckRefName(GitBranchPrefix + string(refName)); err != nil {
		return nil, fmt.Errorf("%w: a ref the bundled git takes as no branch", ErrEvsWriteInvalid)
	}
	identity := self.client.args.Identity()
	if identity == nil {
		return nil, fmt.Errorf("%w: no identity to commit as", ErrEvsWriteInvalid)
	}
	lookupArgs := &EvsLookupArgs{RefName: refName, Path: args.Path, BaseVersion: args.BaseVersion, BasePushId: args.BasePushId, Remove: args.Remove}
	if !args.Remove {
		oid, err := evsGitBlobOidOf(args.Content)
		if err != nil {
			return nil, err
		}
		lookupArgs.GitOid = &oid
	}
	tries := max(1, self.client.settings.WriteAtTipTryCount)
	for try := 0; try < tries; try += 1 {
		atBase, err := self.pathAtBase(ctx, refName, args)
		if err != nil {
			return nil, err
		}
		if !atBase {
			return nil, ErrEvsPathMoved
		}
		commit, err := self.writeAtTipTry(ctx, refName, args, identity.ClientId)
		rejected := (*GitPushRejectedError)(nil)
		switch {
		case errors.As(err, &rejected):
			// the tip moved: the next try builds on the newer one, while the path stays at its base
			continue
		case err != nil:
			return nil, err
		}
		found, err := self.Lookup(ctx, lookupArgs)
		if err != nil {
			return nil, err
		}
		if found.State != EvsLookupFound {
			return nil, fmt.Errorf("%w: a committed write the path's versions do not show", ErrEvsLookupUnknown)
		}
		return &EvsWriteAtTipResult{
			PushId: found.Version.PushId, Version: found.Version.CommitVersion, PathVersion: found.Version.Version,
			Commit: commit,
		}, nil
	}
	return nil, fmt.Errorf("%w: %w on each of %d tries", ErrEvsGitWriteRefused, ErrEvsGitTipMoved, tries)
}

// One try: the scratch repository, the ref fetched with its blobs deferred, the commit on its tip and its push. A
// moved tip answers the push's GitPushRejectedError; every other failure is answered as the file header's answers
// row says.
func (self *EvsRepo) writeAtTipTry(ctx context.Context, refName []byte, args *EvsWriteAtTipArgs, clientId Id) (EvsGitOid, error) {
	dir, err := os.MkdirTemp(self.client.args.TemporaryDirectory, "ur-write-at-tip-")
	if err != nil {
		return EvsGitOid{}, err
	}
	defer os.RemoveAll(dir)
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		return EvsGitOid{}, err
	}
	defer closeFileSystem()
	branch := string(refName)
	url := (&GitRemoteUrl{Network: self.client.args.NetworkId.String(), RepoId: self.repoId}).String()
	repository, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: fileSystem, Remote: url, Branch: branch})
	if err != nil {
		return EvsGitOid{}, err
	}
	// every blob deferred, and nothing judged: no byte of what the fetch rebuilds reaches the run
	repository.state.Lazy = true
	trustTrees := func(ctx context.Context, signerSidecarId Id, provenance *EvsPushProvenance) bool { return true }
	if err := repository.Connect(&GitEvsArgs{Evs: self.client, Trust: trustTrees}); err != nil {
		return EvsGitOid{}, err
	}
	fetched, err := repository.Fetch(ctx, []string{branch})
	if err != nil {
		return EvsGitOid{}, err
	}
	// a ref a refused version stopped is refused by the push, which reads the replay state this fetch kept
	tip := fetched.Refs[0].Tip
	tree := EvsGitEmptyTreeOid
	parents := []EvsGitOid{}
	if tip != nil {
		view, err := repository.objects.ReadCommit(ctx, *tip)
		if err != nil {
			return EvsGitOid{}, err
		}
		tree, parents = view.TreeOid, []EvsGitOid{*tip}
	}
	names, err := evsPathNames(args.Path)
	if err != nil {
		return EvsGitOid{}, err
	}
	next, err := gitTreeWithPath(ctx, repository.objects, tree, names, args)
	if err != nil {
		return EvsGitOid{}, err
	}
	if next == tree {
		return EvsGitOid{}, ErrEvsGitWriteUnchanged
	}
	message := args.Message
	if message == "" {
		message = "evs_write"
		if args.Remove {
			message = "evs_delete"
		}
	}
	if !strings.HasSuffix(message, "\n") {
		message += "\n"
	}
	ident, err := (&EvsGitIdent{
		Name: []byte(args.AgentLabel), Email: []byte(SidecarCommitterEmail(clientId)),
		TimeSeconds: self.client.clock.Now().Unix(), TimeZone: "+0000",
	}).Encode()
	if err != nil {
		return EvsGitOid{}, fmt.Errorf("%w: an agent label git takes as no committer name", ErrEvsWriteInvalid)
	}
	commit, err := repository.objects.WriteCommit(&EvsGitCommit{
		TreeOid: next, ParentOids: parents, Author: ident, Committer: ident, Message: []byte(message),
	})
	if err != nil {
		return EvsGitOid{}, err
	}
	if err := repository.refs.Update(GitBranchPrefix+branch, commit, nil); err != nil {
		return EvsGitOid{}, err
	}
	_, err = repository.push(ctx, &GitPushArgs{
		Branch: branch, RemoteBranch: branch, RunTainted: args.Tainted, AgentId: args.AgentId,
	}, false)
	rejected := (*GitPushRejectedError)(nil)
	switch {
	case errors.As(err, &rejected):
		return EvsGitOid{}, err
	case err != nil:
		refId, refIdErr := self.resolveRefId(ctx, refName, nil)
		if refIdErr == nil {
			if pending, journalErr := repository.journal().holds(refId); journalErr == nil && pending {
				// an attempt was sent and no answer came: the history decides, and this scratch store keeps nothing
				return EvsGitOid{}, fmt.Errorf("%w: %w", ErrEvsGitOutcomePending, err)
			}
		}
		return EvsGitOid{}, fmt.Errorf("%w: %w", ErrEvsGitWriteRefused, err)
	}
	return commit, nil
}

// The tree root with the file at names written (args' content and mode, the path's own mode where args names none,
// else a regular file's) or removed, each tree on the way written through the strict codec: a file standing where a
// directory goes is replaced, and a directory a removal leaves empty is dropped, as git's index writes them.
func gitTreeWithPath(ctx context.Context, store *GitObjectStore, root EvsGitOid, names [][]byte, args *EvsWriteAtTipArgs) (EvsGitOid, error) {
	var edit func(tree *EvsGitOid, depth int) (*EvsGitOid, error)
	edit = func(tree *EvsGitOid, depth int) (*EvsGitOid, error) {
		entries := []EvsGitRawEntry{}
		if tree != nil {
			read, err := store.ReadTree(ctx, *tree)
			if err != nil {
				return nil, err
			}
			entries = read
		}
		name := names[depth]
		at := slices.IndexFunc(entries, func(entry EvsGitRawEntry) bool { return bytes.Equal(entry.Name, name) })
		var replaced *EvsGitTreeEntry
		if depth == len(names)-1 {
			if args.Remove {
				if at < 0 || entries[at].CanonMode == EvsGitModeDirectory {
					// nothing of this name is a file here: the removal changes nothing
					return tree, nil
				}
			} else {
				mode := args.Mode
				if mode == 0 {
					mode = EvsGitModeFile
					if 0 <= at && evsFileModeValid(entries[at].CanonMode) && entries[at].CanonMode != EvsGitModeGitlink {
						mode = entries[at].CanonMode
					}
				}
				// streamed from the content's first byte, held to its size
				content := NewBlobReader(args.Content)
				oid, err := store.WriteBlob(content, args.Content.Size())
				content.Close()
				if err != nil {
					return nil, err
				}
				replaced = &EvsGitTreeEntry{Mode: mode, Name: name, Oid: oid}
			}
		} else {
			var below *EvsGitOid
			if 0 <= at && entries[at].CanonMode == EvsGitModeDirectory {
				oid := entries[at].Oid
				below = &oid
			}
			if below == nil && args.Remove {
				return tree, nil
			}
			child, err := edit(below, depth+1)
			if err != nil {
				return nil, err
			}
			if child != nil {
				if below != nil && *child == *below {
					return tree, nil
				}
				replaced = &EvsGitTreeEntry{Mode: EvsGitModeDirectory, Name: name, Oid: *child}
			}
		}
		rebuilt := &EvsGitTree{Entries: []EvsGitTreeEntry{}}
		for index, entry := range entries {
			if index == at {
				continue
			}
			rebuilt.Entries = append(rebuilt.Entries, EvsGitTreeEntry{Mode: entry.CanonMode, Name: entry.Name, Oid: entry.Oid})
		}
		if replaced != nil {
			rebuilt.Entries = append(rebuilt.Entries, *replaced)
		}
		if len(rebuilt.Entries) == 0 && depth != 0 {
			// a directory left empty is no tree's entry
			return nil, nil
		}
		oid, err := store.WriteTree(rebuilt)
		if err != nil {
			return nil, err
		}
		return &oid, nil
	}
	start := root
	next, err := edit(&start, 0)
	if err != nil {
		return EvsGitOid{}, err
	}
	if next == nil {
		return EvsGitEmptyTreeOid, nil
	}
	return *next, nil
}
