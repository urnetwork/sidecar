//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// WriteAtTip (§16.2's evs_write and evs_delete on a git-mode ref; owner decisions 81, 141; D-EVS-22; EVS1-M3-01): a
// git-mode ref takes no file write from head mode (EVS_GIT_REF), so the daemon commits the change through its local
// tier, on the ref's current tip, and publishes it as any git push to the mount is published:
//
//	mount    the repo's mount, or an implicit one made now (§11.11's names row), its bare repository brought to evs's
//	         tip by the sync engine's replay first
//	check    each try only while the path's newest version on evs is still base_version, 0 for a path that does not
//	         stand, so a write never lands over a change it did not see (ErrEvsPathMoved)
//	commit   the tip's tree with the one path written or removed, through a scratch index of the bare repository's own
//	         (git read-tree, update-index, write-tree), then git commit-tree on the tip: author and committer the agent
//	         label as name and <client_id>@ur.invalid as email, so the commit is one of this sidecar's new commits by
//	         8.2.3's rule, dated by the client's clock; its objects are loose in the bare repository, the file's blob
//	         streamed to git hash-object from the content's reader, never held whole (owner decision 815)
//	run      the push seals the writing run's tainted bit and its agent in its provenance (EvsWriteAtTipArgs.Tainted,
//	         AgentId), which the receive path carries to the publish with the command, never from a git client's push
//	publish  the receive path's own per-ref flow for a shared branch, P_r, settle, the journal, EvsLocalPublish and the
//	         replay that moves the local ref (evs_local_receive.go), so the push is journaled, resolved after a kill
//	         and answered by G7's rules as a git client's would be
//	answers  ok: the version Lookup then finds; non-fast-forward: the tip moved, so the commit is built again on the
//	         newer tip, at most WriteAtTipTryCount tries in all, then ErrEvsGitWriteRefused wrapping
//	         ErrEvsGitTipMoved; remote outcome pending: ErrEvsGitOutcomePending, which the journal resolves; anything
//	         else: ErrEvsGitWriteRefused naming the receive path's reason
//
// Only a shared branch is written so: an owned ref's update is answered by the local queue before evs takes it, so no
// version would stand for Lookup to find, and a tag takes no update past its creation (both refused, incomplete for
// owned refs). A client with no mount registry, a daemon with no system git, commits through the bundled git instead
// (evs_git_write_at_tip.go; Appendix D's §11.11 row, GIT-M13-03), where §16.2 had it answer EVS_GIT_REF. A refusal
// names no path or content (I-13).
//
// Desktop legs only; head mode's is evs_local_none.go's. Safe for concurrent use: the receive path's locks order
// tries against every other publisher of the ref.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Commits a path's write or removal on a shared git-mode ref's tip through the local tier, or the bundled git where
// this client has none: see the file header.
func (self *EvsRepo) WriteAtTip(ctx context.Context, args *EvsWriteAtTipArgs) (*EvsWriteAtTipResult, error) {
	if args != nil {
		if err := self.checkThreadArchive(ctx, args.Path); err != nil {
			return nil, err
		}
	}
	mounts := func() *EvsMounts {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		mounts, _ := self.client.localTier.(*EvsMounts)
		return mounts
	}()
	if mounts == nil {
		return self.writeAtTipBundled(ctx, args)
	}
	refName, err := evsCheckWriteAtTip(self.client.settings, args)
	if err != nil {
		return nil, err
	}
	gitRef := EvsGitRefOfName(refName)
	mount, ok := mounts.Get(self.repoId)
	if !ok {
		var err error
		if mount, err = mounts.Add(ctx, self.repoId, &EvsMountArgs{AgentLabel: args.AgentLabel}); err != nil {
			return nil, err
		}
	}
	if mount.sync == nil || mount.receiver == nil {
		return nil, fmt.Errorf("%w: a mount with no receive path", ErrEvsNotBuilt)
	}
	label := args.AgentLabel
	if label == "" {
		label = mount.AgentLabel
	}
	if !evsGitCommitterNameValid(label) {
		return nil, fmt.Errorf("%w: an agent label git takes as no committer name", ErrEvsWriteInvalid)
	}
	refId, err := self.resolveRefId(ctx, refName, nil)
	if err != nil {
		return nil, err
	}
	lookupArgs := &EvsLookupArgs{RefName: refName, Path: args.Path, BaseVersion: args.BaseVersion, BasePushId: args.BasePushId, Remove: args.Remove}
	if !args.Remove {
		oid, err := evsGitBlobOidOf(args.Content)
		if err != nil {
			return nil, err
		}
		lookupArgs.GitOid = &oid
	}
	identity := self.client.args.Identity()
	tries := max(1, self.client.settings.WriteAtTipTryCount)
	for try := 0; try < tries; try += 1 {
		atBase, err := self.pathAtBase(ctx, refName, args)
		if err != nil {
			return nil, err
		}
		if !atBase {
			return nil, ErrEvsPathMoved
		}
		if err := mount.sync.Replay(ctx, refId); err != nil {
			return nil, err
		}
		ref, err := mount.sync.GitRef(ctx, refId)
		if err != nil {
			return nil, err
		}
		if ref.StuckAt != 0 {
			return nil, fmt.Errorf("%w: the ref is stopped at a refused version", ErrEvsGitWriteRefused)
		}
		journal, err := mount.sync.state.journal(refId)
		if err != nil {
			return nil, err
		}
		source, err := self.client.gitJournalSource(ctx)
		if err != nil {
			return nil, err
		}
		if err := journal.checkSource(source); err != nil {
			return nil, err
		}
		if source != nil && len(journal.Updates) != 0 {
			return nil, ErrEvsGitOutcomePending
		}
		commit, err := mount.writeTipCommit(ctx, &evsLocalTipCommit{
			tip: ref.Tip, path: args.Path, content: args.Content, mode: args.Mode, remove: args.Remove,
			message: args.Message, name: label, email: identity.ClientId.String() + evsCommitterDomain,
			timeSeconds: self.client.clock.Now().Unix(),
		})
		if err != nil {
			return nil, err
		}
		command := &evsGitReceiveCommand{
			gitRef: gitRef, old: ref.Tip, new: &commit, runTainted: args.Tainted, agentId: args.AgentId,
		}
		status := mount.receiver.receive(ctx, nil, command)
		if command.queued {
			return nil, ErrEvsGitOutcomePending
		}
		reason := strings.TrimPrefix(status, "ng "+gitRef+" ")
		switch {
		case status == "ok "+gitRef, reason == "committed remotely, local update pending":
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
		case reason == "non-fast-forward":
			// the tip moved: the next try builds on the newer one, while the path stays at its base
			continue
		case reason == "remote outcome pending":
			return nil, ErrEvsGitOutcomePending
		default:
			return nil, fmt.Errorf("%w: %s", ErrEvsGitWriteRefused, evsOneLine(reason))
		}
	}
	return nil, fmt.Errorf("%w: %w on each of %d tries", ErrEvsGitWriteRefused, ErrEvsGitTipMoved, tries)
}

// One commit WriteAtTip makes.
type evsLocalTipCommit struct {
	// nil for a ref with no commit yet, whose first commit has no parent
	tip  *EvsGitOid
	path string
	// streamed to git hash-object from its first byte, nil for a removal
	content BlobSource
	mode    uint32
	remove  bool
	message string
	// the committer's, which is the author's too
	name        string
	email       string
	timeSeconds int64
}

// The commit on tip with one path written or removed, its blob, trees and commit written loose to the bare repository
// through a scratch index of its own, removed after.
func (self *EvsLocalRepo) writeTipCommit(ctx context.Context, commit *evsLocalTipCommit) (EvsGitOid, error) {
	scratch, err := os.MkdirTemp(self.BareDir, "ur-write-")
	if err != nil {
		return EvsGitOid{}, err
	}
	defer os.RemoveAll(scratch)
	env := []string{"GIT_INDEX_FILE=" + scratch + string(os.PathSeparator) + "index"}
	run := func(input io.Reader, extra []string, args ...string) ([]byte, error) {
		runArgs := &EvsGitRunArgs{Dir: self.BareDir, Args: args, Env: append(append([]string{}, env...), extra...), Input: input}
		return self.git.RunWith(ctx, runArgs)
	}
	oidOf := func(out []byte) (EvsGitOid, error) {
		return evsGitOidDecodeHex(bytes.TrimSpace(out))
	}
	var tipTree *EvsGitOid
	if commit.tip != nil {
		if _, err := run(nil, nil, "read-tree", commit.tip.String()); err != nil {
			return EvsGitOid{}, err
		}
		out, err := run(nil, nil, "rev-parse", "--verify", commit.tip.String()+"^{tree}")
		if err != nil {
			return EvsGitOid{}, err
		}
		tree, err := oidOf(out)
		if err != nil {
			return EvsGitOid{}, err
		}
		tipTree = &tree
	} else if _, err := run(nil, nil, "read-tree", "--empty"); err != nil {
		return EvsGitOid{}, err
	}
	record := ""
	if commit.remove {
		record = "0 " + evsGitZeroOidText + "\t" + commit.path + "\x00"
	} else {
		content := NewBlobReader(commit.content)
		out, err := run(content, nil, "hash-object", "-w", "--stdin")
		content.Close()
		if err != nil {
			return EvsGitOid{}, err
		}
		blob, err := oidOf(out)
		if err != nil {
			return EvsGitOid{}, err
		}
		mode := commit.mode
		if mode == 0 {
			mode = EvsGitModeFile
			if listed, err := run(nil, nil, "ls-files", "-s", "-z", "--", commit.path); err == nil {
				if fields := strings.Fields(string(listed)); 0 < len(fields) {
					if previous, err := strconv.ParseUint(fields[0], 8, 32); err == nil && evsFileModeValid(uint32(previous)) {
						mode = uint32(previous)
					}
				}
			}
		}
		record = fmt.Sprintf("%o %s\t%s\x00", mode, hex.EncodeToString(blob[:]), commit.path)
	}
	if _, err := run(strings.NewReader(record), nil, "update-index", "--replace", "-z", "--index-info"); err != nil {
		return EvsGitOid{}, err
	}
	out, err := run(nil, nil, "write-tree")
	if err != nil {
		return EvsGitOid{}, err
	}
	tree, err := oidOf(out)
	if err != nil {
		return EvsGitOid{}, err
	}
	if tipTree != nil && tree == *tipTree {
		return EvsGitOid{}, ErrEvsGitWriteUnchanged
	}
	message := commit.message
	if message == "" {
		message = "evs_write"
		if commit.remove {
			message = "evs_delete"
		}
	}
	if !strings.HasSuffix(message, "\n") {
		message += "\n"
	}
	date := fmt.Sprintf("%d +0000", commit.timeSeconds)
	ident := []string{
		"GIT_AUTHOR_NAME=" + commit.name, "GIT_AUTHOR_EMAIL=" + commit.email, "GIT_AUTHOR_DATE=" + date,
		"GIT_COMMITTER_NAME=" + commit.name, "GIT_COMMITTER_EMAIL=" + commit.email, "GIT_COMMITTER_DATE=" + date,
	}
	commitArgs := []string{"commit-tree", tree.String()}
	if commit.tip != nil {
		commitArgs = append(commitArgs, "-p", commit.tip.String())
	}
	commitArgs = append(commitArgs, "-F", "-")
	out, err = run(strings.NewReader(message), ident, commitArgs...)
	if err != nil {
		return EvsGitOid{}, err
	}
	return oidOf(out)
}
