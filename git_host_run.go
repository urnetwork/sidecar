//go:build !ios_extension && !sidecar_http

// push to an outside host as the bundled git runs it (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): git's own words for
// what to push, git's own lines for what became of it.
//
//	push                    the branch HEAD is on, to its upstream
//	push [origin] <name>    a branch or a tag, to its own name; <branch>:<other> to another, +<name> or --force where
//	                        it may lose commits
//	push --delete <name>    takes a branch or a tag away, as :<name> does
//
// One branch, or any number of tags, at a time: each push is one card for the person, and one act on the host.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// The refs a push names, by the worktree's own refs and, for a deletion, the host's.
func (self *GitRepository) hostPushRefs(args *GitPushArgs, forced bool, deletes bool, names []string, listed *gitHostRefs) ([]gitHostPushRef, error) {
	if len(names) == 0 {
		if deletes {
			return nil, fmt.Errorf("%w: --delete names what it takes away", ErrGitHostPushInvalid)
		}
		head, err := self.refs.Head()
		if err != nil {
			return nil, err
		}
		branch, onBranch := strings.CutPrefix(head.Symbolic, GitBranchPrefix)
		if !onBranch {
			return nil, ErrGitPushDetached
		}
		merge := ""
		for _, upstream := range self.state.Branches {
			if upstream.Name == branch {
				merge = upstream.Merge
			}
		}
		if merge == "" {
			if !args.SetUpstream {
				return nil, ErrGitPushNoUpstream
			}
			merge = GitBranchPrefix + branch
		}
		names = []string{branch + ":" + merge}
	}
	refs := []gitHostPushRef{}
	for _, name := range names {
		spec, plus := strings.CutPrefix(name, "+")
		source, target, named := strings.Cut(spec, ":")
		ref := gitHostPushRef{Force: forced || plus}
		if deletes {
			if named {
				return nil, fmt.Errorf("%w: --delete takes names alone", ErrGitHostPushInvalid)
			}
			source, target, named = "", spec, true
		}
		tag := false
		if source != "" {
			if source == gitHostHead {
				head, err := self.refs.Head()
				if err != nil {
					return nil, err
				}
				if source = strings.TrimPrefix(head.Symbolic, GitBranchPrefix); source == "" {
					return nil, ErrGitPushDetached
				}
			}
			short, outright := strings.CutPrefix(source, GitTagPrefix)
			branch := strings.TrimPrefix(source, GitBranchPrefix)
			tag = outright || !self.refExists(GitBranchPrefix+branch) && self.refExists(GitTagPrefix+short)
			full := GitBranchPrefix + branch
			if tag {
				full = GitTagPrefix + short
			}
			oid, err := self.refs.Read(full)
			if err != nil {
				return nil, err
			}
			if oid == nil {
				return nil, fmt.Errorf("%w: %s", ErrGitPushNoBranch, source)
			}
			ref.Source, ref.Local = oid, full
			if !tag {
				ref.Branch = branch
			}
			if !named {
				target = full
			}
		}
		switch {
		case strings.HasPrefix(target, GitBranchPrefix), strings.HasPrefix(target, GitTagPrefix):
		case target == "":
			return nil, fmt.Errorf("%w: a name is missing", ErrGitHostPushInvalid)
		case tag, ref.Source == nil && listed.Oid(GitBranchPrefix+target) == nil:
			target = GitTagPrefix + target
		default:
			target = GitBranchPrefix + target
		}
		if ref.Source == nil && listed.Oid(target) == nil {
			return nil, fmt.Errorf("%w: %s", ErrGitHostNoRef, target)
		}
		ref.Ref = target
		refs = append(refs, ref)
	}
	return refs, nil
}

// push, on a worktree whose remote is an outside host.
func gitRunHostPush(ctx context.Context, args *GitRunArgs, repository *GitRepository, pushArgs *GitPushArgs, forced bool, deletes bool, names []string, out *gitRunOutput) error {
	if args.pushHost == nil {
		return ErrGitHostNone
	}
	listed, err := repository.listHostRefs(ctx)
	if err != nil {
		return err
	}
	refs, err := repository.hostPushRefs(pushArgs, forced, deletes, names, listed)
	if err != nil {
		return err
	}
	ask := &gitHostPushAsk{Refs: refs, DefaultRef: listed.Head}
	read, err := repository.host.read()
	if err != nil {
		return err
	}
	push, err := repository.makeHostPush(ctx, repository.host.name, ask, listed, read)
	if err == nil && push == nil {
		out.err("Everything up-to-date")
		return repository.hostPushed(ctx, refs, pushArgs.SetUpstream)
	}
	if err == nil {
		err = args.pushHost(ctx, repository, push, ask)
	}
	reason, hint := "", ""
	refused := &GitHostRefusedError{}
	switch {
	case err == nil:
		out.err("To " + repository.Remote())
		out.err(push.answerLines()...)
		return repository.hostPushed(ctx, refs, pushArgs.SetUpstream)
	case errors.Is(err, ErrGitHostFetchFirst), errors.Is(err, ErrGitHostRefMoved):
		reason, hint = GitPushFetchFirst, "hint: The host has commits this worktree doesn't have. Fetch, merge them, and push again."
	case errors.Is(err, ErrGitHostPushDiffers):
		reason, hint = "the host changed since the approval", "hint: Something else on the host has changed since the person approved the push, so nothing was sent. Push again to ask about it as it is now. There is nothing to fetch or merge first."
	case errors.Is(err, ErrGitHostNotForward):
		reason, hint = GitPushNonFastForward, "hint: This push would replace commits on the host. Merge them first, or push with --force and the person sees what it replaces."
	case errors.Is(err, ErrGitHostSourceMoved):
		reason, hint = "changed since the approval", "hint: This branch has changed since the person approved the push, so nothing was sent. Push again to ask about it as it is now."
	case errors.As(err, &refused):
		// what a host says is an outsider's text, to an agent as well
		reason, hint = "the host refused it", HarnessUntrustedText("git host", refused.Words)
	case errors.Is(err, ErrGitHostPushUncertain):
		out.fail(128, errors.New("the connection ended before the host answered. Fetch to see whether the push arrived"))
		return nil
	default:
		return err
	}
	out.err("To "+repository.Remote(), " ! [rejected]        "+refs[0].Ref+" ("+reason+")")
	if hint != "" {
		out.err(hint)
	}
	out.exitCode = 1
	return nil
}

// What became of each ref, as git prints it.
func (self *GitHostPush) answerLines() []string {
	lines := []string{}
	for _, update := range self.Updates {
		name := strings.TrimPrefix(strings.TrimPrefix(update.Ref, GitBranchPrefix), GitTagPrefix)
		kind := "branch"
		if strings.HasPrefix(update.Ref, GitTagPrefix) {
			kind = "tag"
		}
		switch {
		case update.New == "":
			lines = append(lines, " - [deleted]         "+name)
		case update.Old == "":
			lines = append(lines, " * [new "+kind+"]      "+name+" -> "+name)
		case 0 < update.ReplacedCount:
			lines = append(lines, " + "+update.Old[:7]+"..."+update.New[:7]+" "+name+" -> "+name+" (forced update)")
		default:
			lines = append(lines, "   "+update.Old[:7]+".."+update.New[:7]+"  "+name+" -> "+name)
		}
	}
	return lines
}

// Moves what the worktree knows of the host to where a done push left it, and sets the pushed branch's upstream where
// asked.
func (self *GitRepository) hostPushed(ctx context.Context, refs []gitHostPushRef, setUpstream bool) error {
	for _, ref := range refs {
		branch, isBranch := strings.CutPrefix(ref.Ref, GitBranchPrefix)
		if !isBranch {
			continue
		}
		tracked := GitRemotePrefix + branch
		old, err := self.refs.Read(tracked)
		if err != nil {
			return err
		}
		switch {
		case ref.Source == nil && old != nil:
			err = self.refs.Delete(tracked, old)
		case ref.Source != nil && !gitOidEqual(old, ref.Source):
			err = self.refs.Update(tracked, *ref.Source, old)
		}
		if err != nil {
			return err
		}
		if setUpstream && ref.Branch != "" {
			if err := self.SetUpstream(ref.Branch, ref.Ref); err != nil {
				return err
			}
		}
	}
	return nil
}
