//go:build !ios_extension && !sidecar_http

// git tag (DESIGN-COMPUTE §13.5's tag row, §19.7; R-GIT-3; GIT-M14-01): lightweight and annotated tags, and their push:
//
//	list       tag, or tag -l: every tag by name
//	light      tag <name> [<commit>]: refs/tags/<name> naming the commit, HEAD where none is named; a tag that stands
//	           already is refused, as git refuses one
//	annotated  tag -a <name> -m <message> [<commit>], -m alone making one too as git's does: a tag object through the
//	           strict codec (GitAnnotatedTag): `object`, `type`, `tag` and `tagger` lines, a blank line and the message
//	           cleaned as a commit's is, read back as its own bytes before it is written; its tagger this sidecar's
//	           client, the agent's name the tagger's name, as a commit's committer is (owner decision 81). No editor
//	           runs, so an annotated tag needs -m
//	push       push <tag>: the tag ref's creation as one evs push through the publish's core (EvsGitPublish),
//	           IMMUTABLE: a tag ref takes no update past its creation (DESIGN-DETAILS 8.2.5), so one evs holds already
//	           is refused `(already exists)`, its run's tainted bit and agent in the push's provenance, its attempts in
//	           the journal as a branch's are
//
// A tag evs holds already is refused whatever it names, the same object among them, since its tip is sealed and
// reading it back needs a replay of the tag ref (incomplete: git answers that case up to date). Deleting a tag (-d) is
// not among §13.5's forms. A GitRepository is one command's: not safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
)

var (
	// A tag of a name that stands already.
	ErrGitTagExists = errors.New("git: the tag already exists")
	// An annotated tag with no message: no editor runs.
	ErrGitTagNoMessage = errors.New("git: no tag message given: ur git runs no editor, so pass -m")
)

// The reason a push names where evs holds the tag already, which a tag ref takes no update past.
const GitPushTagExists = "already exists"

// An annotated tag object as git writes one.
type GitAnnotatedTag struct {
	Object EvsGitOid
	// The kind of the object it tags: commit, tree, blob or tag.
	Kind string
	Name string
	// The tagger's ident, EvsGitIdent's encoding.
	Tagger  []byte
	Message []byte
}

// The tag's bytes, refused where they would not read back as themselves: a name git's check-ref-format refuses, a
// tagger that is no ident, a message holding a NUL.
func (self *GitAnnotatedTag) Encode() ([]byte, error) {
	switch self.Kind {
	case evsGitCommitKind, evsGitTreeKind, evsGitBlobKind, evsGitTagKind:
	default:
		return nil, fmt.Errorf("%w: a tag of an unknown kind", ErrEvsGitObjectInvalid)
	}
	if err := GitCheckRefName(GitTagPrefix + self.Name); err != nil {
		return nil, err
	}
	if _, err := EvsGitIdentDecode(self.Tagger); err != nil {
		return nil, err
	}
	if bytes.IndexByte(self.Message, 0) != -1 {
		return nil, fmt.Errorf("%w: a tag message holding a NUL", ErrEvsGitObjectInvalid)
	}
	encoded := fmt.Appendf(nil, "object %s\ntype %s\ntag %s\ntagger %s\n\n", self.Object, self.Kind, self.Name, self.Tagger)
	return append(encoded, self.Message...), nil
}

// A tag object read strictly: the four header lines in git's order, a blank line and the message, refused unless it
// encodes back to its own bytes.
func GitAnnotatedTagDecode(encoded []byte) (*GitAnnotatedTag, error) {
	refused := fmt.Errorf("%w: a tag ur git does not read strictly", ErrEvsGitObjectInvalid)
	head, message, found := bytes.Cut(encoded, []byte("\n\n"))
	if !found {
		return nil, refused
	}
	lines := strings.Split(string(head), "\n")
	if len(lines) != 4 {
		return nil, refused
	}
	values := []string{}
	for at, key := range []string{"object ", "type ", "tag ", "tagger "} {
		value, found := strings.CutPrefix(lines[at], key)
		if !found {
			return nil, refused
		}
		values = append(values, value)
	}
	oid, err := evsGitOidDecodeHex([]byte(values[0]))
	if err != nil {
		return nil, refused
	}
	tag := &GitAnnotatedTag{Object: oid, Kind: values[1], Name: values[2], Tagger: []byte(values[3]), Message: message}
	again, err := tag.Encode()
	if err != nil || !bytes.Equal(again, encoded) {
		return nil, refused
	}
	return tag, nil
}

// Every tag, by name.
func (self *GitRepository) TagList() ([]string, error) {
	refs, err := self.refs.List(GitTagPrefix)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, ref := range refs {
		names = append(names, strings.TrimPrefix(ref.Name, GitTagPrefix))
	}
	return names, nil
}

// What a tag is made with.
type GitTagArgs struct {
	Name string
	// The commit it tags, HEAD where empty.
	Target string
	// An annotated tag's message; "" with Annotate refuses, and "" alone makes a lightweight tag.
	Message   string
	Annotate  bool
	Committer *GitCommitter
}

// Makes a tag: see the file header's light and annotated rows. Answers what refs/tags/<name> names.
func (self *GitRepository) TagCreate(ctx context.Context, args *GitTagArgs) (EvsGitOid, error) {
	if err := GitCheckRefName(GitTagPrefix + args.Name); err != nil {
		return EvsGitOid{}, fmt.Errorf("%w: '%s' is not a valid tag name", ErrGitRefInvalid, args.Name)
	}
	if held, err := self.refs.Read(GitTagPrefix + args.Name); err != nil {
		return EvsGitOid{}, err
	} else if held != nil {
		return EvsGitOid{}, fmt.Errorf("%w: tag '%s' already exists", ErrGitTagExists, args.Name)
	}
	target := args.Target
	if target == "" {
		target = GitHeadRef
	}
	commit, err := self.ResolveRev(ctx, target)
	if err != nil {
		return EvsGitOid{}, err
	}
	named := commit
	if args.Annotate || args.Message != "" {
		message := gitCleanMessage([]string{args.Message})
		if message == "" {
			return EvsGitOid{}, ErrGitTagNoMessage
		}
		if args.Committer == nil || args.Committer.ClientId == (Id{}) {
			return EvsGitOid{}, ErrGitCommitNoCommitter
		}
		tagger, err := args.Committer.ident(clockOrReal(self.settings.Clock).Now().Unix())
		if err != nil {
			return EvsGitOid{}, fmt.Errorf("%w: an agent name git takes as no tagger name", ErrGitCommitNoCommitter)
		}
		encoded, err := (&GitAnnotatedTag{Object: commit, Kind: evsGitCommitKind, Name: args.Name, Tagger: tagger, Message: []byte(message)}).Encode()
		if err != nil {
			return EvsGitOid{}, err
		}
		if _, err := GitAnnotatedTagDecode(encoded); err != nil {
			return EvsGitOid{}, err
		}
		if named, err = self.objects.WriteGitObject(evsGitTagKind, encoded); err != nil {
			return EvsGitOid{}, err
		}
	}
	if err := self.refs.Update(GitTagPrefix+args.Name, named, nil); err != nil {
		return EvsGitOid{}, err
	}
	return named, nil
}

// Publishes one tag to evs as its tag ref's creation: see the file header's push row. The result names the tag as
// its Branch and RemoteBranch.
func (self *GitRepository) PushTag(ctx context.Context, name string, runTainted bool, agentId *Id) (*GitPushResult, error) {
	_, repo, err := self.connected()
	if err != nil {
		return nil, err
	}
	if err := GitCheckRefName(GitTagPrefix + name); err != nil {
		return nil, err
	}
	tip, err := self.refs.Read(GitTagPrefix + name)
	if err != nil {
		return nil, err
	}
	if tip == nil {
		return nil, fmt.Errorf("%w: %s", ErrGitPushNoBranch, name)
	}
	refName := []byte(GitTagPrefix + name)
	refId, err := repo.RefIdOf(ctx, refName)
	if err != nil {
		return nil, err
	}
	result := &GitPushResult{Branch: name, RemoteBranch: name, NewTip: tip, Created: true}
	if result.Resolved, err = self.resolveJournal(ctx); err != nil {
		return nil, err
	}
	for _, resolution := range result.Resolved {
		if resolution.Attempt.RefId == refId && resolution.Outcome == GitJournalCommitted {
			// an earlier attempt of this tag's creation committed: evs holds it as this push would make it
			result.UpToDate, result.Created = true, false
			return result, nil
		}
	}
	states, err := self.readReplayStates()
	if err != nil {
		return nil, err
	}
	if err := self.evs.container.checkPush(ctx, refId, states); err != nil {
		return nil, err
	}
	source := newGitPushSource(self.objects)
	state, err := newGitReplaySourceState(ctx, source, states)
	if err != nil {
		return nil, err
	}
	journal := self.journal()
	published, err := EvsGitPublish(ctx, &EvsGitPublishArgs{
		Repo: repo, RefName: refName, New: tip, RunTainted: runTainted, AgentId: agentId, Source: source, State: state,
		OnAttempt: func(attempt *EvsGitPublishAttempt) error {
			if err := self.evs.container.checkPush(ctx, refId, states); err != nil {
				return err
			}
			return journal.record(refId, refName, attempt)
		},
	})
	if err != nil {
		attempted, journalErr := journal.holds(refId)
		if journalErr != nil {
			return nil, errors.Join(err, journalErr)
		}
		_, refused := EvsErrorOf(err)
		switch {
		case errors.Is(err, ErrEvsGitTipMoved):
			// evs holds the tag ref already, created by another push: a tag takes no update past its creation
			if err := journal.drop(refId); err != nil {
				return nil, err
			}
			return nil, &GitPushRejectedError{Branch: name, RemoteBranch: name, Reason: GitPushTagExists, cause: err}
		case refused || !attempted:
			if dropErr := journal.drop(refId); dropErr != nil {
				return nil, errors.Join(err, dropErr)
			}
		}
		return nil, err
	}
	if err := journal.drop(refId); err != nil {
		return nil, err
	}
	result.PushId, result.Version, result.Commits = published.PushId, published.Version, published.Commits
	return result, nil
}

// The lines stock git prints for a tag's push to url.
func gitPushTagLines(url string, result *GitPushResult, err error) []string {
	rejected := (*GitPushRejectedError)(nil)
	switch {
	case errors.As(err, &rejected):
		return []string{
			"To " + url,
			fmt.Sprintf(" ! [rejected]        %s -> %s (%s)", rejected.Branch, rejected.RemoteBranch, rejected.Reason),
			"error: failed to push some refs to '" + url + "'",
			"hint: Updates were rejected because the tag already exists in the remote.",
		}
	case result.UpToDate:
		return []string{"Everything up-to-date"}
	}
	return []string{"To " + url, fmt.Sprintf(" * [new tag]         %s -> %s", result.Branch, result.RemoteBranch)}
}

// tag [-l] | tag <name> [<commit>] | tag [-a] -m <message> <name> [<commit>].
func gitRunTag(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	tagArgs := &GitTagArgs{Committer: args.Committer}
	list := false
	names := []string{}
	for arg, ok := rest.next(); ok; arg, ok = rest.next() {
		if value, matched, err := rest.value(arg, "--message", "-m"); err != nil || matched {
			if err != nil {
				return err
			}
			if tagArgs.Message != "" {
				tagArgs.Message += "\n\n"
			}
			tagArgs.Message += value
			continue
		}
		switch {
		case arg == "-a" || arg == "--annotate":
			tagArgs.Annotate = true
		case arg == "-l" || arg == "--list":
			list = true
		case strings.HasPrefix(arg, "-"):
			return &gitUnknownOptionError{option: arg}
		default:
			names = append(names, arg)
		}
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	if list || (len(names) == 0 && !tagArgs.Annotate && tagArgs.Message == "") {
		if 0 < len(names) {
			out.fail(128, errors.New("ur git lists every tag: tag -l takes no pattern"))
			return nil
		}
		tags, err := repository.TagList()
		if err != nil {
			return err
		}
		out.out(tags...)
		return nil
	}
	if len(names) == 0 || 2 < len(names) {
		out.fail(128, errors.New("tag takes a name and, at most, the commit it tags"))
		return nil
	}
	tagArgs.Name = names[0]
	if len(names) == 2 {
		tagArgs.Target = names[1]
	}
	if _, err := repository.TagCreate(ctx, tagArgs); err != nil {
		switch {
		case errors.Is(err, ErrGitTagExists):
			out.fail(128, fmt.Errorf("tag '%s' already exists", tagArgs.Name))
			return nil
		case errors.Is(err, ErrGitRefInvalid):
			out.fail(128, fmt.Errorf("'%s' is not a valid tag name.", tagArgs.Name))
			return nil
		}
		return err
	}
	return nil
}
