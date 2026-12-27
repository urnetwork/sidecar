//go:build !ios_extension && !sidecar_http

// Sending an approved push to an outside git host (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decision 1146):
//
//	approved  a session for git-receive-pack opens for the repository of the approval alone (git_host_open.go)
//	moved     the host's list is read first. Unless each ref still stands at the old commit of the approval, nothing is
//	          sent; the host holds the push to the same commits as it takes it, so nothing gets between
//	same      the device that sends it makes the push once more from what the host lists now, before the first byte. It
//	          is the approved one, commit for commit, or nothing is sent (git_host_push_make.go)
//	answer    the host takes every ref or none, and says so for each. Its words are quoted as its own
//	cut       a connection that ends after the push went out and before the answer proves nothing. The push is then
//	          neither done nor failed (ErrGitHostPushUncertain): gitHostPushStands asks the host where the refs stand.
//	          It never goes out again under the same approval (git_host_effect.go)

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

var (
	// A ref on the host isn't where the approval says: nothing was sent.
	ErrGitHostRefMoved = errors.New("git: the branch on the host has changed since; fetch first")
	// The push's refs stand where the approval says, and what else the host has by now makes it another push than the
	// approved one: nothing was sent.
	ErrGitHostPushDiffers = errors.New("git: the host has changed since the person approved the push")
	// A branch or tag of this worktree isn't where it was when the person approved its push.
	ErrGitHostSourceMoved = errors.New("git: the branch has changed here since the person approved the push")
	// The push went out and the host's answer didn't arrive.
	ErrGitHostPushUncertain = errors.New("git: the connection ended before the host answered the push")
)

// Where a push stands on the host.
type GitHostPushState string

const (
	// Every ref stands at the new commit.
	GitHostPushDone GitHostPushState = "done"
	// Every ref still stands at the old one.
	GitHostPushWaiting GitHostPushState = "waiting"
	// Neither.
	GitHostPushMoved GitHostPushState = "moved"
)

// Where the push stands by what the host lists.
func (self *GitHostPush) stateIn(listed *gitHostRefs) GitHostPushState {
	at := func(oidOf func(update GitHostRefUpdate) string) bool {
		return !slices.ContainsFunc(self.Updates, func(update GitHostRefUpdate) bool {
			text := ""
			if oid := listed.Oid(update.Ref); oid != nil {
				text = oid.String()
			}
			return text != oidOf(update)
		})
	}
	switch {
	case at(func(update GitHostRefUpdate) string { return update.New }):
		return GitHostPushDone
	case at(func(update GitHostRefUpdate) string { return update.Old }):
		return GitHostPushWaiting
	}
	return GitHostPushMoved
}

// Reads the refs a repository lists, and ends the session.
func gitHostListRefs(ctx context.Context, args *gitHostOpenArgs) (*gitHostRefs, error) {
	listing := *args
	listing.Program, listing.Push = gitHostUploadPack, nil
	session, err := gitHostOpen(ctx, &listing)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	listed, err := newGitHostPacketReader(session, args.Settings).uploadRefs(session)
	if err != nil {
		return nil, session.failure(ctx, err)
	}
	// nothing is wanted: git-upload-pack ends without an error
	gitHostWriteFlush(session)
	return listed, nil
}

// Asks the host where a push stands: see the file header's cut row.
func gitHostPushStands(ctx context.Context, args *gitHostOpenArgs, push *GitHostPush) (GitHostPushState, error) {
	listed, err := gitHostListRefs(ctx, args)
	if err != nil {
		return "", err
	}
	return push.stateIn(listed), nil
}

// Writes the pack of a push.
type gitHostPackWriter func(ctx context.Context, out io.Writer) error

// Holds an approved push against what this device has now and a host that lists these refs, and answers what writes its
// pack: what the host has is left out, and a push that only deletes has none. After an error nothing is sent.
type gitHostPackMaker func(ctx context.Context, listed *gitHostRefs) (gitHostPackWriter, error)

// Sends an approved push, whose objects go as the one pack makePack answers for. Nil where every ref stands at its new
// commit, also where it did before anything was sent; ErrGitHostRefMoved where a ref stands elsewhere and nothing was
// sent; a *GitHostRefusedError with the host's words where it took none; ErrGitHostPushUncertain where nobody knows.
// Any other error means that the host took nothing.
func gitHostSendPush(ctx context.Context, args *gitHostOpenArgs, push *GitHostPush, makePack gitHostPackMaker) error {
	if err := push.check(args.Settings); err != nil {
		return err
	}
	sending := *args
	sending.Program, sending.Push = gitHostReceivePack, push
	session, err := gitHostOpen(ctx, &sending)
	if err != nil {
		return err
	}
	defer session.Close()
	packets := newGitHostPacketReader(session, args.Settings)
	listed, err := packets.refs()
	if err != nil {
		return session.failure(ctx, err)
	}
	if state := push.stateIn(listed); state != GitHostPushWaiting {
		gitHostWriteFlush(session)
		if state == GitHostPushDone {
			return nil
		}
		return ErrGitHostRefMoved
	}
	deletes := slices.ContainsFunc(push.Updates, func(update GitHostRefUpdate) bool { return update.New == "" })
	sends := slices.ContainsFunc(push.Updates, func(update GitHostRefUpdate) bool { return update.New != "" })
	capabilities := []string{"report-status"}
	if deletes {
		capabilities = append(capabilities, "delete-refs")
	}
	if sends {
		capabilities = append(capabilities, "ofs-delta")
	}
	if 1 < len(push.Updates) {
		// all of a set or none of it
		capabilities = append(capabilities, "atomic")
	}
	for _, capability := range capabilities {
		if !listed.can(capability) {
			gitHostWriteFlush(session)
			return fmt.Errorf("%w: it doesn't take such a push", ErrGitHostProtocol)
		}
	}
	writePack, err := makePack(ctx, listed)
	if err != nil {
		gitHostWriteFlush(session)
		return err
	}
	banded := listed.can("side-band-64k")
	if banded {
		capabilities = append(capabilities, "side-band-64k")
	}

	// from the first byte on, only the host's answer says what became of the push
	out := &gitHostSender{writer: session}
	ownErr := push.send(out, capabilities, sends, func(out io.Writer) error { return writePack(ctx, out) })
	session.channel.CloseWrite()
	refused, err := gitHostReadReport(packets, session.messages, banded, push)
	switch {
	case err == nil && refused == "":
		return nil
	case ownErr != nil && out.err == nil:
		// a pack without its end is none: the host can't take it, whatever it answers
		return ownErr
	case err == nil:
		// what its hooks said says why
		return &GitHostRefusedError{Words: gitHostWords([]byte(strings.TrimSpace(refused+"\n"+session.messages.Text())), args.Settings.MessageByteCount)}
	case ctx.Err() != nil:
		return fmt.Errorf("%w: %w", ErrGitHostPushUncertain, ctx.Err())
	}
	return ErrGitHostPushUncertain
}

// Writes to a session, and keeps whether the connection failed.
type gitHostSender struct {
	writer io.Writer
	err    error
}

// Writes on, keeping the last error that the writer gave.
func (self *gitHostSender) Write(p []byte) (int, error) {
	count, err := self.writer.Write(p)
	if err != nil {
		self.err = err
	}
	return count, err
}

// Writes the push: each ref's line, then the pack where a ref gets a commit.
func (self *GitHostPush) send(out io.Writer, capabilities []string, sends bool, writePack func(out io.Writer) error) error {
	none := EvsGitOid{}.String()
	for at, update := range self.Updates {
		line := cmp.Or(update.Old, none) + " " + cmp.Or(update.New, none) + " " + update.Ref
		if at == 0 {
			line += "\x00 " + strings.Join(capabilities, " ")
		}
		if err := gitHostWritePacket(out, line); err != nil {
			return err
		}
	}
	if err := gitHostWriteFlush(out); err != nil {
		return err
	}
	if !sends {
		return nil
	}
	return writePack(out)
}

// Reads the host's answer to a push: whether it could read the pack, then each ref once. "" where it took every ref,
// its words where it took none; an answer that says anything else proves nothing.
func gitHostReadReport(packets *gitHostPacketReader, messages io.Writer, banded bool, push *GitHostPush) (string, error) {
	unproven := fmt.Errorf("%w: an answer to a push", ErrGitHostProtocol)
	report := packets
	if banded {
		report = newGitHostPacketReader(&gitHostBandReader{packets: packets, messages: messages}, packets.settings)
	}
	line, flush, err := report.line()
	if err != nil {
		return "", err
	}
	unpacked, found := strings.CutPrefix(line, "unpack ")
	if flush || !found {
		return "", unproven
	}
	refused := []string{}
	if unpacked != "ok" {
		refused = append(refused, unpacked)
	}
	answered := map[string]bool{}
	takenCount := 0
	for {
		line, flush, err := report.line()
		if err != nil {
			return "", err
		}
		if flush {
			break
		}
		word, rest, _ := strings.Cut(line, " ")
		ref, words, _ := strings.Cut(rest, " ")
		if answered[ref] || !slices.ContainsFunc(push.Updates, func(update GitHostRefUpdate) bool { return update.Ref == ref }) {
			return "", unproven
		}
		answered[ref] = true
		switch word {
		case "ok":
			takenCount += 1
		case "ng":
			refused = append(refused, words)
		default:
			return "", unproven
		}
	}
	if len(answered) != len(push.Updates) || 0 < takenCount && 0 < len(refused) {
		return "", unproven
	}
	if takenCount == len(push.Updates) {
		return "", nil
	}
	return cmp.Or(gitHostWords([]byte(strings.Join(slices.Compact(refused), "; ")), packets.settings.MessageByteCount), "no reason given"), nil
}
