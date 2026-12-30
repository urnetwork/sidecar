//go:build !ios_extension && !sidecar_http

// A save notifies only live agents whose verified file activity named
// that identity. It adds context at the next request without waking them.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Coalesced until the next turn. The path remains guarded until just before
// the message enters the context.
type fileAgentNotice struct {
	owner *Sidecar
	path  string
	token string
	link  *protocol.FileLink
	text  string
	// The version the agent last read and its redacted text, which the diff
	// is taken from, so a save after this one is told from there too.
	basis  *protocol.FileLink
	before []byte
	// The message is in the context. It stays for its basis alone, until the
	// next save. Guarded by the agent's stateLock.
	told bool
}

// The agent's latest successful access, never a plain mention.
func (self *workspaceNames) lastFileActivity(identity fileIdentity) *protocol.FileLink {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, turn := range slices.Backward(self.turns) {
		for _, link := range slices.Backward(turn.links) {
			if link.Who != 2 || link.Kind < 2 || link.Kind > 4 {
				continue
			}
			if key, ok := fileLinkIdentity(link); ok && key == identity {
				return link
			}
		}
	}
	return nil
}

// An EVS version or a verified disk digest proves the read basis.
func fileNoticeBasisMatches(link, base *protocol.FileLink) bool {
	return link != nil && base != nil && link.Version == base.Version && (link.Version != 0 || len(link.Sha256) != 0 && bytes.Equal(link.Sha256, base.Sha256))
}

// Include a diff only when the recorded access proves the same basis.
// Missing or intervening versions always request a fresh read instead.
func fileNoticeDiff(link *protocol.FileLink, base *fileEditorVersion, before, after []byte, limit int) (string, string) {
	if !fileNoticeBasisMatches(link, base.link) {
		return "changed", "read it again"
	}
	changes, old, current := gitMyers(before, after, DefaultGitDiffSettings())
	var content strings.Builder
	added, removed := 0, 0
	for _, change := range changes {
		removed += change.Count1
		added += change.Count2
		for i := 0; i < change.Count1 && content.Len() <= limit; i++ {
			content.WriteByte('-')
			content.Write(old[change.Start1+i])
		}
		for i := 0; i < change.Count2 && content.Len() <= limit; i++ {
			content.WriteByte('+')
			content.Write(current[change.Start2+i])
		}
	}
	summary := fmt.Sprintf("+%d −%d lines", added, removed)
	if content.Len() > limit {
		return summary, "read it again"
	}
	return summary, content.String()
}

// The fixed form an agent is told of a save in.
func fileNoticeText(link *protocol.FileLink, at time.Time, summary, diff string) string {
	name := link.Path
	if !harnessPlainName(name) {
		name = strconv.Quote(name)
	}
	return fmt.Sprintf("[sidecar] The person saved %s at %s%s: %s. Don't undo it unless they ask.\n%s", name, at.Format("15:04"), fileSavedVersion(link.Version), summary, harnessQuoteOwnLines(diff))
}

// Snapshot just the active agents. Never hold the Harness's state lock
// across an authorization, diff, message or journal operation.
// Answers the names of the agents that will be told.
func (self *Sidecar) fileSaveNotice(link *protocol.FileLink, base, saved *fileEditorVersion, before, after []byte) []string {
	identity, ok := fileLinkIdentity(link)
	if !ok {
		return nil
	}
	if identity.scope.where == 3 {
		self.noteFilePromptSave(identity, link.Path, link.Version, before, after)
	}
	harness, err := self.Harness()
	if err != nil || harness == nil {
		return nil
	}
	told := []string{}
	agents := func() []*harnessAgent {
		harness.stateLock.Lock()
		defer harness.stateLock.Unlock()
		var held []*harnessAgent
		for _, agent := range harness.agents {
			held = append(held, agent)
		}
		return held
	}()
	for _, agent := range agents {
		names := agent.workspaceNames()
		if names == nil {
			continue
		}
		activity := names.lastFileActivity(identity)
		if activity == nil {
			continue
		}
		agent.stateLock.Lock()
		previous := agent.fileNotices[identity]
		agent.stateLock.Unlock()
		basis, bytesBefore := base, before
		if previous != nil && previous.token == base.token && fileNoticeBasisMatches(activity, previous.basis) {
			basis, bytesBefore = &fileEditorVersion{link: previous.basis}, previous.before
		}
		summary, diff := fileNoticeDiff(activity, basis, bytesBefore, after, DefaultFileEditorSettings().NoticeByteCount)
		text := fileNoticeText(link, self.clock.Now(), summary, diff)
		notice := &fileAgentNotice{owner: self, path: saved.path, token: saved.token, link: proto.CloneOf(link), text: text}
		if fileNoticeBasisMatches(activity, basis.link) {
			notice.basis, notice.before = proto.CloneOf(basis.link), bytesBefore
		}
		agent.stateLock.Lock()
		if agent.fileNotices == nil {
			agent.fileNotices = map[fileIdentity]*fileAgentNotice{}
		}
		agent.fileNotices[identity] = notice
		agent.stateLock.Unlock()
		told = append(told, agent.cardName())
	}
	slices.Sort(told)
	return told
}

// Check access once more after a suspension. An older notice cannot
// clear a newer one. On journal failure the next attempt retries it. A write
// since the save, the agent's own that waited for the editor among them,
// takes nothing from what the person changed, so the save is told all the same.
func (self *harnessAgent) deliverFileNotices(ctx context.Context) error {
	self.takeDeviceSaves(ctx, DefaultFileEditorSettings())
	pending := func() []*fileAgentNotice {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		var out []*fileAgentNotice
		for _, notice := range self.fileNotices {
			if !notice.told {
				out = append(out, notice)
			}
		}
		return out
	}()
	slices.SortFunc(pending, func(a, b *fileAgentNotice) int { return strings.Compare(a.path, b.path) })
	for _, notice := range pending {
		if err := ctx.Err(); err != nil {
			return err
		}
		key, _ := fileLinkIdentity(notice.link)
		told := false
		target, err := notice.owner.fileTarget(self.id.String(), notice.path, DefaultFileEditorSettings())
		if err == nil {
			_, err = target.read(ctx, notice.path)
			if ctx.Err() != nil {
				// a turn that is stopped here leaves the save for the next one
				return ctx.Err()
			}
			if errors.Is(err, ErrFileHostAway) || errors.Is(err, errFileFolderUnscanned) || errors.Is(err, ErrFileVersionChanged) {
				// the store or the folder is away or the file changes under the read, which says nothing of the agent's access
				continue
			}
			if err == nil {
				self.stateLock.Lock()
				leaf := self.leafNodeId
				current := self.fileNotices[key] == notice
				self.stateLock.Unlock()
				if !current {
					continue
				}
				entry := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), "file_edit", notice.text, false)
				marks, err := self.run.Marks()
				if err != nil {
					return err
				}
				node := &HarnessJournalNode{RunId: self.run.Id(), AgentId: self.id, Entry: entry, Tainted: self.run.Tainted(), Marks: marks, fileEdit: notice}
				if err := self.appendNode(ctx, node); err != nil {
					return err
				}
				tokens := self.entryTokens(entry)
				self.stateLock.Lock()
				self.contextNodes = append(self.contextNodes, &harnessContextNode{entry: entry, tokens: tokens})
				self.leafNodeId = entry.Id()
				self.stateLock.Unlock()
				told = true
			}
		}
		self.stateLock.Lock()
		if self.fileNotices[key] == notice {
			if notice.told = told; !told || notice.basis == nil {
				delete(self.fileNotices, key)
			}
		}
		self.stateLock.Unlock()
	}
	return nil
}
