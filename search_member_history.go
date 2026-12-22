//go:build !ios_extension

// A personal vault read pins the decisions used when choosing its source.
// An old index has no authenticated proof that it contains these choices.
package sidecar

import (
	"bytes"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A nil view needs no private filtering. An unavailable list cannot
// establish that any local or indexed body is safe to match.
type memberHistoryView struct {
	running     *Sidecar
	record      *SidecarRecord
	repo        Id
	author      Id
	list        *RedactionList
	revision    uint64
	filter      bool
	unavailable bool
}

// The active enrollment owns the list. Changing networks detaches it.
func (self *Sidecar) historyList() *RedactionList {
	self.records.stateLock.Lock()
	defer self.records.stateLock.Unlock()
	return self.records.redactions
}

// Shared repositories, including another member's vault, keep their own
// visibility rules. Only the local owner's list can filter this history.
func (self *Sidecar) historyView(record *SidecarRecord, repo Id, kind protocol.RepoKind) *memberHistoryView {
	if kind != protocol.RepoKind_REPO_KIND_VAULT {
		return nil
	}
	auth := record.writer.auth()
	if recordIsTeamLog(auth, repo) {
		return nil
	}
	author, owner := auth.Member(record.writer.sidecarId)
	if !owner {
		return &memberHistoryView{unavailable: true}
	}
	own, found := auth.Vault(author)
	if !found || own != repo {
		// Vault returns only the earliest personal vault. A different ID
		// alone cannot establish that the history belongs to another member.
		if config, ok := auth.(*configRecordAuth); ok {
			reader := record.writer.sidecarId
			row := config.acl.repos[repo]
			if row != nil && !row.deleted && row.kind == kind && row.ownerId != (Id{}) && row.ownerId != author &&
				config.state.Member(row.ownerId) != nil && config.Reads(repo, reader) &&
				(found || config.state.evsShareSubjectAt(config.acl, reader, repo, config.at.UnixMilli())) {
				return nil
			}
		}
		return &memberHistoryView{unavailable: true}
	}
	list := self.historyList()
	if list == nil || !auth.Reads(repo, record.writer.sidecarId) || !auth.Consented(repo, record.writer.sidecarId) {
		return &memberHistoryView{unavailable: true}
	}
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	if err := list.loadWithLock(); err != nil {
		return &memberHistoryView{unavailable: true}
	}
	return &memberHistoryView{running: self, record: record, repo: repo, author: author, list: list, revision: list.historyRevision, filter: list.historyRedacted || list.file.RulesVersion < ScrubRulesVersion}
}

// Only an unchanged, readable list may continue paging or serving hits.
func (self *memberHistoryView) valid() bool {
	if self == nil {
		return true
	}
	if self.unavailable || self.running.historyList() != self.list {
		return false
	}
	writer := self.record.writer
	auth := writer.auth()
	member, ok := auth.Member(writer.sidecarId)
	vault, found := auth.Vault(self.author)
	if !ok || member != self.author || !found || vault != self.repo || !auth.Reads(vault, writer.sidecarId) || !auth.Consented(vault, writer.sidecarId) {
		return false
	}
	self.list.stateLock.Lock()
	defer self.list.stateLock.Unlock()
	return self.list.historyRevision == self.revision
}

// An absent or stale projection may never fall back to old postings.
func (self *memberHistoryView) localOnly() bool {
	return self != nil && (self.filter || self.unavailable)
}

// Mask a detached copy before a run, a turn or a single note can contribute
// text or a count. Leave the signed reader's bytes and hashes untouched.
func (self *memberHistoryView) body(kind RecordKind, original []byte) ([]byte, error) {
	if self == nil {
		return original, nil
	}
	if !self.valid() {
		return nil, ErrSearchCursorExpired
	}
	if !self.filter {
		return original, nil
	}
	message, ok := kind.NewBody()
	if !ok || original == nil || proto.Unmarshal(original, message) != nil {
		return nil, errScrubHistoryUnreadable
	}
	var before []byte
	switch body := message.(type) {
	case *protocol.TranscriptBody:
		before = body.Lines
	case *protocol.SessionEntryBody:
		before = body.Item
	}
	projection := scrubHistory{RedactionList: self.list}
	count, err := projection.projectHistoryMessage(message.ProtoReflect())
	if err != nil {
		return nil, err
	}
	if !self.valid() {
		return nil, ErrSearchCursorExpired
	}
	if count == 0 {
		return original, nil
	}
	switch body := message.(type) {
	case *protocol.TranscriptBody:
		body.Links, err = projection.moveHistorySpans(before, body.Lines, body.Links, true)
	case *protocol.SessionEntryBody:
		body.Links, err = projection.moveHistorySpans(before, body.Item, body.Links, false)
	}
	if err != nil {
		return nil, err
	}
	if !self.valid() {
		return nil, ErrSearchCursorExpired
	}
	return proto.Marshal(message)
}

// A surviving span belongs to a visible line or a single session item.
// Resolve the original spelling first. Recheck the shifted bytes before a
// turn can claim the link, including when a match crossed the span's edge.
func (self scrubHistory) moveHistorySpans(before, after []byte, links []*protocol.FileLink, lines bool) ([]*protocol.FileLink, error) {
	if bytes.Equal(before, after) || len(links) == 0 {
		return links, nil
	}
	pending := links
	keep := map[*protocol.FileLink]bool{}
	for len(before) != 0 && len(pending) != 0 {
		old, fresh := before, after
		if lines {
			old, before, _ = bytes.Cut(before, []byte{'\n'})
			fresh, after, _ = bytes.Cut(after, []byte{'\n'})
		} else {
			before = nil
		}
		words := fileVisibleWords(old)
		matched, rest := indexLineLinks(words, pending)
		pending = rest
		if len(matched) == 0 {
			continue
		}
		var text []byte
		for _, part := range words {
			text = append(text, part.text...)
		}
		for _, link := range matched {
			if link.Length == 0 {
				continue
			}
			prefix, _, err := self.projectHistory(text[:link.Start])
			if err != nil {
				return nil, err
			}
			link.Start = uint64(len(prefix))
		}
		verified, _ := indexLineLinks(fileVisibleWords(fresh), matched)
		for _, link := range verified {
			keep[link] = true
		}
	}
	return slices.DeleteFunc(links, func(link *protocol.FileLink) bool { return !keep[link] }), nil
}
