//go:build !ios_extension && !sidecar_http

// The person's conversation a page at a time (AN-46, AN-47): newest first by each item's last update, entries breaking
// ties, over one snapshot of the support state, marking nothing read. Each item carries the person's stub and its
// messages and replies; each reply says whether the person has read it, and each message what this device holds of
// what it carried: its client_ref, where its agent ran, its files and its bundle, read from the outbox's descriptor of
// the message while the device keeps it (SentBundleRetention), so a message from another device, or one past the
// window, has its client_ref alone. The first page also lists what waits in the outbox, each message whole (AN-41,
// support_outbox_acts.go), which the view holds only once the service acknowledges it.
//
// A cursor is the page's last position and the reader and enrollment it belongs to, opaque to the app:
//
//	base64url(1 || binding[16] || updated_ms[8, big-endian] || entry)
//
// where binding is the first 16 bytes of SHA-256("urnetwork-sidecar-v1/support-page" || 0x00 || network id ||
// sidecar id || client id || generation[8, big-endian] || reading scope's length[4, big-endian] || reading scope).
// The reading scope changes with the verified member, store opening and enrollment. A cursor from another opening is
// refused cursor_refused, and the app starts again from the first page. A position stays usable after its item leaves
// the view. A cursor reaches the same data as the first page.
//
// The projection is the original person's own isolated view of a snapshot its caller has already bound
// (support_reading.go binds it to the enrollment's one store): an agent reads its own items through Read, which taints
// its run first.

package sidecar

import (
	"bytes"
	"cmp"
	"container/heap"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
)

// A cursor from another reader or enrollment, or one no page answered: the app starts again from the first page.
const SupportRefusalCursorRefused SupportRefusal = "cursor_refused"

// A page's answer version.
const supportPageVersion = 1

// A cursor's format version, its first byte.
const supportPageCursorVersion = 1

// What a cursor's binding is derived under.
const supportPageBindingDomain = "urnetwork-sidecar-v1/support-page"

// A cursor's binding, in bytes: the first of SHA-256's.
const supportPageBindingByteCount = 16

// The outbox states a page names, as AN-41 spells them.
const (
	supportPageOutboxSending  = "sending"
	supportPageOutboxApproval = "awaiting_approval"
	supportPageOutboxNotSent  = "not_sent"
)

// What a page takes (AN-46).
type SupportPageArgs struct {
	// The cursor the page before answered, empty for the first page.
	After string
	// The most items: at most ConversationMaxItemCount; a non-positive count takes PageItemCount.
	Limit int
	// The status to keep, empty for all.
	Status string
	// The reading scope captured by the caller, empty for a direct Core call.
	ReadingScope string
}

// A page of the person's conversation, newest first (AN-46).
type SupportPage struct {
	// The answer's version: 1.
	V     int                `json:"v"`
	Items []*SupportPageItem `json:"items"`
	// What the next page takes, empty past the last item.
	Cursor string `json:"cursor"`
	// The first page's, with no status asked: the messages still in the outbox, newest first.
	Outbox []*SupportPageOutbox `json:"outbox,omitempty"`
}

// One item of a page: the person's stub and its messages and replies in order.
type SupportPageItem struct {
	Stub     *SupportItemStub      `json:"stub"`
	Messages []*SupportPageMessage `json:"messages"`
}

// One message or reply of a page: Read's fields, and what the page adds (AN-46, AN-47).
type SupportPageMessage struct {
	*SupportReadMessage
	// A reply the person has not marked read; never set on a message.
	Unread bool `json:"unread"`
	// The message's client_ref, which Logs' sent takes; empty for a reply and for a message whose event named none.
	ClientRef string `json:"client_ref,omitempty"`
	// Where the agent that sent it runs, as it said when it sent; empty for the person's.
	Where string             `json:"where,omitempty"`
	Files []*SupportPageFile `json:"files,omitempty"`
	// The support log's bundle it carried.
	Bundle *SupportPageBundle `json:"bundle,omitempty"`
}

// A file a message carried, as its body names it: never its bytes.
type SupportPageFile struct {
	Name string `json:"name"`
	// text, png or jpeg
	Type  string `json:"type"`
	Bytes int64  `json:"bytes"`
}

// The bundle a message carried: its manifest's events and window, its size, and whether this device still keeps it,
// which Logs' sent reads whole (§28.7).
type SupportPageBundle struct {
	Events int `json:"events"`
	// The window's first and last event, in Unix seconds, as the manifest holds them.
	First int64 `json:"first"`
	Last  int64 `json:"last"`
	Bytes int64 `json:"bytes"`
	Kept  bool  `json:"kept"`
}

// A message the service has not acknowledged: waiting for its post, for the person's decision, or given up.
type SupportPageOutbox struct {
	ClientRef string `json:"client_ref"`
	// The item it continues, empty for one it opens.
	Entry string `json:"entry,omitempty"`
	// sending, awaiting_approval or not_sent
	State string `json:"state"`
	// Why the service or the current policy held this specific draft.
	Hold          SupportHold `json:"hold,omitempty"`
	CreatedMillis int64       `json:"created_ms"`
	ApprovalId    *Id         `json:"approval_id,omitempty"`
	// The message whole, so a screen shows its words after a restart (AN-41, support_outbox_acts.go): its text as it
	// will be posted, an enumerated report's as its one line; its files by name, type and size; and the support log's
	// bundle it carries, which Logs' sent reads whole while kept.
	Text  string             `json:"text,omitempty"`
	Files []*SupportPageFile `json:"files,omitempty"`
	Logs  *SupportPageBundle `json:"logs,omitempty"`
}

// A position in the newest-first order, with entries breaking ties. It stays usable if the item expires.
type supportPagePosition struct {
	updatedMillis int64
	entry         string
}

// item's position.
func supportPagePositionOf(item *supportItem) supportPagePosition {
	return supportPagePosition{updatedMillis: item.UpdatedMillis, entry: item.Entry}
}

// Negative where self comes before other in page order: newer first, then the smaller entry.
func (self supportPagePosition) compare(other supportPagePosition) int {
	return cmp.Or(cmp.Compare(other.updatedMillis, self.updatedMillis), cmp.Compare(self.entry, other.entry))
}

// The selected entries, with the last in page order at the heap's root.
type supportPageHeap []*supportItem

// See heap.Interface.
func (self supportPageHeap) Len() int {
	return len(self)
}

// See heap.Interface: the later in page order is the lesser, so the root is the page's last.
func (self supportPageHeap) Less(i, j int) bool {
	return supportPagePositionOf(self[i]).compare(supportPagePositionOf(self[j])) > 0
}

// See heap.Interface.
func (self supportPageHeap) Swap(i, j int) {
	self[i], self[j] = self[j], self[i]
}

// See heap.Interface.
func (self *supportPageHeap) Push(value any) {
	*self = append(*self, value.(*supportItem))
}

// See heap.Interface.
func (self *supportPageHeap) Pop() any {
	items := *self
	last := len(items) - 1
	item := items[last]
	items[last] = nil
	*self = items[:last]
	return item
}

// What a page answers for a snapshot the state decoder took but no page can project.
var errSupportPageInvalidSnapshot = errors.New("support: invalid conversation snapshot")

// Projects the original person's own isolated view of the member snapshot: the items after after, of status where one
// is named, at most limit capped by the conversation's retention bound, each with the person's stub and its messages,
// every reply marked unread past the person's read mark. The caller must already have authorized that person outside
// an agent run; attached agents use the existing taint path and their own read marks. A nil position means there are
// no more items. Nothing in state changes.
func supportPageOf(state *supportState, after *supportPagePosition, limit int, status string, settings *SupportSettings) ([]*SupportPageItem, *supportPagePosition, error) {
	limit = min(limit, settings.ConversationMaxItemCount)
	if limit <= 0 {
		return []*SupportPageItem{}, nil, nil
	}
	if state == nil {
		return nil, nil, errSupportPageInvalidSnapshot
	}
	selected := make(supportPageHeap, 0, min(limit, len(state.Items)))
	hasMore := false
	for _, item := range state.Items {
		if item == nil || !supportEntryPattern.MatchString(item.Entry) {
			return nil, nil, errSupportPageInvalidSnapshot
		}
		if status != "" && item.Status != status {
			continue
		}
		position := supportPagePositionOf(item)
		if after != nil && position.compare(*after) <= 0 {
			continue
		}
		if len(selected) < limit {
			heap.Push(&selected, item)
			continue
		}
		hasMore = true
		if position.compare(supportPagePositionOf(selected[0])) < 0 {
			selected[0] = item
			heap.Fix(&selected, 0)
		}
	}

	// The legacy state decoder accepts null message pointers. Check the whole page before projecting any of it.
	for _, item := range selected {
		if slices.Contains(item.Messages, nil) {
			return nil, nil, errSupportPageInvalidSnapshot
		}
	}
	var next *supportPagePosition
	if hasMore {
		position := supportPagePositionOf(selected[0])
		next = &position
	}
	items := make([]*SupportPageItem, len(selected))
	for i := len(items) - 1; i >= 0; i -= 1 {
		item := heap.Pop(&selected).(*supportItem)
		// an item's seqs are its own, each once, so a message's client_ref is found by its seq
		seqClientRefs := map[uint32]string{}
		for _, message := range item.Messages {
			if message.ClientRef != "" && !message.Reply {
				seqClientRefs[message.Seq] = message.ClientRef
			}
		}
		result := supportReadResultOf(item, 0)
		readThrough := item.ReadThrough[""]
		messages := make([]*SupportPageMessage, len(result.Messages))
		for j, message := range result.Messages {
			messages[j] = &SupportPageMessage{
				SupportReadMessage: message,
				Unread:             message.Reply && message.Text != "" && readThrough < message.Seq,
				ClientRef:          seqClientRefs[message.Seq],
			}
		}
		items[i] = &SupportPageItem{Stub: item.stub(""), Messages: messages}
	}
	return items, next, nil
}

// The binding a cursor of reader's carries for the enrollment identity names; reader is an agent's name, "" for the
// person.
func supportPageBindingOf(identity *SidecarIdentity, reader string) []byte {
	hash := sha256.New()
	hash.Write([]byte(supportPageBindingDomain))
	hash.Write([]byte{0})
	hash.Write(identity.NetworkId.Bytes())
	hash.Write(identity.SidecarId.Bytes())
	hash.Write(identity.ClientId.Bytes())
	hash.Write(binary.BigEndian.AppendUint64(nil, uint64(identity.Generation)))
	hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(reader))))
	hash.Write([]byte(reader))
	return hash.Sum(nil)[:supportPageBindingByteCount]
}

// The cursor of position under binding.
func supportPageCursorOf(position supportPagePosition, binding []byte) string {
	data := make([]byte, 0, 1+len(binding)+8+len(position.entry))
	data = append(data, supportPageCursorVersion)
	data = append(data, binding...)
	data = binary.BigEndian.AppendUint64(data, uint64(position.updatedMillis))
	data = append(data, position.entry...)
	return base64.RawURLEncoding.EncodeToString(data)
}

// The position cursor names, nil for none: refused cursor_refused unless a page under binding made it.
func supportPageCursorOpen(cursor string, binding []byte) (*supportPagePosition, error) {
	if cursor == "" {
		return nil, nil
	}
	data, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(data) < 1+len(binding)+8 || data[0] != supportPageCursorVersion ||
		!bytes.Equal(data[1:1+len(binding)], binding) {
		return nil, supportRefused(SupportRefusalCursorRefused)
	}
	position := &supportPagePosition{
		updatedMillis: int64(binary.BigEndian.Uint64(data[1+len(binding):])),
		entry:         string(data[1+len(binding)+8:]),
	}
	if !supportEntryPattern.MatchString(position.entry) {
		return nil, supportRefused(SupportRefusalCursorRefused)
	}
	return position, nil
}

// A page of the person's conversation from store, under storeLock: the state read once, the outbox listed once and
// the descriptors read of the messages the page names and, on the first page, of what waits; nothing written. binding
// is the reader's and enrollment's, which a cursor must carry.
func (self *SupportClient) pageIn(reading *supportReadingScope, args *SupportPageArgs) (*SupportPage, error) {
	store := reading.store.store()
	binding := supportPageBindingOf(reading.store.identity, reading.binding)
	after, err := supportPageCursorOpen(args.After, binding)
	if err != nil {
		return nil, err
	}
	limit := args.Limit
	if limit <= 0 {
		limit = self.settings.PageItemCount
	}
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	state, err := self.loadStateFromWithStoreLock(store)
	if err != nil {
		return nil, err
	}
	if !state.canReadAs(reading.member, reading.store.identity.SidecarId) {
		return nil, ErrSupportUnavailable
	}
	items, next, err := supportPageOf(state, after, limit, args.Status, self.settings)
	if err != nil {
		return nil, err
	}
	page := &SupportPage{V: supportPageVersion, Items: items}
	if next != nil {
		page.Cursor = supportPageCursorOf(*next, binding)
	}
	listOutbox := args.After == "" && args.Status == ""
	clientRefs := map[string]bool{}
	for _, item := range items {
		for _, message := range item.Messages {
			if message.ClientRef != "" {
				clientRefs[message.ClientRef] = true
			}
		}
	}
	if len(clientRefs) == 0 && !listOutbox {
		return page, nil
	}
	// each listed client_ref with its descriptor, and whether its bundle, attachment 0, is still there
	descriptors, bundles, err := supportOutboxListing(store)
	if err != nil {
		return nil, err
	}
	outboxItems := map[string]*supportOutboxItem{}
	for clientRef := range descriptors {
		if !listOutbox && !clientRefs[clientRef] {
			continue
		}
		item, err := self.readOutboxItem(clientRef, store.Open)
		if err != nil {
			// one unreadable descriptor costs its own metadata, never the page
			continue
		}
		if item.supportDataAuthor != (supportDataAuthor{MemberId: reading.member}) &&
			item.supportDataAuthor != (supportDataAuthor{WriterId: reading.store.identity.SidecarId}) {
			// another member's, or a legacy item without provenance; the enrollment's own unverified writes are the
			// reader's (QD-1803)
			continue
		}
		outboxItems[clientRef] = item
	}
	for _, item := range items {
		for _, message := range item.Messages {
			if outboxItem := outboxItems[message.ClientRef]; outboxItem != nil {
				supportPageCarried(message, outboxItem, bundles[message.ClientRef])
			}
		}
	}
	if listOutbox {
		page.Outbox = supportPageOutboxOf(outboxItems, bundles)
	}
	return page, nil
}

// Sets on message what its outbox descriptor holds of what it carried: where its agent ran, its files and its bundle,
// which kept says is still there.
func supportPageCarried(message *SupportPageMessage, item *supportOutboxItem, kept bool) {
	body := &SupportBody{}
	if err := json.Unmarshal(item.Body, body); err != nil {
		body = &SupportBody{}
	}
	if body.Sender != nil && !body.Sender.Person {
		message.Where = body.Sender.Where
	}
	for _, file := range body.Files {
		if file != nil {
			message.Files = append(message.Files, &SupportPageFile{Name: file.Name, Type: file.Type, Bytes: file.Bytes})
		}
	}
	if !item.Logs {
		return
	}
	bundle := &SupportPageBundle{Kept: kept}
	if body.Bundle != nil {
		bundle.Bytes = body.Bundle.Bytes
	}
	if item.Manifest != nil {
		bundle.Events, bundle.First, bundle.Last = item.Manifest.Events, item.Manifest.First, item.Manifest.Last
		if 0 < item.Manifest.ByteCount {
			bundle.Bytes = item.Manifest.ByteCount
		}
	}
	message.Bundle = bundle
}

// What waits in the outbox, newest first: every message not yet posted, as List names its stubs, each whole, its bundle
// kept where bundles names its client_ref.
func supportPageOutboxOf(items map[string]*supportOutboxItem, bundles map[string]bool) []*SupportPageOutbox {
	outbox := []*SupportPageOutbox{}
	for _, item := range items {
		state := supportPageOutboxSending
		switch item.State {
		case supportOutboxPosted:
			continue
		case supportOutboxAwaiting:
			state = supportPageOutboxApproval
		case supportOutboxGivenUp:
			state = supportPageOutboxNotSent
		}
		outbox = append(outbox, supportPageOutboxWholeOf(item, state, bundles[item.ClientRef]))
	}
	slices.SortFunc(outbox, func(a *SupportPageOutbox, b *SupportPageOutbox) int {
		return cmp.Or(cmp.Compare(b.CreatedMillis, a.CreatedMillis), cmp.Compare(a.ClientRef, b.ClientRef))
	})
	return outbox
}
