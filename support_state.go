//go:build !ios_extension && !sidecar_http

// The support client's state in the device's sealed store (DESIGN-COMPUTE §28.6, §28.9, §28.14): the conversation's
// view and the events' cursor, what this device sent for §28.14's limits, the person's support key, and the outbox, one
// file a message and one a message's attachment, so a body and its bundle are in the device's state before the first
// post and a crash at any step posts the message once.
//
//	state.json                 the view, the cursor, the sends of the last day and the person's key
//	outbox/<client_ref>.json   one message: its body as posted, its state and attempts, its kind-27 action
//	outbox/<client_ref>.<n>    its attachments: 0 the support log's bundle, 1 to 3 its files
//
// Each change reads, changes and writes its file under storeLock, so two changes never interleave. The view's items are
// bounded by ConversationMaxItemCount, oldest first out; the outbox by §28.14's limits.
//
// Each item's read_through holds each reader's read mark: the person's under "", which Read moves to the newest it
// returns and markReadIn, the screen's own call (AN-46), to the seq the person saw. A page (support_page.go) and a read
// mark read and write through the store their scope captured (support_sent_bundle.go), the client's own store func
// never consulted again for them. An attributed view and its outbox descriptors carry the signed member that owned
// their write, or the enrollment's sidecar id where no verified admission named a member then (QD-1803): that
// enrollment's verified member reads and posts those as its own and takes such a view at its first write. An existing
// populated view with no recorded member stays available to the legacy APIs alone.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The state's files.
const (
	supportStateFileName = "state.json"
	supportOutboxPrefix  = "outbox/"
)

// An outbox message's states.
const (
	// waiting for its post, or the next try
	supportOutboxPending = "pending"
	// waiting for kind 27's decision
	supportOutboxAwaiting = "awaiting"
	// posted, its attachments kept SentBundleRetention for the person to read
	supportOutboxPosted = "posted"
	// not sent after RetryWindow, or refused by the service: shown as not sent, never sent again but by the person
	supportOutboxGivenUp = "given_up"
)

// What an outbox lookup answers for a message it does not hold.
var errSupportOutboxItemAbsent = errors.New("support: no such message in the outbox")

// The authenticated writer of a new support view or message. Member devices use the member's view. Tagged and
// enclave writers use their verified device identity. Both ids absent is a legacy file without provenance.
type supportDataAuthor struct {
	MemberId Id `json:"member_id,omitzero"`
	WriterId Id `json:"writer_id,omitzero"`
}

// One message in the outbox.
type supportOutboxItem struct {
	supportDataAuthor
	ClientRef string `json:"client_ref"`
	// the SupportBody exactly as posted, which field 3 hashes: bytes, never re-encoded
	Body  []byte `json:"body"`
	Entry string `json:"entry,omitempty"`
	Seq   uint32 `json:"seq,omitempty"`
	// The agent's name, empty for the person, for the limits.
	Agent   string      `json:"agent,omitempty"`
	AgentId *Id         `json:"agent_id,omitempty"`
	RunId   *Id         `json:"run_id,omitempty"`
	Tier    SupportTier `json:"tier"`
	// Who let it go, posted beside the body with its tier (QD-1398): none, or kind 27's decider once its effect ran;
	// empty while a decision is awaited.
	Approved string `json:"approved,omitempty"`
	// whether attachment 0 is the support log's bundle, and how many files follow it
	Logs      bool     `json:"logs,omitempty"`
	FileCount int      `json:"file_count,omitempty"`
	FileTypes []uint32 `json:"file_types,omitempty"`
	// The bundle's manifest, which the vault's entry carries (§28.12): codes and counts, never an event's fields.
	Manifest *SupportLogManifest `json:"manifest,omitempty"`
	// Whether the vault's kind-30 entry of the message as it left is written (§28.12), so a retry writes none again.
	Recorded bool `json:"recorded,omitempty"`
	// kind 27's action as stored, and its request's id
	Canonical  []byte `json:"canonical,omitempty"`
	ApprovalId *Id    `json:"approval_id,omitempty"`
	State      string `json:"state"`
	Attempts   int    `json:"attempts,omitempty"`
	// Unix milliseconds
	CreatedMillis int64 `json:"created_ms"`
	NextMillis    int64 `json:"next_ms,omitempty"`
	// When its retry window began, where the person's Resend began it again (support_outbox_acts.go); zero for one
	// begun as it was created.
	WindowMillis int64  `json:"window_ms,omitempty"`
	Disclosure   uint32 `json:"disclosure"`
	// The policy's recipient scope when the draft was prepared, separate from its approved bytes.
	Scope string      `json:"scope,omitempty"`
	Hold  SupportHold `json:"hold,omitempty"`
	// The person sent it knowing that it holds what they hide, at the warning or by Resend: it goes while the scan finds
	// nothing beside Hidden, the places they were told of (supportScanner.places).
	SecretConfirmed bool                 `json:"secret_confirmed,omitempty"`
	Hidden          []supportHiddenSpans `json:"hidden,omitempty"`
	// An automatic report's sender and code (support_auto.go); nil for every message a person or an agent sent.
	Auto *supportOutboxAuto `json:"auto,omitempty"`
}

// Who sent it, as the view and the vault name them: an agent's name, an automatic report of sidecar's own by its opaque
// reference, "" for the person.
func (self *supportOutboxItem) sender() string {
	if self.Agent == "" && self.Auto != nil {
		return self.Auto.Sender
	}
	return self.Agent
}

// When the message's retry window began: its creation, or the person's last Resend.
func (self *supportOutboxItem) windowStart() time.Time {
	if 0 < self.WindowMillis {
		return time.UnixMilli(self.WindowMillis)
	}
	return time.UnixMilli(self.CreatedMillis)
}

// One message this device sent, for the limits.
type supportSend struct {
	Agent  string `json:"agent,omitempty"`
	Millis int64  `json:"ms"`
}

// One message or reply of an item, in the view.
type supportItemMessage struct {
	Seq       uint32      `json:"seq"`
	ClientRef string      `json:"client_ref,omitempty"`
	Agent     string      `json:"agent,omitempty"`
	Tier      SupportTier `json:"tier,omitempty"`
	Text      string      `json:"text"`
	Millis    int64       `json:"ms"`
	Reply     bool        `json:"reply,omitempty"`
}

// One item of the member's conversation, as this device has read it.
type supportItem struct {
	Entry         string                `json:"entry"`
	Status        string                `json:"status"`
	FixedIn       string                `json:"fixed_in,omitempty"`
	Final         bool                  `json:"final"`
	FirstMillis   int64                 `json:"first_ms"`
	UpdatedMillis int64                 `json:"updated_ms"`
	Messages      []*supportItemMessage `json:"messages"`
	// the agents that sent on it, by name
	Agents []string `json:"agents,omitempty"`
	// the seq each reader, by agent name and "" for the person, has read through
	ReadThrough map[string]uint32 `json:"read_through,omitempty"`
	// its one fix check (§51.24): "" until support first marks it fixed, then asked, then answered; never asked again
	FixCheck string `json:"fix_check,omitempty"`
}

// Asks the item's one fix check once support has marked it fixed: true the one time it does.
func (self *supportItem) askFixCheck() bool {
	if self.FixedIn == "" || self.FixCheck != "" {
		return false
	}
	self.FixCheck = supportFixCheckAsked
	return true
}

// The state file.
type supportState struct {
	supportDataAuthor
	Cursor           string            `json:"cursor,omitempty"`
	Items            []*supportItem    `json:"items"`
	Sends            []*supportSend    `json:"sends"`
	PersonKey        *SupportPersonKey `json:"person_key"`
	LastBundleMillis int64             `json:"last_bundle_ms,omitempty"`
	// the agent of each message waiting in the outbox, by client_ref, for the outbox's limits
	Waiting map[string]string `json:"waiting,omitempty"`
	// the last automatic report of each code by each sender, for their own limits (support_auto.go)
	AutoReports []*supportAutoReport `json:"auto_reports,omitempty"`
}

// An unattributed view can answer an empty page but cannot assign an existing conversation to its current reader. The
// view the reader's own enrollment kept while no member could be verified, writerId's, is the reader's (QD-1803).
func (self *supportState) canReadAs(memberId Id, writerId Id) bool {
	return self.supportDataAuthor == (supportDataAuthor{MemberId: memberId}) ||
		self.supportDataAuthor == (supportDataAuthor{WriterId: writerId}) ||
		(self.supportDataAuthor == (supportDataAuthor{}) && len(self.Items) == 0)
}

// The item of entry, nil for none.
func (self *supportState) item(entry string) *supportItem {
	for _, item := range self.Items {
		if item.Entry == entry {
			return item
		}
	}
	return nil
}

// When entry's first message went, zero for an item this device does not hold.
func (self *supportState) itemStart(entry string) time.Time {
	if item := self.item(entry); item != nil && 0 < item.FirstMillis {
		return time.UnixMilli(item.FirstMillis)
	}
	return time.Time{}
}

// The item of entry, made where there is none, the oldest dropped past maxCount.
func (self *supportState) itemOrNew(entry string, now time.Time, maxCount int) *supportItem {
	if item := self.item(entry); item != nil {
		return item
	}
	item := &supportItem{Entry: entry, Status: "received", FirstMillis: now.UnixMilli(), UpdatedMillis: now.UnixMilli(), Messages: []*supportItemMessage{}}
	self.Items = append(self.Items, item)
	if maxCount < len(self.Items) {
		slices.SortFunc(self.Items, func(a *supportItem, b *supportItem) int { return int(a.UpdatedMillis - b.UpdatedMillis) })
		self.Items = self.Items[len(self.Items)-maxCount:]
	}
	return item
}

// Takes event into the view: the item it names, its status, and a message or reply, or the item out of it where the
// person took it back. False where the view held its entry and seq already, which a repeat or a second device's copy is.
// An event with no time takes now.
func (self *supportState) apply(event *SupportServiceEvent, now time.Time, maxCount int) (*supportItem, bool) {
	at := event.At
	if at.IsZero() {
		at = now
	}
	if event.Type == "deleted" {
		// taken back: it leaves this device's view as it left the view of the device the person took it back on, where
		// the event would otherwise make an empty item again
		item := self.item(event.Entry)
		if item == nil {
			item = &supportItem{Entry: event.Entry, Status: event.Status, FixedIn: event.FixedIn}
		}
		item.Final = event.Final
		self.Items = slices.DeleteFunc(self.Items, func(held *supportItem) bool { return held.Entry == event.Entry })
		return item, true
	}
	item := self.itemOrNew(event.Entry, at, maxCount)
	for _, message := range item.Messages {
		if message.Seq == event.Seq {
			return item, false
		}
	}
	if event.Status != "" {
		item.Status = event.Status
	}
	if event.FixedIn != "" {
		item.FixedIn = event.FixedIn
	}
	item.Final = event.Final
	item.UpdatedMillis = max(item.UpdatedMillis, at.UnixMilli())
	switch event.Type {
	case "note", "status", "fixed_in":
		// A reply may accompany a status change (§28.5). Keep the sequence even when there is no text.
		item.Messages = append(item.Messages, &supportItemMessage{Seq: event.Seq, Text: event.Note, Millis: at.UnixMilli(), Reply: true})
	case "submitted", "followup":
		message := &supportItemMessage{Seq: event.Seq, ClientRef: event.ClientRef, Agent: event.Agent, Tier: event.Tier, Text: event.message(), Millis: at.UnixMilli()}
		for _, held := range item.Messages {
			// this device's own message, which the view took as it was acknowledged
			if supportSameClientRef(held.ClientRef, event.ClientRef) {
				held.Seq = event.Seq
				return item, false
			}
		}
		item.Messages = append(item.Messages, message)
		if event.Agent != "" && !message.isAutomatic() && !slices.Contains(item.Agents, event.Agent) {
			item.Agents = append(item.Agents, event.Agent)
		}
	default:
		// Keep a sequence for the other events too, including attachments, so they apply once.
		item.Messages = append(item.Messages, &supportItemMessage{Seq: event.Seq, Millis: at.UnixMilli(), Reply: true})
	}
	slices.SortFunc(item.Messages, func(a *supportItemMessage, b *supportItemMessage) int { return int(a.Seq) - int(b.Seq) })
	return item, true
}

// Takes a message this device sent into the view as the service acknowledged it. False where the view held it
// already: a replay's answer, or the member's events that brought it first.
func (self *supportState) applySent(answer *supportEntryAnswer, item *supportOutboxItem, body *SupportBody, now time.Time, maxCount int) bool {
	viewed := self.itemOrNew(answer.Id, now, maxCount)
	if answer.Status != "" {
		// the item as it stood once the service took the message
		viewed.Status, viewed.Final = answer.Status, answer.Final
		if answer.FixedIn != "" {
			viewed.FixedIn = answer.FixedIn
		}
	}
	for _, message := range viewed.Messages {
		if supportSameClientRef(message.ClientRef, item.ClientRef) || message.Seq == answer.Seq {
			return false
		}
	}
	viewed.Messages = append(viewed.Messages, &supportItemMessage{
		Seq: answer.Seq, ClientRef: item.ClientRef, Agent: item.sender(), Tier: item.Tier, Text: body.Text, Millis: now.UnixMilli(),
	})
	viewed.UpdatedMillis = now.UnixMilli()
	if item.Agent != "" && !slices.Contains(viewed.Agents, item.Agent) {
		viewed.Agents = append(viewed.Agents, item.Agent)
	}
	return true
}

// Drops the sends past a day, which no limit counts.
func (self *supportState) prune(now time.Time, settings *SupportSettings) {
	dayAgo := now.Add(-24 * time.Hour).UnixMilli()
	self.Sends = slices.DeleteFunc(self.Sends, func(send *supportSend) bool { return send.Millis < dayAgo })
}

// An item's stub for reader, an agent's name or "" for the person.
func (self *supportItem) stub(reader string) *SupportItemStub {
	stub := &SupportItemStub{
		Entry: self.Entry, Status: self.Status, FixedIn: self.FixedIn, Final: self.Final, FixCheck: self.FixCheck,
		FirstMillis: self.FirstMillis, UpdatedMillis: self.UpdatedMillis, Senders: []string{},
	}
	readThrough := self.ReadThrough[reader]
	for _, message := range self.Messages {
		switch {
		case message.Reply && message.Text != "":
			stub.Replies += 1
			if readThrough < message.Seq {
				stub.UnreadReplies += 1
			}
		case !message.Reply:
			stub.Messages += 1
			sender := message.sender()
			if !slices.Contains(stub.Senders, sender) {
				stub.Senders = append(stub.Senders, sender)
			}
		}
	}
	return stub
}

// Marks every message read through the newest for reader.
func (self *supportItem) markRead(reader string) {
	newest := uint32(0)
	for _, message := range self.Messages {
		newest = max(newest, message.Seq)
	}
	if self.ReadThrough == nil {
		self.ReadThrough = map[string]uint32{}
	}
	self.ReadThrough[reader] = newest
}

// Marks reader's read through seq, or through the newest message the view holds where seq is past it, so a reply that
// comes later stays unread; a mark never moves back. False where the mark already reached there.
func (self *supportItem) markReadThrough(reader string, seq uint32) bool {
	newest := uint32(0)
	for _, message := range self.Messages {
		newest = max(newest, message.Seq)
	}
	through := min(seq, newest)
	if through <= self.ReadThrough[reader] {
		return false
	}
	if self.ReadThrough == nil {
		self.ReadThrough = map[string]uint32{}
	}
	self.ReadThrough[reader] = through
	return true
}

// The client's store, or why there is none yet.
func (self *SupportClient) supportStore() (SidecarStore, error) {
	store, err := self.store()
	if err != nil {
		return nil, fmt.Errorf("support state: %w", err)
	}
	return store, nil
}

// The state as stored, its defaults where there is none: the person's key on, as §28.6 sets it.
func (self *SupportClient) loadState() (*supportState, error) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	return self.loadStateWithStoreLock()
}

// loadState's work, its caller holding storeLock.
func (self *SupportClient) loadStateWithStoreLock() (*supportState, error) {
	store, err := self.supportStore()
	if err != nil {
		return nil, err
	}
	return self.loadStateFromWithStoreLock(store)
}

// The state as store holds it, in one read, its defaults where there is none; the caller holds storeLock. A scope's
// store (support_sent_bundle.go) reads through here, so a page reads the store its scope checked.
func (self *SupportClient) loadStateFromWithStoreLock(store SidecarStore) (*supportState, error) {
	state := &supportState{Items: []*supportItem{}, Sends: []*supportSend{}, PersonKey: &SupportPersonKey{Agents: true, AgentLogs: true}}
	reader, err := store.Open(supportStateFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return state, nil
	}
	if err != nil {
		return nil, fmt.Errorf("support state: %w", err)
	}
	defer reader.Close()
	data, err := supportReadAll(reader, self.settings.StateMaxByteCount)
	if err != nil {
		return nil, fmt.Errorf("support state: %w", err)
	}
	if err := json.Unmarshal(data, state); err != nil {
		return nil, fmt.Errorf("support state: %w", err)
	}
	if state.PersonKey == nil {
		state.PersonKey = &SupportPersonKey{Agents: true, AgentLogs: true}
	}
	return state, nil
}

// Reads the state, changes it and writes it back, durably, under storeLock.
func (self *SupportClient) changeState(change func(state *supportState) error) error {
	owner, err := self.captureSupportWriteOwner(self.ctx)
	if err != nil {
		// Legacy changes may still maintain an unattributed view. An attributed state requires its owner.
		store, err := self.supportStore()
		if err != nil {
			return err
		}
		owner = supportWriteOwner{store: store}
	}
	return self.changeStateFor(self.ctx, owner, change)
}

// Commits to the store selected by the original writer.
func (self *SupportClient) changeStateFor(ctx context.Context, owner supportWriteOwner, change func(state *supportState) error) error {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	return self.changeStateForWithStoreLock(ctx, owner, change)
}

// changeStateFor's work, its caller holding storeLock.
func (self *SupportClient) changeStateForWithStoreLock(ctx context.Context, owner supportWriteOwner, change func(state *supportState) error) error {
	state, err := self.loadStateFromWithStoreLock(owner.store)
	if err != nil {
		return err
	}
	author := owner.author()
	if state.supportDataAuthor != (supportDataAuthor{}) && !owner.accepts(state.supportDataAuthor) {
		return ErrSupportUnavailable
	}
	switch {
	case state.supportDataAuthor == (supportDataAuthor{}):
		if state.canSetOwner() {
			state.supportDataAuthor = author
		}
	case state.supportDataAuthor != author:
		// a verified member takes the view its enrollment kept while it could not be verified (QD-1803)
		state.supportDataAuthor = author
	}
	if err := change(state); err != nil {
		return err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return owner.write(ctx, supportStateFileName, data)
}

// Whether the view holds nothing yet, no cursor, item, send or waiting message, so a writer may take it as its own.
func (self *supportState) canSetOwner() bool {
	return self.Cursor == "" && len(self.Items) == 0 && len(self.Sends) == 0 && len(self.Waiting) == 0
}

// The store and verified member a writer takes before preparing a message or fetching its service data.
type supportWriteOwner struct {
	host    *Sidecar
	reading *supportReadingScope
	store   SidecarStore
}

// Where a sender runs as support reads it (DESIGN-COMPUTE §28.5): what its surface names, but a tagged sidecar, whose
// messages are in its sponsor's conversation, is told from the devices of theirs.
func (self supportWriteOwner) where(named string) string {
	if named == supportWhereDevice && self.reading != nil && self.reading.tagged {
		return supportWhereTagged
	}
	return named
}

// A Core-hosted writer takes its verified member, or a tagged writer its verified sidecar identity. Where no verified
// config judges the device, or one has not admitted it yet, it writes as its enrollment instead, so support still works
// when nothing else does (DESIGN-COMPUTE §28.10, QD-1803, support_reading.go's captureSupportScope): its items and an
// empty view it starts carry the enrollment's sidecar id, which that enrollment's verified member later reads and posts
// as its own. A view a verified member already holds stays that member's alone, so an enrollment writer is refused it
// (loadStateFor, changeStateFor). A verified refusal (revoked, parked, expired, another identity key) refuses. A scope
// a step holds is tried again on the client's clock, ScopeAttemptCount times in all, as a page's is, and then refused
// ErrSupportBusy. Existing standalone clients own the store their host gave them.
func (self *SupportClient) captureSupportWriteOwner(ctx context.Context) (supportWriteOwner, error) {
	host, ok := self.host.(*Sidecar)
	if !ok {
		store, err := self.supportStore()
		return supportWriteOwner{store: store}, err
	}
	networkId := host.NetworkId()
	if networkId == nil {
		return supportWriteOwner{}, supportUnavailable("this device is in no network")
	}
	attemptCount := max(self.settings.ScopeAttemptCount, 1)
	for attempt := 1; ; attempt += 1 {
		reading, err := host.captureSupportScope(ctx, *networkId, false)
		if err == nil {
			return supportWriteOwner{host: host, reading: reading, store: reading.store.store()}, nil
		}
		if !errors.Is(err, errSupportScopeBusy) {
			return supportWriteOwner{}, err
		}
		if attemptCount <= attempt {
			return supportWriteOwner{}, supportBusy()
		}
		select {
		case <-ctx.Done():
			return supportWriteOwner{}, ctx.Err()
		case <-self.clock.After(self.settings.ScopeRetryInterval):
		}
	}
}

// The author this owner writes as: its verified member, else its enrollment's sidecar id, none for a legacy owner.
func (self supportWriteOwner) author() supportDataAuthor {
	if self.reading == nil {
		return supportDataAuthor{}
	}
	if self.reading.member != (Id{}) {
		return supportDataAuthor{MemberId: self.reading.member}
	}
	return supportDataAuthor{WriterId: self.reading.store.identity.SidecarId}
}

// Whether the owner may write, post or read as its own what author wrote: its own author, and for a verified member
// also what its enrollment wrote while no member could be verified (QD-1803), since the store is that enrollment's
// alone. A legacy owner takes only unattributed data.
func (self supportWriteOwner) accepts(author supportDataAuthor) bool {
	if author == self.author() {
		return true
	}
	return self.reading != nil && self.reading.member != (Id{}) &&
		author == (supportDataAuthor{WriterId: self.reading.store.identity.SidecarId})
}

// Refuses once the owner's captured reading scope is no longer current; a legacy owner checks only ctx.
func (self supportWriteOwner) current(ctx context.Context) error {
	if self.reading == nil {
		return ctx.Err()
	}
	return self.host.useSupportReadingIfCurrent(ctx, self.reading, nil)
}

// Writes name durably through the owner's reading scope, refused where it moved, or to a legacy owner's store.
func (self supportWriteOwner) write(ctx context.Context, name string, data []byte) error {
	if self.reading != nil {
		return self.host.writeInSupportReadingScope(ctx, self.reading, name, data, nil)
	}
	return supportWriteStoreFile(self.store, name, data)
}

// write's, the bytes streamed by fill into the file's writer, which is committed only where fill answers nil and
// dropped otherwise, so a file read from storage reaches the store in pieces (support_send_files.go).
func (self supportWriteOwner) writeFrom(ctx context.Context, name string, fill func(io.Writer) error) error {
	if self.reading != nil {
		return self.host.writeFromInSupportReadingScope(ctx, self.reading, name, fill, nil)
	}
	return supportWriteStoreFileFrom(self.store, name, fill)
}

// An in-flight service operation uses the original store. A legacy view can still receive events, without acquiring
// an owner by way of a new fetch. A different attributed view is refused.
func (self *SupportClient) loadStateFor(ctx context.Context, owner supportWriteOwner) (*supportState, error) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	state, err := self.loadStateFromWithStoreLock(owner.store)
	if err != nil {
		return nil, err
	}
	if state.supportDataAuthor != (supportDataAuthor{}) && !owner.accepts(state.supportDataAuthor) {
		return nil, supportUnavailable("the support store holds another member's conversation")
	}
	if err := owner.current(ctx); err != nil {
		return nil, err
	}
	return state, nil
}

// Marks the person's read through seq on entry's item of store's view (AN-46), under storeLock, and writes the state
// back only where the mark moved; not_found where the view holds no such item.
func (self *SupportClient) markReadIn(ctx context.Context, host *Sidecar, reading *supportReadingScope, entry string, seq uint32, guard func(func() error) error) error {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	state, err := self.loadStateFromWithStoreLock(reading.store.store())
	if err != nil {
		return err
	}
	if !state.canReadAs(reading.member, reading.store.identity.SidecarId) {
		return ErrSupportUnavailable
	}
	item := state.item(entry)
	if item == nil {
		if err := host.useSupportReadingIfCurrent(ctx, reading, nil); err != nil {
			return err
		}
		return supportRefused(SupportRefusalNotFound)
	}
	if !item.markReadThrough("", seq) {
		return host.useSupportReadingIfCurrent(ctx, reading, nil)
	}
	if state.supportDataAuthor != (supportDataAuthor{}) {
		// the view its enrollment kept becomes the verified member's (QD-1803)
		state.supportDataAuthor = supportDataAuthor{MemberId: reading.member}
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return host.writeInSupportReadingScope(ctx, reading, supportStateFileName, data, guard)
}

// Stages and syncs a sealed write, waits out a keychain write in flight, then authorizes its atomic rename under the
// original member and store locks. A refused rename leaves the temporary file for Close to discard.
func (self *Sidecar) writeInSupportReadingScope(ctx context.Context, reading *supportReadingScope, name string, data []byte, guard func(func() error) error) error {
	return self.writeFromInSupportReadingScope(ctx, reading, name, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	}, guard)
}

// writeInSupportReadingScope's, the bytes streamed by fill into the sealed writer: an error of fill's leaves nothing
// renamed, its temporary file discarded as a refused rename's is.
func (self *Sidecar) writeFromInSupportReadingScope(ctx context.Context, reading *supportReadingScope, name string, fill func(io.Writer) error, guard func(func() error) error) error {
	store := reading.store.store()
	path, err := store.path(name)
	if err != nil {
		return err
	}
	keychain := reading.store.keychain
	writer, err := keychain.createSealed(supportStoreName, path)
	if err != nil {
		return err
	}
	defer writer.Close()
	if err := fill(writer); err != nil {
		return err
	}
	if err := writer.seal.finish(); err != nil {
		return err
	}
	if err := writer.file.Sync(); err != nil {
		return err
	}
	backendPath := networkFilePath(keychain.networkId, path)
	testHookBarrier("state.commit.before", keychain.hookKey)
	if err := self.waitForSupportKeychainIdle(ctx, keychain); err != nil {
		return err
	}
	renamed := false
	rename := func() error {
		return self.useSupportReadingIfCurrent(ctx, reading, func() error {
			if keychain.currentGeneration != writer.generation {
				return supportMoved("the support store's key changed meanwhile")
			}
			if err := writer.file.Rename(backendPath); err != nil {
				return err
			}
			renamed = true
			return nil
		})
	}
	if guard == nil {
		err = rename()
	} else {
		err = guard(rename)
	}
	if err != nil {
		return err
	}
	if !renamed {
		return ErrSupportUnavailable
	}
	err = keychain.instance.backend.SyncDirectory(backendPath)
	testHookBarrier("state.commit.after", keychain.hookKey)
	return err
}

// Waits on keychain's persistence gate (keys_keychain.go's persistLock), whose permit a keychain write holds across its
// sync, so a write in flight delays a support write's rename rather than refusing it, as a Team read's first capture
// waits (member_team_scope.go). ctx, the Sidecar and its instance end the wait. The permit is let go at once, before
// the rename's check takes it and every other scope lock in their order.
func (self *Sidecar) waitForSupportKeychainIdle(ctx context.Context, keychain *keychain) error {
	instance := self.instance
	if self.ctx == nil || instance == nil || instance.ctx == nil {
		return ErrSupportUnavailable
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-self.ctx.Done():
		return ErrSupportUnavailable
	case <-instance.ctx.Done():
		return ErrSupportUnavailable
	case keychain.persistLock <- struct{}{}:
		keychain.persistLock.Unlock()
		return nil
	}
}

// Writes name whole and durably.
func supportWriteStoreFile(store SidecarStore, name string, data []byte) error {
	return supportWriteStoreFileFrom(store, name, func(writer io.Writer) error {
		_, err := writer.Write(data)
		return err
	})
}

// supportWriteStoreFile's, the bytes streamed by fill: committed only where fill answers nil, dropped otherwise. A
// refusal of fill's is answered as it is.
func supportWriteStoreFileFrom(store SidecarStore, name string, fill func(io.Writer) error) error {
	writer, err := store.Create(name)
	if err != nil {
		return fmt.Errorf("support state: %w", err)
	}
	defer writer.Close()
	if err := fill(writer); err != nil {
		var refusal *SupportRefusalError
		if errors.As(err, &refusal) {
			return err
		}
		return fmt.Errorf("support state: %w", err)
	}
	return writer.Commit()
}

// An outbox file's name.
func supportOutboxName(clientRef string, suffix string) string {
	return supportOutboxPrefix + clientRef + suffix
}

// Writes item's attachments and then item, so a message is whole in the outbox before it can post; the waiting list
// takes it where it is pending. A message of this client_ref already there is kept: a resumed run's repeat posts once.
// ErrSupportBusy says that the outbox does not hold the message; once it does, ErrSupportSendUncertain takes its place.
func (self *SupportClient) storeOutboxItem(ctx context.Context, owner supportWriteOwner, item *supportOutboxItem, attachments [][]byte, bundle *SupportLogBundle) error {
	return self.storeOutboxItemFiles(ctx, owner, item, attachments, nil, bundle)
}

// storeOutboxItem's, with files read from storage after attachments in the message's order, each sealed into its
// place by a stream (support_send_files.go), so none is held whole; a file changed since its check refuses the
// message file_refused before its item is written. The caller closes each file it does not seal.
func (self *SupportClient) storeOutboxItemFiles(ctx context.Context, owner supportWriteOwner, item *supportOutboxItem, attachments [][]byte, files []*supportSendFile, bundle *SupportLogBundle) error {
	if existing, err := self.readOutboxItem(item.ClientRef, owner.store.Open); err == nil {
		if !owner.accepts(existing.supportDataAuthor) {
			return ErrSupportUnavailable
		}
		return supportStoredError(owner.current(ctx))
	} else if !errors.Is(err, errSupportOutboxItemAbsent) {
		return err
	}
	item.supportDataAuthor = owner.author()
	if err := owner.current(ctx); err != nil {
		return err
	}
	for index, data := range attachments {
		if data == nil {
			continue
		}
		if err := owner.write(ctx, supportOutboxName(item.ClientRef, "."+strconv.Itoa(index)), data); err != nil {
			return err
		}
	}
	for i, file := range files {
		name := supportOutboxName(item.ClientRef, "."+strconv.Itoa(len(attachments)+i))
		if err := file.sealWith(func(fill func(io.Writer) error) error {
			return owner.writeFrom(ctx, name, fill)
		}); err != nil {
			// what this message wrote before its item: no item names it, so nothing else would remove it
			for index := 0; index < len(attachments)+i; index += 1 {
				owner.store.Remove(supportOutboxName(item.ClientRef, "."+strconv.Itoa(index)))
			}
			return err
		}
	}
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	if err := func() error {
		self.storeLock.Lock()
		defer self.storeLock.Unlock()
		return owner.write(ctx, supportOutboxName(item.ClientRef, ".json"), data)
	}(); err != nil {
		return err
	}
	// it counts against §28.14's limits from now, whether it waits for its post or for a decision, so a backlog the
	// service's return releases cannot pass them
	return supportStoredError(self.changeStateFor(ctx, owner, func(state *supportState) error {
		if item.Auto != nil {
			// an automatic report has limits of its own and takes none of a message's
			state.noteAutomatic(item, self.settings.AutoReportRetention)
			return nil
		}
		state.Sends = append(state.Sends, &supportSend{Agent: item.Agent, Millis: item.CreatedMillis})
		if item.Logs {
			state.LastBundleMillis = item.CreatedMillis
		}
		if item.State == supportOutboxPending {
			if state.Waiting == nil {
				state.Waiting = map[string]string{}
			}
			state.Waiting[item.ClientRef] = item.Agent
		}
		return nil
	}))
}

// A pending message into the outbox, and the loop woken to post it.
func (self *SupportClient) enqueue(ctx context.Context, owner supportWriteOwner, item *supportOutboxItem, attachments [][]byte, bundle *SupportLogBundle) error {
	return self.enqueueFiles(ctx, owner, item, attachments, nil, bundle)
}

// enqueue's, with files read from storage as storeOutboxItemFiles takes them.
func (self *SupportClient) enqueueFiles(ctx context.Context, owner supportWriteOwner, item *supportOutboxItem, attachments [][]byte, files []*supportSendFile, bundle *SupportLogBundle) error {
	if err := self.storeOutboxItemFiles(ctx, owner, item, attachments, files, bundle); err != nil {
		return err
	}
	self.poke()
	return nil
}

// Counts a message as waiting, for the outbox's limits.
func (self *SupportClient) noteWaiting(clientRef string) error {
	item, err := self.outboxItem(clientRef)
	if err != nil {
		return err
	}
	return self.changeState(func(state *supportState) error {
		if state.Waiting == nil {
			state.Waiting = map[string]string{}
		}
		state.Waiting[clientRef] = item.Agent
		return nil
	})
}

// Stops counting a message as waiting.
func (self *SupportClient) dropWaiting(clientRef string) {
	self.changeState(func(state *supportState) error {
		delete(state.Waiting, clientRef)
		return nil
	})
}

// Stops counting an outbox item in the store which supplied it.
func (self *SupportClient) dropWaitingFor(ctx context.Context, owner supportWriteOwner, clientRef string) error {
	return self.changeStateFor(ctx, owner, func(state *supportState) error {
		delete(state.Waiting, clientRef)
		return nil
	})
}

// One outbox message, errSupportOutboxItemAbsent for none.
func (self *SupportClient) outboxItem(clientRef string) (*supportOutboxItem, error) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	return self.outboxItemWithStoreLock(clientRef)
}

// outboxItem's work, its caller holding storeLock.
func (self *SupportClient) outboxItemWithStoreLock(clientRef string) (*supportOutboxItem, error) {
	store, err := self.supportStore()
	if err != nil {
		return nil, err
	}
	return self.readOutboxItem(clientRef, store.Open)
}

// Reads an outbox descriptor through the caller's chosen store.
func (self *SupportClient) readOutboxItem(clientRef string, open func(string) (io.ReadCloser, error)) (*supportOutboxItem, error) {
	reader, err := open(supportOutboxName(clientRef, ".json"))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, errSupportOutboxItemAbsent
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := supportReadAll(reader, self.settings.StateMaxByteCount)
	if err != nil {
		return nil, err
	}
	item := &supportOutboxItem{}
	if err := json.Unmarshal(data, item); err != nil {
		return nil, err
	}
	return item, nil
}

// Every outbox message, oldest first.
func (self *SupportClient) outboxItems() ([]*supportOutboxItem, error) {
	store, err := self.supportStore()
	if err != nil {
		return nil, err
	}
	return self.outboxItemsFrom(store)
}

// Lists and opens the descriptors through one store.
func (self *SupportClient) outboxItemsFrom(store SidecarStore) ([]*supportOutboxItem, error) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	entries, err := store.List(supportOutboxPrefix)
	if err != nil {
		return nil, err
	}
	items := []*supportOutboxItem{}
	for _, entry := range entries {
		name := strings.TrimPrefix(entry.Name, supportOutboxPrefix)
		clientRef, ok := strings.CutSuffix(name, ".json")
		if !ok {
			continue
		}
		item, err := self.readOutboxItem(clientRef, store.Open)
		if err != nil {
			continue
		}
		items = append(items, item)
	}
	slices.SortFunc(items, func(a *supportOutboxItem, b *supportOutboxItem) int { return int(a.CreatedMillis - b.CreatedMillis) })
	return items, nil
}

// Changes the descriptor the originally captured store supplied.
func (self *SupportClient) changeOutboxItemFor(ctx context.Context, owner supportWriteOwner, clientRef string, change func(item *supportOutboxItem)) error {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	item, err := self.readOutboxItem(clientRef, owner.store.Open)
	if err != nil {
		return err
	}
	if !owner.accepts(item.supportDataAuthor) {
		return ErrSupportUnavailable
	}
	change(item)
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	return owner.write(ctx, supportOutboxName(clientRef, ".json"), data)
}

// Changes one outbox message durably, under storeLock.
func (self *SupportClient) changeOutboxItem(clientRef string, change func(item *supportOutboxItem)) error {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	item, err := self.outboxItemWithStoreLock(clientRef)
	if err != nil {
		return err
	}
	change(item)
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	store, err := self.supportStore()
	if err != nil {
		return err
	}
	return supportWriteStoreFile(store, supportOutboxName(clientRef, ".json"), data)
}

// One attachment of an outbox message: 0 its bundle, 1 to 3 its files.
func (self *SupportClient) outboxAttachment(clientRef string, index int) ([]byte, error) {
	store, err := self.supportStore()
	if err != nil {
		return nil, err
	}
	return self.readOutboxAttachment(clientRef, index, store.Open)
}

// Reads an attachment through the caller's chosen store.
func (self *SupportClient) readOutboxAttachment(clientRef string, index int, open func(string) (io.ReadCloser, error)) ([]byte, error) {
	reader, err := open(supportOutboxName(clientRef, "."+strconv.Itoa(index)))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return supportReadAll(reader, max(self.settings.FileMaxByteCount, self.log.bundleMaxByteCount()))
}

// Removes a message and its attachments from the outbox.
func (self *SupportClient) removeOutboxItem(clientRef string) {
	store, err := self.supportStore()
	if err != nil {
		return
	}
	self.removeOutboxItemFrom(store, clientRef)
}

// Drops an outbox message through its originally opened store.
func (self *SupportClient) removeOutboxItemFrom(store SidecarStore, clientRef string) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	for index := 0; index <= self.settings.FileMaxCount; index += 1 {
		store.Remove(supportOutboxName(clientRef, "."+strconv.Itoa(index)))
	}
	store.Remove(supportOutboxName(clientRef, ".json"))
}

// A bundle's bound, the largest attachment 0 can be; 0 with no log.
func (self *SupportLog) bundleMaxByteCount() int64 {
	if self == nil {
		return 0
	}
	return self.settings.BundleMaxByteCount
}
