//go:build !ios_extension

// The paired device's remote mail cache (§15.4: "The paired device keeps what it reads sealed in its own state (§5.9),
// within its storage cache cap and evicted least recently used, as §11.11's cache is"; D-MAIL-22; STORAGE-814.md T60):
// each read's reply as the receiver framed it, in the mail component's sealed directory, under remote/.
//
//	remote/index          the entries: each one's key, kind, call, message, size and last access, one small JSON file
//	                      rewritten whole at each put and drop
//	remote/e/<key>        one reply: its JSON's u32be length, the JSON, then its body, streamed in from the receiver
//	                      and out to the caller, never held whole (§11.15's working set)
//
// A key is the SHA-256 of the call's name and its request JSON, so a page, a message or a count is found by the same
// call that fetched it and nothing in a file name shows a path, an address or a subject. A message's read is kept by
// its <yyyymm>/<id> too, so a flags act drops just that message's reads, and so does the receiver's answer that it
// holds the message no more (an erasure).
//
// The cap: MailRemoteSettings.CacheByteCount, lowered to the person's storage cache cap where the host gives one
// (CapByteCount); past it, or past CacheEntryMaxCount entries, the least recently used goes first. Every view of the
// mailbox (a page, a count, the aliases, the status) is dropped at each act this device takes and each change a poll
// hears of, and the whole cache at a change of receiver or an unpairing (Purge), so remote mail ends at once.
//
// A message's read outlives its page, so it is held against the receiver (§15.4, §11.12's after row): each entry names
// the receiver's revision it is known to stand at, and an ask that hears another one has the receiver compare the state
// each kept read shows (mailRemoteCall.settleMessages). One whose message was erased, or whose flags changed, goes. The
// index keeps the revisions, so what changed while this device's process was away is found at its first ask.
//
// An entry is written before it is indexed and unindexed before it is removed, so a kill leaves at worst a file no
// entry names, which the next purge takes. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// The cache's directory under the mail component's sealed directory.
const mailRemoteCacheDirectoryName = "remote"

// The index's file and the entries' prefix.
const (
	mailRemoteCacheIndexName   = "index"
	mailRemoteCacheEntryPrefix = "e/"
)

// What an entry holds: a message's read, kept across a change of the mailbox's views, or one of those views.
const (
	mailRemoteCacheKindView    = "view"
	mailRemoteCacheKindMessage = "message"
)

// What NewMailRemoteCache builds on.
type MailRemoteCacheArgs struct {
	// The cache's sealed directory. Required.
	Store SidecarStore
	// Nil takes DefaultMailRemoteSettings.
	Settings *MailRemoteSettings
	// The person's storage cache cap now, 0 for none: the cache never passes the lower of it and its own cap. Nil
	// reads none.
	CapByteCount func() int64
	// Nil is real time.
	Clock Clock
}

// One entry of the index.
type mailRemoteCacheEntry struct {
	Key  string `json:"key"`
	Kind string `json:"kind"`
	// The call the reply answers, by which a search of what is kept finds the pages and messages (Each, mail_find.go);
	// "" for an entry kept before calls were named.
	Call string `json:"call,omitempty"`
	// A message's <yyyymm>/<id>, for a message's reads alone.
	Message string `json:"message,omitempty"`
	// The state a message was read in (mailRemoteKeptState), for a message's reads alone.
	State string `json:"state,omitempty"`
	// The receiver's revision the reply is known to stand at, 0 for none.
	Revision  uint64 `json:"revision,omitempty"`
	ByteCount int64  `json:"byte_count"`
	// Unix ms of its last put or get.
	AccessMillis int64 `json:"access_ms"`
	// An earlier process of this device kept it.
	loaded bool
}

// What a read's reply is kept as (Put).
type mailRemoteKept struct {
	// The message's <yyyymm>/<id>, "" for a view.
	message string
	// The state it was read in, "" for a view.
	state string
	// The receiver's revision as this device knew it before the read, 0 for none: the reply is at least as new.
	revision uint64
}

// One message's read as the cache held it when it was asked for (unsettledMessages).
type mailRemoteUnsettled struct {
	entry   *mailRemoteCacheEntry
	message string
	state   string
}

// The paired device's remote mail cache. See the file header.
type MailRemoteCache struct {
	store        SidecarStore
	settings     *MailRemoteSettings
	capByteCount func() int64
	clock        Clock

	stateLock sync.Mutex
	loaded    bool
	entries   map[string]*mailRemoteCacheEntry
	// the receiver's revision at this process's last ask, 0 before its first
	revision uint64
}

// A cache over args.Store, its index read at first use.
func NewMailRemoteCache(args *MailRemoteCacheArgs) (*MailRemoteCache, error) {
	if args == nil || args.Store == nil {
		return nil, errors.New("mail remote cache: a store is required")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailRemoteSettings()
	}
	if !settings.valid() {
		return nil, errors.New("mail remote cache: settings out of range")
	}
	return &MailRemoteCache{
		store:        args.Store,
		settings:     settings,
		capByteCount: args.CapByteCount,
		clock:        clockOrReal(args.Clock),
		entries:      map[string]*mailRemoteCacheEntry{},
	}, nil
}

// The key of call's reply to request.
func mailRemoteCacheKey(call string, request []byte) string {
	hash := sha256.New()
	hash.Write([]byte(call))
	hash.Write([]byte{0})
	hash.Write(request)
	return hex.EncodeToString(hash.Sum(nil))
}

// The cap now: the cache's own, lowered to the person's where one is set.
func (self *MailRemoteCache) cap() int64 {
	limit := self.settings.CacheByteCount
	if self.capByteCount != nil {
		if person := self.capByteCount(); 0 < person && person < limit {
			limit = person
		}
	}
	return limit
}

// Reads the index once. An index that does not read starts the cache empty: its files are taken at the next purge.
func (self *MailRemoteCache) loadWithLock() {
	if self.loaded {
		return
	}
	self.loaded = true
	reader, err := self.store.Open(mailRemoteCacheIndexName)
	if err != nil {
		return
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, self.settings.CacheIndexMaxByteCount+1))
	if err != nil || self.settings.CacheIndexMaxByteCount < int64(len(data)) {
		return
	}
	entries := []*mailRemoteCacheEntry{}
	if json.Unmarshal(data, &entries) != nil {
		return
	}
	for _, entry := range entries {
		if entry != nil && len(entry.Key) == sha256.Size*2 && 0 <= entry.ByteCount {
			entry.loaded = true
			self.entries[entry.Key] = entry
		}
	}
}

// Writes the index whole.
func (self *MailRemoteCache) saveWithLock() error {
	entries := make([]*mailRemoteCacheEntry, 0, len(self.entries))
	for _, entry := range self.entries {
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a *mailRemoteCacheEntry, b *mailRemoteCacheEntry) int {
		return strings.Compare(a.Key, b.Key)
	})
	data, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	writer, err := self.store.Create(mailRemoteCacheIndexName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// The reply kept for call's request, and true; false where none is kept or its file no longer reads.
func (self *MailRemoteCache) Get(call string, request []byte) (*MailRemoteReply, bool) {
	key := mailRemoteCacheKey(call, request)
	self.stateLock.Lock()
	self.loadWithLock()
	entry := self.entries[key]
	if entry != nil {
		entry.AccessMillis = self.clock.Now().UnixMilli()
	}
	self.stateLock.Unlock()
	if entry == nil {
		return nil, false
	}
	reply, err := self.open(key)
	if err != nil {
		self.drop(func(held *mailRemoteCacheEntry) bool { return held.Key == key })
		return nil, false
	}
	return reply, true
}

// Gives visit each reply kept for one of calls, most recently used first, and closes it after. A reply taken away or no
// longer reading is passed over; visit's error ends it and is Each's. No entry counts as used for it.
func (self *MailRemoteCache) Each(ctx context.Context, calls []string, visit func(call string, reply *MailRemoteReply) error) error {
	entries := func() []mailRemoteCacheEntry {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.loadWithLock()
		entries := []mailRemoteCacheEntry{}
		for _, entry := range self.entries {
			if slices.Contains(calls, entry.Call) {
				entries = append(entries, *entry)
			}
		}
		return entries
	}()
	slices.SortFunc(entries, func(a mailRemoteCacheEntry, b mailRemoteCacheEntry) int {
		if a.AccessMillis != b.AccessMillis {
			if a.AccessMillis > b.AccessMillis {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Key, b.Key)
	})
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		reply, err := self.open(entry.Key)
		if err != nil {
			continue
		}
		err = visit(entry.Call, reply)
		reply.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// The reply in key's file, its body read from the file as the caller reads it.
func (self *MailRemoteCache) open(key string) (*MailRemoteReply, error) {
	reader, err := self.store.Open(mailRemoteCacheEntryPrefix + key)
	if err != nil {
		return nil, err
	}
	payload, body, err := readMailRemoteFrame(reader, self.settings.ReplyJsonMaxByteCount, self.settings.ReplyBodyMaxByteCount)
	if err != nil {
		reader.Close()
		return nil, err
	}
	return &MailRemoteReply{Json: payload, Body: &mailRemoteCacheBody{reader: body, closer: reader}}, nil
}

// A cached body, read from its sealed file, which Close closes.
type mailRemoteCacheBody struct {
	reader io.Reader
	closer io.Closer
}

// See io.Reader.
func (self *mailRemoteCacheBody) Read(p []byte) (int, error) {
	return self.reader.Read(p)
}

// See io.Closer.
func (self *mailRemoteCacheBody) Close() error {
	return self.closer.Close()
}

// Keeps reply as call's answer to request, as kept says, and answers the reply again to be read from the kept file, so
// its body streams through the cache rather than memory. A reply that cannot be kept, or that alone passes the cap,
// answers an error and the caller reads nothing of it: its body has been read.
func (self *MailRemoteCache) Put(call string, request []byte, kept mailRemoteKept, reply *MailRemoteReply) (*MailRemoteReply, error) {
	key := mailRemoteCacheKey(call, request)
	byteCount, err := self.write(key, reply)
	if err != nil {
		return nil, err
	}
	kind := mailRemoteCacheKindView
	if kept.message != "" {
		kind = mailRemoteCacheKindMessage
	}
	self.stateLock.Lock()
	self.loadWithLock()
	self.entries[key] = &mailRemoteCacheEntry{
		Key:          key,
		Kind:         kind,
		Call:         call,
		Message:      kept.message,
		State:        kept.state,
		Revision:     kept.revision,
		ByteCount:    byteCount,
		AccessMillis: self.clock.Now().UnixMilli(),
	}
	removed := self.evictWithLock(key)
	err = self.saveWithLock()
	self.stateLock.Unlock()
	self.remove(removed)
	if err != nil {
		return nil, err
	}
	return self.open(key)
}

// Writes reply's frame to key's file, streaming its body: the bytes written.
func (self *MailRemoteCache) write(key string, reply *MailRemoteReply) (int64, error) {
	writer, err := self.store.Create(mailRemoteCacheEntryPrefix + key)
	if err != nil {
		return 0, err
	}
	defer writer.Close()
	header := binary.BigEndian.AppendUint32(nil, uint32(len(reply.Json)))
	if _, err := writer.Write(header); err != nil {
		return 0, err
	}
	if _, err := writer.Write(reply.Json); err != nil {
		return 0, err
	}
	byteCount := int64(len(header) + len(reply.Json))
	if reply.Body != nil {
		limit := self.cap() - byteCount
		copied, err := io.Copy(writer, io.LimitReader(reply.Body, limit+1))
		if err != nil {
			return 0, err
		}
		if limit < copied {
			return 0, fmt.Errorf("mail remote cache: a reply past the cap")
		}
		byteCount += copied
	}
	if err := writer.Commit(); err != nil {
		return 0, err
	}
	return byteCount, nil
}

// Takes the least recently used entries out, keep's last, until the cache is within its cap and its count: the keys
// taken, whose files the caller removes once the index no longer names them.
func (self *MailRemoteCache) evictWithLock(keep string) []string {
	limit := self.cap()
	total := int64(0)
	for _, entry := range self.entries {
		total += entry.ByteCount
	}
	if total <= limit && len(self.entries) <= self.settings.CacheEntryMaxCount {
		return nil
	}
	ordered := make([]*mailRemoteCacheEntry, 0, len(self.entries))
	for _, entry := range self.entries {
		if entry.Key != keep {
			ordered = append(ordered, entry)
		}
	}
	slices.SortFunc(ordered, func(a *mailRemoteCacheEntry, b *mailRemoteCacheEntry) int {
		if a.AccessMillis != b.AccessMillis {
			if a.AccessMillis < b.AccessMillis {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Key, b.Key)
	})
	removed := []string{}
	for _, entry := range ordered {
		if total <= limit && len(self.entries) <= self.settings.CacheEntryMaxCount {
			break
		}
		delete(self.entries, entry.Key)
		total -= entry.ByteCount
		removed = append(removed, entry.Key)
	}
	return removed
}

// Removes keys' files.
func (self *MailRemoteCache) remove(keys []string) {
	for _, key := range keys {
		self.store.Remove(mailRemoteCacheEntryPrefix + key)
	}
}

// Drops every entry match takes.
func (self *MailRemoteCache) drop(match func(entry *mailRemoteCacheEntry) bool) {
	self.stateLock.Lock()
	self.loadWithLock()
	removed := []string{}
	for key, entry := range self.entries {
		if match(entry) {
			delete(self.entries, key)
			removed = append(removed, key)
		}
	}
	if len(removed) != 0 {
		self.saveWithLock()
	}
	self.stateLock.Unlock()
	self.remove(removed)
}

// The receiver's revision at this process's last ask, 0 before its first: what a read made now is at least as new as.
func (self *MailRemoteCache) askedRevision() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.revision
}

// Settles the views with the receiver's revision, as an ask hears it: every view known at another one goes, and so does
// one an earlier process kept that names none. What this process read before its first ask stands, nothing having told
// of a change since. Messages' reads wait for the receiver's word (unsettledMessages).
func (self *MailRemoteCache) settleViews(revision uint64) {
	removed := func() []string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.loadWithLock()
		first := self.revision == 0
		self.revision = revision
		removed := []string{}
		changed := false
		for key, entry := range self.entries {
			if entry.Kind == mailRemoteCacheKindMessage || entry.Revision == revision {
				continue
			}
			changed = true
			if first && entry.Revision == 0 && !entry.loaded {
				entry.Revision = revision
				continue
			}
			delete(self.entries, key)
			removed = append(removed, key)
		}
		if changed {
			self.saveWithLock()
		}
		return removed
	}()
	self.remove(removed)
}

// The messages' reads not known to stand at the receiver's revision, by message, so its months are asked in order.
func (self *MailRemoteCache) unsettledMessages(revision uint64) []*mailRemoteUnsettled {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	unsettled := []*mailRemoteUnsettled{}
	for _, entry := range self.entries {
		if entry.Kind == mailRemoteCacheKindMessage && entry.Revision != revision {
			unsettled = append(unsettled, &mailRemoteUnsettled{entry: entry, message: entry.Message, state: entry.State})
		}
	}
	slices.SortFunc(unsettled, func(a *mailRemoteUnsettled, b *mailRemoteUnsettled) int {
		return strings.Compare(a.message, b.message)
	})
	return unsettled
}

// Settles reads with the receiver's word at revision: those of a message in gone go, the others stand at revision. One
// read again meanwhile is a newer entry, which this word does not cover.
func (self *MailRemoteCache) settleMessages(reads []*mailRemoteUnsettled, gone []string, revision uint64) {
	absent := map[string]bool{}
	for _, message := range gone {
		absent[message] = true
	}
	removed := func() []string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		removed := []string{}
		for _, read := range reads {
			if self.entries[read.entry.Key] != read.entry {
				continue
			}
			if !absent[read.message] {
				read.entry.Revision = revision
				continue
			}
			delete(self.entries, read.entry.Key)
			removed = append(removed, read.entry.Key)
		}
		self.saveWithLock()
		return removed
	}()
	self.remove(removed)
}

// Drops every view of the mailbox, keeping messages' reads: after an act of this device's own.
func (self *MailRemoteCache) DropViews() {
	self.drop(func(entry *mailRemoteCacheEntry) bool {
		return entry.Kind != mailRemoteCacheKindMessage
	})
}

// Drops the reads of messages, each <yyyymm>/<id>, and every view: after a flags act on them, or once the receiver says
// it holds them no more.
func (self *MailRemoteCache) DropMessages(messages []string) {
	self.drop(func(entry *mailRemoteCacheEntry) bool {
		return entry.Kind != mailRemoteCacheKindMessage || slices.Contains(messages, entry.Message)
	})
}

// Takes every entry and file away: at an unpairing or a change of receiver, so remote mail ends at once.
func (self *MailRemoteCache) Purge() error {
	self.stateLock.Lock()
	self.loaded = true
	self.entries = map[string]*mailRemoteCacheEntry{}
	self.revision = 0
	self.stateLock.Unlock()
	files, err := self.store.List("")
	if err != nil {
		return err
	}
	var firstErr error
	for _, file := range files {
		if err := self.store.Remove(file.Name); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// What the cache holds now: its entries and their bytes.
func (self *MailRemoteCache) Usage() (int, int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	total := int64(0)
	for _, entry := range self.entries {
		total += entry.ByteCount
	}
	return len(self.entries), total
}

// The last access an entry keeps, coarse enough for its order: what a test reads.
func (self *MailRemoteCache) accessOf(call string, request []byte) (time.Time, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadWithLock()
	entry := self.entries[mailRemoteCacheKey(call, request)]
	if entry == nil {
		return time.Time{}, false
	}
	return time.UnixMilli(entry.AccessMillis), true
}
