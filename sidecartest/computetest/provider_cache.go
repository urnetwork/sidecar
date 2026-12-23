// computetest.FakePrefixCache: a provider's prompt cache of its own, for the CACHE tests (INTEGRATION-SECOND-PASS.md §4's
// CACHE row; DESIGN-SECOND-PASS.md entry 25, §50.4, §50.5 and §50.10). It reads each request's bytes as they were sent,
// never a parse of their shape, keeps cache entries per instance or per account, and reports what a call read from the
// cache and wrote to it the way the provider's API does.
//
//	prefix     the request's blocks in the order its API puts them, each block's bytes as sent: Chat Completions'
//	           system message, then its tools, then its other messages (a chat template's tools mostly after the
//	           system text); Responses' tools, then its instructions (or none, where they are billed uncached), then
//	           its input items; Messages' tools, then its system blocks, then each message's content blocks
//	automatic  every request's whole prefix is kept; a call reads the longest prefix it shares, byte for byte, with a
//	           live entry, in tokens rounded down to the reporting step, and none under the minimum (OpenAI's and the
//	           open-weight engines')
//	explicit   entries are kept only at marked blocks (Messages' cache_control, at most MarkerMaxCount of them); a call
//	           reads, for each marker, the longest live entry at that block or one of the LookbackBlockCount blocks
//	           before it, and writes an entry at each marker past what it read, at the marker's lifetime
//	scope      entries are per instance (a TEE seller's engine, which only that instance holds) or per account (a
//	           provider's shared cache); a routing key splits them further only where the provider keys by it, and is
//	           otherwise a hint the fake ignores, as the salt, not the key, is the isolation
//	lifetime   an entry lives Lifetime from its write, LongLifetime for a marker asking the longer one, and a read
//	           renews it where ReadRenews; past EntryMaxCount a scope drops its least recently used entry, and a test
//	           evicts a scope's entries as load would
//	deferral   with DeferredOutsidePrefix, a Messages tool with defer_loading is no part of the prefix as listed, and
//	           its definition is read after the first tool result that refers to it (a tool_reference block)
//	usage      Chat Completions' prompt_tokens with prompt_tokens_details.cached_tokens; Responses' input_tokens with
//	           input_tokens_details' cached_tokens and cache_write_tokens; Messages' three input fields, input_tokens
//	           left uncached, cache_creation_input_tokens and cache_read_input_tokens, with cache_creation by lifetime
//
// Tokens are counted as bytes over TokenByteCount, rounded up, which is all a test needs to compare one request with
// the next. Every request is kept with what it read and wrote, so a test compares bytes and cached tokens together.
//
// Safe for concurrent use.

package computetest

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A request the cache could not read as its form's JSON.
var ErrFakePrefixCacheRequest = errors.New("computetest: the cache cannot read this request")

// The API whose request and usage a cache reads and writes: identifiers.
type FakePrefixCacheForm string

const (
	FakePrefixCacheChatCompletions FakePrefixCacheForm = "chat_completions"
	FakePrefixCacheResponses       FakePrefixCacheForm = "responses"
	FakePrefixCacheMessages        FakePrefixCacheForm = "messages"
)

// What holds a cache entry: identifiers.
type FakePrefixCacheScope string

const (
	// The instance that served the call, as a TEE seller's engine holds its own cache.
	FakePrefixCacheScopeInstance FakePrefixCacheScope = "instance"
	// The account the call was made from, as a provider's shared cache is keyed.
	FakePrefixCacheScopeAccount FakePrefixCacheScope = "account"
)

// The settings (QD-702): each a provider's fact a test sets.
type FakePrefixCacheSettings struct {
	Form  FakePrefixCacheForm
	Scope FakePrefixCacheScope
	// Entries only at marked blocks (Messages), else every request's whole prefix (automatic).
	Explicit bool
	// Bytes a token, the estimate the fake counts with: 4. Positive.
	TokenByteCount int
	// The smallest prefix kept and read, in tokens: 1,024, OpenAI's and Messages' smallest. Not negative.
	MinimumTokenCount int64
	// The step a read is reported in, in tokens: 128, OpenAI's; 1 reports every token. Positive.
	StepTokenCount int64
	// How long an entry lives from its write: 5 minutes; and from a marker asking the longer lifetime: 1 hour.
	// Positive.
	Lifetime     time.Duration
	LongLifetime time.Duration
	// Whether a read renews an entry's lifetime, as Messages' does.
	ReadRenews bool
	// How many blocks before a marker an explicit read looks back: 20, Messages'. Positive.
	LookbackBlockCount int
	// The most markers one explicit request may carry: 4, Messages'. Positive.
	MarkerMaxCount int
	// The most entries a scope keeps before it drops its least recently used; 0 for no bound.
	EntryMaxCount int
	// Whether a Messages tool with defer_loading stays out of the prefix until a result refers to it, and is read there,
	// as Anthropic's API has it. Off, the listed definition is read where it was sent, so a test that holds the whole
	// list to the same bytes sees any that moves.
	DeferredOutsidePrefix bool
	// Whether a request's routing key (prompt_cache_key) splits a scope's entries, where the provider keys by it.
	RoutingKeyScoped bool
	// Whether Responses' instructions are billed as uncached input outside the prefix, as on GPT-6.2 and later; else they
	// lead the input in it.
	InstructionsUncached bool
	// The tokens the provider's own template puts after a request's last block, where its answer opens: plain input, which
	// no marker covers and no entry holds. 0; not negative.
	OpeningTokenCount int64
}

// The defaults for form, the only place one is set: an automatic cache per account for Chat Completions and
// Responses, an explicit one with markers for Messages.
func DefaultFakePrefixCacheSettings(form FakePrefixCacheForm) *FakePrefixCacheSettings {
	return &FakePrefixCacheSettings{
		Form:               form,
		Scope:              FakePrefixCacheScopeAccount,
		Explicit:           form == FakePrefixCacheMessages,
		TokenByteCount:     4,
		MinimumTokenCount:  1024,
		StepTokenCount:     128,
		Lifetime:           5 * time.Minute,
		LongLifetime:       time.Hour,
		ReadRenews:         form == FakePrefixCacheMessages,
		LookbackBlockCount: 20,
		MarkerMaxCount:     4,
	}
}

// Where a call landed: the instance that served it and the account it was made from. The scope picks one, and Model,
// where a provider serves several, splits it, as no model reads another's cache.
type FakePrefixCacheKey struct {
	Instance string
	Account  string
	Model    string
}

// What one call read and wrote, in tokens. InputTokenCount is all the call's input, the others parts of it.
type FakePrefixCacheUsage struct {
	InputTokenCount int64
	// Read from the cache.
	ReadTokenCount int64
	// Written to the cache at the short lifetime, and at the long one.
	WriteTokenCount     int64
	LongWriteTokenCount int64
	// Instructions billed uncached outside the prefix (InstructionsUncached).
	UncachedInstructionTokenCount int64
}

// The input neither read nor written: what a provider bills at its plain input price.
func (self *FakePrefixCacheUsage) FreshTokenCount() int64 {
	return self.InputTokenCount - self.ReadTokenCount - self.WriteTokenCount - self.LongWriteTokenCount
}

// One request the cache saw, with where it landed and what it read and wrote.
type FakePrefixCacheRecord struct {
	Key        FakePrefixCacheKey
	RoutingKey string
	// The request's bytes as sent.
	Body []byte
	// The prefix the cache read it as, its blocks joined.
	Prefix []byte
	Usage  *FakePrefixCacheUsage
	At     time.Time
}

// One block marked for the cache (Messages' cache_control), at the long lifetime or the short.
type fakePrefixCacheMarker struct {
	index int
	long  bool
}

// A request as the cache reads it.
type fakePrefixCacheRequest struct {
	blocks              [][]byte
	markers             []fakePrefixCacheMarker
	routingKey          string
	uncachedInstruction []byte
	// Messages' deferred tools: the block of each that no result has referred to yet, by name, and of each that one did,
	// by the block of that result
	deferred   map[string]int
	references map[int][]int
}

// What a Messages tool says of its place in the prefix.
type fakePrefixCacheTool struct {
	Name         string `json:"name"`
	DeferLoading bool   `json:"defer_loading"`
}

// The tools a Messages tool result refers to, among its content's blocks.
type fakePrefixCacheResult struct {
	Content []struct {
		ToolName string `json:"tool_name"`
	} `json:"content"`
}

// Notes that tool is deferred, where it is, its definition being the block at index.
func (self *fakePrefixCacheRequest) noteTool(tool []byte, index int) {
	named := &fakePrefixCacheTool{}
	if json.Unmarshal(tool, named) == nil && named.DeferLoading {
		self.deferred[named.Name] = index
	}
}

// Notes the deferred tools the message block at index is the first to refer to.
func (self *fakePrefixCacheRequest) noteReferences(block []byte, index int) {
	result := &fakePrefixCacheResult{}
	if len(self.deferred) == 0 || json.Unmarshal(block, result) != nil {
		// a result whose content is one string refers to nothing
		return
	}
	for _, part := range result.Content {
		if tool, ok := self.deferred[part.ToolName]; ok {
			self.references[index] = append(self.references[index], tool)
			delete(self.deferred, part.ToolName)
		}
	}
}

// Has each deferred tool read after the result that first refers to it, under that result's marker, and one no result
// refers to not at all.
func (self *fakePrefixCacheRequest) placeDeferred() {
	moved := map[int]bool{}
	for _, tool := range self.deferred {
		moved[tool] = true
	}
	for _, tools := range self.references {
		for _, tool := range tools {
			moved[tool] = true
		}
	}
	blocks, ends := [][]byte{}, make([]int, len(self.blocks))
	for index, block := range self.blocks {
		if moved[index] {
			continue
		}
		blocks = append(blocks, block)
		for _, tool := range self.references[index] {
			blocks = append(blocks, self.blocks[tool])
		}
		ends[index] = len(blocks) - 1
	}
	markers := []fakePrefixCacheMarker{}
	for _, marker := range self.markers {
		if !moved[marker.index] {
			markers = append(markers, fakePrefixCacheMarker{index: ends[marker.index], long: marker.long})
		}
	}
	self.blocks, self.markers = blocks, markers
}

// One kept entry: an automatic entry's whole prefix, or an explicit entry's prefix hash at a marked block.
type fakePrefixCacheEntry struct {
	prefix     []byte
	hash       [sha256.Size]byte
	tokenCount int64
	expires    time.Time
	lastUsed   time.Time
	long       bool
}

// See the file header.
type FakePrefixCache struct {
	settings *FakePrefixCacheSettings
	clock    sidecar.Clock

	stateLock sync.Mutex
	// scope's key to its entries
	scopes  map[string][]*fakePrefixCacheEntry
	records []*FakePrefixCacheRecord
}

// A cache over settings (nil takes the defaults for Chat Completions) on clock (nil takes a FakeClock at
// sidecartest.DefaultClockStart, as the provider's).
func NewFakePrefixCache(settings *FakePrefixCacheSettings, clock sidecar.Clock) (*FakePrefixCache, error) {
	if settings == nil {
		settings = DefaultFakePrefixCacheSettings(FakePrefixCacheChatCompletions)
	}
	switch settings.Form {
	case FakePrefixCacheChatCompletions, FakePrefixCacheResponses, FakePrefixCacheMessages:
	default:
		return nil, fmt.Errorf("%w: a cache of form %q", ErrFakeProviderInvalid, settings.Form)
	}
	switch settings.Scope {
	case FakePrefixCacheScopeInstance, FakePrefixCacheScopeAccount:
	default:
		return nil, fmt.Errorf("%w: a cache of scope %q", ErrFakeProviderInvalid, settings.Scope)
	}
	if settings.TokenByteCount <= 0 || settings.StepTokenCount <= 0 || settings.MinimumTokenCount < 0 ||
		settings.Lifetime <= 0 || settings.LongLifetime <= 0 || settings.LookbackBlockCount <= 0 || settings.MarkerMaxCount <= 0 ||
		settings.EntryMaxCount < 0 || settings.OpeningTokenCount < 0 {
		return nil, fmt.Errorf("%w: a cache setting out of range", ErrFakeProviderInvalid)
	}
	if clock == nil {
		clock = sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	}
	copied := *settings
	return &FakePrefixCache{settings: &copied, clock: clock, scopes: map[string][]*fakePrefixCacheEntry{}}, nil
}

// Its settings, a copy.
func (self *FakePrefixCache) Settings() *FakePrefixCacheSettings {
	copied := *self.settings
	return &copied
}

// The tokens byteCount bytes count as, rounded up.
func (self *FakePrefixCache) tokens(byteCount int) int64 {
	return int64((byteCount + self.settings.TokenByteCount - 1) / self.settings.TokenByteCount)
}

// The scope's key a call at key with routingKey lands in.
func (self *FakePrefixCache) scopeKey(key FakePrefixCacheKey, routingKey string) string {
	scope := "account:" + key.Account
	if self.settings.Scope == FakePrefixCacheScopeInstance {
		scope = "instance:" + key.Instance
	}
	if key.Model != "" {
		scope += "|model:" + key.Model
	}
	if self.settings.RoutingKeyScoped && routingKey != "" {
		scope += "|key:" + routingKey
	}
	return scope
}

// Reads body as the cache's form, then reads from the cache and writes to it at the clock's now, as the file header
// says. The request and its usage are kept for Records.
func (self *FakePrefixCache) Observe(key FakePrefixCacheKey, body []byte) (*FakePrefixCacheUsage, error) {
	request, err := fakePrefixCacheRead(self.settings.Form, self.settings.InstructionsUncached, body)
	if err != nil {
		return nil, err
	}
	if self.settings.DeferredOutsidePrefix {
		request.placeDeferred()
	}
	if self.settings.MarkerMaxCount < len(request.markers) {
		return nil, fmt.Errorf("%w: %d markers, past the provider's %d", ErrFakePrefixCacheRequest, len(request.markers), self.settings.MarkerMaxCount)
	}
	prefix := bytes.Join(request.blocks, nil)
	now := self.clock.Now()
	usage := &FakePrefixCacheUsage{UncachedInstructionTokenCount: self.tokens(len(request.uncachedInstruction))}
	usage.InputTokenCount = self.tokens(len(prefix)) + usage.UncachedInstructionTokenCount + self.settings.OpeningTokenCount

	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	scope := self.scopeKey(key, request.routingKey)
	entries := slices.DeleteFunc(self.scopes[scope], func(entry *fakePrefixCacheEntry) bool { return !now.Before(entry.expires) })
	if self.settings.Explicit {
		entries = self.observeExplicitWithLock(request, entries, now, usage)
	} else {
		entries = self.observeAutomaticWithLock(prefix, entries, now, usage)
	}
	if 0 < self.settings.EntryMaxCount && self.settings.EntryMaxCount < len(entries) {
		slices.SortStableFunc(entries, func(a *fakePrefixCacheEntry, b *fakePrefixCacheEntry) int { return b.lastUsed.Compare(a.lastUsed) })
		entries = entries[:self.settings.EntryMaxCount]
	}
	self.scopes[scope] = entries
	copied := *usage
	self.records = append(self.records, &FakePrefixCacheRecord{Key: key, RoutingKey: request.routingKey, Body: slices.Clone(body),
		Prefix: prefix, Usage: &copied, At: now})
	return usage, nil
}

// An automatic read and write: the longest shared prefix in steps, then the whole prefix kept.
func (self *FakePrefixCache) observeAutomaticWithLock(prefix []byte, entries []*fakePrefixCacheEntry, now time.Time, usage *FakePrefixCacheUsage) []*fakePrefixCacheEntry {
	var best *fakePrefixCacheEntry
	shared := 0
	for _, entry := range entries {
		if count := fakeCommonPrefixByteCount(entry.prefix, prefix); shared < count {
			best, shared = entry, count
		}
	}
	read := int64(shared/self.settings.TokenByteCount) / self.settings.StepTokenCount * self.settings.StepTokenCount
	if read < self.settings.MinimumTokenCount {
		read = 0
	}
	if 0 < read {
		usage.ReadTokenCount = read
		best.lastUsed = now
		if self.settings.ReadRenews {
			best.expires = now.Add(self.settings.Lifetime)
		}
	}
	tokenCount := self.tokens(len(prefix))
	if self.settings.MinimumTokenCount <= tokenCount {
		// the prefix past what was read is written; an automatic cache bills the write as plain input
		usage.WriteTokenCount = tokenCount - read
		held := slices.IndexFunc(entries, func(entry *fakePrefixCacheEntry) bool { return bytes.Equal(entry.prefix, prefix) })
		if 0 <= held {
			entries[held].lastUsed, entries[held].expires = now, now.Add(self.settings.Lifetime)
		} else {
			entries = append(entries, &fakePrefixCacheEntry{prefix: slices.Clone(prefix), tokenCount: tokenCount,
				expires: now.Add(self.settings.Lifetime), lastUsed: now})
		}
	}
	return entries
}

// An explicit read and write at the markers, as the file header says.
func (self *FakePrefixCache) observeExplicitWithLock(request *fakePrefixCacheRequest, entries []*fakePrefixCacheEntry, now time.Time, usage *FakePrefixCacheUsage) []*fakePrefixCacheEntry {
	// each block boundary's prefix hash and tokens
	hashes := make([][sha256.Size]byte, len(request.blocks))
	tokenCounts := make([]int64, len(request.blocks))
	running := []byte{}
	for i, block := range request.blocks {
		running = append(running, block...)
		hashes[i] = sha256.Sum256(running)
		tokenCounts[i] = self.tokens(len(running))
	}
	find := func(index int) *fakePrefixCacheEntry {
		for _, entry := range entries {
			if entry.hash == hashes[index] {
				return entry
			}
		}
		return nil
	}
	readAt := -1
	var readEntry *fakePrefixCacheEntry
	for _, marker := range request.markers {
		for index := marker.index; 0 <= index && marker.index-index < self.settings.LookbackBlockCount; index-- {
			if entry := find(index); entry != nil {
				if readAt < index {
					readAt, readEntry = index, entry
				}
				break
			}
		}
	}
	if 0 <= readAt && self.settings.MinimumTokenCount <= tokenCounts[readAt] {
		usage.ReadTokenCount = tokenCounts[readAt]
		readEntry.lastUsed = now
		if self.settings.ReadRenews {
			lifetime := self.settings.Lifetime
			if readEntry.long {
				lifetime = self.settings.LongLifetime
			}
			readEntry.expires = now.Add(lifetime)
		}
	} else {
		readAt = -1
	}
	written := usage.ReadTokenCount
	for _, marker := range request.markers {
		if marker.index <= readAt || tokenCounts[marker.index] < self.settings.MinimumTokenCount {
			continue
		}
		lifetime := self.settings.Lifetime
		if marker.long {
			lifetime = self.settings.LongLifetime
		}
		if added := tokenCounts[marker.index] - written; 0 < added {
			if marker.long {
				usage.LongWriteTokenCount += added
			} else {
				usage.WriteTokenCount += added
			}
			written = tokenCounts[marker.index]
		}
		if held := find(marker.index); held != nil {
			held.lastUsed, held.expires, held.long = now, now.Add(lifetime), marker.long
			continue
		}
		entries = append(entries, &fakePrefixCacheEntry{hash: hashes[marker.index], tokenCount: tokenCounts[marker.index],
			expires: now.Add(lifetime), lastUsed: now, long: marker.long})
	}
	return entries
}

// Drops every entry key's scope holds, as load evicts them; the scopes a model or a routing key splits it into go with
// it.
func (self *FakePrefixCache) Evict(key FakePrefixCacheKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	scope := self.scopeKey(key, "")
	for name := range self.scopes {
		if name == scope || bytes.HasPrefix([]byte(name), []byte(scope+"|")) {
			delete(self.scopes, name)
		}
	}
}

// Drops every entry.
func (self *FakePrefixCache) EvictAll() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.scopes = map[string][]*fakePrefixCacheEntry{}
}

// Every request seen, in order, copies.
func (self *FakePrefixCache) Records() []*FakePrefixCacheRecord {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	records := make([]*FakePrefixCacheRecord, 0, len(self.records))
	for _, record := range self.records {
		copied := *record
		copied.Body = slices.Clone(record.Body)
		copied.Prefix = slices.Clone(record.Prefix)
		usage := *record.Usage
		copied.Usage = &usage
		records = append(records, &copied)
	}
	return records
}

// Every request's hit rate together, cache reads over all input, token-weighted (§50.5's h), and 0 for none.
func (self *FakePrefixCache) HitRate() float64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	read, input := int64(0), int64(0)
	for _, record := range self.records {
		read += record.Usage.ReadTokenCount
		input += record.Usage.InputTokenCount
	}
	if input == 0 {
		return 0
	}
	return float64(read) / float64(input)
}

// The number of leading bytes a and b share.
func fakeCommonPrefixByteCount(a []byte, b []byte) int {
	count := min(len(a), len(b))
	for i := range count {
		if a[i] != b[i] {
			return i
		}
	}
	return count
}

// The members of a request the cache reads, each kept as sent.
type fakePrefixCacheBody struct {
	Tools          []json.RawMessage `json:"tools"`
	Messages       []json.RawMessage `json:"messages"`
	System         json.RawMessage   `json:"system"`
	Input          json.RawMessage   `json:"input"`
	Instructions   json.RawMessage   `json:"instructions"`
	PromptCacheKey string            `json:"prompt_cache_key"`
}

// One message's role and content, its content kept as sent.
type fakePrefixCacheMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

// The member a Messages block's marker is, a name of the format.
const fakePrefixCacheMarkerMember = "cache_control"

// object's bytes as sent without its top-level members names, the rest byte for byte; anything not an object, or that
// does not read, as it is. The first member kept loses the comma before it, so an object reads the same whether a
// member before it was left out or never sent: a marker goes from one request to the next, and may come first.
func fakeWithoutMember(object []byte, names ...string) []byte {
	decoder := json.NewDecoder(bytes.NewReader(object))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return object
	}
	out := slices.Clone(object[:decoder.InputOffset()])
	kept := false
	for decoder.More() {
		start := decoder.InputOffset()
		key, err := decoder.Token()
		if err != nil {
			return object
		}
		value := json.RawMessage{}
		if err := decoder.Decode(&value); err != nil {
			return object
		}
		if name, ok := key.(string); !ok || !slices.Contains(names, name) {
			member := object[start:decoder.InputOffset()]
			if !kept {
				member = bytes.TrimLeft(member, ", \t\r\n")
				kept = true
			}
			out = append(out, member...)
		}
	}
	return append(out, object[decoder.InputOffset():]...)
}

// A content block's marker, where it has one.
type fakePrefixCacheBlockMarker struct {
	CacheControl *struct {
		Type string `json:"type"`
		Ttl  string `json:"ttl"`
	} `json:"cache_control"`
}

// A Messages block's inner blocks, a tool result's content, which take markers too; none where it is text.
func fakePrefixCacheInnerBlocks(block []byte) []json.RawMessage {
	parsed := struct {
		Content json.RawMessage `json:"content"`
	}{}
	inner := []json.RawMessage{}
	if json.Unmarshal(block, &parsed) != nil || json.Unmarshal(parsed.Content, &inner) != nil {
		return nil
	}
	return inner
}

// A Messages block's bytes without its marker and those of its inner blocks.
func fakePrefixCacheWithoutMarkers(block []byte) []byte {
	inner := fakePrefixCacheInnerBlocks(block)
	if len(inner) == 0 {
		return fakeWithoutMember(block, fakePrefixCacheMarkerMember)
	}
	bare := fakeWithoutMember(block, fakePrefixCacheMarkerMember, "content")
	for _, part := range inner {
		bare = append(bare, fakeWithoutMember(part, fakePrefixCacheMarkerMember)...)
	}
	return bare
}

// body read as form's request (see the file header's prefix row), Responses' instructions outside its prefix where
// instructionsUncached.
func fakePrefixCacheRead(form FakePrefixCacheForm, instructionsUncached bool, body []byte) (*fakePrefixCacheRequest, error) {
	parsed := &fakePrefixCacheBody{}
	if err := json.Unmarshal(body, parsed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFakePrefixCacheRequest, err)
	}
	request := &fakePrefixCacheRequest{routingKey: parsed.PromptCacheKey}
	add := func(block []byte) int {
		request.blocks = append(request.blocks, slices.Clone(block))
		return len(request.blocks) - 1
	}
	// a block object's own marker, the long lifetime where it asks 1h
	mark := func(index int, block []byte) {
		marker := &fakePrefixCacheBlockMarker{}
		if json.Unmarshal(block, marker) == nil && marker.CacheControl != nil {
			request.markers = append(request.markers, fakePrefixCacheMarker{index: index, long: marker.CacheControl.Ttl == "1h"})
		}
	}
	switch form {
	case FakePrefixCacheChatCompletions:
		rest := parsed.Messages
		if 0 < len(rest) {
			first := &fakePrefixCacheMessage{}
			if json.Unmarshal(rest[0], first) == nil && (first.Role == "system" || first.Role == "developer") {
				add(rest[0])
				rest = rest[1:]
			}
		}
		for _, tool := range parsed.Tools {
			add(tool)
		}
		for _, message := range rest {
			add(message)
		}
	case FakePrefixCacheResponses:
		for _, tool := range parsed.Tools {
			add(tool)
		}
		if 0 < len(parsed.Instructions) && !bytes.Equal(parsed.Instructions, []byte("null")) {
			if instructionsUncached {
				request.uncachedInstruction = slices.Clone(parsed.Instructions)
			} else {
				add(parsed.Instructions)
			}
		}
		items := []json.RawMessage{}
		if 0 < len(parsed.Input) && json.Unmarshal(parsed.Input, &items) != nil {
			// input as one string
			items = []json.RawMessage{parsed.Input}
		}
		for _, item := range items {
			index := add(fakeWithoutMember(item, "prompt_cache_breakpoint"))
			marker := struct {
				Breakpoint *struct {
					Ttl string `json:"ttl"`
				} `json:"prompt_cache_breakpoint"`
			}{}
			if json.Unmarshal(item, &marker) == nil && marker.Breakpoint != nil {
				request.markers = append(request.markers, fakePrefixCacheMarker{index: index, long: marker.Breakpoint.Ttl == "12h"})
			}
		}
	case FakePrefixCacheMessages:
		// a marker is no part of what it marks: the provider keys its entries by the content alone
		request.deferred, request.references = map[string]int{}, map[int][]int{}
		for _, tool := range parsed.Tools {
			index := add(fakeWithoutMember(tool, fakePrefixCacheMarkerMember))
			request.noteTool(tool, index)
			mark(index, tool)
		}
		if 0 < len(parsed.System) {
			blocks := []json.RawMessage{}
			if json.Unmarshal(parsed.System, &blocks) != nil {
				blocks = []json.RawMessage{parsed.System}
			}
			for _, block := range blocks {
				mark(add(fakeWithoutMember(block, fakePrefixCacheMarkerMember)), block)
			}
		}
		for _, raw := range parsed.Messages {
			message := &fakePrefixCacheMessage{}
			if err := json.Unmarshal(raw, message); err != nil {
				return nil, fmt.Errorf("%w: a message: %v", ErrFakePrefixCacheRequest, err)
			}
			// the role is part of the block's place: a block under another role is another prefix
			blocks := []json.RawMessage{}
			if json.Unmarshal(message.Content, &blocks) != nil {
				blocks = []json.RawMessage{message.Content}
			}
			for i, block := range blocks {
				head := []byte{}
				if i == 0 {
					head = []byte(message.Role + ":")
				}
				index := add(append(head, fakePrefixCacheWithoutMarkers(block)...))
				request.noteReferences(block, index)
				// an inner block's marker is counted at the block that holds it
				for _, part := range fakePrefixCacheInnerBlocks(block) {
					mark(index, part)
				}
				mark(index, block)
			}
		}
	}
	return request, nil
}

// Chat Completions' usage member for usage and its output.
type fakePrefixCacheChatUsage struct {
	PromptTokens        int64 `json:"prompt_tokens"`
	CompletionTokens    int64 `json:"completion_tokens"`
	TotalTokens         int64 `json:"total_tokens"`
	PromptTokensDetails struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	CompletionTokensDetails struct {
		ReasoningTokens int64 `json:"reasoning_tokens"`
	} `json:"completion_tokens_details"`
}

// Responses' usage member.
type fakePrefixCacheResponsesUsage struct {
	InputTokens        int64 `json:"input_tokens"`
	InputTokensDetails struct {
		CachedTokens     int64 `json:"cached_tokens"`
		CacheWriteTokens int64 `json:"cache_write_tokens"`
	} `json:"input_tokens_details"`
	OutputTokens        int64 `json:"output_tokens"`
	OutputTokensDetails struct {
		ReasoningTokens int64 `json:"reasoning_tokens"`
	} `json:"output_tokens_details"`
	TotalTokens int64 `json:"total_tokens"`
}

// Messages' usage member: its three input fields, which sum to all the input.
type fakePrefixCacheMessagesUsage struct {
	InputTokens              int64 `json:"input_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
	CacheCreation            struct {
		Ephemeral5mInputTokens int64 `json:"ephemeral_5m_input_tokens"`
		Ephemeral1hInputTokens int64 `json:"ephemeral_1h_input_tokens"`
	} `json:"cache_creation"`
	OutputTokens int64 `json:"output_tokens"`
}

// The usage member form's answer reports for usage, outputTokens and reasoningTokens (of outputTokens), as JSON.
func FakePrefixCacheUsageJson(form FakePrefixCacheForm, usage *FakePrefixCacheUsage, outputTokens int64, reasoningTokens int64) ([]byte, error) {
	if usage == nil {
		usage = &FakePrefixCacheUsage{}
	}
	switch form {
	case FakePrefixCacheChatCompletions:
		answer := &fakePrefixCacheChatUsage{PromptTokens: usage.InputTokenCount, CompletionTokens: outputTokens,
			TotalTokens: usage.InputTokenCount + outputTokens}
		answer.PromptTokensDetails.CachedTokens = usage.ReadTokenCount
		answer.CompletionTokensDetails.ReasoningTokens = reasoningTokens
		return json.Marshal(answer)
	case FakePrefixCacheResponses:
		answer := &fakePrefixCacheResponsesUsage{InputTokens: usage.InputTokenCount, OutputTokens: outputTokens,
			TotalTokens: usage.InputTokenCount + outputTokens}
		answer.InputTokensDetails.CachedTokens = usage.ReadTokenCount
		answer.InputTokensDetails.CacheWriteTokens = usage.WriteTokenCount + usage.LongWriteTokenCount
		answer.OutputTokensDetails.ReasoningTokens = reasoningTokens
		return json.Marshal(answer)
	case FakePrefixCacheMessages:
		answer := &fakePrefixCacheMessagesUsage{InputTokens: usage.FreshTokenCount(),
			CacheCreationInputTokens: usage.WriteTokenCount + usage.LongWriteTokenCount, CacheReadInputTokens: usage.ReadTokenCount,
			OutputTokens: outputTokens}
		answer.CacheCreation.Ephemeral5mInputTokens = usage.WriteTokenCount
		answer.CacheCreation.Ephemeral1hInputTokens = usage.LongWriteTokenCount
		return json.Marshal(answer)
	}
	return nil, fmt.Errorf("%w: usage of form %q", ErrFakeProviderInvalid, form)
}
