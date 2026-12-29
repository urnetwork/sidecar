//go:build !ios_extension && !sidecar_http

// A call's cache miss, labeled on the device (DESIGN-SECOND-PASS.md entry 25 §50.5, D-CACHE-23): for every call the
// device knows the bytes its request shares with the one before, and the provider says how many tokens it served from
// its cache. Where the second falls short of what the first allows, the device labels the miss, one of three:
//
//	planned_break     the request moved a byte of the last one at a break the Harness planned (§50.4 rule 1), named
//	                  by its type: compaction, clearing, tool_load, redaction, model_change or setting_change
//	unplanned_change  a byte moved where no break was planned: a bug the release test should have caught, named by
//	                  the part of the prefix it moved in: settings, system, tools or messages
//	provider_miss     the provider served less than the request kept of the last one: eviction, routing or an
//	                  expired lifetime
//
// How it is found:
//
//	bytes    the request's body as the path sent it (inferObserveCacheBody, from the direct path's send and the TEE
//	         path's seal; inferObserveClearedCacheBody, from a plan's send), never a parse of the router's request, so a byte a half writes differently counts too
//	prefix   that body in the order its API puts it, as a provider's cache reads it: first the settings a provider
//	         counts in the prefix (D-CACHE-27), each member as sent, in a fixed order; then Chat Completions' system
//	         message, its tools and its other messages; Responses' tools, instructions and input items; Messages'
//	         tools, system blocks and each message's blocks under its role, a block's cache_control left out, since
//	         a marker is no part of what it marks, and a tool with defer_loading read after the first result that
//	         refers to it, where Messages puts its definition, or nowhere. A prefix keeps only a chained SHA-256 and
//	         the byte count through each block (InferCachePrefix), so no request's text stays in memory
//	shared   the whole blocks a request shares with the one before, from the start
//	tokens   the last request's input as the provider counted it, all of it where the request keeps every block of
//	         the last one, as each turn does, and in proportion to the bytes for the part shared where it does not
//	label    a request that keeps the last one whole and is served less than its input, by more than the provider's
//	         reporting step and InferCacheMissSettings.ShortfallFraction of it, is a provider miss; one that moved a
//	         byte of a last request at least MinPrefixTokenCount long is a planned break where the Harness noted one
//	         since the last call, else an unplanned change, unless the provider served under one step of a shared
//	         part at least the minimum, which is its miss first. Of several breaks the one earliest in the prefix
//	         names it: a model change, a setting change, a tool load, a redaction, a compaction, a clearing
//	none     a first call, a cold write and no miss; a last request under the minimum, which nothing cached; and a
//	         call whose bytes no path observed, a local engine's, which also clears what the next one compares with
//
// The labels stay on the device: in the run's record, as the call's usage (harness_turn_meter.go's sidecarUsage), and
// on the usage event, which shows the latest. No request to a URnetwork server carries one, and no charge row gains a
// field. InferCacheMissLabeler is one conversation's and not safe for concurrent use; the rest are functions of their
// arguments, and inferCacheBodyWatch is safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/bits"
	"slices"
	"sort"
	"sync"
)

// Why a call's cache served less than its request allowed (D-CACHE-23): identifiers.
type InferCacheMissKind string

const (
	InferCacheMissPlannedBreak    InferCacheMissKind = "planned_break"
	InferCacheMissUnplannedChange InferCacheMissKind = "unplanned_change"
	InferCacheMissProvider        InferCacheMissKind = "provider_miss"
)

// A planned break's type (entry 25 §50.4 rule 1): identifiers.
type InferCacheBreak string

const (
	// A compaction's summary replaced older messages (§7.4, §31.6).
	InferCacheBreakCompaction InferCacheBreak = "compaction"
	// A batched clearing or context_edit replaced older tool results (§31.6).
	InferCacheBreakClearing InferCacheBreak = "clearing"
	// A tool load changed the tool list where the provider has neither deferred nor inline tools.
	InferCacheBreakToolLoad InferCacheBreak = "tool_load"
	// A redaction rewrote the history the model sees (§37).
	InferCacheBreakRedaction InferCacheBreak = "redaction"
	// The run moved to another model (SetModel, §50.6).
	InferCacheBreakModelChange InferCacheBreak = "model_change"
	// A setting the provider counts in the prefix changed out of band (D-CACHE-27), a mode change among them.
	InferCacheBreakSettingChange InferCacheBreak = "setting_change"
)

// The breaks in the order of where each moves bytes in a prefix, the earliest first: a label names the first noted.
var inferCacheBreakOrder = []InferCacheBreak{
	InferCacheBreakModelChange,
	InferCacheBreakSettingChange,
	InferCacheBreakToolLoad,
	InferCacheBreakRedaction,
	InferCacheBreakCompaction,
	InferCacheBreakClearing,
}

// A part of a request's prefix, as its API orders them: identifiers.
type InferCachePart string

const (
	// The members a provider counts in the prefix (D-CACHE-27), the model among them.
	InferCachePartSettings InferCachePart = "settings"
	// The system message, Messages' system blocks or Responses' instructions.
	InferCachePartSystem InferCachePart = "system"
	InferCachePartTools  InferCachePart = "tools"
	// Everything after the head.
	InferCachePartMessages InferCachePart = "messages"
)

// Every part.
var inferCacheParts = []InferCachePart{InferCachePartSettings, InferCachePartSystem, InferCachePartTools, InferCachePartMessages}

// One call's cache miss as the device labeled it (D-CACHE-23).
type InferCacheMiss struct {
	Kind InferCacheMissKind `json:"kind"`
	// A planned break's type; empty for the other kinds.
	Break InferCacheBreak `json:"break,omitempty"`
	// An unplanned change's part, the first the request moved, which a bench's alarm names (§50.5); empty for the other
	// kinds, and on a label from before it was written.
	Part InferCachePart `json:"part,omitempty"`
	// The tokens of the last request's prefix this call's request kept, as the file header counts them.
	SharedTokens uint64 `json:"shared_tokens"`
	// The tokens the provider served from its cache.
	CachedTokens uint64 `json:"cached_tokens"`
	// The tokens of the last request's prefix this call did not read from the cache: what the miss cost it.
	MissedTokens uint64 `json:"missed_tokens"`
}

// Whether the label reads as one the labeler writes: a kind it knows, a break type on a planned break alone, and a
// part it knows on an unplanned change alone.
func (self *InferCacheMiss) valid() bool {
	switch self.Kind {
	case InferCacheMissPlannedBreak:
		return slices.Contains(inferCacheBreakOrder, self.Break) && self.Part == ""
	case InferCacheMissUnplannedChange:
		return self.Break == "" && (self.Part == "" || slices.Contains(inferCacheParts, self.Part))
	case InferCacheMissProvider:
		return self.Break == "" && self.Part == ""
	}
	return false
}

// The label in a person's words, as a run's usage shows it.
func (self *InferCacheMiss) Text() string {
	switch self.Kind {
	case InferCacheMissPlannedBreak:
		return "planned break (" + string(self.Break) + ")"
	case InferCacheMissUnplannedChange:
		return "unplanned change"
	case InferCacheMissProvider:
		return "provider miss"
	}
	return "unknown"
}

// The labeler's bounds: a provider's facts until the catalog carries them per model (entry 25 §50.11).
type InferCacheMissSettings struct {
	// The step a provider reports cached tokens in: 128, OpenAI's models before GPT-5.6 and Chutes' SGLang models. A
	// shortfall under it is no miss.
	ReportStepTokenCount uint64
	// The shortest prefix a provider caches: 1,024 tokens, OpenAI's and most open-weight engines' minimum. A last
	// request under it held nothing to lose, and a shared part under it nothing to serve.
	MinPrefixTokenCount uint64
	// How far under a whole kept prefix the cached tokens may fall, past the reporting step, and still be no miss:
	// 1/32, room for the few tokens a chat template closes a request with, which the next one does not repeat.
	ShortfallFraction float64
}

// The defaults, the only place one is set.
func DefaultInferCacheMissSettings() *InferCacheMissSettings {
	return &InferCacheMissSettings{
		ReportStepTokenCount: 128,
		MinPrefixTokenCount:  1024,
		ShortfallFraction:    1.0 / 32,
	}
}

// A request's prefix as a provider's cache reads it, by its blocks (see the file header): after each block, the chained
// SHA-256 of every block through it, and the bytes through it; and the part each block is of.
type InferCachePrefix struct {
	sums  [][sha256.Size]byte
	ends  []uint64
	parts []InferCachePart
}

// A prefix's blocks as they are read, and the part each is of.
type inferCachePrefixBlocks struct {
	blocks [][]byte
	parts  []InferCachePart
}

// Adds blocks of part after the rest.
func (self *inferCachePrefixBlocks) add(part InferCachePart, blocks ...[]byte) {
	for _, block := range blocks {
		self.blocks = append(self.blocks, block)
		self.parts = append(self.parts, part)
	}
}

// The prefix of read's blocks, in order.
func newInferCachePrefix(read *inferCachePrefixBlocks) *InferCachePrefix {
	prefix := &InferCachePrefix{parts: read.parts}
	var sum [sha256.Size]byte
	var length [8]byte
	end := uint64(0)
	for _, block := range read.blocks {
		hash := sha256.New()
		hash.Write(sum[:])
		binary.BigEndian.PutUint64(length[:], uint64(len(block)))
		hash.Write(length[:])
		hash.Write(block)
		hash.Sum(sum[:0])
		end += uint64(len(block))
		prefix.sums = append(prefix.sums, sum)
		prefix.ends = append(prefix.ends, end)
	}
	return prefix
}

// The prefix's bytes.
func (self *InferCachePrefix) ByteCount() uint64 {
	if len(self.ends) == 0 {
		return 0
	}
	return self.ends[len(self.ends)-1]
}

// The prefix's blocks.
func (self *InferCachePrefix) BlockCount() int {
	return len(self.sums)
}

// How many whole blocks this prefix shares with other from the start. Chained, two prefixes agree through a block
// exactly when their sums there do, so the first that differs is found by halving.
func (self *InferCachePrefix) sharedBlockCount(other *InferCachePrefix) int {
	count := min(len(self.sums), len(other.sums))
	return sort.Search(count, func(i int) bool { return self.sums[i] != other.sums[i] })
}

// The bytes of the whole blocks this prefix shares with other from the start.
func (self *InferCachePrefix) SharedByteCount(other *InferCachePrefix) uint64 {
	if other == nil {
		return 0
	}
	shared := self.sharedBlockCount(other)
	if shared == 0 {
		return 0
	}
	return self.ends[shared-1]
}

// The part of the first block this prefix does not share with other: its own there, or other's where this one ends.
func (self *InferCachePrefix) movedPart(other *InferCachePrefix) InferCachePart {
	shared := self.sharedBlockCount(other)
	if shared < len(self.parts) {
		return self.parts[shared]
	}
	if shared < len(other.parts) {
		return other.parts[shared]
	}
	return ""
}

// A body the prefix reader cannot read as a request's JSON.
var errInferCachePrefixBody = errors.New("the request's body does not read as a model API's JSON")

// The members of a request a provider counts in its prefix (D-CACHE-27), in the order the prefix takes them: the
// model, tool_choice, the effort and thinking, the service tier, the output schema and its text format, verbosity and
// parallel tool calls. A format's member names.
var inferCachePrefixSettingMembers = []string{
	"model", "tool_choice", "reasoning_effort", "reasoning", "thinking", "service_tier", "response_format", "output_config", "text",
	"verbosity", "parallel_tool_calls",
}

// The member a Messages block's marker is, and the role Responses and newer Chat Completions models give a leading
// system text: names of the formats.
const (
	inferCacheMarkerMember  = "cache_control"
	inferCacheRoleDeveloper = "developer"
)

// The members of a request's body the prefix reads, each kept as sent.
type inferCachePrefixBody struct {
	Messages     []json.RawMessage `json:"messages"`
	Tools        []json.RawMessage `json:"tools"`
	System       json.RawMessage   `json:"system"`
	Input        json.RawMessage   `json:"input"`
	Instructions json.RawMessage   `json:"instructions"`
}

// One message's role and content, its content kept as sent.
type inferCachePrefixMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

// What a Messages tool says of its place in the prefix.
type inferCachePrefixTool struct {
	Name         string `json:"name"`
	DeferLoading bool   `json:"defer_loading"`
}

// The tools a Messages tool result refers to, among its content's blocks.
type inferCachePrefixResult struct {
	Content []struct {
		ToolName string `json:"tool_name"`
	} `json:"content"`
}

// Whether raw holds a value: present, and not null.
func inferCachePrefixPresent(raw json.RawMessage) bool {
	return 0 < len(raw) && !bytes.Equal(raw, []byte("null"))
}

// The prefix of a request's body as a path sent it, read as the file header's prefix row says: Responses' where it
// has input, Messages' where it has a top-level system, Chat Completions' otherwise, Messages' without a system
// putting its parts in the same order.
func InferCachePrefixOfBody(body []byte) (*InferCachePrefix, error) {
	members := map[string]json.RawMessage{}
	if err := json.Unmarshal(body, &members); err != nil {
		return nil, errInferCachePrefixBody
	}
	parsed := &inferCachePrefixBody{}
	if err := json.Unmarshal(body, parsed); err != nil {
		return nil, errInferCachePrefixBody
	}
	// the settings first, each named, in the fixed order: a change to any moves the whole prefix
	settings := []byte{}
	for _, name := range inferCachePrefixSettingMembers {
		if raw, ok := members[name]; ok {
			if name == "tool_choice" && inferCachePrefixPresent(parsed.Input) {
				// Responses can narrow the callable set in-band while
				// keeping the whole declared tools prefix (D-CACHE-27).
				choice := struct {
					Type string `json:"type"`
				}{}
				if json.Unmarshal(raw, &choice) == nil && choice.Type == "allowed_tools" {
					continue
				}
			}
			settings = append(settings, name...)
			settings = append(settings, '=')
			settings = append(settings, raw...)
			settings = append(settings, '\n')
		}
	}
	blocks := &inferCachePrefixBlocks{}
	blocks.add(InferCachePartSettings, settings)
	switch {
	case inferCachePrefixPresent(parsed.Input):
		blocks.add(InferCachePartTools, inferCacheRawBlocks(parsed.Tools)...)
		if inferCachePrefixPresent(parsed.Instructions) {
			blocks.add(InferCachePartSystem, parsed.Instructions)
		}
		items := []json.RawMessage{}
		if json.Unmarshal(parsed.Input, &items) != nil {
			// input as one string
			items = []json.RawMessage{parsed.Input}
		}
		leading := true
		for _, item := range items {
			// the head travels as the leading developer messages (infer_provider_cache_form.go)
			message := &inferCachePrefixMessage{}
			leading = leading && json.Unmarshal(item, message) == nil && message.Role == inferCacheRoleDeveloper
			part := InferCachePartMessages
			if leading {
				part = InferCachePartSystem
			}
			blocks.add(part, inferCacheWithoutMember(item, inferCacheBreakpointMember))
		}
	case inferCachePrefixPresent(parsed.System):
		deferred := map[string][]byte{}
		for _, tool := range parsed.Tools {
			named := &inferCachePrefixTool{}
			if json.Unmarshal(tool, named) == nil && named.DeferLoading {
				deferred[named.Name] = tool
				continue
			}
			blocks.add(InferCachePartTools, inferCacheWithoutMember(tool, inferCacheMarkerMember))
		}
		system := []json.RawMessage{}
		if json.Unmarshal(parsed.System, &system) != nil {
			system = []json.RawMessage{parsed.System}
		}
		for _, block := range system {
			blocks.add(InferCachePartSystem, inferCacheWithoutMember(block, inferCacheMarkerMember))
		}
		messageBlocks, err := inferCacheMessagesBlocks(parsed.Messages, deferred)
		if err != nil {
			return nil, err
		}
		blocks.add(InferCachePartMessages, messageBlocks...)
	default:
		rest := parsed.Messages
		if 0 < len(rest) {
			first := &inferCachePrefixMessage{}
			if json.Unmarshal(rest[0], first) == nil && (first.Role == string(InferRoleSystem) || first.Role == inferCacheRoleDeveloper) {
				blocks.add(InferCachePartSystem, rest[0])
				rest = rest[1:]
			}
		}
		blocks.add(InferCachePartTools, inferCacheRawBlocks(parsed.Tools)...)
		blocks.add(InferCachePartMessages, inferCacheRawBlocks(rest)...)
	}
	return newInferCachePrefix(blocks), nil
}

// Each of raws as a block, as sent.
func inferCacheRawBlocks(raws []json.RawMessage) [][]byte {
	blocks := make([][]byte, 0, len(raws))
	for _, raw := range raws {
		blocks = append(blocks, raw)
	}
	return blocks
}

// Messages' messages as blocks: each content block under its message's role, the first carrying it, markers left out, and
// each of the deferred tools, by name, after the first result that refers to it.
func inferCacheMessagesBlocks(messages []json.RawMessage, deferred map[string][]byte) ([][]byte, error) {
	blocks := [][]byte{}
	for _, raw := range messages {
		message := &inferCachePrefixMessage{}
		if err := json.Unmarshal(raw, message); err != nil {
			return nil, errInferCachePrefixBody
		}
		content := []json.RawMessage{}
		if json.Unmarshal(message.Content, &content) != nil {
			content = []json.RawMessage{message.Content}
		}
		for i, block := range content {
			head := []byte{}
			if i == 0 {
				// the role is part of the block's place: a block under another role is another prefix
				head = append([]byte(message.Role), ':')
			}
			blocks = append(blocks, append(head, inferCacheWithoutMember(block, inferCacheMarkerMember)...))
			result := &inferCachePrefixResult{}
			if len(deferred) == 0 || json.Unmarshal(block, result) != nil {
				// a result whose content is one string refers to nothing
				continue
			}
			for _, part := range result.Content {
				if tool, ok := deferred[part.ToolName]; ok {
					blocks = append(blocks, tool)
					delete(deferred, part.ToolName)
				}
			}
		}
	}
	return blocks, nil
}

// object's bytes as sent without its top-level member name, the rest byte for byte; anything not an object, or that
// does not read, as it is. The bytes before the first member kept are dropped, so an object reads alike whether the
// member stood first, elsewhere or nowhere: the build's own writer puts a marker first in its block, and the tail's
// marker is on another block the next call.
func inferCacheWithoutMember(object []byte, name string) []byte {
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
		if key == name {
			continue
		}
		member := object[start:decoder.InputOffset()]
		if !kept {
			member, kept = bytes.TrimLeft(member, ", \t\r\n"), true
		}
		out = append(out, member...)
	}
	return append(out, object[decoder.InputOffset():]...)
}

// One conversation's labeler: the last request's prefix and its input, against which the next call is labeled.
type InferCacheMissLabeler struct {
	settings *InferCacheMissSettings
	// the last observed request's prefix and the input the provider counted for it; nil before the first or after a
	// call no path observed
	previous            *InferCachePrefix
	previousInputTokens uint64
}

// A labeler with nothing before its first call; nil settings take the defaults.
func NewInferCacheMissLabeler(settings *InferCacheMissSettings) *InferCacheMissLabeler {
	if settings == nil {
		settings = DefaultInferCacheMissSettings()
	}
	return &InferCacheMissLabeler{settings: settings}
}

// Labels the call whose request had prefix and whose provider reported usage, breaks being the planned breaks noted
// since the last call, as the file header says, and keeps prefix and usage as the last; a nil usage changes nothing.
// Nil where nothing was missed, or nothing could be compared.
func (self *InferCacheMissLabeler) Observe(prefix *InferCachePrefix, breaks []InferCacheBreak, usage *InferUsage) *InferCacheMiss {
	if usage == nil {
		// nothing the provider counted: the last request stays the one to compare with
		return nil
	}
	previous, previousInput := self.previous, self.previousInputTokens
	self.previous, self.previousInputTokens = nil, 0
	if prefix != nil && 0 < prefix.ByteCount() {
		self.previous, self.previousInputTokens = prefix, usage.InputTokens
	}
	if previous == nil || prefix == nil || previousInput == 0 {
		return nil
	}
	settings := self.settings
	sharedBytes := prefix.SharedByteCount(previous)
	moved := sharedBytes < previous.ByteCount()
	sharedTokens := previousInput
	if moved {
		// shared is under the whole, so the product's high word is under the divisor
		high, low := bits.Mul64(previousInput, sharedBytes)
		sharedTokens, _ = bits.Div64(high, low, previous.ByteCount())
	}
	served := min(usage.CachedTokens, usage.InputTokens)
	miss := &InferCacheMiss{SharedTokens: sharedTokens, CachedTokens: served, MissedTokens: previousInput - min(served, previousInput)}
	switch {
	case !moved:
		expected := sharedTokens
		if expected < settings.MinPrefixTokenCount {
			return nil
		}
		slack := inferUsageSum(settings.ReportStepTokenCount, uint64(float64(expected)*settings.ShortfallFraction))
		if expected <= inferUsageSum(served, slack) {
			return nil
		}
		miss.Kind = InferCacheMissProvider
	case previousInput < settings.MinPrefixTokenCount:
		// nothing the last request held was long enough to cache, so the move lost nothing
		return nil
	case settings.MinPrefixTokenCount <= sharedTokens && served < settings.ReportStepTokenCount:
		// the provider served nothing even of what the request kept: its miss comes first in the prefix
		miss.Kind = InferCacheMissProvider
	default:
		miss.Kind, miss.Part = InferCacheMissUnplannedChange, prefix.movedPart(previous)
		for _, kind := range inferCacheBreakOrder {
			if slices.Contains(breaks, kind) {
				miss.Kind, miss.Break, miss.Part = InferCacheMissPlannedBreak, kind, ""
				break
			}
		}
	}
	return miss
}

// Where a path records the body it sent for a call, which the caller reads once the call ends. Safe for concurrent
// use: a path writes from the call's goroutine, the caller reads after its stream closes.
type inferCacheBodyWatch struct {
	stateLock sync.Mutex
	body      []byte
	// what a path read of a body that it clears once the call ends, in place of body
	cleared *InferCachePrefix
}

// The context key a watch rides under.
type inferCacheBodyWatchKey struct{}

// ctx carrying watch, which the paths of a call under it fill.
func inferWithCacheBodyWatch(ctx context.Context, watch *inferCacheBodyWatch) context.Context {
	return context.WithValue(ctx, inferCacheBodyWatchKey{}, watch)
}

// Records body as the bytes the call under ctx sent, where the caller watches; the last recorded is the one sent. The
// body is the path's, kept by reference and never written.
func inferObserveCacheBody(ctx context.Context, body []byte) {
	watch, ok := ctx.Value(inferCacheBodyWatchKey{}).(*inferCacheBodyWatch)
	if !ok || watch == nil {
		return
	}
	watch.stateLock.Lock()
	defer watch.stateLock.Unlock()
	watch.body, watch.cleared = body, nil
}

// As inferObserveCacheBody for a path that clears body once the call ends: its prefix is read now, which holds no text.
func inferObserveClearedCacheBody(ctx context.Context, body []byte) {
	watch, ok := ctx.Value(inferCacheBodyWatchKey{}).(*inferCacheBodyWatch)
	if !ok || watch == nil {
		return
	}
	prefix, err := InferCachePrefixOfBody(body)
	if err != nil {
		prefix = nil
	}
	watch.stateLock.Lock()
	defer watch.stateLock.Unlock()
	watch.body, watch.cleared = nil, prefix
}

// The prefix of the body the call sent, nil where no path recorded one or it does not read.
func (self *inferCacheBodyWatch) prefix() *InferCachePrefix {
	self.stateLock.Lock()
	body, cleared := self.body, self.cleared
	self.stateLock.Unlock()
	if body == nil {
		return cleared
	}
	prefix, err := InferCachePrefixOfBody(body)
	if err != nil {
		return nil
	}
	return prefix
}
