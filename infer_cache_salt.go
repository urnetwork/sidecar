//go:build !ios_extension && !sidecar_http

// The cache salt (DESIGN-COMPUTE §6.6, D-INFER-8 and Q-INFER-3 as the owner's QD-1653 has them; R-INFER-5): the line a
// remote call's system text starts with, [ur:<64 hex>], the hex of 32 random bytes. A provider's shared cache matches
// only identical prefixes, so a prompt that starts with one run's salt never matches another caller's, whatever text the
// two share. Each run has one salt, the same on the TEE path and the direct path: a run's own calls keep their cache
// hits, and no two independent runs share any. A run's children take their root run's salt, which the head they share
// with it needs (DESIGN-SECOND-PASS.md entry 25 §50.4 rule 8 and §50.6, D-CACHE-9; harness_agent.go's
// harnessCacheSaltLine), so a provider sees a root run and its children together, as it would anyway. A salt is drawn,
// never derived: no key, member id or run id goes into it, so nothing another sidecar holds gives it.
//
//	Harness run  its salt is drawn as it starts and kept as the first line of its recorded system text, before the
//	             sidecar skill (harness_agent.go). Every request of the run is rendered from the record, so each call
//	             carries the salt, after a restart too. A run that continues or forks another keeps the salt in the
//	             system text it takes over (session_continue.go). The line is there whatever model the run starts on,
//	             since a run can move to a remote model at any call
//	gateway run  the recorded system text is the external harness's own, which holds no salt, so the run's salt is drawn
//	             at its first remote call and kept in this process's memory (InferRunSalts, QD-1747). A restart draws
//	             another, at the cost of one cache miss a run. A line of a salt's form at the head of that text is the
//	             harness's words, never its salt
//	no run       a fresh salt for each call
//
// The line is the system text's first, never appended (§6.6). A remote path takes a call's salt by SaltRequest, which
// gives the line apart from the request, since a provider's half writes it first (InferProviderRequestArgs).
//
// The routing key (entry 25 §50.6 and §50.10, D-CACHE-8, D-CACHE-9; QD-1921's reading): the per-run opaque key a
// provider that routes on one takes, OpenAI's prompt_cache_key among them, derived from the salt alone,
// HKDF-SHA256(salt, info "urnetwork-sidecar-v1/compute-cache-key"), in hex (InferCacheSaltRoutingKey). It is per run,
// shared by a root run's children exactly as the salt is, links nothing the salt does not, and needs no storage of its
// own: a gateway run's lives in memory with its salt. It is a routing hint, never a namespace: the salt stays the
// isolation (D-ATTEST-4), and nothing here relies on the key to keep one caller's prompts from another's cache.
//
// Functions here are safe for concurrent use, and so is an InferRunSalts. testHookSecret sees every salt drawn.

package sidecar

import (
	"crypto/hkdf"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
)

// The line's frame and the salt's size, which §6.6's format fixes, and the component's name (compute_sidecar.go).
const (
	inferCacheSaltLinePrefix   = "[ur:"
	inferCacheSaltLineSuffix   = "]"
	inferCacheSaltByteCount    = 32
	inferLegacySaltByteCount   = 16
	inferRunSaltsComponentName = "infer-run-salts"
)

// The routing key's derivation (§50.6 as QD-1921 reads it): HKDF-SHA256's info string and the key's size, which the
// format fixes.
const (
	inferCacheRoutingKeyInfo      = "urnetwork-sidecar-v1/compute-cache-key"
	inferCacheRoutingKeyByteCount = sha256.Size
)

// No salt was drawn: the random source gave too few bytes.
var errInferCacheSalt = errors.New("no cache salt drawn")

// No routing key derives from a line that is no salt's.
var errInferCacheRoutingKey = errors.New("no cache routing key: the line is no cache salt's")

// A fresh salt's line from 32 bytes of randomness. A nil reader uses crypto/rand.
func NewInferCacheSalt(random io.Reader) (string, error) {
	if random == nil {
		random = cryptorand.Reader
	}
	salt := make([]byte, inferCacheSaltByteCount)
	if _, err := io.ReadFull(random, salt); err != nil {
		return "", fmt.Errorf("%w: %w", errInferCacheSalt, err)
	}
	testHookSecret("cache_salt", salt)
	return inferCacheSaltLinePrefix + hex.EncodeToString(salt) + inferCacheSaltLineSuffix, nil
}

// Reads the salt's first line and the remaining text. The earlier 16-byte format is valid in existing records.
// Text with no salt line is returned whole.
func InferCacheSaltCut(text string) (string, string) {
	line, rest, _ := strings.Cut(text, "\n")
	framed, ok := strings.CutPrefix(line, inferCacheSaltLinePrefix)
	if !ok {
		return "", text
	}
	saltHex, ok := strings.CutSuffix(framed, inferCacheSaltLineSuffix)
	if !ok {
		return "", text
	}
	if len(saltHex) != hex.EncodedLen(inferCacheSaltByteCount) && len(saltHex) != hex.EncodedLen(inferLegacySaltByteCount) {
		return "", text
	}
	salt, err := hex.DecodeString(saltHex)
	if err != nil || hex.EncodeToString(salt) != saltHex {
		return "", text
	}
	return line, rest
}

// The routing key of the run whose salt's line is line (see the file header): the hex of
// HKDF-SHA256(salt, info "urnetwork-sidecar-v1/compute-cache-key"), 64 characters, the same for every call that
// carries the line and for no other. An error for a line that is no salt's, which sends no key.
func InferCacheSaltRoutingKey(line string) (string, error) {
	saltLine, rest := InferCacheSaltCut(line)
	if saltLine == "" || saltLine != line || rest != "" {
		return "", errInferCacheRoutingKey
	}
	saltHex := strings.TrimSuffix(strings.TrimPrefix(saltLine, inferCacheSaltLinePrefix), inferCacheSaltLineSuffix)
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return "", errInferCacheRoutingKey
	}
	key, err := hkdf.Key(sha256.New, salt, nil, inferCacheRoutingKeyInfo, inferCacheRoutingKeyByteCount)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errInferCacheRoutingKey, err)
	}
	testHookSecret("cache_routing_key", key)
	return hex.EncodeToString(key), nil
}

// The routing key a remote path sends for call under the salt line saltLine: the run's key where the catalog says the
// model's provider takes prompt_cache_key, its only documented key, and none for any other model or a key of a word
// this build does not know (D-CACHE-8; a key on such a model would be noise at best).
func inferCacheRoutingKeyFor(call *InferCall, saltLine string) (string, error) {
	if call == nil || call.Entry == nil || call.Entry.Remote == nil || call.Entry.Remote.Cache == nil {
		return "", nil
	}
	if call.Entry.Remote.Cache.RoutingKey != InferCacheRoutingKeyPromptCacheKey {
		return "", nil
	}
	return InferCacheSaltRoutingKey(saltLine)
}

// text with line, a salt's, as its first line.
func inferCacheSaltText(line string, text string) string {
	return line + "\n" + text
}

// The salt's line request's system text starts with, and a copy of request without that line; no line, and request
// itself, where it starts with none. request is its caller's and is never changed.
func inferCacheSaltRequestCut(request *InferRequest) (string, *InferRequest) {
	index := slices.IndexFunc(request.Messages, func(message *InferMessage) bool {
		return message != nil && message.Role == InferRoleSystem
	})
	if index < 0 {
		return "", request
	}
	message := request.Messages[index]
	if len(message.Parts) == 0 || message.Parts[0] == nil || message.Parts[0].Kind != InferPartText {
		return "", request
	}
	line, rest := InferCacheSaltCut(message.Parts[0].Text)
	if line == "" {
		return "", request
	}
	cutRequest := *request
	cutRequest.Messages = slices.Clone(request.Messages)
	if rest == "" && len(message.Parts) == 1 {
		// the salt was the whole system text
		cutRequest.Messages = slices.Delete(cutRequest.Messages, index, index+1)
		return line, &cutRequest
	}
	cutPart := *message.Parts[0]
	cutPart.Text = rest
	cutMessage := *message
	cutMessage.Parts = slices.Clone(message.Parts)
	cutMessage.Parts[0] = &cutPart
	cutRequest.Messages[index] = &cutMessage
	return line, &cutRequest
}

// One run's salt as InferRunSalts keeps it.
type inferRunSalt struct {
	line string
	// the use that last took it, by the keeper's count
	lastUse uint64
}

// The salts of one Sidecar's calls: the ones its requests carry, and the ones it keeps for runs whose recorded system
// text holds none. See the file header.
type InferRunSalts struct {
	settings *InferSettings
	random   io.Reader

	stateLock  sync.Mutex
	useCount   uint64
	runIdSalts map[Id]*inferRunSalt
}

// Creates an empty salt keeper. It takes ownership of an injected reader and uses crypto/rand when the reader is nil.
func NewInferRunSalts(settings *InferSettings, random io.Reader) (*InferRunSalts, error) {
	if settings == nil {
		return nil, errors.New("run salts: settings")
	}
	if random != nil {
		random = &inferRunSaltReader{source: random, drawing: make(chan struct{}, 1)}
	}
	return &InferRunSalts{settings: settings, random: random, runIdSalts: map[Id]*inferRunSalt{}}, nil
}

// Serializes complete draws from an injected reader, which may itself be unsafe for concurrent use.
type inferRunSaltReader struct {
	source  io.Reader
	drawing chan struct{}
}

// Reads one draw while holding the reader exclusively.
func (self *inferRunSaltReader) Read(salt []byte) (int, error) {
	self.drawing <- struct{}{}
	defer func() { <-self.drawing }()
	return io.ReadFull(self.source, salt)
}

// The salt's line of request's call, and the request with that line taken out of its system text, for the half to write
// the line first. A Harness's call carries its run's salt in its system text; any other takes its run's kept one, or a
// fresh one where it is bound to no run.
func (self *InferRunSalts) SaltRequest(request *InferRequest) (string, *InferRequest, error) {
	if request.RunId != nil && request.Binding == nil {
		if line, cutRequest := inferCacheSaltRequestCut(request); line != "" {
			return line, cutRequest, nil
		}
	}
	line, err := self.runSaltLine(request.RunId)
	if err != nil {
		return "", nil, err
	}
	return line, request, nil
}

// The line kept for runId, drawn at its first use; a fresh one for a nil runId, and for every call where
// CacheSaltRunMaxCount keeps none.
func (self *InferRunSalts) runSaltLine(runId *Id) (string, error) {
	if runId == nil || self.settings.CacheSaltRunMaxCount <= 0 {
		return NewInferCacheSalt(self.random)
	}
	if line := self.keptLine(*runId); line != "" {
		return line, nil
	}
	// drawn outside the lock: of two first calls of one run, the one that keeps its draw first wins
	drawn, err := NewInferCacheSalt(self.random)
	if err != nil {
		return "", err
	}
	return self.keepLine(*runId, drawn), nil
}

// The line kept for runId, empty for none.
func (self *InferRunSalts) keptLine(runId Id) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	salt, ok := self.runIdSalts[runId]
	if !ok {
		return ""
	}
	self.useCount += 1
	salt.lastUse = self.useCount
	return salt.line
}

// Keeps drawn for runId and answers it, or the line another call kept first. Past CacheSaltRunMaxCount runs, the one
// used longest ago is forgotten.
func (self *InferRunSalts) keepLine(runId Id, drawn string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.useCount += 1
	if salt, ok := self.runIdSalts[runId]; ok {
		salt.lastUse = self.useCount
		return salt.line
	}
	for self.settings.CacheSaltRunMaxCount <= len(self.runIdSalts) {
		var oldestRunId Id
		oldestUse := self.useCount
		for keptRunId, salt := range self.runIdSalts {
			if salt.lastUse < oldestUse {
				oldestRunId, oldestUse = keptRunId, salt.lastUse
			}
		}
		delete(self.runIdSalts, oldestRunId)
	}
	self.runIdSalts[runId] = &inferRunSalt{line: drawn, lastUse: self.useCount}
	return drawn
}

// Registers the run salts, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(inferRunSaltsComponentName, newSidecarInferRunSalts, nil)
}

// The run salts of sidecar, which keep nothing yet.
func newSidecarInferRunSalts(sidecar *Sidecar) (*InferRunSalts, error) {
	settings := sidecar.settings.Infer
	if settings == nil {
		settings = DefaultInferSettings()
	}
	return NewInferRunSalts(settings, nil)
}

// This Sidecar's run salts, which both remote paths take each call's salt from (§6.6), or an error wrapping
// ErrComputeComponentUnavailable that says why there are none.
func (self *Sidecar) InferRunSalts() (*InferRunSalts, error) {
	return sidecarComputeComponent[InferRunSalts](self, inferRunSaltsComponentName)
}
