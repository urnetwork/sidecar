//go:build !ios_extension && !sidecar_http

// The cache routing key (DESIGN-SECOND-PASS.md entry 25 §50.6 and §50.10, D-CACHE-8, D-CACHE-9; QD-1921's reading):
// the per-run opaque key a provider that routes on one takes, OpenAI's prompt_cache_key among them, derived from the
// run's salt alone, HKDF-SHA256(salt, info "urnetwork-sidecar-v1/compute-cache-key"), in hex
// (InferCacheSaltRoutingKey). It is per run, shared by a root run's children exactly as the salt is (infer_cache_salt.go),
// links nothing the salt does not, and needs no storage of its own: a gateway run's lives in memory with its salt.
//
// A remote path sends it where the catalog says the model's provider takes prompt_cache_key (InferRemoteCache's
// RoutingKey), on every such model, in place of any key a harness sent the gateway, which never reaches the router: on
// an account URnetwork shares, a harness's own key would route every user's run alike. It is a routing hint, never a
// namespace: the salt stays the isolation (D-ATTEST-4), and nothing relies on the key to keep one caller's prompts from
// another's cache.
//
// The functions are pure and safe for concurrent use. testHookSecret sees every key derived.

package sidecar

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// The routing key's derivation (§50.6 as QD-1921 reads it): HKDF-SHA256's info string and the key's size, which the
// format fixes.
const (
	inferCacheRoutingKeyInfo      = "urnetwork-sidecar-v1/compute-cache-key"
	inferCacheRoutingKeyByteCount = sha256.Size
)

// No routing key derives from a line that is no salt's.
var errInferCacheRoutingKey = errors.New("no cache routing key: the line is no cache salt's")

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
