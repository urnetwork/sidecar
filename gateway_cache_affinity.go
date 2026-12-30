//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// Where a gateway call's prefix is warm (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-8; §6.6.1's gateway row as
// entry 25's item 12 changes it; CACHE-8): the affinity a front's call names, which the TEE path keeps an instance by
// (infer_tee_pin.go), and which places nothing on the direct path, whose provider routes by the run's key
// (InferCacheSaltRoutingKey, derived from the run's salt).
//
//	run handle  a call whose token is a run handle (§8.9) keeps the instance of the run it records into: the run of the
//	            harness process holding the session its headers name, else the process's newest run
//	session     an unbound call that names its harness's session (GatewaySettings.HarnessSessionHeaders) keeps one
//	            instance for that session within the grant's run of unbound calls; the session is kept as its hash
//	head        any other call keeps one by the hash of its head, through the first usable marker or its system text and tools, so every call
//	            of one harness conversation lands where the first wrote that head. A head no provider's cache would
//	            keep, under the model's minimum prefix, keeps nothing, and the call draws per call
//	            (InferAffinity.HeadTokenCount)
//
// An affinity is a placement hint, never an isolation: the salt the path adds to every remote call is the isolation
// (D-ATTEST-4), and a harness's own cache key never reaches a provider of an account URnetwork shares (the provider form
// substitutes the key derived from the run salt). The hashes stay in this process's memory with the pins and name nothing outside the
// device. Pure functions, safe for concurrent use.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"math"
)

// The affinity conversations' prefixes, which the hash after them follows: identifiers.
const (
	gatewayCacheAffinitySession = "session:"
	gatewayCacheAffinityHead    = "head:"
)

// The head hash's domain, written before the head's fields: an identifier.
const gatewayCacheAffinityHeadDomain = "urnetwork-sidecar-v1/gateway-cache-head"

// The affinity of a gateway call bound by binding, naming sessionId (empty for none), whose translated request is
// request (see the file header); nil where it names nothing to keep, a call with no head and no session.
func gatewayCacheAffinity(settings *GatewaySettings, binding *GatewayBinding, sessionId string, request *InferRequest) *InferAffinity {
	if binding == nil || binding.RunId == (Id{}) || request == nil {
		return nil
	}
	if binding.Handle != "" {
		return &InferAffinity{RunId: binding.RunId}
	}
	if sessionId != "" {
		sum := sha256.Sum256([]byte(sessionId))
		return &InferAffinity{RunId: binding.RunId, Conversation: gatewayCacheAffinitySession + hex.EncodeToString(sum[:])}
	}
	sum, byteCount := gatewayCacheHead(request)
	if byteCount == 0 {
		return nil
	}
	tokenCount := int64(byteCount)
	if 0 < settings.EstimateBytesPerToken {
		tokenCount = int64(math.Ceil(float64(byteCount) / settings.EstimateBytesPerToken))
	}
	return &InferAffinity{
		RunId:          binding.RunId,
		Conversation:   gatewayCacheAffinityHead + hex.EncodeToString(sum),
		HeadTokenCount: max(tokenCount, 1),
	}
}

// Hashes the framed fields through the first usable marker, falling back
// to the system text and tools. Returns the head's estimated byte count too.
func gatewayCacheHead(request *InferRequest) ([]byte, int) {
	digest := sha256.New()
	gatewayCacheHeadField(digest, []byte(gatewayCacheAffinityHeadDomain))
	byteCount := 0
	field := func(value []byte) {
		gatewayCacheHeadField(digest, value)
		byteCount += len(value)
	}
	// A tool marker falls before the salt on a shared account. Include all
	// tool definitions in order, and stop at the first usable marker.
	for _, tool := range request.Tools {
		if tool == nil {
			continue
		}
		field([]byte(tool.Name))
		field([]byte(tool.Description))
		field(tool.Schema)
		if tool.deferLoading != nil {
			if *tool.deferLoading {
				field([]byte("defer"))
			} else {
				field([]byte("load"))
			}
		}
	}
	var fallback []byte
	fallbackCount := 0
	for _, message := range request.Messages {
		if message == nil {
			continue
		}
		if message.Role != InferRoleSystem && fallback == nil {
			fallback = digest.Sum(nil)
			fallbackCount = byteCount
		}
		gatewayCacheHeadField(digest, []byte(message.Role))
		if message.ToolCallId != "" {
			field([]byte(message.ToolCallId))
		}
		calls := message.ToolCalls
		for i := 0; i <= len(message.Parts); i += 1 {
			for len(calls) > 0 && (i == len(message.Parts) || calls[0] == nil || calls[0].afterParts <= i) {
				call := calls[0]
				calls = calls[1:]
				if call == nil {
					continue
				}
				field([]byte(call.Id))
				field([]byte(call.Name))
				field([]byte(call.Arguments))
				if call.cacheMarker != "" && call.cacheMarker != "null" {
					return digest.Sum(nil), byteCount
				}
			}
			if i < len(message.Parts) && message.Parts[i] != nil {
				part := message.Parts[i]
				field([]byte(part.Text))
				if part.Kind == InferPartImage {
					field([]byte(part.MediaType))
					field(part.Data)
				}
				if part.cacheMarker != "" && part.cacheMarker != "null" {
					return digest.Sum(nil), byteCount
				}
			}
		}
		if message.cacheMarker != "" && message.cacheMarker != "null" {
			return digest.Sum(nil), byteCount
		}
	}
	if fallback != nil {
		return fallback, fallbackCount
	}
	return digest.Sum(nil), byteCount
}

// Writes field to digest after its length.
func gatewayCacheHeadField(digest hash.Hash, field []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(field)))
	digest.Write(length[:])
	digest.Write(field)
}
