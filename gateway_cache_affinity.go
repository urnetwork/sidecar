//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Where a gateway call's prefix is warm (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-8; §6.6.1's gateway row as
// entry 25's item 12 changes it; CACHE-8): the affinity a front's call names, which the TEE path keeps an instance by
// (infer_tee_pin.go), and which places nothing on the direct path, whose provider routes by the run's key
// (InferCacheSaltRoutingKey, derived from the run's salt).
//
//	run handle  a call whose token is a run handle (§8.9) keeps the instance of the run it records into: the run of the
//	            harness process holding the session its headers name, else the process's newest run
//	session     an unbound call that names its harness's session (GatewaySettings.HarnessSessionHeaders) keeps one
//	            instance for that session within the grant's run of unbound calls; the session is kept as its hash
//	head        any other call keeps one by the hash of its head, its system text and tools in order, so every call
//	            of one harness conversation lands where the first wrote that head. A head no provider's cache would
//	            keep, under the model's minimum prefix, keeps nothing, and the call draws per call
//	            (InferAffinity.HeadTokenCount)
//
// An affinity is a placement hint, never an isolation: the salt the path adds to every remote call is the isolation
// (D-ATTEST-4), and a harness's own cache key never reaches a provider of an account URnetwork shares (the fronts take
// none into the router's request). The hashes stay in this process's memory with the pins and name nothing outside the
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

// The SHA-256 of request's head, its system text and its tools in order, each field length-prefixed so no two heads
// hash alike, and the head's byte count; zero bytes for a request with neither.
func gatewayCacheHead(request *InferRequest) ([]byte, int) {
	digest := sha256.New()
	gatewayCacheHeadField(digest, []byte(gatewayCacheAffinityHeadDomain))
	byteCount := 0
	for _, message := range request.Messages {
		if message == nil || message.Role != InferRoleSystem {
			continue
		}
		text := message.Text()
		gatewayCacheHeadField(digest, []byte(text))
		byteCount += len(text)
	}
	for _, tool := range request.Tools {
		if tool == nil {
			continue
		}
		gatewayCacheHeadField(digest, []byte(tool.Name))
		gatewayCacheHeadField(digest, []byte(tool.Description))
		gatewayCacheHeadField(digest, tool.Schema)
		byteCount += len(tool.Name) + len(tool.Description) + len(tool.Schema)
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
