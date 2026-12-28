// The names of the hosts at which computers serve assistants outside URnetwork (assistant_address.go), on every leg: the
// access log's readers hold a cloud computer's grant to them (acl_assistant_publish.go).

package sidecar

import (
	"crypto/sha256"
	"encoding/base32"
	"strings"
)

// Prefix of the host at which a computer serves its person's assistants.
const assistantHostPrefix = "assistant-"

// 80 bits: a host isn't found by trying.
const assistantHostHashCharCount = 16

// Separates the hash from every other one over the same ids.
const assistantHostContext = "urnetwork-sidecar-v1/assistant-host"

// Whether label belongs to the hosts of this file, well formed or not, so that no other listener, DNS record or Team scope
// takes one. The enclave's own label, mcp, is another one.
func AssistantLabelReserved(label string) bool {
	return strings.HasPrefix(label, assistantHostPrefix)
}

// Whether label is well formed.
func IsAssistantLabel(label string) bool {
	hash, ok := strings.CutPrefix(label, assistantHostPrefix)
	if !ok || len(hash) != assistantHostHashCharCount {
		return false
	}
	for _, c := range hash {
		if !('a' <= c && c <= 'z' || '2' <= c && c <= '7') {
			return false
		}
	}
	return true
}

// The label and the scope of a host within its network, false for one that isn't of this file.
func ParseAssistantHost(host string) (label string, scope string, ok bool) {
	first, second, scoped := strings.Cut(host, ".")
	if !IsAssistantLabel(first) || scoped && (!isScreenLabel(second) || AssistantLabelReserved(second)) {
		return "", "", false
	}
	return first, second, true
}

// The label under which sidecarId serves in networkId.
func AssistantLabel(networkId Id, sidecarId Id) string {
	digest := sha256.New()
	digest.Write([]byte(assistantHostContext))
	digest.Write([]byte{0})
	digest.Write(networkId.Bytes())
	digest.Write(sidecarId.Bytes())
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest.Sum(nil))
	return assistantHostPrefix + strings.ToLower(encoded)[:assistantHostHashCharCount]
}

// AssistantLabel under the Team scope the device holds, "" for none: its certificate names no host outside of it.
func AssistantHost(networkId Id, sidecarId Id, scope string) string {
	label := AssistantLabel(networkId, sidecarId)
	if scope == "" {
		return label
	}
	return label + "." + scope
}
