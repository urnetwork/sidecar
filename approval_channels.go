// The channels of an approval's decision (§16.6) that every build reads: the rows' lists of evidence, which the policy's
// grants and the record's hash check on every leg (§4.4), an app's extension too.

package sidecar

import (
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// A computer's own unlock (approval_unlock.go).
const ApprovalChannelUnlock = protocol.ApprovalChannel_APPROVAL_CHANNEL_UNLOCK

// The format's evidence list where a rule's row or the rows' evidence_default lists none: every §16.6 channel (§8.8's
// AclRequestRule and AclRows).
var spendAllChannels = []protocol.ApprovalChannel{
	protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
	protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE,
	protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS,
}

// A list of ApprovalDecision.channel values as rows carry it: the format's three for none, else the listed values,
// one outside §16.6's three among them, which no decision that verifies carries. A new list.
func spendRowsEvidence(channels []uint32) []protocol.ApprovalChannel {
	if len(channels) == 0 {
		return slices.Clone(spendAllChannels)
	}
	evidence := make([]protocol.ApprovalChannel, 0, len(channels))
	for _, channel := range channels {
		evidence = append(evidence, protocol.ApprovalChannel(channel))
	}
	return evidence
}

// Whether a governing list of evidence, as rows carry it, takes an unlock: it names it, or it is the format's own three,
// which a document that names no list compiles to (the file header's evidence row).
func approvalUnlockListed(evidence []protocol.ApprovalChannel) bool {
	if slices.Contains(evidence, ApprovalChannelUnlock) {
		return true
	}
	return !slices.ContainsFunc(spendAllChannels, func(channel protocol.ApprovalChannel) bool { return !slices.Contains(evidence, channel) })
}
