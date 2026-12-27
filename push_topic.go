// §6.8's topic registry, on every leg: the names a hint and a reset carry, and how each topic's version
// moves, which the push state machine (push_state.go) and pushservice's hint script both read, so the
// two sides never disagree on a topic. Owners name the topic their hints carry from here.
//
// The registry, as plan-PROTO-sync-routes-durable-versions and plan-CORE-core-hint-body #3 settled it:
//
//	core            §5    api's clock in µs, raised past the stored value
//	team            §7    the authorization log position n: durable
//	sock            §9    sockets' clock in ms, per client, raised past the stored value (QD-1212)
//	mail            §15   the writer's clock in ms, per client, raised past the stored value
//	tls             §13   as mail
//	dns             §12   the zone serial, which a restore raises above every serial issued: durable
//	gkm             §10   gkm's clock in µs, raised past the stored value
//	gkm:<group_id>  §10   epoch x 2^24 + generation: durable
//	evs:<repo_id>   §11   the repo's push sequence, a clock created at its master's TIME
//	compute         DESIGN-COMPUTE §9.9   the network's compute state changed: the writer's clock in ms, raised past
//	                      the stored value; the device reads the balance route on it (compute-plan-compute-low-delivery,
//	                      QD-1238)
//	support         DESIGN-COMPUTE §28.9  a member's support conversation gained an event: the feedback service's clock
//	                      in ms, raised past the stored value, hinted through Push.HintSidecars to each of the member's
//	                      sidecars and a tagged sender's own, its hint SupportHint {product, entry, seq} under kind
//	                      SUPPORT_HINT (support_push_topic.go); a wake class, as mail is; residents tell it to sidecars'
//	                      clients alone, never a forwarding device client (owner decisions 197, 783)
//
// Only topics that gate access are durable, and a durable version never falls (I-16): a reset that shows
// one lower sends the client to versions, whose page alarms if it shows the fall too (QD-1044). A clock
// version's fall is a gap: the client refetches, checks what it gets against its pins and adopts it. A
// raised clock is one the hint script lifts to the stored value plus one when the writer's clock is not
// above it, so skew between writers never makes a hint stale.

package sidecar

import (
	"errors"
	"strings"
)

// §6.8's topics with a fixed name.
const (
	PushTopicCore = "core"
	PushTopicTeam = "team"
	PushTopicSock = "sock"
	PushTopicMail = "mail"
	PushTopicTls  = "tls"
	PushTopicDns  = "dns"
	// gkm's per-client topic: pending, wrap-pending, welcome and key-packages-low work (§10).
	PushTopicGkm = "gkm"
	// The network's compute state changed (DESIGN-COMPUTE §9.9; QD-1238): a hint carries no state, and each member
	// device reads the balance route on it (compute_events.go).
	PushTopicCompute = "compute"
	// The member's support conversation gained an event (DESIGN-COMPUTE §28.9; owner decision 783): a hint names the
	// event, {product, entry, seq}, and never its content, and the device reads the conversation from the feedback
	// service on it (support_push_topic.go). It wakes the apps as mail does (§18.7).
	PushTopicSupport = "support"
)

// Those a client hears of by hints alone: core is told of at every resync whatever it shows.
var pushFixedTopics = []string{
	PushTopicTeam, PushTopicSock, PushTopicMail, PushTopicTls, PushTopicDns, PushTopicGkm, PushTopicCompute, PushTopicSupport,
}

// The families' prefixes: gkm:<group_id> and evs:<repo_id>, each id in its UUID form.
const (
	PushTopicGkmGroupPrefix = "gkm:"
	PushTopicEvsPrefix      = "evs:"
)

// The bits of a gkm:<group_id> version that hold the generation: epoch x 2^24 + generation (§6.8).
const gkmGroupGenerationBitCount = 24

var (
	// A generation past 2^24, or an epoch that would carry the version past uint64.
	ErrGkmGroupVersion = errors.New("gkm group version out of range")
)

// gkm:<group_id>, one MLS group's epoch and generation (§10).
func PushTopicGkmGroup(groupId Id) string {
	return PushTopicGkmGroupPrefix + groupId.String()
}

// evs:<repo_id>, one repo's push sequence (§11.10).
func PushTopicEvs(repoId Id) string {
	return PushTopicEvsPrefix + repoId.String()
}

// The version of gkm:<group_id> at an epoch and generation: epoch x 2^24 + generation, so a rotation
// without a commit raises it too (§6.8). A generation from 2^24 on, or an epoch from 2^40 on, is out of
// range, since the sum would no longer order the pairs.
func GkmGroupVersion(epoch uint64, generation uint64) (uint64, error) {
	if 1<<gkmGroupGenerationBitCount <= generation || 1<<(64-gkmGroupGenerationBitCount) <= epoch {
		return 0, ErrGkmGroupVersion
	}
	return epoch<<gkmGroupGenerationBitCount | generation, nil
}

// How a topic's version moves.
type PushTopicClass int

const (
	// Not in §6.8's registry: nothing a client applies.
	PushTopicUnknown PushTopicClass = iota
	// Never falls (I-16): a reset showing one lower sends the client to versions, whose page alarms
	// (QD-1044).
	PushTopicDurable
	// A clock: a fall is a gap, never an alarm.
	PushTopicClock
)

// The class of topic, PushTopicUnknown for a name §6.8 does not hold or a family member whose id does
// not parse.
func PushTopicClassOf(topic string) PushTopicClass {
	switch topic {
	case PushTopicTeam, PushTopicDns:
		return PushTopicDurable
	case PushTopicCore, PushTopicSock, PushTopicMail, PushTopicTls, PushTopicGkm, PushTopicCompute, PushTopicSupport:
		return PushTopicClock
	}
	if idText, found := strings.CutPrefix(topic, PushTopicGkmGroupPrefix); found {
		if pushTopicIdValid(idText) {
			return PushTopicDurable
		}
		return PushTopicUnknown
	}
	if idText, found := strings.CutPrefix(topic, PushTopicEvsPrefix); found {
		if pushTopicIdValid(idText) {
			return PushTopicClock
		}
	}
	return PushTopicUnknown
}

// Whether a family member's id is an id in its one string form, so one group or repo has one topic.
func pushTopicIdValid(idText string) bool {
	id, err := ParseId(idText)
	return err == nil && id.String() == idText
}

// Whether the hint script raises topic's version past the stored value when the writer's is not above
// it: the clocks of core, sock, mail, tls, gkm, compute and support, as gkm's was first (§6.8). Several writers'
// clocks share each, a hint written at a version not above the stored one would carry the stored one, and a
// client ignores a hint at or below the version it holds: of two sock hints for one listener in one
// millisecond, the second never reached it until sock was raised too (QD-1212). compute's writers are the
// taskworkers that run compute_suspend, any of which may change a network's state (QD-1238); support's are the
// feedback service's instances, any of which may append a member's events, two of them in one millisecond (§28.9).
func PushTopicRaisesClock(topic string) bool {
	switch topic {
	case PushTopicCore, PushTopicSock, PushTopicMail, PushTopicTls, PushTopicGkm, PushTopicCompute, PushTopicSupport:
		return true
	}
	return false
}
