//go:build !ios_extension && !sidecar_http

// What the support client reads from components other areas build (DESIGN-COMPUTE §28.6, §28.10, §28.13), each a seam
// until its owner lands, and each failing closed while none is set:
//
//	SupportPolicySource      the newest verified policy's support line (§5.4): the feedback service's host and the
//	                         companies that read support's entries for URnetwork, none where its models are its own
//	                         (support_disclosure.go). ATTEST's ComputePolicy keeps the line's raw JSON once it takes it,
//	                         as it keeps search's and services', which ParseSupportPolicyLine reads strictly; with none,
//	                         nothing is posted, and every message waits in the outbox
//	SupportDisclosureSource  support:urnetwork's current version and the version this network's person acknowledged
//	                         (CTRUST's compute.disclosures, §2.8); with none, every message answers disclosure_required
//	SupportTokenSource       FB section 5's token: at most an hour, bound to the sidecar's key (DESIGN §7.8), held by
//	                         the client and never in an agent's environment (R-CTX-9); with none, nothing is posted
//	SupportNetworkSource     the compute block's support (§16.4): egress on, persons, auto_only or off, agents and
//	                         logs; with none, the block's defaults, which only an admin's setting narrows
//	SupportSecretSource      credentials the scan refuses beyond Sidecar.SecretMatcher's (support_form.go)
//	SupportPersonSource      the person's switches in their harness config, one key for all of their devices (§28.6);
//	                         with none, each device keeps its own
//	SupportAutoSource        the person's grants of automatic reports beside it, and the key their senders are named
//	                         under (support_auto.go); with none, no automatic report goes
//	SupportIndexerSource     the network's own grant for its indexer enclave, which is no one member's and reads no
//	                         vault (support_sources_indexer.go); with none, this device neither shows nor gives it
//
// Each is set on a SupportClient with SetSources, by its host or a test. Safe for concurrent use as their implementations
// are.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// One company that reads support's entries for URnetwork (§28.10): its name, what for, how long it keeps them, and the
// hosts URnetwork's servers may send them to.
type SupportSubprocessor struct {
	Name    string `json:"name"`
	Purpose string `json:"purpose"`
	// Whole days, "30 days", as its agreement states them, so a longer one is told from a shorter.
	Retention string   `json:"retention"`
	Hosts     []string `json:"hosts"`
}

// The policy's support line (§5.4): the one host a device posts a message, file or bundle to, over TLS, and every
// company that reads what arrives there. An empty list is URnetwork's own models, on its own machines: no company reads.
type SupportPolicyLine struct {
	Host          string                 `json:"host"`
	Subprocessors []*SupportSubprocessor `json:"subprocessors"`
}

// A host as the line names it: lowercase DNS labels, as attest_policy.go's hosts are.
var supportPolicyHostPattern = &lazyRegexp{expression: `^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]([a-z0-9-]*[a-z0-9])?$`}

// The support line's raw JSON read strictly: one object, every member known, a host of DNS labels and each
// company named once, with its purpose, its retention in whole days and its hosts.
func ParseSupportPolicyLine(raw []byte) (*SupportPolicyLine, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	line := &SupportPolicyLine{}
	if err := decoder.Decode(line); err != nil {
		return nil, fmt.Errorf("support policy line: %w", err)
	}
	if decoder.More() {
		return nil, errors.New("support policy line: more than one value")
	}
	if err := line.validate(); err != nil {
		return nil, err
	}
	return line, nil
}

// Validates signed and injected policy lines before their recipients can be used.
func (self *SupportPolicyLine) validate() error {
	if !supportPolicyHostPattern.MatchString(self.Host) {
		return errors.New("support policy line: no host of DNS labels")
	}
	names := map[string]bool{}
	for _, subprocessor := range self.Subprocessors {
		if subprocessor == nil || strings.TrimSpace(subprocessor.Name) == "" || subprocessor.Purpose == "" || len(subprocessor.Hosts) == 0 {
			return errors.New("support policy line: a subprocessor without its name, purpose or hosts")
		}
		if _, ok := subprocessor.retentionDays(); !ok {
			return errors.New("support policy line: a subprocessor's retention is not a whole number of days")
		}
		if names[subprocessor.Name] {
			return errors.New("support policy line: a subprocessor named twice")
		}
		names[subprocessor.Name] = true
		for _, host := range subprocessor.Hosts {
			if !supportPolicyHostPattern.MatchString(host) {
				return errors.New("support policy line: a subprocessor's host is not of DNS labels")
			}
		}
	}
	return nil
}

// Where the support line comes from: the newest policy the device verified, its release's copy at least, whatever that
// policy's not_after, since support must work when nothing else does (§28.10).
type SupportPolicySource interface {
	SupportLine() (*SupportPolicyLine, error)
}

// Reads the currently verified support destination and its subprocessors.
func supportLine(source SupportPolicySource) (*SupportPolicyLine, error) {
	if source != nil {
		line, err := source.SupportLine()
		if err == nil && line != nil && line.validate() == nil {
			return line, nil
		}
	}
	return nil, supportRefused(SupportRefusalNoHost)
}

// support:urnetwork's id (§2.8, §28.13).
const SupportDisclosureId = "support:urnetwork"

// support:urnetwork on this network: its current version in the newest verified policy, and the version the person
// acknowledged, 0 for none. Its grace is 0, so only the current version lets a message go (§28.13).
type SupportDisclosureState struct {
	Current      uint32
	Acknowledged uint32
}

// Where the disclosure's state comes from: CTRUST's acknowledgments.
type SupportDisclosureSource interface {
	SupportDisclosure() (*SupportDisclosureState, error)
}

// An unreadable or missing source proves no acknowledgment.
func supportDisclosure(source SupportDisclosureSource) SupportDisclosureState {
	if source != nil {
		state, err := source.SupportDisclosure()
		if err == nil && state != nil {
			return *state
		}
	}
	return SupportDisclosureState{}
}

// The exact version the current disclosure allows the device to use.
func (self SupportDisclosureState) approvedVersion() uint32 {
	if self.Acknowledged == self.Current {
		return self.Current
	}
	return 0
}

// FB section 5's token for this sidecar, minted as it nears its end; never handed to an agent.
type SupportTokenSource interface {
	SupportToken(ctx context.Context) (string, error)
}

// The compute block's egress values (§16.4, FB section 5's feedback.egress).
const (
	SupportEgressOn       = "on"
	SupportEgressPersons  = "persons"
	SupportEgressAutoOnly = "auto_only"
	SupportEgressOff      = "off"
)

// The network's support settings: egress, whether agents may write, whether they may attach logs, and whether support
// paused the network's submissions (FB section 11).
type SupportNetworkSettings struct {
	Egress string
	Agents bool
	Logs   bool
	Paused bool
}

// The compute block's defaults: egress on, agents and logs on, nothing paused.
func defaultSupportNetworkSettings() *SupportNetworkSettings {
	return &SupportNetworkSettings{Egress: SupportEgressOn, Agents: true, Logs: true}
}

// Where the network's support settings come from: the compute block, its admins' to narrow.
type SupportNetworkSource interface {
	SupportNetwork() (*SupportNetworkSettings, error)
}

// Where the person's support key stands for all of their devices: their harness config (§28.6).
type SupportPersonSource interface {
	// The key as the person last set it on any device of theirs; nil where they set none, or this sidecar reads no vault.
	SupportPerson(ctx context.Context) (*SupportPersonKey, error)
	// Makes change to the key as it stands there now, for all of them, on the person's own act alone, and answers the key
	// it wrote; nothing changed where it answers an error.
	SetSupportPerson(ctx context.Context, change *SupportPersonChange) (*SupportPersonKey, error)
}

// What a SupportClient reads beyond its Sidecar. A nil field is a source not built yet, which fails closed as the file
// header says.
type SupportSources struct {
	Policy      SupportPolicySource
	Disclosures SupportDisclosureSource
	Tokens      SupportTokenSource
	Network     SupportNetworkSource
	Secrets     SupportSecretSource
	// Has newer policies fetched from now on. Nil asks nothing.
	WantPolicy func()
	// Whether the person ever agreed to support's notice, at any version, on any of their devices (support_agreement.go);
	// turned: somebody turned to support since the last call. Nil takes the version that Disclosures holds.
	Agreed func(ctx context.Context, turned bool) bool
	// nil keeps the person's switches on this device alone
	Person SupportPersonSource
	// The person's grants of automatic reports (support_auto.go); nil holds none and takes none
	Auto SupportAutoSource
	// The network's grant for its indexer enclave's; nil on a device that is not the enclave and gives none
	Indexer SupportIndexerSource
}

// See Agreed.
func (self *SupportSources) agreed(ctx context.Context, turned bool) bool {
	if self.Agreed != nil {
		return self.Agreed(ctx, turned)
	}
	return supportDisclosure(self.Disclosures).Acknowledged != 0
}

// The version a message goes under, or why none does: the person has not acknowledged the current one, or the signed list
// holds neither the text nor the address yet, so there is nothing to read and support is not open.
func (self *SupportSources) approvedDisclosure() (uint32, *SupportRefusalError) {
	disclosure := supportDisclosure(self.Disclosures)
	if version := disclosure.approvedVersion(); version != 0 {
		return version, nil
	}
	if disclosure.Current == 0 && self.policyHost() == "" {
		return 0, supportRefused(SupportRefusalNoHost)
	}
	refusal := supportRefused(SupportRefusalDisclosureRequired)
	refusal.DisclosureId = SupportDisclosureId
	return 0, refusal
}

// The host named by the verified policy, empty while the policy names none.
func (self *SupportSources) policyHost() string {
	if self.Policy == nil {
		return ""
	}
	line, err := self.Policy.SupportLine()
	if err != nil || line == nil {
		return ""
	}
	return line.Host
}

// The network's settings, with the existing defaults where no source is installed.
func (self *SupportSources) networkSettings() (*SupportNetworkSettings, error) {
	if self.Network == nil {
		return defaultSupportNetworkSettings(), nil
	}
	network, err := self.Network.SupportNetwork()
	if err != nil {
		return nil, fmt.Errorf("support: the network's settings: %w", err)
	}
	if network == nil {
		return nil, ErrSupportUnavailable
	}
	return network, nil
}

// Whether the network lets this sender write this message.
func (self *SupportNetworkSettings) sendRefusal(person bool, logs bool) SupportRefusal {
	if self.Paused {
		return SupportRefusalPaused
	}
	if self.Egress != SupportEgressOn && (self.Egress != SupportEgressPersons || !person) {
		return SupportRefusalSupportOff
	}
	if !person && (!self.Agents || (logs && !self.Logs)) {
		return SupportRefusalSupportOff
	}
	return ""
}
