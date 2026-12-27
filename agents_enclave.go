//go:build !ios_extension && !sidecar_http

// Enclaves and the agents repo (DESIGN-COMPUTE §20.4's what an enclave reaches, §20.7's managed work and trust rows,
// §20.8's agent graph, §20.9's profiles, §11.4, §11.7's step 8, D-SKILL-10, CF-16, CO-43, Q-HARN-9, Q-HARN-10;
// SKILL-M14-01): an agents' enclave is one of its sponsor's devices, so its agents read and write the member's agents
// repo as the member's other agents do, and every reader holds their paths to an incarnation of that enclave.
//
//	identity  an enclave is its line of incarnations: each one tagged sidecar carrying capability bit 3, its admission
//	          naming the sponsor's member_id beside the enclave's tags, tag:enclave and tag:enclave-<id> (§11.4). Its
//	          tags are what lasts, so a reader takes an incarnation's tag ids, with its sponsor, as the enclave's
//	          identity (AgentsEnclave), never a card's host text; before the network's enclaves feature no admission
//	          carries bit 3 and nothing here reads as an enclave's (AgentsAuthority.EnclaveOf)
//	writers   a card, status or summary of an agent whose card names an incarnation of the member's own enclave is its
//	          writer's where any incarnation of that enclave pushed it, the one that wrote it revoked since or not
//	          (agentsEnclaveWriterCheck, which agentCardWriter reads); a new incarnation takes over its enclave's
//	          agents' cards (§11.7's step 8, AgentsClient.TakeOverEnclaveCards): a version naming the new incarnation
//	          and the agent id it keeps for the name, everything else kept, pushed by that incarnation, follows the
//	          card it replaces (agentsEnclaveTakeover). A tagged sidecar's version anywhere else, another agent's card,
//	          status or summary, stays passed over and alarmed as the readers do (agents_reader.go, agents_status.go,
//	          agents_summary.go)
//	removed   an enclave removed retires its agents' cards at once, any untagged consented device of its sponsor's
//	          writing them (§11.11, §20.5, AgentsClient.RetireEnclaveCards), since none of its incarnations can
//	trust     an untainted run in the member's own agents' enclave reads as §20.7's (b): its message trusted
//	          (AgentsClient.judgeWithEnclaves) and its card's, status's and summary's text trusted on IC-12's terms
//	          (agentsTextTrusted), since that enclave's Harness keeps its runs' taint outside the agents' container
//	          (§11.10); another member's enclave, and any tainted run there, untrusted
//	repos     the enclave makes its agents' repos as the member's device it is (§11.4: "a repo it creates for its agents
//	          being its sponsor's"), labeled as any agent repo (agents_register.go)
//	reach     a send into an enclave whose egress is not none, or one a rule lets dial another device's services, is
//	          kind 24 from a tainted run (§7.8): its egress and field 42 come from ENC's settings through
//	          AgentsToolsArgs.EnclaveReach; where none is wired the enclave reads as reaching out and field 42 is left
//	          out, the action naming the receiving incarnation in field 29 alone. Sidecar.AgentsTools and the daemon's
//	          sends wire the member's own settings (Sidecar.agentsEnclaveReach), which only its consented devices read
//	managed   a prompt over a management link is a thread message (HARN writes it through AgentsClient.Send, its
//	          reply_to the person's me for work the person asked for); the receiver answers in that thread to its
//	          reply_to, else to the asker (agentsReplyRecipient), and a report with no thread goes to the agent's parent,
//	          else to its member's me (AgentsClient.ReportTo); a prompt from a run is an inside message the wake limits
//	          count, so it never wakes the receiver past them
//	graph     the agent graph nests an enclave's agents inside its node (AgentsGraph.Enclaves), keyed by its tags
//	          (AgentsEnclave.Key), named with the client name the config gives its incarnation
//
// On the compute legs. Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// An agents' enclave as a reader knows it from one incarnation's admission: see the file header.
type AgentsEnclave struct {
	// The enclave's tags, as the incarnation's admission carries them, sorted: the same for every incarnation.
	TagIds []Id
	// The member whose agents' enclave it is, the admission's member_id beside its tags.
	SponsorId Id
}

// Whether other is the same enclave: the same sponsor and the same tags.
func (self *AgentsEnclave) Same(other *AgentsEnclave) bool {
	if self == nil || other == nil || self.SponsorId != other.SponsorId || len(self.TagIds) != len(other.TagIds) {
		return false
	}
	for i, tagId := range self.TagIds {
		if tagId != other.TagIds[i] {
			return false
		}
	}
	return true
}

// The domain of an enclave's key.
const agentsEnclaveKeyDomain = "urnetwork-sidecar-v1/agents-enclave"

// The enclave's key, the same for every incarnation: the first 16 bytes of SHA-256 of its sponsor and its sorted tags,
// in hex, which the graph's enclave node is named by (no reader holds the enclave's own id).
func (self *AgentsEnclave) Key() string {
	hash := sha256.New()
	hash.Write([]byte(agentsEnclaveKeyDomain))
	hash.Write(self.SponsorId[:])
	for _, tagId := range self.TagIds {
		hash.Write(tagId[:])
	}
	return hex.EncodeToString(hash.Sum(nil)[:16])
}

// The enclave a sidecar's admission makes it an incarnation of: capability bit 3, a member beside its tags, revoked
// or not, since a card a revoked incarnation wrote still names its enclave. False for any other admission.
func agentsEnclaveOfSidecar(sidecar *AclSidecar) (*AgentsEnclave, bool) {
	if sidecar == nil || sidecar.Row == nil || !configRowEnclave(sidecar.Row) || sidecar.MemberId == (Id{}) || len(sidecar.TagIds) == 0 {
		return nil, false
	}
	tagIds := slices.Clone(sidecar.TagIds)
	slices.SortFunc(tagIds, func(a Id, b Id) int { return bytes.Compare(a[:], b[:]) })
	return &AgentsEnclave{TagIds: slices.Compact(tagIds), SponsorId: sidecar.MemberId}, true
}

// Whether signer is an incarnation of memberId's own agents' enclave.
func agentsOwnEnclave(authority AgentsAuthority, memberId Id, signer Id) bool {
	enclave, found := authority.EnclaveOf(signer)
	return found && enclave.SponsorId == memberId
}

// Whether signer writes card's paths in memberId's agents repo as an incarnation of the member's own enclave card's
// sidecar is one of (see the file header's writers row).
func agentsEnclaveWriterCheck(authority AgentsAuthority, memberId Id, card *AgentCard, signer Id) bool {
	if card.Person() {
		return false
	}
	cardEnclave, found := authority.EnclaveOf(card.SidecarId)
	if !found || cardEnclave.SponsorId != memberId {
		return false
	}
	signerEnclave, found := authority.EnclaveOf(signer)
	return found && cardEnclave.Same(signerEnclave)
}

// Whether next, pushed by signer, takes over current as a new incarnation of current's enclave does (§11.7's step 8):
// the same name and member, next naming signer, both incarnations of the member's own enclave, nothing else changed but
// the agent id signer keeps for the name.
func agentsEnclaveTakeover(authority AgentsAuthority, memberId Id, current *AgentCard, next *AgentCard, signer Id) bool {
	if current.Person() || next.Person() || current.Name != next.Name || next.SidecarId != signer || current.SidecarId == signer {
		return false
	}
	if !agentsEnclaveWriterCheck(authority, memberId, current, signer) {
		return false
	}
	kept := *next
	kept.SidecarId, kept.AgentId = current.SidecarId, current.AgentId
	return kept.Host == current.Host && kept.Harness == current.Harness && kept.Model == current.Model &&
		kept.AgentRepo == current.AgentRepo && kept.Started.Equal(current.Started) && kept.Parent == current.Parent &&
		kept.Retired.Equal(current.Retired) && kept.Program == current.Program
}

// A new incarnation's takeover of its enclave's agents' cards (§11.7's step 8): each standing card whose sidecar is
// another incarnation of the enclave this sidecar is one of, rewritten naming this sidecar and the agent id it keeps for
// the name, its repo and everything else kept. Answers the names taken over; ErrAgentsNotWriter where this sidecar is no
// incarnation of the member's own enclave. A card another write moved meanwhile is left for the next takeover.
func (self *AgentsClient) TakeOverEnclaveCards(ctx context.Context) ([]AgentName, error) {
	return self.takeOverEnclaveCards(ctx, nil)
}

// Keep both signed identities and the successful write version. The new
// card alone cannot prove which incarnation previously held it.
type enclaveCardTransfer struct {
	previous AgentCard
	current  AgentCard
	version  uint64
}

// Only the measured daemon needs the receipts. Never emit one for a
// skipped writer, an ambiguous history or a concurrent takeover.
func (self *AgentsClient) takeOverEnclaveCards(ctx context.Context, transfers map[AgentName]enclaveCardTransfer) ([]AgentName, error) {
	place, err := self.place()
	if err != nil {
		return nil, err
	}
	own, found := place.authority.EnclaveOf(place.sidecarId)
	if !found || own.SponsorId != place.memberId {
		return nil, fmt.Errorf("%w: this sidecar is no incarnation of the member's enclave", ErrAgentsNotWriter)
	}
	if place.agentsRepoId == (Id{}) {
		// a member's first enclave may start before any device of theirs ran an agent and made the repo (§20.4), so no
		// earlier incarnation left a card
		return nil, nil
	}
	views, left, err := self.cardsLeaving(ctx, false)
	if err != nil {
		return nil, err
	}
	taken := []AgentName{}
	for _, view := range views {
		card := view.Card
		if card.Person() || card.SidecarId == place.sidecarId {
			continue
		}
		enclave, found := place.authority.EnclaveOf(card.SidecarId)
		if !found || !enclave.Same(own) {
			continue
		}
		agentId, err := self.args.AgentId(string(card.Name))
		if err != nil {
			return taken, err
		}
		next := *card
		next.SidecarId, next.AgentId = place.sidecarId, agentId
		testHookBarrier("agents_enclave.takeover.before", string(card.Name))
		version, err := self.writeCard(ctx, place, &next, view.Newest)
		testHookBarrier("agents_enclave.takeover.after", string(card.Name))
		if agentsWriteConflict(err) {
			continue
		}
		if err != nil {
			return taken, err
		}
		taken = append(taken, card.Name)
		if transfers != nil && view.Version != 0 && view.Version == view.Newest && version > view.Version &&
			view.WriterSidecarId == card.SidecarId && len(view.PassedOver) == 0 && !card.IsRetired() {
			transfers[card.Name] = enclaveCardTransfer{previous: *card, current: next, version: version}
		}
	}
	// a card its store did not give may be one of this enclave's: the caller asks again
	return taken, left.unread()
}

// The standing cards of the enclave sidecarId is an incarnation of, each naming one of its incarnations, the person's
// own left out; every card of the repo is read, past what a list shows. None where the member has no agents repo or the
// network's agent_repos feature is off, since no card reads then. ErrAgentsNotWriter where sidecarId is no incarnation
// of an enclave of this member's.
func (self *AgentsClient) enclaveStandingCards(ctx context.Context, sidecarId Id) (*agentsPlace, []AgentName, error) {
	place, err := self.place()
	if errors.Is(err, ErrAgentReposOff) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	enclave, found := place.authority.EnclaveOf(sidecarId)
	if !found || enclave.SponsorId != place.memberId {
		return nil, nil, fmt.Errorf("%w: no incarnation of the member's own enclave", ErrAgentsNotWriter)
	}
	if place.agentsRepoId == (Id{}) {
		return place, nil, nil
	}
	if place.agentsRepo == nil {
		return nil, nil, ErrAgentsRepoAbsent
	}
	names, err := self.allCardNames(ctx, place)
	if err != nil {
		return nil, nil, err
	}
	standing := []AgentName{}
	for _, name := range names {
		read, err := self.readCard(ctx, place, name)
		if errors.Is(err, ErrAgentCardWithheld) {
			// no reader takes a card from this path
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if read.Card != nil && agentsEnclaveCard(place, enclave, read.Card) {
			standing = append(standing, name)
		}
	}
	return place, standing, nil
}

// Whether card is a standing one of an agent of enclave's, whichever incarnation holds it.
func agentsEnclaveCard(place *agentsPlace, enclave *AgentsEnclave, card *AgentCard) bool {
	if card.Person() || card.IsRetired() {
		return false
	}
	holder, found := place.authority.EnclaveOf(card.SidecarId)
	return found && holder.Same(enclave)
}

// Whether no card of the enclave sidecarId is an incarnation of stands.
func (self *AgentsClient) EnclaveCardsRetired(ctx context.Context, sidecarId Id) (bool, error) {
	_, standing, err := self.enclaveStandingCards(ctx, sidecarId)
	return err == nil && len(standing) == 0, err
}

// Retires the cards of the enclave sidecarId was an incarnation of, once it is removed (§11.11, §20.5): the act of an
// untagged consented device of its sponsor's, which readers take whether or not the card is idle. The caller holds that
// the enclave is removed, its incarnation revoked: a card whose holder still stands may be written again.
func (self *AgentsClient) RetireEnclaveCards(ctx context.Context, sidecarId Id) error {
	place, standing, err := self.enclaveStandingCards(ctx, sidecarId)
	if err != nil || len(standing) == 0 {
		return err
	}
	if !place.authority.UntaggedConsented(place.sidecarId, place.memberId) {
		return ErrAgentsNotWriter
	}
	enclave, _ := place.authority.EnclaveOf(sidecarId)
	for _, name := range standing {
		if _, err := self.retireAt(ctx, place, name, func(read *AgentCardRead) error {
			if !agentsEnclaveCard(place, enclave, read.Card) {
				// another agent took the name meanwhile
				return fmt.Errorf("%w: %s", ErrAgentsNotWriter, name)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// A message version's verdict with the member's own enclave counted (§20.7's trust row (b), IC-12, CO-43, Q-HARN-10):
// judge's, and where that reads untrusted only because its signer is no untagged device, an untainted run of the
// member's own agents' enclave whose from holds reads (b), since that enclave's Harness keeps its runs' taint outside
// the agents' container as a device's does (§11.10). Another member's enclave, a tainted run there and a from that
// does not hold stay untrusted.
func (self *AgentsClient) judgeWithEnclaves(place *agentsPlace, judge *agentMessageJudge, message *AgentMessage, signer Id,
	provenance *EvsPushProvenance) (*AgentMessageTrust, error) {
	trust, err := judge.judge(message, signer, provenance)
	if err != nil {
		return nil, err
	}
	if trust.Class != AgentMessageTrustUntrusted || !trust.FromVerified || message.From.Person || message.From.Support {
		return trust, nil
	}
	if provenance == nil || provenance.Tainted || provenance.Imported || provenance.Refused || provenance.State != EvsProvenanceVerified {
		return trust, nil
	}
	if message.From.MemberId != place.memberId || !agentsOwnEnclave(place.authority, place.memberId, signer) {
		return trust, nil
	}
	trust.Class = AgentMessageTrustMemberRun
	return trust, nil
}

// Where an agent with no thread reports (§20.7's managed work row): to its parent, where its card names one whose card
// stands, else to its member's me; each at the address its card gives.
func (self *AgentsClient) ReportTo(ctx context.Context, name AgentName) (*AgentAddress, error) {
	view, err := self.Card(ctx, name)
	if err != nil {
		return nil, err
	}
	if parent := view.Card.Parent; parent != "" {
		if address := agentsMemberAddress(ctx, self, parent); address != nil {
			return address, nil
		}
	}
	if address := agentsMemberAddress(ctx, self, agentsPersonName(ctx, self)); address != nil {
		return address, nil
	}
	return nil, fmt.Errorf("%w: %s has no parent and its member no me", ErrAgentCardAbsent, name)
}

// What a send into one of the member's enclaves reaches (§7.8, §11.8, §26.7), as ENC's settings and LSTN's dial answer
// give it: the action's field 42 and field 39, the egress mode's word, and whether a rule lets the enclave dial another
// device's services. A field the settings do not give stays zero: an empty egress reads as reaching out.
type AgentsEnclaveReach struct {
	// Field 42, nil where the enclave's id is not known here.
	Fields *protocol.EnclaveFields
	// Field 39's value: BridgeEgressMode's auto, exits or none, or 4, direct; 0 where not known.
	EgressMode uint32
	// ENC's word for the egress (HarnessSendTarget.EnclaveEgress): none reaches nothing outside.
	Egress string
	// A rule lets the enclave dial another device's services.
	DialsServices bool
}

// The standing cards whose sidecar is an incarnation of the enclave sidecarId is one of, by name.
func (self *AgentsClient) enclaveCards(ctx context.Context, sidecarId Id) ([]AgentName, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	own, found := place.authority.EnclaveOf(sidecarId)
	if !found || own.SponsorId != place.memberId {
		return nil, fmt.Errorf("%w: no incarnation of the member's enclave", ErrAgentsNotWriter)
	}
	views, err := self.Cards(ctx, false)
	if err != nil {
		return nil, err
	}
	names := []AgentName{}
	for _, view := range views {
		if view.Card.Person() {
			continue
		}
		if enclave, found := place.authority.EnclaveOf(view.Card.SidecarId); found && enclave.Same(own) {
			names = append(names, view.Card.Name)
		}
	}
	return names, nil
}

// Retires the cards of a removed enclave's agents (§11.11's remove row, §20.5): the enclave sidecarId was the last
// incarnation of, which must be revoked, so that no agent is running behind a card this retires. Any untagged consented
// device of the member may, setting retired and nothing else. Answers the names retired.
func (self *AgentsClient) RetireEnclave(ctx context.Context, sidecarId Id) ([]AgentName, error) {
	names, err := self.enclaveCards(ctx, sidecarId)
	if errors.Is(err, ErrAgentsRepoAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	if _, standing := place.authority.MemberOf(sidecarId); standing || !place.authority.UntaggedConsented(place.sidecarId, place.memberId) {
		return nil, ErrAgentsNotWriter
	}
	retired := []AgentName{}
	for _, name := range names {
		for attempt := 0; ; attempt += 1 {
			read, err := self.readCard(ctx, place, name)
			if err != nil {
				return retired, err
			}
			if read.Card == nil || read.Card.IsRetired() {
				break
			}
			if _, standing := place.authority.MemberOf(read.Card.SidecarId); standing {
				// another incarnation holds the card now
				return retired, fmt.Errorf("%w: %s", ErrAgentsNotWriter, name)
			}
			card := *read.Card
			card.Retired = self.clock.Now()
			_, err = self.writeCard(ctx, place, &card, read.Newest)
			if err == nil {
				retired = append(retired, name)
				break
			}
			if !agentsWriteConflict(err) || self.settings.CardWriteAttemptCount <= attempt+1 {
				return retired, err
			}
		}
	}
	return retired, nil
}
