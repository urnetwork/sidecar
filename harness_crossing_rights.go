//go:build !ios_extension && !sidecar_http

// What a person's yes for an enclave rests on, and what of it changed before the yes was used (DESIGN-COMPUTE §7.8,
// §16.3, QD-2062, QD-2066): agent_launch, ssh_exec, a private crossing, a continuation, and a release of held versions.
//
//	card      is made at one verified state of the network's log, and a person takes minutes to answer it
//	moves     anybody's statement moves the log meanwhile: a member's new repo, another member's device, the enclave's
//	          own agent as it makes its inbox. Most say nothing of this yes
//	judged    at the use, the whole rule is judged again at the newest verified state, and each thing the yes rests on
//	          is compared with what it was when the card was made
//	same      the same yes goes on, once
//	other     nothing is sent, the person is told what changed, in words, and a new card asks again
//
// What is compared is wider than what the card shows. Where it is not certain that a change leaves the yes as it was, a
// rule edited for somebody else among them, it asks again: a second card costs a person a moment.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One thing a yes rests on: the words a person is told where it changed, and its value then, as a digest.
type harnessYesFact struct {
	What string `json:"what"`
	Sum  string `json:"sum"`
}

// The words of each fact, as one list of what changed reads them.
const (
	harnessYesEnclave  = "the enclave it goes to"
	harnessYesSponsor  = "whose enclave it is"
	harnessYesInternet = "how the enclave reaches the internet"
	harnessYesServices = "whether the enclave may use other devices' services"
	harnessYesSettings = "the enclave's settings"
	harnessYesConfig   = "the network's configuration"
	harnessYesRules    = "the network's access rules or settings"
	harnessYesMember   = "your own place in the network"
	harnessYesAdmitted = "the enclave's admission to the network"
	harnessYesAsker    = "the device that asks"
	harnessYesDevices  = "which of your devices are in the network"
	harnessYesGroups   = "the groups that you, the enclave or the device that asks are in"
	harnessYesReach    = "what the enclave may reach, or what may reach it"
	harnessYesHeld     = "what would be sent"
	harnessYesRun      = "the run that would go on, or the one that asks"
	harnessYesRead     = "what the run that asks has read"
	harnessYesVersions = "the versions that would be released"
)

// A fact over parts, each with its length so that no two lists of parts read as one.
func newHarnessYesFact(what string, parts ...[]byte) harnessYesFact {
	hash := sha256.New()
	var length [8]byte
	for _, part := range parts {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		hash.Write(length[:])
		hash.Write(part)
	}
	return harnessYesFact{What: what, Sum: hex.EncodeToString(hash.Sum(nil))}
}

// What differs between the facts of a card and those of now, in the card's order. One that only one of them has
// differs.
func harnessYesChanged(card []harnessYesFact, now []harnessYesFact) []string {
	changed := []string{}
	for _, was := range card {
		if !slices.Contains(now, was) {
			changed = append(changed, was.What)
		}
	}
	for _, is := range now {
		if !slices.ContainsFunc(card, func(was harnessYesFact) bool { return was.What == is.What }) {
			changed = append(changed, is.What)
		}
	}
	return changed
}

// facts as an approval's row keeps them (SidecarRestingEffect).
func harnessYesRests(facts []harnessYesFact) []byte {
	rests, _ := json.Marshal(facts)
	return rests
}

// The facts of the card that rests is of. One that kept none, or none that reads, was made for nothing known, and then
// every fact differs.
func harnessYesRestsOf(rests []byte) []harnessYesFact {
	facts := []harnessYesFact{}
	if json.Unmarshal(rests, &facts) != nil || facts == nil {
		return []harnessYesFact{}
	}
	return facts
}

// What changed, where outcome is a yes that no longer held and sent nothing, else nil.
func harnessYesChangedOf(outcome *SidecarOutcome) *harnessYesChangedError {
	var changed *harnessYesChangedError
	if outcome == nil || !errors.As(outcome.Err, &changed) {
		return nil
	}
	return changed
}

// A yes that no longer holds: what it rested on changed before it was used, and nothing was sent. The gate records the
// use as not done, and the words are for the person's next card and this device's log.
type harnessYesChangedError struct {
	what []string
}

// See error.
func (self *harnessYesChangedError) Error() string {
	return "nothing was sent, since this changed after the person was asked: " + strings.Join(self.what, ", ")
}

// Nothing happened, which is what the gate asks of an effect.
func (self *harnessYesChangedError) Is(target error) bool {
	return target == ErrSidecarEffectNotDone
}

// The words of a card that asks again, nil where nothing changed. They are the daemon's own, and an approver's device
// shows them where it shows an agent's, as untrusted: no signed field of a request says who wrote them.
func harnessYesAskedAgain(what []string) string {
	if len(what) == 0 {
		return ""
	}
	return "[sidecar] You were asked this before. Nothing was sent, since this changed meanwhile: " + strings.Join(what, ", ") + "."
}

// The facts of the enclave as the view reads it, its sponsor's settings where it is the sponsor's view, and those of the
// configuration it was read under.
func (self *harnessCrossingView) facts() []harnessYesFact {
	enclave, _ := proto.MarshalOptions{Deterministic: true}.Marshal(self.enclave)
	facts := []harnessYesFact{
		newHarnessYesFact(harnessYesEnclave, self.guest.Bytes(), enclave),
		newHarnessYesFact(harnessYesSponsor, self.sponsor.Bytes()),
		newHarnessYesFact(harnessYesInternet, []byte(self.mode)),
		newHarnessYesFact(harnessYesServices, harnessYesBool(self.dials)),
	}
	if self.sponsors && self.read != nil {
		facts = append(facts, newHarnessYesFact(harnessYesSettings, binary.BigEndian.AppendUint64(nil, self.read.Version), self.read.WriterSidecarId.Bytes()))
	}
	if self.state == nil {
		// with no state to read, any other configuration is another one
		pin, _ := proto.MarshalOptions{Deterministic: true}.Marshal(self.pin)
		return append(facts, newHarnessYesFact(harnessYesConfig, pin))
	}
	return append(facts, harnessYesRights(self.state, self.guest, self.sponsor, self.asker, self.at)...)
}

// What changed between the card's view and now, a later view of the same enclave. A grant ends by the clock as well as
// by a statement, so the two are compared in full under one configuration too.
func (self *harnessCrossingView) changedTo(now *harnessCrossingView) []string {
	return harnessYesChanged(self.facts(), now.facts())
}

// A yes fact's bytes for a truth value.
func harnessYesBool(value bool) []byte {
	if value {
		return []byte{1}
	}
	return []byte{0}
}

// The rights a yes for guest, an enclave of sponsor's, rests on as state has them at now: the network's rules, the
// standing of the sponsor, the enclave and the asking device, the devices that read what the sponsor's do, and who may
// reach whom. Repos are left out, as sameHarnessEnrollment leaves them out: who may read one is judged where it is read.
// So is everything of other members that none of these names.
func harnessYesRights(state *ConfigState, guest Id, sponsor Id, asker Id, now time.Time) []harnessYesFact {
	encode := proto.MarshalOptions{Deterministic: true}
	marshal := func(message proto.Message) []byte {
		data, _ := encode.Marshal(message)
		return data
	}
	acl, err := state.Acl()
	if err != nil || acl == nil {
		return []harnessYesFact{newHarnessYesFact(harnessYesConfig, marshal(state.Pin()))}
	}
	nowMs := max(state.TimeMs(), now.UnixMilli())
	now = time.UnixMilli(nowMs)
	facts := []harnessYesFact{
		newHarnessYesFact(harnessYesRules, harnessYesRulesOf(state.aclRows), marshal(state.settings), marshal(state.headSettings),
			binary.BigEndian.AppendUint32(nil, state.threshold)),
		newHarnessYesFact(harnessYesMember, marshal(state.Member(sponsor)), harnessYesBool(acl.Suspended(sponsor))),
	}
	device := func(what string, id Id) {
		_, standing := state.standingSidecar(id, nowMs)
		facts = append(facts, newHarnessYesFact(what, id.Bytes(), marshal(state.SidecarRow(id)), harnessYesBool(standing), harnessYesBool(acl.Suspended(id))))
	}
	device(harnessYesAdmitted, guest)
	if asker != guest {
		device(harnessYesAsker, asker)
	}

	sidecarIds := state.SidecarIds()
	slices.SortFunc(sidecarIds, func(a Id, b Id) int { return bytes.Compare(a.Bytes(), b.Bytes()) })
	devices, reached := [][]byte{}, [][]byte{}
	source := AclSidecarSubject(guest)
	for _, id := range sidecarIds {
		row, standing := state.standingSidecar(id, nowMs)
		if !standing || acl.Suspended(id) {
			continue
		}
		if bytes.Equal(row.GetMemberId(), sponsor.Bytes()) || bytes.Equal(row.GetSponsor(), sponsor.Bytes()) {
			devices = append(devices, id.Bytes(), row.GetIdentityKeySha256())
		}
		if id == guest {
			continue
		}
		other := AclSidecarSubject(id)
		out, in := acl.Reach(source, other, now).Allowed, acl.Reach(other, source, now).Allowed
		if out || in {
			reached = append(reached, id.Bytes(), harnessYesBool(out), harnessYesBool(in))
		}
	}
	// a port of the enclave's that somebody mapped since the newest base, or a map of one withdrawn, which no rule names
	maps := [][]byte{}
	for _, statement := range state.bridge.Statements() {
		mapped := statement.SignedType == bridge.SignedType_SIGNED_BRIDGE_MAP && statement.Subject == guest
		withdrawn := statement.SignedType == bridge.SignedType_SIGNED_BRIDGE_WITHDRAW &&
			slices.ContainsFunc(maps, func(id []byte) bool { return bytes.Equal(id, statement.RuleId) })
		if mapped || withdrawn {
			maps = append(maps, statement.StatementId[:], statement.RuleId)
		}
	}
	reached = append(reached, maps...)
	groups := [][]byte{}
	for _, atom := range state.aclRows.GetAtoms() {
		for _, id := range []Id{guest, sponsor, asker} {
			names := func(named []byte) bool { return bytes.Equal(named, id.Bytes()) }
			if slices.ContainsFunc(atom.GetMemberIds(), names) || slices.ContainsFunc(atom.GetSidecarIds(), names) ||
				slices.ContainsFunc(atom.GetTagOwnerMemberIds(), names) {
				groups = append(groups, atom.GetAtom(), id.Bytes())
			}
		}
	}
	return append(facts, newHarnessYesFact(harnessYesDevices, devices...), newHarnessYesFact(harnessYesGroups, groups...),
		newHarnessYesFact(harnessYesReach, reached...))
}

// The access rules of rows, those a later version adds included, apart from what harnessYesRights reads for the parties
// of one yes alone: repos, the members of groups and tags, suspensions and the ids of grants already spent.
func harnessYesRulesOf(rows *protocol.AclRows) []byte {
	if rows == nil {
		return nil
	}
	rules := &protocol.AclRows{}
	apart := []protoreflect.Name{"repos", "atoms", "suspensions", "spent_grants"}
	rows.ProtoReflect().Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		if !slices.Contains(apart, field.Name()) {
			rules.ProtoReflect().Set(field, value)
		}
		return true
	})
	rules.ProtoReflect().SetUnknown(rows.ProtoReflect().GetUnknown())
	data, _ := proto.MarshalOptions{Deterministic: true}.Marshal(rules)
	return data
}

// An effect that holds the facts of the card it was made for. A parked call is made again with a new effect, which is
// then held to the card the person answered, not to what it reads by now.
type harnessYesEffect interface {
	SidecarEffect
	yesFacts() []harnessYesFact
	askedWith(facts []harnessYesFact)
}

// The facts request's effect holds, nil for one that holds none.
func (self *HarnessAuthorizeRequest) yesFacts() []harnessYesFact {
	if effect, ok := self.Effect.(harnessYesEffect); ok {
		return effect.yesFacts()
	}
	return nil
}

// Holds the request of a parked call, made again after its person answered, to the card they saw. Where its action is
// another by now it takes a new card, which says what changed.
func (self *HarnessCall) heldToCard(request *HarnessAuthorizeRequest) {
	card := self.parkedFacts
	self.parkedFacts = nil
	effect, ok := request.Effect.(harnessYesEffect)
	if !ok || card == nil {
		return
	}
	if self.parkedAction != nil && !bytes.Equal(self.parkedAction.Bytes, request.Action.Bytes) {
		if request.Summary == "" {
			request.Summary = harnessYesAskedAgain(harnessYesChanged(card, effect.yesFacts()))
		}
		return
	}
	effect.askedWith(card)
}

// authorizeStanding for an ask that holds agent while its person decides, which a parked call does not (§34.6): the run's
// limit ends it, as it ends the run's other waits (§35.9), so that the run still ends when its person asked it to.
func (self *HarnessRun) authorizeHolding(ctx context.Context, agent *harnessAgent, told []string,
	build func(ctx context.Context) (*HarnessAuthorizeRequest, error)) (*SidecarOutcome, error) {
	asking, answered := agent.withinRunLimit(ctx)
	defer answered()
	outcome, err := self.authorizeStanding(asking, nil, told, func([]string) (*HarnessAuthorizeRequest, error) { return build(asking) })
	if err != nil && ctx.Err() == nil && context.Cause(asking) == errHarnessWaitRunLimit {
		err = errHarnessWaitRunLimit
	}
	return outcome, err
}

// Asks for one use of the action that build makes, and asks again with a new card, which says what changed, where the
// effect refused the person's yes for that. build makes the action from what holds then, or refuses, and told is what
// changed since a card before the first, nil for none. The outcome is the last card's: after
// HarnessSettings.ChangedAskCount cards the call ends with what changed.
func (self *HarnessRun) authorizeStanding(ctx context.Context, loopCall *HarnessCall, told []string,
	build func(told []string) (*HarnessAuthorizeRequest, error)) (*SidecarOutcome, error) {
	asks := DefaultHarnessSettings().ChangedAskCount
	if self.harness != nil && self.harness.settings != nil {
		asks = self.harness.settings.ChangedAskCount
	}
	for asked := 1; ; asked += 1 {
		request, err := build(told)
		if err != nil {
			return nil, err
		}
		if request.Summary == "" {
			request.Summary = harnessYesAskedAgain(told)
		}
		outcome, err := self.authorize(ctx, request, loopCall)
		var changed *harnessYesChangedError
		if err != nil || outcome == nil || !errors.As(outcome.Err, &changed) || ctx.Err() != nil || asks <= asked {
			return outcome, err
		}
		if self.harness != nil && self.harness.log != nil {
			self.harness.log.Infof("[harness]a person is asked again: %v", changed)
		}
		told = changed.what
	}
}
