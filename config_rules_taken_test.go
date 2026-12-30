//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The access rules a start at a saved state took as it found them (config_rules_taken.go, D-UI-101): noted where they are
// others than this device had, with what they allow more, kept over a restart, and gone once a person who may change the
// rules has seen them.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testRulesTakenOwn = `{ "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] } ] }`
const testRulesTakenAll = `{ "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:member"], "allow": ["dial"] } ] }`

// Compares two heads' policies by their text for a test's length: all allows more than own by one gain. A policy of
// neither can't be compared.
func testRulesTakenGains(t *testing.T) {
	t.Helper()
	gained := configRulesGained
	t.Cleanup(func() { configRulesGained = gained })
	configRulesGained = func(state *ConfigState, before *ConfigHead, after *ConfigHead) ([]*AclPolicyEffect, int, error) {
		had := before.File(ConfigHeadPolicyPath)
		has := after.File(ConfigHeadPolicyPath)
		switch {
		case string(had) == testRulesTakenOwn && string(has) == testRulesTakenAll:
			return []*AclPolicyEffect{{Gains: true, Kind: AclPolicyEffectReach}}, 1, nil
		case string(had) == testRulesTakenAll && string(has) == testRulesTakenOwn:
			return nil, 0, nil
		}
		return nil, 0, errors.New("a policy that can't be read")
	}
}

// Sleeps past retention while the rules become policy, and answers the notes the laptop then holds.
func (self *missedAlarmWorld) wakesUnder(policy string) []*ConfigRulesTaken {
	self.t.Helper()
	self.heads.holdPolicy(policy, self.net.n+1)
	net := self.net
	net.admitMember(net.owner, testConfigId("somebody else"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	version := net.log.State().Base().GetConfigVersion()
	net.fold(net.owner, net.n, version+1)
	net.admitMember(net.owner, testConfigId("somebody new"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.fold(net.owner, net.n, version+2)
	self.retain()
	self.follow()
	return self.client.RulesTaken()
}

// A laptop that slept while the rules came to allow more says so, with the rules it had and who signed the ones it took;
// the note stays over a restart and a further start with the same rules adds none.
func TestRulesTakenAtAStartAreNotedOnce(t *testing.T) {
	world := newMissedAlarmWorld(t)
	testRulesTakenGains(t)
	world.net.fold(world.net.owner, world.net.n, 2)
	world.heads.holdPolicy(testRulesTakenOwn, world.net.log.State().Base().GetFoldedThrough())
	world.start()
	if taken := world.client.RulesTaken(); len(taken) != 0 {
		t.Fatalf("a new device's first rules are noted: %+v", taken[0])
	}
	taken := world.wakesUnder(testRulesTakenAll)
	if len(taken) != 1 {
		t.Fatalf("%d notes", len(taken))
	}
	note, base := taken[0], world.client.State().Base()
	if note.BeforeVersion != 2 || note.BeforeMs == 0 || note.Version != base.GetConfigVersion() || note.N != base.GetVersion() || note.TimeMs == 0 {
		t.Errorf("the note: %+v", note)
	}
	if note.SignerId == nil || *note.SignerId != world.net.owner.sidecarId || note.SignerMemberId == nil || *note.SignerMemberId != world.net.ownerMemberId {
		t.Errorf("signed by %v of %v", note.SignerId, note.SignerMemberId)
	}
	if !note.Compared || note.GainCount != 1 || len(note.Gains) != 1 || note.Gains[0].Kind != AclPolicyEffectReach {
		t.Errorf("compared: %+v", note)
	}

	world.end()
	world.start()
	kept := world.client.RulesTaken()
	if len(kept) != 1 || kept[0].Version != note.Version || !kept[0].Compared || len(kept[0].Gains) != 1 {
		t.Fatalf("after a restart: %+v", kept)
	}
	// the rules are the same ones, so nothing was taken as found
	if taken := world.wakesUnder(testRulesTakenAll); len(taken) != 1 {
		t.Errorf("the same rules are noted again: %d notes", len(taken))
	}
	// fewer than before is a change too, and nothing is allowed more
	if taken := world.wakesUnder(testRulesTakenOwn); len(taken) != 2 || !taken[1].Compared || taken[1].GainCount != 0 {
		t.Errorf("narrower rules: %+v", taken)
	}
}

// Answers each version's head as it was first read, as evs's history does: the world's own reader gives every head the
// policy held last, or none.
type testRulesTakenHistory struct {
	next ConfigHeadReader

	stateLock sync.Mutex
	heads     map[uint64]*ConfigHead
}

// See ConfigHeadReader.
func (self *testRulesTakenHistory) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if head := self.heads[configVersion]; head != nil {
		return head, nil
	}
	head, err := self.next.ReadConfigHead(ctx, configVersion, configHeadSha256)
	if err == nil {
		self.heads[configVersion] = head
	}
	return head, err
}

// A device whose kept entries don't reach back to a base starts with no log, as one that joins does. The rules it takes
// then are noted too, once, beside those of the newest head it verified before. A new device's first rules are not, nor
// the same rules again.
func TestRulesTakenWithNoLogKeptAreNotedOnce(t *testing.T) {
	world := newTestConfigClientWorld(t)
	testRulesTakenGains(t)
	net := world.net
	version := uint64(1)
	joiner := newTestConfigJoiner(true)
	heads := &testRulesTakenHistory{next: world.heads, heads: map[uint64]*ConfigHead{}}
	// the rules become policy while the device is off, and it starts once api keeps the log from past where it stood
	starts := func(policy string) *ConfigClient {
		t.Helper()
		world.heads.holdPolicy(policy, net.n+1)
		for range 2 {
			version += 1
			net.admitMember(net.owner, testConfigId(fmt.Sprintf("somebody %d", version)), bridge.MemberRole_MEMBER_ROLE_MEMBER)
			net.fold(net.owner, net.n, version)
		}
		world.publish()
		world.projection.retainFrom(net.log.State().RetentionPoint())
		settings := DefaultConfigClientSettings()
		settings.RetainedEntryByteCount = 1
		client := world.joiningClient(heads, joiner, settings)
		world.caughtUp(client)
		return client
	}
	for _, when := range []string{"a new device", "a start with the same rules"} {
		client := starts(testRulesTakenOwn)
		if taken := client.RulesTaken(); len(taken) != 0 {
			t.Fatalf("%s notes %+v", when, taken[0])
		}
		client.Close()
	}

	had := version
	client := starts(testRulesTakenAll)
	taken := client.RulesTaken()
	if len(taken) != 1 {
		t.Fatalf("%d notes", len(taken))
	}
	note, base := taken[0], client.State().Base()
	// no log says when the rules before stood
	if note.BeforeVersion != had || note.BeforeMs != 0 || note.Version != base.GetConfigVersion() || note.N != base.GetVersion() || note.TimeMs == 0 {
		t.Errorf("the note: %+v", note)
	}
	if !note.Compared || note.GainCount != 1 || len(note.Gains) != 1 || note.Gains[0].Kind != AclPolicyEffectReach {
		t.Errorf("compared: %+v", note)
	}
	client.Close()
	if kept := starts(testRulesTakenAll).RulesTaken(); len(kept) != 1 || kept[0].Version != note.Version || !kept[0].Compared {
		t.Errorf("after a start with the same rules: %+v", kept)
	}
}

// Refuses the first read of one version's head, and tells of it.
type testRulesTakenHeadLate struct {
	next    ConfigHeadReader
	version uint64
	refused chan struct{}
}

// See ConfigHeadReader.
func (self *testRulesTakenHeadLate) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	if configVersion == self.version {
		select {
		case <-self.refused:
		default:
			close(self.refused)
			return nil, ErrConfigHeadUnavailable
		}
	}
	return self.next.ReadConfigHead(ctx, configVersion, configHeadSha256)
}

// A new device whose first try verified one base's head, and could not read the next one's, had no rules before: the
// try that stands goes by what the device had before the first, and notes nothing.
func TestRulesTakenGoByWhatADeviceHadBeforeItsFirstTry(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	net.fold(net.owner, net.n, 2)
	second := net.n
	net.admitMember(net.owner, testConfigId("somebody"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.heads.holdPolicy(testRulesTakenAll, net.n)
	net.fold(net.owner, net.n, 3)
	world.publish()
	if point := net.log.State().RetentionPoint(); point != second {
		t.Fatalf("api keeps the log from %d, not from the base before the newest at %d", point, second)
	}
	world.projection.retainFrom(second)
	// one entry a page, so a start at the base before goes on to the newest
	world.projection.pageCount = 1
	joiner := newTestConfigJoiner(false)
	late := &testRulesTakenHeadLate{next: world.heads, version: 3, refused: make(chan struct{})}
	client := world.joiningClient(newTestConfigKeyedHeads(late, joiner), joiner, nil)
	joiner.waitHanded(t, net.n)
	joiner.hold()
	select {
	case <-late.refused:
	case <-time.After(testConfigJoinTimeout):
		t.Fatal("no try read the newest base's head")
	}
	// that try goes on to its end, and this asks for the next
	client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Resync: true})
	if base := world.caughtUp(client).Base(); base.GetConfigVersion() != 3 {
		t.Fatalf("the device stands on version %d", base.GetConfigVersion())
	}
	if taken := client.RulesTaken(); len(taken) != 0 {
		t.Errorf("a new device's first rules are noted: %+v", taken[0])
	}
}

// Rules that can't be compared are noted all the same, and the note says so.
func TestRulesTakenThatCantBeComparedAreNoted(t *testing.T) {
	world := newMissedAlarmWorld(t)
	testRulesTakenGains(t)
	world.start()
	if taken := world.wakesUnder(testRulesTakenAll); len(taken) != 1 || taken[0].Compared || taken[0].GainCount != 0 {
		t.Errorf("the notes: %+v", taken)
	}
}

// Who may change the rules hears of it and says that they have seen it, themselves: not a member who may not, and not an
// agent. What came after the rules they saw stays.
func TestRulesTakenAreSeenByWhoMayChangeTheRules(t *testing.T) {
	world := newMissedAlarmWorld(t)
	testRulesTakenGains(t)
	world.start()
	first := world.wakesUnder(testRulesTakenOwn)[0].Version
	if len(world.wakesUnder(testRulesTakenAll)) != 2 {
		t.Fatal("no second note")
	}
	if world.laptop.seesRulesTaken(world.client.State()) {
		t.Error("a member who may not change the rules is told of them")
	}
	if err := world.laptop.SeeRulesTaken(t.Context(), first, SidecarActConfirmed); !errors.Is(err, ErrAclPolicyRole) {
		t.Errorf("a member's look: %v", err)
	}
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: world.net.header(),
		Owners: [][]byte{world.net.ownerMemberId.Bytes()}, Admins: [][]byte{world.memberId.Bytes()}})
	world.follow()
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if err := world.laptop.SeeRulesTaken(t.Context(), first, origin); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	if len(world.client.RulesTaken()) != 2 || !world.laptop.seesRulesTaken(world.client.State()) {
		t.Fatalf("an admin is told of %+v", world.client.RulesTaken())
	}
	if err := world.laptop.SeeRulesTaken(t.Context(), first, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if left := world.client.RulesTaken(); len(left) != 1 || left[0].Version <= first {
		t.Fatalf("left: %+v", left)
	}
	world.end()
	world.start()
	if left := world.client.RulesTaken(); len(left) != 1 || left[0].Version <= first {
		t.Errorf("left after a restart: %+v", left)
	}
}

// The notes a device keeps are the newest few, and what they hold is read back whole.
func TestRulesTakenAreKeptInBounds(t *testing.T) {
	rulesTaken := []*ConfigRulesTaken{}
	for i := range configRulesTakenMaxCount + 3 {
		rulesTaken = append(rulesTaken, &ConfigRulesTaken{Version: uint64(i + 1), Compared: true, GainCount: 1, Gains: []*AclPolicyEffect{{Gains: true, Kind: AclPolicyEffectReach}}})
	}
	read, err := parseConfigRulesTaken(configRulesTakenBytes(rulesTaken))
	if err != nil || len(read) != configRulesTakenMaxCount || read[0].Version != 4 || len(read[0].Gains) != 1 {
		t.Errorf("read back: %+v, %v", read, err)
	}
	if document := configRulesTakenBytes(nil); document != nil {
		t.Errorf("no note is written as %s", document)
	}
	if _, err := parseConfigRulesTaken([]byte("{")); err == nil {
		t.Error("a torn document reads as notes")
	}
}

// What the rules taken allow more, as the real compile has it: the reach to other members' devices, and nothing where
// the new rules are the narrower ones.
func TestRulesGainedNamesWhatTheNewRulesAllowMore(t *testing.T) {
	world := newTestBridgeFileWorld(t, false)
	net := world.net
	base := net.log.State().Base()
	head, err := world.heads.ReadConfigHead(t.Context(), base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		t.Fatal(err)
	}
	heads := []*ConfigHead{}
	for _, policy := range []string{testRulesTakenOwn, testRulesTakenAll, testRulesTakenOwn} {
		state := net.log.State()
		plan, err := PlanAclSave(t.Context(), &AclSaveInput{Policy: []byte(policy), Head: head, State: state, Now: world.clock.Now(), Random: world.filer.random})
		if err != nil {
			t.Fatal(err)
		}
		net.writerFold(net.owner, plan.Head, state.Base().GetFoldedThrough())
		head = plan.Head
		heads = append(heads, head)
		if len(heads) == 1 {
			continue
		}
		gains, count, err := aclRulesGained(net.log.State(), heads[len(heads)-2], head)
		if err != nil {
			t.Fatal(err)
		}
		if policy == testRulesTakenOwn {
			if count != 0 || len(gains) != 0 {
				t.Errorf("narrower rules allow %d more: %+v", count, gains)
			}
			continue
		}
		reach := slices.ContainsFunc(gains, func(effect *AclPolicyEffect) bool {
			return effect.Gains && effect.Kind == AclPolicyEffectReach && slices.Contains(append(slices.Clone(effect.Members), effect.ToMembers...), world.member)
		})
		if count != len(gains) || !reach || slices.ContainsFunc(gains, func(effect *AclPolicyEffect) bool { return !effect.Gains }) {
			t.Errorf("wider rules allow %d more: %+v", count, gains)
		}
	}
}

// What a change of the rules says of people's own devices, which a rule for everybody's own devices opens and a rule that
// names every member's devices opens as well: only what neither opened before is gained, and only what neither opens after
// is lost. The person who saves is warned of a loss only where there is one.
func TestPeoplesOwnDevicesAreGainedAndLostOnce(t *testing.T) {
	world := newTestBridgeFileWorld(t, false)
	state := world.net.log.State()
	base, compile := state.Base(), ConfigCompileRowsOf(state)
	head, err := world.heads.ReadConfigHead(t.Context(), base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		t.Fatal(err)
	}
	grant := func(dst string, more string) string {
		return `{ "grants": [ { "src": ["autogroup:member"], "dst": ["` + dst + `"], "allow": ["dial"]` + more + ` } ] }`
	}
	const web, both = `, "ip": ["tcp:443"]`, `, "ip": ["tcp:443", "tcp:22"]`
	laptop := "sidecar:" + world.laptop.sidecarId.String()
	for name, each := range map[string]struct {
		from string
		to   string
		// what is said of the member's own devices, and which of the two warnings of a loss stand
		own   []string
		warns []string
	}{
		"to everybody's":               {from: testRulesTakenOwn, to: testRulesTakenAll},
		"from everybody's":             {from: testRulesTakenAll, to: testRulesTakenOwn, warns: []string{AclPolicyWarnYou}},
		"on a port to everybody's":     {from: grant("autogroup:self", web), to: testRulesTakenAll},
		"on a port from everybody's":   {from: testRulesTakenAll, to: grant("autogroup:self", web), warns: []string{AclPolicyWarnYou}},
		"on a port more than before":   {from: grant("autogroup:member", web), to: grant("autogroup:self", both), own: []string{"+own tcp:22"}, warns: []string{AclPolicyWarnYou}},
		"on a port that only they had": {from: grant("autogroup:self", both), to: grant("autogroup:member", web), own: []string{"-own tcp:22"}, warns: []string{AclPolicyWarnYou}},
		"from nobody's":                {from: `{ "grants": [] }`, to: testRulesTakenOwn, own: []string{"+own"}},
		"to nobody's":                  {from: testRulesTakenOwn, to: `{ "grants": [] }`, own: []string{"-own"}, warns: []string{AclPolicyWarnYou, AclPolicyWarnOwn}},
		"to one of them alone":         {from: testRulesTakenOwn, to: grant(laptop, ""), own: []string{"-own"}, warns: []string{AclPolicyWarnYou, AclPolicyWarnOwn}},
	} {
		numbers := map[string]int{}
		side := func(policy string) *aclPolicyEffectSide {
			plan, err := PlanAclSave(t.Context(), &AclSaveInput{Policy: []byte(policy), Head: head, State: state, Now: world.clock.Now(), Random: world.filer.random})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			side, err := newAclPolicyEffectSideOf(state, plan.Head, compile, plan.Rows, plan.Local, nil, numbers)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return side
		}
		before, after := side(each.from), side(each.to)
		effects, warnings := aclPolicyEffects(state, before, after, numbers, world.member, state.TimeMs())
		own := []string{}
		for _, effect := range effects {
			if effect.Kind != AclPolicyEffectOwn || !slices.Contains(effect.Members, world.member) && !slices.ContainsFunc(effect.Devices, func(id Id) bool {
				return id == world.laptop.sidecarId || id == world.hostId
			}) {
				continue
			}
			sign := map[bool]string{true: "+", false: "-"}[effect.Gains]
			own = append(own, strings.TrimSpace(sign+effect.Kind+" "+strings.Join(effect.Ports, " ")))
		}
		warns := []string{}
		for _, warning := range warnings {
			if warning.Id == AclPolicyWarnYou || warning.Id == AclPolicyWarnOwn {
				warns = append(warns, warning.Id)
			}
		}
		if !slices.Equal(own, each.own) || !slices.Equal(warns, each.warns) {
			t.Errorf("%s: %q with the warnings %q, not %q with %q", name, own, warns, each.own, each.warns)
		}
	}
}
