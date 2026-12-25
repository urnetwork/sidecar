//go:build !ios_extension && !sidecar_http

// What a device left behind cannot hide what stands below it (agents_walk.go; owner decision 1125): however many
// versions a removed phone wrote over the laptop's agent's card, its summary or a message, a reader comes to the version
// that counts, over as many bounded reads as it takes, says so meanwhile, and judges as one read of the whole path does.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Takes sidecarId out of the network: a removed device names no member and holds no consent.
func (self *testAgentCardsWorld) remove(sidecarId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.members, sidecarId)
	delete(self.consented, sidecarId)
}

// Writes count versions of data at path of repoId, as signer.
func (self *testAgentCardsWorld) flood(repoId Id, signer Id, path string, data []byte, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for range count {
		self.repo(repoId).put(signer, path, data)
	}
}

// The versions listed and the contents read since the last call.
func (self *testAgentCardsWorld) takeReadCounts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	versionCount, byteCount := self.versionReadCount, self.byteReadCount
	self.versionReadCount, self.byteReadCount = 0, 0
	return versionCount, byteCount
}

// The laptop's agent fix, whose card stands at version 2 (the claim of its name, then its repo), and a card of it as the
// phone rewrote it.
func testAgentFloodedCard(t *testing.T, world *testAgentCardsWorld) (*AgentsClient, []byte) {
	t.Helper()
	laptop := world.client(world.laptop)
	registration, err := laptop.Register(world.ctx, &AgentRegisterArgs{Name: "fix", Harness: "ur 1.0", Model: "local-gemma"})
	if err != nil {
		t.Fatal(err)
	}
	forged := *registration.Card
	forged.Model = "a model the agent never ran"
	data, err := EncodeAgentCard(&forged, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	return laptop, data
}

// A removed phone's 300 versions over the laptop's agent's card: the card reads, with none of the phone's bytes read,
// and once it has been read, a read asks for the newest version and the card's own bytes alone.
func TestCardReadsPastARemovedDevicesVersions(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	laptop, forged := testAgentFloodedCard(t, world)
	world.flood(world.agentsRepo().repoId, world.phone, AgentCardPath("fix"), forged, 300)
	world.remove(world.phone)
	reader := world.client(world.laptop)
	world.takeReadCounts()
	view, err := reader.Card(world.ctx, "fix")
	if err != nil || view.Card.Model != "local-gemma" || view.Version != 2 || view.Newest != 302 {
		t.Fatalf("the card under the phone's versions: %+v, %v", view, err)
	}
	if _, byteCount := world.takeReadCounts(); byteCount != 2 {
		t.Errorf("%d contents read, not the card's own two alone", byteCount)
	}
	if view, err = reader.Card(world.ctx, "fix"); err != nil || view.Version != 2 {
		t.Fatalf("read again: %+v, %v", view, err)
	}
	if versionCount, byteCount := world.takeReadCounts(); versionCount != 1 || byteCount != 1 {
		t.Errorf("read again with %d versions and %d contents", versionCount, byteCount)
	}
	if len(view.PassedOver) != world.settings.CardHistoryMaxCount {
		t.Errorf("passed over %d", len(view.PassedOver))
	}
	// its own agent's next write is judged on top, with no walk below
	if _, err := laptop.Retire(world.ctx, "fix"); err != nil {
		t.Fatal(err)
	}
	world.takeReadCounts()
	if view, err = reader.Card(world.ctx, "fix"); err != nil || !view.Card.IsRetired() || view.Version != 303 {
		t.Fatalf("after its retirement: %+v, %v", view, err)
	}
	if versionCount, byteCount := world.takeReadCounts(); versionCount != 2 || byteCount != 1 {
		t.Errorf("the retirement read with %d versions and %d contents", versionCount, byteCount)
	}
}

// Thousands of them take the list several bounded reads: until it has come to the card it counts the agent as not
// listed yet, in words and in numbers, and then lists it.
func TestAgentListSaysWhichCardsAreNotReadYet(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	_, forged := testAgentFloodedCard(t, world)
	world.flood(world.agentsRepo().repoId, world.phone, AgentCardPath("fix"), forged, 1000)
	world.remove(world.phone)
	reader := world.client(world.laptop)
	for count := 1; ; count += 1 {
		world.takeReadCounts()
		list, err := reader.List(world.ctx, &AgentListArgs{ForModel: true})
		if err != nil {
			t.Fatal(err)
		}
		if versionCount, _ := world.takeReadCounts(); world.settings.CardHistoryMaxCount+1 < versionCount {
			t.Fatalf("list %d read %d versions", count, versionCount)
		}
		if len(list.Agents) == 1 {
			if list.NotRead != 0 || list.Agents[0].Model != "local-gemma" || count != 4 {
				t.Fatalf("list %d: %+v", count, list)
			}
			return
		}
		if text := list.ModelText(nil); list.NotRead != 1 || !strings.Contains(text, "1 more agent is not listed yet") || strings.Contains(text, "No agents") {
			t.Fatalf("list %d counts %d not read: %s", count, list.NotRead, text)
		}
		if 4 < count {
			t.Fatal("the card is never listed")
		}
	}
}

// A device that still counts can write more versions than are kept: the card is withheld until that device is removed.
func TestCardIsWithheldUnderAStandingWritersFloodUntilItsRemoval(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	_, forged := testAgentFloodedCard(t, world)
	world.flood(world.agentsRepo().repoId, world.cloud, AgentCardPath("fix"), forged, agentCardKeptMaxCount+10)
	reader := world.client(world.laptop)
	var err error
	for range 3 {
		_, err = reader.Card(world.ctx, "fix")
	}
	if !errors.Is(err, ErrAgentCardWithheld) || errors.Is(err, ErrAgentCardUnfinished) {
		t.Fatalf("the card under a standing writer's versions: %v", err)
	}
	world.takeReadCounts()
	if _, err := reader.Card(world.ctx, "fix"); !errors.Is(err, ErrAgentCardWithheld) {
		t.Fatal(err)
	}
	if versionCount, byteCount := world.takeReadCounts(); versionCount != 1 || byteCount != 0 {
		t.Errorf("a withheld card read again with %d versions and %d contents", versionCount, byteCount)
	}
	world.remove(world.cloud)
	for range 3 {
		view, err := reader.Card(world.ctx, "fix")
		if errors.Is(err, ErrAgentCardUnfinished) {
			continue
		}
		if err != nil || view.Card.Model != "local-gemma" {
			t.Fatalf("the card once the writer is gone: %+v, %v", view, err)
		}
		return
	}
	t.Fatal("the card is never read")
}

// The world's judgments, with the position each sidecar was admitted at.
type testAgentsAdmissions struct {
	*testAgentsAuthority
	admittedAt map[Id]uint64
}

func (self *testAgentsAdmissions) CardWritersSince(memberId Id) uint64 {
	since := uint64(0)
	for sidecarId, admittedAt := range self.admittedAt {
		if newAgentsSigner(self, memberId, sidecarId).hasSay() && (since == 0 || admittedAt < since) {
			since = admittedAt
		}
	}
	return since
}

// The card of path's versions as one read of all of them judges it: agents_reader.go's rows, oldest first.
func testAgentCardWhole(versions []*testAgentsVersion, authority AgentsAuthority, memberId Id, name AgentName, settings *SkillSettings) *AgentCardRead {
	read := &AgentCardRead{Name: name}
	for _, version := range versions {
		read.Newest = version.version
		signer := version.signer
		card, err := (*AgentCard)(nil), error(nil)
		if !version.removed && len(version.data) <= settings.CardMaxByteCount {
			card, err = ParseAgentCard(version.data, settings)
		}
		taken := false
		if card != nil && err == nil && card.Name == name {
			switch current := read.Card; {
			case current == nil:
				taken = agentCardWriter(authority, memberId, card, signer)
			case agentCardSameAgent(current, card):
				taken = agentCardWriter(authority, memberId, current, signer) ||
					(agentCardRetiredOnly(current, card) && authority.UntaggedConsented(signer, memberId))
			case agentsEnclaveTakeover(authority, memberId, current, card, signer):
				taken = true
			case current.IsRetired():
				taken = !version.time.Before(current.Retired.Add(settings.NameReuseAfter)) && agentCardWriter(authority, memberId, card, signer)
			}
		}
		if !taken {
			read.PassedOver = append(read.PassedOver, version.version)
			continue
		}
		read.Card, read.Version, read.WriterSidecarId, read.Time = card, version.version, signer, version.time
	}
	return read
}

// Random paths written by devices, tagged sidecars, an enclave's incarnations and strangers, who come and go between the
// reads: read on over any number of bounded reads, the card is the one a read of every version gives.
func TestCardReadOnGivesWhatAWholeReadGives(t *testing.T) {
	compared, taken, changed, unfinished, retired, takeovers, reused := 0, 0, 0, 0, 0, 0, 0
	for seed := range 600 {
		random := rand.New(rand.NewPCG(uint64(seed), 1125))
		world := newTestAgentCardsWorld(t)
		world.agentsRepos[world.member] = testConfigId("agents repo")
		repoId := world.agentsRepos[world.member]
		path := AgentCardPath("fix")
		isBounded := seed%2 == 0
		if isBounded {
			world.settings.CardHistoryMaxCount = 1 + random.IntN(5)
		}
		enclave := &AgentsEnclave{TagIds: []Id{testConfigId("enclave tag")}, SponsorId: world.member}
		first, second, stranger := testConfigId("incarnation 1"), testConfigId("incarnation 2"), testConfigId("another's incarnation")
		world.enclaves[first], world.enclaves[second] = enclave, enclave
		world.enclaves[stranger] = &AgentsEnclave{TagIds: enclave.TagIds, SponsorId: world.otherMember}
		world.members[first], world.members[second] = world.member, world.member
		signers := []Id{world.laptop, world.phone, world.cloud, world.otherDevice, first, second, stranger}
		authority := &testAgentsAdmissions{testAgentsAuthority: &testAgentsAuthority{world: world}, admittedAt: map[Id]uint64{}}
		for i, signer := range signers {
			authority.admittedAt[signer] = uint64(1 + random.IntN(3)*(i+1))
		}
		var judged AgentsAuthority = authority
		if !isBounded {
			judged = authority.testAgentsAuthority
		}
		owners := map[Id]Id{}
		for _, signer := range signers {
			if memberId, found := world.members[signer]; found {
				owners[signer] = memberId
			}
		}
		walks := newAgentsWalks()
		pin := uint64(1)
		check := func(readMaxCount int) {
			judge := &agentCardJudge{authority: judged, memberId: world.member, settings: world.settings}
			repo := &testAgentsRepoAs{repo: world.repo(repoId), signer: world.laptop}
			for range readMaxCount {
				read, err := walks.readCard(world.ctx, repo, repoId, judge, "fix")
				if errors.Is(err, ErrAgentCardUnfinished) {
					unfinished += 1
					continue
				}
				if err != nil {
					t.Fatalf("seed %d: %v", seed, err)
				}
				whole := testAgentCardWhole(world.repo(repoId).paths[path], judged, world.member, "fix", world.settings)
				isSame := read.Version == whole.Version && read.Newest == whole.Newest && read.WriterSidecarId == whole.WriterSidecarId && read.Time.Equal(whole.Time)
				if isSame && whole.Card != nil {
					isSame = read.Card != nil && *read.Card == *whole.Card && read.Provenance != nil
				}
				if !isSame || (read.Card == nil) != (whole.Card == nil) {
					t.Fatalf("seed %d at %d versions: read %+v, whole %+v", seed, whole.Newest, read, whole)
				}
				if !isBounded && !slices.Equal(read.PassedOver, whole.PassedOver) {
					t.Fatalf("seed %d passed over %v, whole %v", seed, read.PassedOver, whole.PassedOver)
				}
				for _, version := range read.PassedOver {
					if !slices.Contains(whole.PassedOver, version) {
						t.Fatalf("seed %d passed over %d, whole %v", seed, version, whole.PassedOver)
					}
				}
				compared += 1
				if whole.Card != nil {
					taken += 1
				}
				return
			}
		}
		put := func() {
			signer := signers[random.IntN(len(signers))]
			current := testAgentCardWhole(world.repo(repoId).paths[path], judged, world.member, "fix", world.settings).Card
			card := &AgentCard{Name: "fix", AgentId: testConfigId(fmt.Sprintf("agent %d", random.IntN(3))), SidecarId: signer,
				Harness: "ur 1.0", Model: fmt.Sprintf("model %d", random.IntN(3)), Started: world.now()}
			switch choice := random.IntN(10); {
			case choice < 3 && current != nil:
				*card = *current
				card.Model = "changed"
			case choice < 5 && current != nil:
				*card = *current
				card.Retired = world.now()
			case choice < 6 && current != nil:
				// a takeover's card
				*card = *current
				card.SidecarId, card.AgentId = signer, testConfigId("the incarnation's agent")
			case choice == 6:
				card = &AgentCard{Name: "fix", MemberId: world.member, Harness: "ur 1.0", Started: world.now()}
			case choice == 7:
				card.Name = "other"
			}
			data, err := EncodeAgentCard(card, world.settings)
			if err != nil {
				data = []byte("no card")
			}
			switch random.IntN(20) {
			case 0:
				data = nil
			case 1:
				data = bytes.Repeat([]byte(" "), world.settings.CardMaxByteCount+1)
			case 2:
				data = []byte("no card")
			}
			before := testAgentCardWhole(world.repo(repoId).paths[path], judged, world.member, "fix", world.settings)
			pin = max(pin, authority.admittedAt[signer])
			world.authVersion = pin
			world.repo(repoId).put(signer, path, data)
			after := testAgentCardWhole(world.repo(repoId).paths[path], judged, world.member, "fix", world.settings)
			if after.Version != before.Version && before.Card != nil {
				switch {
				case after.Card.IsRetired() && !before.Card.IsRetired():
					retired += 1
				case before.Card.IsRetired() && after.Card.AgentId != before.Card.AgentId && !after.Card.IsRetired():
					reused += 1
				case after.Card.SidecarId != before.Card.SidecarId:
					takeovers += 1
				}
			}
		}
		for range 60 {
			switch choice := random.IntN(20); {
			case choice < 14:
				put()
			case choice < 16:
				world.clock.Set(world.clock.Now().Add(time.Duration(random.IntN(40*24)) * time.Hour))
			case choice < 18:
				// one comes, goes, or comes back
				signer := signers[random.IntN(len(signers))]
				pin += 1
				changed += 1
				if _, found := world.members[signer]; found {
					world.remove(signer)
				} else if owner, found := owners[signer]; found {
					world.members[signer] = owner
					world.consented[signer] = signer == world.laptop || signer == world.phone || signer == world.otherDevice
				}
			default:
				check(1 + random.IntN(4))
			}
		}
		check(1000)
	}
	t.Logf("%d reads compared, %d with a card; %d changes of who counts, %d reads not at the end, %d retirements, %d takeovers, %d names reused",
		compared, taken, changed, unfinished, retired, takeovers, reused)
	for _, count := range []int{compared, taken, changed, unfinished, retired, takeovers, reused} {
		if count == 0 {
			t.Fatal("a kind of path was never read")
		}
	}
}

// A walk ends where no sidecar with a say was admitted yet, and goes on below once one admitted earlier has a say again.
func TestCardWalkEndsBeforeTheFirstAdmission(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	_, forged := testAgentFloodedCard(t, world)
	repoId := world.agentsRepo().repoId
	world.authVersion = 6
	world.flood(repoId, world.phone, AgentCardPath("fix"), forged, 200)
	authority := &testAgentsAdmissions{testAgentsAuthority: &testAgentsAuthority{world: world},
		admittedAt: map[Id]uint64{world.laptop: 1, world.phone: 2, world.cloud: 20}}
	world.repo(repoId).paths[AgentCardPath("fix")][0].authVersion = 1
	world.remove(world.phone)
	world.remove(world.laptop)
	walks := newAgentsWalks()
	judge := &agentCardJudge{authority: authority, memberId: world.member, settings: world.settings}
	repo := &testAgentsRepoAs{repo: world.repo(repoId), signer: world.cloud}
	world.takeReadCounts()
	if read, err := walks.readCard(world.ctx, repo, repoId, judge, "fix"); err != nil || read.Card != nil {
		t.Fatalf("with neither device: %+v, %v", read, err)
	}
	if versionCount, _ := world.takeReadCounts(); 2 < versionCount {
		t.Errorf("the walk read %d versions of before the first admission", versionCount)
	}
	world.members[world.laptop], world.consented[world.laptop] = world.member, true
	if read, err := walks.readCard(world.ctx, repo, repoId, judge, "fix"); err != nil || read.Card == nil || read.Version != 2 {
		t.Fatalf("with the laptop back: %+v, %v", read, err)
	}
}

// The position a verified state gives: the earliest admission of those with a say, and none known while a paired device
// is one, whose row holds its last admission alone.
func TestCardWritersStandFromTheirAdmission(t *testing.T) {
	net := newTestConfigNet(t)
	since := func() uint64 {
		t.Helper()
		authority, err := NewAgentsAuthority(net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		return authority.(agentsWriterAdmissions).CardWritersSince(net.ownerMemberId)
	}
	laptop := net.device("owner laptop", net.ownerMemberId)
	net.admitDevice(net.owner, laptop, 0)
	if got := since(); got != 0 {
		t.Fatalf("since %d with the device that stands from the network's first entry", got)
	}
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	laptopSince := net.log.State().SidecarRow(laptop.sidecarId).GetAdmittedAt()
	if got := since(); got != laptopSince || got == 0 {
		t.Fatalf("since %d with the owner's first device removed, the laptop from %d", got, laptopSince)
	}
	phone := net.device("owner phone", net.ownerMemberId)
	net.admitDevice(laptop, phone, configCapabilityPaired)
	if got := since(); got != 0 {
		t.Errorf("since %d beside a paired device", got)
	}
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	net.admitDevice(laptop, net.device("owner tablet", net.ownerMemberId), 0)
	if got := since(); got != laptopSince {
		t.Errorf("since %d with a third device and the paired one removed, not %d", got, laptopSince)
	}
}

// A removed phone's versions over a message: the message shows by its first version once the reads have come to it, and
// the thread counts it until then.
func TestMessageShowsUnderARemovedDevicesVersions(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "the first words"})
	if err != nil {
		t.Fatal(err)
	}
	world.flood(sent.RepoId, world.phone, sent.Path, []byte("written over"), 700)
	world.remove(world.phone)
	reader := world.client(world.laptop)
	for count := 1; ; count += 1 {
		world.takeReadCounts()
		thread, err := reader.Thread(world.ctx, sent.RepoId, sent.Message.Thread)
		if err != nil {
			t.Fatal(err)
		}
		if len(thread.Messages) == 1 {
			message := thread.Messages[0]
			if message.Message.Body != "the first words" || message.Version != 1 || len(message.Rewritten) != world.settings.MessageHistoryMaxCount ||
				thread.NotRead != 0 || thread.Withheld != 0 || count != 3 {
				t.Fatalf("read %d: %+v, %d rewrites", count, message.Message, len(message.Rewritten))
			}
			break
		}
		if thread.NotRead != 1 || thread.Withheld != 0 || 3 < count {
			t.Fatalf("read %d counts %d not read and %d withheld", count, thread.NotRead, thread.Withheld)
		}
	}
	world.takeReadCounts()
	if thread, err := reader.Thread(world.ctx, sent.RepoId, sent.Message.Thread); err != nil || len(thread.Messages) != 1 {
		t.Fatalf("read again: %+v, %v", thread, err)
	}
	if versionCount, _ := world.takeReadCounts(); 10 < versionCount {
		t.Errorf("read again with %d versions", versionCount)
	}
	// the sender's own check that it landed reads on by itself
	first, err := world.client(world.laptop).readWholeMessageFirst(world.ctx, sent.RepoId, &testAgentsRepoAs{repo: world.repo(sent.RepoId), signer: world.laptop}, sent.Path)
	if err != nil || first.version.Version != 1 {
		t.Fatalf("read whole: %+v, %v", first, err)
	}
}

// A removed phone's versions over a summary: the agent's own newest one shows, and its older ones in the history.
func TestSummaryShowsUnderARemovedDevicesVersions(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	for _, text := range []string{"the first summary", "the second summary"} {
		own := &AgentSummary{Source: AgentSummarySourceAgent, Text: AgentSummaryMarkdown([]string{text}, nil, nil, nil)}
		if err := env.laptop.WriteSummary(world.ctx, &AgentSummaryWrite{Name: "fix", Summary: own}); err != nil {
			t.Fatal(err)
		}
		world.flood(world.agentsRepo().repoId, world.phone, AgentSummaryPath("fix"), []byte("written over"), 300)
	}
	world.remove(world.phone)
	reader := world.client(world.laptop)
	fix := func() *AgentListEntry {
		t.Helper()
		list, err := reader.List(world.ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(list.Agents, func(agent *AgentListEntry) bool { return agent.Name == "fix" })
		if index < 0 {
			t.Fatalf("fix is not listed: %+v", list)
		}
		return list.Agents[index]
	}
	if entry := fix(); entry.Summary != "" || !entry.SummaryNotRead {
		t.Fatalf("the first list: %+v", entry)
	}
	if entry := fix(); !strings.Contains(entry.Summary, "the second summary") || entry.SummaryNotRead {
		t.Fatalf("the second list: %+v", entry)
	}
	summaries := []*AgentsGraphSummary{}
	for range 3 {
		var err error
		if summaries, err = reader.Summaries(world.ctx, "fix"); err != nil {
			t.Fatal(err)
		}
	}
	if len(summaries) != 2 || !strings.Contains(summaries[1].Text, "the first summary") {
		t.Fatalf("the summaries: %+v", summaries)
	}
}

// A merge takes a message by its first version however often it was written over within its bound, and past that refuses
// the repo rather than leave the message behind without a word.
func TestAgentsMergeRefusesAMessageItCannotReadToItsStart(t *testing.T) {
	test := newAgentsMergeTest(t)
	test.settings.MessageHistoryMaxCount = 2
	world := test.world
	fix := testConfigId("fix")
	test.put(test.sourceId, world.laptop, AgentCardPath("fix"), test.card("fix", fix, world.laptop, "", Id{}), true, &fix)
	thread, err := NewAgentThreadId()
	if err != nil {
		t.Fatal(err)
	}
	message, data := test.message(thread, 1, AgentMessageFrom{MemberId: world.member, Person: true}, "the first words")
	test.put(test.sourceId, world.laptop, message.Path(), data, false, nil)
	for range 100 {
		test.put(test.sourceId, world.phone, message.Path(), []byte("another write over it"), false, nil)
	}
	if _, err := test.merge(); !errors.Is(err, ErrStorageMergeRefused) || !strings.Contains(err.Error(), message.Path()) {
		t.Fatalf("a message past the merge's bound: %v", err)
	}
	test.settings.MessageHistoryMaxCount = 20
	if _, err := test.merge(); err != nil {
		t.Fatal(err)
	}
	if copied := test.landed(message.Path()); !bytes.Equal(copied.data, data) {
		t.Errorf("landed as %q", copied.data)
	}
}
