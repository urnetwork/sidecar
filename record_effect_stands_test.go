//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// Owner decision 1461 through §16.6's own gate for the effects that say whether what they did stands and are no bridge
// filing (bridge_file_stands_test.go): a DNS record set and its removal, a cloud computer's direct internet, a domain
// allowed mail without verified TLS, and an address and a category of mail. Each is set, taken back by what this device
// did since, and set again, which asks and takes effect; while it stands a second waiter gets the first one's answer.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The approval world's gate as an effect's owner takes it, counting the effects it runs.
type testStandsGate struct {
	world     *testApprovalWorld
	stateLock sync.Mutex
	runCount  int
}

func (self *testStandsGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if effect, ok := action.Effect.(SidecarEffectStanding); ok {
		action.Effect = &testCountedEffect{SidecarEffectStanding: effect, gate: self}
	}
	return self.world.gate.Authorize(ctx, action, decision)
}

func (self *testStandsGate) RegisterEffectLookup(kind SidecarActionKind, lookup SidecarEffectLookup) func() {
	self.world.lookups[kind] = lookup
	return func() {}
}

func (self *testStandsGate) runs() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.runCount
}

type testCountedEffect struct {
	SidecarEffectStanding
	gate *testStandsGate
}

func (self *testCountedEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	self.gate.stateLock.Lock()
	self.gate.runCount += 1
	self.gate.stateLock.Unlock()
	return self.SidecarEffectStanding.Run(ctx, effectKey)
}

// What the counted effect says, where it has the question.
func (self *testCountedEffect) TakenBack(ctx context.Context) (bool, time.Time) {
	if effect, ok := self.SidecarEffectStanding.(SidecarEffectTakenBack); ok {
		return effect.TakenBack(ctx)
	}
	return false, time.Time{}
}

// One thing a person's approval sets, as its caller asks for it, and the requests it was asked under so far.
type testStandingAct struct {
	name   string
	do     func() error
	before []Id
}

// act asks, with nothing done, for a request it was never answered under.
func (self *testStandsGate) asks(act *testStandingAct) *StoredApprovalRequest {
	self.world.t.Helper()
	runs := self.runs()
	err := act.do()
	if pending := (*ApprovalPendingError)(nil); !errors.As(err, &pending) {
		self.world.t.Fatalf("%s, time %d, did not ask: %v", act.name, len(act.before)+1, err)
	}
	request := self.world.pendingRequest(err)
	if slices.Contains(act.before, request.ApprovalId()) || self.runs() != runs {
		self.world.t.Fatalf("%s, time %d, waits for %s after %v, %d runs", act.name, len(act.before)+1, request.ApprovalId(), act.before, self.runs()-runs)
	}
	act.before = append(act.before, request.ApprovalId())
	return request
}

// act answers with nothing asked and nothing done.
func (self *testStandsGate) stands(act *testStandingAct) {
	self.world.t.Helper()
	runs, filed := self.runs(), self.world.log.filedCount()
	if err := act.do(); err != nil || self.runs() != runs || self.world.log.filedCount() != filed {
		self.world.t.Fatalf("%s, which stands, asked again: %v, %d runs, %d requests", act.name, err, self.runs()-runs, self.world.log.filedCount()-filed)
	}
}

// act asks, takes effect once approved, and answers a second waiter as it answered the first.
func (self *testStandsGate) asksAndStands(act *testStandingAct) {
	self.world.t.Helper()
	request := self.asks(act)
	runs := self.runs()
	self.world.phoneApproves(request)
	if err := act.do(); err != nil || self.runs() != runs+1 {
		self.world.t.Fatalf("%s approved: %v, %d runs", act.name, err, self.runs()-runs)
	}
	self.stands(act)
}

// The DNS block keeping what a write told it, its zone read answered from before the newest writes while behind is set.
type testDnsKeepingBlock struct {
	*testDnsBlock
	behind *DnsZone
	// the network keeps its own storage: no use is kept, and one presented again writes nothing
	keepsNoUse bool
	// the next write under a decision is cut off: "request" before it is written, "answer" after
	cut string
	// the zone doesn't read
	unread bool
}

func (self *testDnsKeepingBlock) RoundTrip(request *http.Request) (*http.Response, error) {
	if self.keepsNoUse && request.Method == http.MethodPost && request.URL.Path == DnsRecordsPath {
		body, err := io.ReadAll(request.Body)
		written := &DnsRecordsRequest{}
		if err != nil || json.Unmarshal(body, written) != nil {
			return nil, errors.New("a body that does not parse")
		}
		if written.Approval != nil && written.Approval.Again {
			refusal := &DnsApiError{Status: http.StatusConflict, Code: DnsApiCodeUseNotKept}
			return &http.Response{StatusCode: refusal.Status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(mustJson(refusal.HttpErrorResultBody()))), Request: request}, nil
		}
		cut := self.cut
		self.cut = ""
		if cut == "request" {
			return nil, errors.New("connection reset before the write")
		}
		plain := request.Clone(request.Context())
		plain.Body = io.NopCloser(bytes.NewReader(body))
		plain.Header.Del(DnsIdempotencyKeyHeader)
		response, err := self.write(plain)
		if cut == "answer" {
			return nil, errors.New("connection reset after the write")
		}
		return response, err
	}
	return self.write(request)
}

func (self *testDnsKeepingBlock) write(request *http.Request) (*http.Response, error) {
	if self.unread && request.Method == http.MethodGet && request.URL.Path == DnsZonePath {
		return nil, errors.New("connection reset before the zone was read")
	}
	if self.behind != nil && request.Method == http.MethodGet && request.URL.Path == DnsZonePath {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(mustJson(self.behind))), Request: request}, nil
	}
	_, before := self.counts()
	response, err := self.testDnsBlock.RoundTrip(request)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.writeCount == before {
		return response, err
	}
	written := self.requests[len(self.requests)-1]
	drop := func(name string, mnemonic string) {
		self.zone.RecordSets = slices.DeleteFunc(self.zone.RecordSets, func(recordSet DnsZoneRecordSet) bool {
			return recordSet.Name == name && recordSet.Type == mnemonic
		})
	}
	for _, removal := range written.Deletes {
		drop(removal.Name, removal.Type)
	}
	for _, upsert := range written.Upserts {
		drop(upsert.Name, upsert.Type)
		self.zone.RecordSets = append(self.zone.RecordSets, DnsZoneRecordSet{Name: upsert.Name, Type: upsert.Type, Ttl: upsert.Ttl, Values: slices.Clone(upsert.Values)})
	}
	return response, err
}

const testStandsDnsOwner = "shop.lbl0000001.root.example."

// A network's DNS under the world's gate, its zone holding shop's A and one TXT.
func newTestStandsDns(t *testing.T) (*testStandsGate, *testDnsKeepingBlock, *DnsClient, func(name string, action *protocol.CanonicalAction) *testStandingAct) {
	t.Helper()
	world := newTestApprovalWorld(t)
	networkId := NewId()
	zone := testDnsClientZone(networkId, 3)
	zone.RecordSets = []DnsZoneRecordSet{
		{Name: testStandsDnsOwner, Type: "A", Ttl: 300, Values: []string{"192.0.2.1"}},
		{Name: testStandsDnsOwner, Type: "TXT", Ttl: 300, Values: []string{"kept"}},
	}
	block := &testDnsKeepingBlock{testDnsBlock: newTestDnsBlock(zone)}
	settings := DefaultDnsClientSettings()
	settings.HintRefetchMinInterval = 0
	client, err := NewDnsClient(&DnsClientArgs{
		DnsUrl:    "https://dns.test.example",
		Transport: block,
		ServiceToken: func(ctx context.Context, resource string, scopes []string) (string, error) {
			return testDnsClientToken, nil
		},
		NetworkId: networkId,
		Settings:  settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	world.lookups[SidecarActionDnsSet], world.lookups[SidecarActionDnsDelete] = client.Lookup, client.Lookup
	gate := &testStandsGate{world: world}
	act := func(name string, canonical *protocol.CanonicalAction) *testStandingAct {
		t.Helper()
		canonical.DnsName, canonical.DnsType = testStandsDnsOwner, "A"
		stored, err := NewCanonicalAction(canonical)
		if err != nil {
			t.Fatal(err)
		}
		return &testStandingAct{name: name, do: func() error {
			action := world.action(stored)
			action.Effect = client.RecordEffect(stored.Bytes, nil)
			if err := gate.Authorize(t.Context(), action, nil); err != nil {
				return err
			}
			if action.Outcome.State != ApprovalOutcomeDone {
				return fmt.Errorf("the outcome %+v", action.Outcome)
			}
			return nil
		}}
	}
	return gate, block, client, act
}

// The values shop's A holds in the block's zone, nil for none.
func (self *testDnsKeepingBlock) held() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, recordSet := range self.zone.RecordSets {
		if recordSet.Name == testStandsDnsOwner && recordSet.Type == "A" {
			return recordSet.Values
		}
	}
	return nil
}

// In one run: the record to one value, to another and back, then removed, set and removed again. Each asks and is
// written, and answers a second waiter, also while the zone the server reads out shows none of this device's writes.
func TestADnsRecordSetAndSetBackIsWrittenEachTime(t *testing.T) {
	for _, behind := range []bool{false, true} {
		func() {
			t.Log(fmt.Sprintf("the zone read behind %t", behind))
			gate, block, _, act := newTestStandsDns(t)
			if behind {
				block.behind = cloneDnsZone(block.zone)
			}
			first := act("the first value", &protocol.CanonicalAction{Kind: uint32(SidecarActionDnsSet), DnsValue: "192.0.2.44", DnsTtl: 300})
			second := act("the second value", &protocol.CanonicalAction{Kind: uint32(SidecarActionDnsSet), DnsValue: "192.0.2.45", DnsTtl: 300})
			removal := act("the removal", &protocol.CanonicalAction{Kind: uint32(SidecarActionDnsDelete)})
			for index, step := range []struct {
				act  *testStandingAct
				want []string
			}{
				{act: first, want: []string{"192.0.2.44"}}, {act: second, want: []string{"192.0.2.45"}}, {act: first, want: []string{"192.0.2.44"}},
				{act: removal, want: nil}, {act: first, want: []string{"192.0.2.44"}}, {act: removal, want: nil},
			} {
				gate.asksAndStands(step.act)
				if held := block.held(); !slices.Equal(held, step.want) {
					t.Fatalf("step %d, %s: the zone holds %v", index+1, step.act.name, held)
				}
			}
		}()
	}
}

// What others write to the zone: another record leaves the use standing, a change of this one ends it, and a removal
// whose name the zone shows nothing of any more is not known, so it asks.
func TestADnsRecordStandsPastWhatOthersWrite(t *testing.T) {
	gate, block, client, act := newTestStandsDns(t)
	others := func(change func(zone *DnsZone)) {
		block.stateLock.Lock()
		change(block.zone)
		block.zone.Version += 1
		block.stateLock.Unlock()
		client.stateLock.Lock()
		client.stale = true
		client.stateLock.Unlock()
	}
	set := act("the value", &protocol.CanonicalAction{Kind: uint32(SidecarActionDnsSet), DnsValue: "192.0.2.44", DnsTtl: 300})
	gate.asksAndStands(set)
	others(func(zone *DnsZone) {
		zone.RecordSets = append(zone.RecordSets, DnsZoneRecordSet{Name: "other.lbl0000001.root.example.", Type: "A", Ttl: 60, Values: []string{"192.0.2.9"}})
	})
	gate.stands(set)
	others(func(zone *DnsZone) {
		for index := range zone.RecordSets {
			if zone.RecordSets[index].Name == testStandsDnsOwner && zone.RecordSets[index].Type == "A" {
				zone.RecordSets[index].Values = []string{"192.0.2.99"}
			}
		}
	})
	gate.asksAndStands(set)

	removal := act("the removal", &protocol.CanonicalAction{Kind: uint32(SidecarActionDnsDelete)})
	gate.asksAndStands(removal)
	others(func(zone *DnsZone) {})
	gate.stands(removal)
	others(func(zone *DnsZone) {
		zone.RecordSets = slices.DeleteFunc(zone.RecordSets, func(recordSet DnsZoneRecordSet) bool { return recordSet.Name == testStandsDnsOwner })
	})
	gate.asks(removal)
}

// On a network that keeps its own storage our servers keep no use, so an approved record whose write was cut off is
// never written a second time, by a retry or a restart, in the approval's time or after it: it is done where the zone
// holds it, or holds none after a removal, and otherwise what became of it is not known and the zone stays as it is, a
// later record of the person's too.
func TestADnsRecordCutOffIsWrittenOnceWhereNoUseIsKept(t *testing.T) {
	for _, c := range []struct {
		name  string
		cut   string
		later string
		// a removal, not a value
		removal bool
		unread  bool
		late    bool
		done    bool
		// "" for no record
		want string
	}{
		{name: "the answer lost", cut: "answer", done: true, want: "192.0.2.44"},
		{name: "the answer lost and the yes run out", cut: "answer", late: true, done: true, want: "192.0.2.44"},
		{name: "the answer lost and a later record", cut: "answer", later: "192.0.2.99", want: "192.0.2.99"},
		{name: "a later record and the yes run out", cut: "answer", later: "192.0.2.99", late: true, want: "192.0.2.99"},
		{name: "never written", cut: "request", want: "192.0.2.1"},
		{name: "never written and the yes run out", cut: "request", late: true, want: "192.0.2.1"},
		{name: "the answer lost and the zone not read", cut: "answer", unread: true, want: "192.0.2.44"},
		{name: "a removal whose answer was lost", cut: "answer", removal: true, late: true, done: true},
		{name: "a removal never written", cut: "request", removal: true, late: true, want: "192.0.2.1"},
	} {
		for _, restart := range []bool{false, true} {
			gate, block, _, act := newTestStandsDns(t)
			block.keepsNoUse, block.cut = true, c.cut
			action := &protocol.CanonicalAction{Kind: uint32(SidecarActionDnsSet), DnsValue: "192.0.2.44", DnsTtl: 300}
			if c.removal {
				action = &protocol.CanonicalAction{Kind: uint32(SidecarActionDnsDelete)}
			}
			set := act("the write", action)
			gate.world.phoneApproves(gate.asks(set))
			if err := set.do(); err == nil || block.cut != "" {
				t.Fatalf("%s: the write was not cut off: %v", c.name, err)
			}
			_, writes := block.counts()
			if c.later != "" {
				block.stateLock.Lock()
				for index := range block.zone.RecordSets {
					if recordSet := &block.zone.RecordSets[index]; recordSet.Name == testStandsDnsOwner && recordSet.Type == "A" {
						recordSet.Values = []string{c.later}
					}
				}
				block.zone.Version += 1
				block.stateLock.Unlock()
			}
			block.unread = c.unread
			if c.late {
				gate.world.clock.advance(30 * 24 * time.Hour)
			}
			if restart {
				gate.world.open()
				if _, err := gate.world.gate.Reconcile(t.Context()); err != nil {
					t.Fatalf("%s, after a restart: %v", c.name, err)
				}
				unresolved, err := gate.world.ledger.Unresolved()
				if err != nil || len(unresolved) == 0 != c.done {
					t.Fatalf("%s, after a restart: %d uses with no outcome, %v", c.name, len(unresolved), err)
				}
			} else if err := set.do(); err == nil != c.done {
				t.Fatalf("%s, by a retry: %v", c.name, err)
			}
			want := []string(nil)
			if c.want != "" {
				want = []string{c.want}
			}
			if _, again := block.counts(); again != writes || !slices.Equal(block.held(), want) {
				t.Fatalf("%s, restart %t: %d writes more, and the zone holds %v", c.name, restart, again-writes, block.held())
			}
		}
	}
}

// A cloud computer set to direct internet, taken off it and set to it again.
func TestDirectInternetTakenBackAsksAgain(t *testing.T) {
	world := newTestApprovalWorld(t)
	gate := &testStandsGate{world: world}
	enclaveId, incarnationId := NewEnclaveId(), NewId()
	settings := &testEnclaveEgressWorld{file: &EnclaveSettingsFile{Version: 1, EnclaveId: enclaveId, Role: "agents", Egress: string(EnclaveEgressAuto)}}
	egress, err := NewEnclaveEgress(&EnclaveEgressArgs{Gate: gate, Filer: settings, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	egress.Register()
	direct := &testStandingAct{name: "direct internet", do: func() error {
		return egress.Direct(t.Context(), &EnclaveEgressDirectRequest{EnclaveId: enclaveId, IncarnationId: incarnationId, Incarnation: 1, Name: "builder", Shape: "cpu-2"})
	}}
	for range 3 {
		gate.asksAndStands(direct)
		if settings.file.Egress != string(EnclaveEgressDirect) {
			t.Fatalf("the approved file: %+v", settings.file)
		}
		if _, err := egress.Set(t.Context(), &BridgeFileOrigin{}, &EnclaveEgressRequest{EnclaveId: enclaveId, Mode: EnclaveEgressAuto}); err != nil {
			t.Fatal(err)
		}
		if settings.file.Egress != string(EnclaveEgressAuto) {
			t.Fatalf("the file taken off direct: %+v", settings.file)
		}
	}
}

// A domain's allowance without an end, then one with an end, then the first again: the store holds one per domain, so
// each replaces the other and asks.
func TestAnAllowanceReplacedByAnotherAsksAgain(t *testing.T) {
	world := newTestApprovalWorld(t)
	gate := &testStandsGate{world: world}
	policy := world.tlsPolicy()
	policy.authorizer = gate
	allow := func(name string, expireTime time.Time) *testStandingAct {
		return &testStandingAct{name: name, do: func() error {
			return policy.AllowUnauthenticated(t.Context(), "mail.example", expireTime, nil)
		}}
	}
	expireTime := time.UnixMilli(world.clock.Now().Add(24 * time.Hour).UnixMilli())
	unending, ending := allow("an allowance with no end", time.Time{}), allow("an allowance for a day", expireTime)
	for _, act := range []*testStandingAct{unending, ending, unending, ending} {
		gate.asksAndStands(act)
		allowance, err := policy.UnauthenticatedAllowance("mail.example")
		if err != nil || allowance == nil || allowance.ExpireTime.IsZero() != (act == unending) || *allowance.ApprovalId != act.before[len(act.before)-1] {
			t.Fatalf("after %s: %+v, %v", act.name, allowance, err)
		}
	}
}

// An address made, deleted and made again, and a category whose label was burned: each asks and is made again, and what
// stands is what a second waiter is told of.
func TestMailMadeAgainAfterItIsGoneIsMade(t *testing.T) {
	world := newTestApprovalWorld(t)
	gate := &testStandsGate{world: world}
	repo, authority := newMailConfigTestWorld(t)
	labels := []string{"otter-4821", "heron-0007", "kite-0042"}
	drawn := map[string]string{}
	phone := newMailConfigTestDevice(t, repo, authority, testMailConfigPhoneId, func(args *MailConfigArgs) {
		args.Gate = gate
		args.BurnerLabels = func(effectKey []byte) []string {
			if drawn[string(effectKey)] == "" {
				drawn[string(effectKey)] = labels[len(drawn)]
			}
			return []string{drawn[string(effectKey)]}
		}
	})
	ctx := t.Context()
	address := &testStandingAct{name: "the address", do: func() error {
		lookup, err := phone.config.CreateAddress(ctx, &MailCreateAddressArgs{
			LocalPart: "ada", Kind: protocol.MailAddressKind_MAIL_ADDRESS_ID, MailboxRepoId: testMailConfigMailboxId,
		})
		if err == nil && !lookup.Known {
			err = fmt.Errorf("the address answered: %+v", lookup)
		}
		return err
	}}
	remove := func() error {
		return phone.config.DeleteAddress(ctx, &MailDeleteAddressArgs{LocalPart: "ada"})
	}
	for range 2 {
		gate.asksAndStands(address)
		if !phone.resolve(t, "ada@acme.root.example").Known {
			t.Fatal("made, and it does not resolve")
		}
		world.phoneApproves(world.pendingRequest(remove()))
		if err := remove(); err != nil || phone.resolve(t, "ada@acme.root.example").Known {
			t.Fatalf("the approved deletion: %v", err)
		}
	}
	gate.asksAndStands(address)

	label := ""
	category := &testStandingAct{name: "the category", do: func() error {
		info, err := phone.config.CreateBurnerRecord(ctx, &MailCreateBurnerArgs{Alias: "bakery", Site: "bakery.test", MailboxRepoId: testMailConfigMailboxId})
		if err == nil {
			label = info.Label
		}
		return err
	}}
	made := []string{}
	for range 2 {
		gate.asksAndStands(category)
		if slices.Contains(made, label) {
			t.Fatalf("the category made again answers the burned label %s", label)
		}
		made = append(made, label)
		if err := phone.config.SetBurnerState(ctx, label, protocol.MailBurnerState_MAIL_BURNER_BURNED); err != nil {
			t.Fatal(err)
		}
	}
}

// What this device posted and the log it reads may not show: kept by entry, for one network, oldest given up first and
// named as unknown from there on.
func TestTheLandedStatementsKeepTheNewestAndSayWhatTheyGaveUp(t *testing.T) {
	landed := &sidecarLandedStatements{}
	networkId, otherId := testConfigId("landed network"), testConfigId("landed other network")
	statement := func(n uint64) []byte {
		content, err := proto.Marshal(&bridge.Signed{Body: []byte(fmt.Sprintf("statement %d", n))})
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	landed.note(nil, 1, statement(1))
	landed.note(&networkId, 0, statement(0))
	for _, n := range []uint64{3, 2, 5, 3} {
		landed.note(&networkId, n, statement(n))
	}
	after := func(networkId Id, n uint64) ([]string, bool) {
		statements, all := landed.after(networkId, n)
		bodies := []string{}
		for _, content := range statements {
			signed := &bridge.Signed{}
			if err := proto.Unmarshal(content, signed); err != nil {
				t.Fatal(err)
			}
			bodies = append(bodies, string(signed.GetBody()))
		}
		return bodies, all
	}
	if got, all := after(networkId, 2); !all || !slices.Equal(got, []string{"statement 3", "statement 5"}) {
		t.Fatalf("past entry 2: %v, all %t", got, all)
	}
	if got, all := after(otherId, 0); !all || len(got) != 0 {
		t.Fatalf("another network's: %v, all %t", got, all)
	}
	for n := uint64(6); n < 6+sidecarLandedStatementMaxCount; n += 1 {
		landed.note(&networkId, n, statement(n))
	}
	// 2, 3 and 5 were given up
	if _, all := after(networkId, 4); all {
		t.Fatal("what was given up is not missed")
	}
	if got, all := after(networkId, 5); !all || len(got) != sidecarLandedStatementMaxCount || got[0] != "statement 6" {
		t.Fatalf("past entry 5: %d statements, all %t", len(got), all)
	}
	landed.note(&networkId, 2, statement(2))
	if got, _ := after(networkId, 5); len(got) != sidecarLandedStatementMaxCount {
		t.Fatal("one given up came back in another's place")
	}
	landed.note(&otherId, 1, statement(1))
	if got, all := after(otherId, 0); !all || len(got) != 1 {
		t.Fatalf("the network left: %v, all %t", got, all)
	}
}
