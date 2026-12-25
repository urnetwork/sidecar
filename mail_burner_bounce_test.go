//go:build !sidecar_http && !js && !ios_extension

// BOUNCE-1's part on the device (DESIGN-THIRD-PASS.md entry 5, part G) on MAIL-M8-01's burner world: each act that
// deletes a Burner address has DNS refuse its label's mail, a pause none; what is sent is a statement a server can
// verify that holds the label and never the site or the name; a burn made offline, by another device or before a
// server lost its records is published by a later pass; api's pace is kept; and a label refused at the word of a device
// whose address it isn't is taken back by one of its member's or an Owner's. Every name is synthetic.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api's half of POST /mail/burned in memory: each statement is verified as the server does, then its labels published.
type testMailBurnedApi struct {
	t         *testing.T
	networkId Id
	signer    *testMailOutboxSigner

	stateLock  sync.Mutex
	statements [][]byte
	published  map[string]bool
	// the labels whose burn by this device was taken back, which it can't burn again
	refused map[string]bool
	// what the next calls answer in place of publishing; nil publishes
	err error
	// how many new labels there is room for, below zero for no bound
	room int
}

func newTestMailBurnedApi(t *testing.T, world *mailBurnerTestWorld) *testMailBurnedApi {
	t.Helper()
	api := &testMailBurnedApi{
		t:         t,
		networkId: world.client.networkId,
		signer:    newTestMailOutboxSigner(world.device),
		published: map[string]bool{},
		refused:   map[string]bool{},
		room:      -1,
	}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	bound := *binding
	bound.PublishBurned = api.publish
	world.client.Bind(&bound)
	return api
}

func (self *testMailBurnedApi) publish(ctx context.Context, labels []string, takenBack bool) (*MailBurnedResult, error) {
	statement, err := SignMailBurned(self.networkId, self.signer.sidecarId, labels, takenBack, self.signer.sign)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.statements = append(self.statements, statement)
	if self.err != nil {
		return nil, self.err
	}
	verified, verifiedTakenBack, err := VerifyMailBurned(statement, self.signer.publicKey(), self.networkId, self.signer.sidecarId)
	if err != nil || verifiedTakenBack != takenBack {
		self.t.Errorf("the server refuses the statement: %v", err)
		return nil, err
	}
	answer := &MailBurnedResult{Published: []string{}}
	for _, label := range verified {
		if takenBack {
			delete(self.published, label)
			answer.TakenBack = append(answer.TakenBack, label)
			continue
		}
		if self.refused[label] {
			answer.TakenBack = append(answer.TakenBack, label)
			continue
		}
		if !self.published[label] {
			if self.room == 0 {
				continue
			}
			self.room -= 1
			self.published[label] = true
		}
		answer.Published = append(answer.Published, label)
	}
	return answer, nil
}

func (self *testMailBurnedApi) set(err error, room int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err, self.room = err, room
}

// How many calls came, and the labels DNS refuses at.
func (self *testMailBurnedApi) state() (int, []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	labels := []string{}
	for label := range self.published {
		labels = append(labels, label)
	}
	slices.Sort(labels)
	return len(self.statements), labels
}

func testMailBounceBurner(t *testing.T, world *mailBurnerTestWorld, site string) *MailBurnerCreated {
	t.Helper()
	world.gate.forgetUses()
	created, err := world.client.CreateBurner(context.Background(), &MailBurnerCreateArgs{Site: site})
	if err != nil {
		t.Fatal(err)
	}
	return created
}

// Each act that deletes an address has DNS refuse it, in the act or, at a rotation's end, in the pass that burns it.
func TestMailBurnedLabelIsRefusedInDnsByEachDeletion(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name   string
		delete func(world *mailBurnerTestWorld, created *MailBurnerCreated) error
	}{
		{name: "burn", delete: func(world *mailBurnerTestWorld, created *MailBurnerCreated) error {
			return world.client.Burn(ctx, created.Address)
		}},
		{name: "a rotation stopped now", delete: func(world *mailBurnerTestWorld, created *MailBurnerCreated) error {
			testMailRotate(world.t, world, created.Address, true)
			return nil
		}},
		{name: "a rotation's 30 days ending", delete: func(world *mailBurnerTestWorld, created *MailBurnerCreated) error {
			testMailRotate(world.t, world, created.Address, false)
			if _, err := world.client.PublishBurnedLabels(ctx); err != nil {
				return err
			}
			world.clock.now = world.clock.now.Add(DefaultMailBurnerSettings().RotationKeep)
			if _, err := world.client.EndRotatedBurners(ctx); err != nil {
				return err
			}
			_, err := world.client.PublishBurnedLabels(ctx)
			return err
		}},
	} {
		t.Log(c.name)
		world := newMailBurnerTestWorld(t)
		api := newTestMailBurnedApi(t, world)
		created := testMailBounceBurner(t, world, "https://shop.example.org/signup")
		if err := c.delete(world, created); err != nil {
			t.Fatal(err)
		}
		if calls, published := api.state(); calls != 1 || !slices.Equal(published, []string{created.Label}) {
			t.Fatalf("%d calls published %v", calls, published)
		}
		// the next pass knows it
		if count, err := world.client.PublishBurnedLabels(ctx); err != nil || count != 0 {
			t.Fatalf("the next pass published %d: %v", count, err)
		}
		if calls, _ := api.state(); calls != 1 {
			t.Fatal("the next pass asked again")
		}
	}
}

// A pause can be taken back, so it asks DNS for nothing, and neither does a rotation whose old address still receives.
func TestMailPausedLabelIsNotRefusedInDns(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	api := newTestMailBurnedApi(t, world)
	ctx := context.Background()
	paused := testMailBounceBurner(t, world, "shop.example.org")
	if err := world.client.PauseBurner(ctx, paused.Address, true); err != nil {
		t.Fatal(err)
	}
	rotated := testMailBounceBurner(t, world, "news.example.net")
	testMailRotate(t, world, rotated.Address, false)
	if _, err := world.client.PublishBurnedLabels(ctx); err != nil {
		t.Fatal(err)
	}
	if calls, published := api.state(); calls != 0 {
		t.Fatalf("%d calls published %v", calls, published)
	}
}

// What leaves the device holds the label, and neither the site, the name nor the address.
func TestMailBurnedStatementHoldsNoSite(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	api := newTestMailBurnedApi(t, world)
	created := testMailBounceBurner(t, world, "secret-site.example.org")
	if err := world.client.Burn(context.Background(), created.Address); err != nil {
		t.Fatal(err)
	}
	if len(api.statements) != 1 {
		t.Fatalf("%d statements", len(api.statements))
	}
	statement := api.statements[0]
	if !bytes.Contains(statement, []byte(created.Label)) {
		t.Fatal("no label")
	}
	// the address whole: its sign alone is one byte, which the ids and the signature hold by chance
	for _, private := range []string{"secret-site", "example.org", created.Address, "acme"} {
		if bytes.Contains(statement, []byte(private)) {
			t.Errorf("the statement holds %q", private)
		}
	}
	// its fields, so one added later is looked at here
	if fields := (&protocol.MailBurned{}).ProtoReflect().Descriptor().Fields(); fields.Len() != 4 {
		t.Errorf("MailBurned has %d fields", fields.Len())
	}
	for _, line := range world.log.snapshot() {
		if strings.Contains(line, created.Label) {
			t.Errorf("a line names the label: %q", line)
		}
	}
}

// A burn made while api can't be reached stands, and says nothing of it; the next pass that reaches api publishes it.
// So does another of the member's devices, which reads the burn and has no answer of its own.
func TestMailBurnedOfflineIsPublishedByALaterPass(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	api := newTestMailBurnedApi(t, world)
	ctx := context.Background()
	created := testMailBounceBurner(t, world, "shop.example.org")
	api.set(errors.New("the network is unreachable"), -1)
	if err := world.client.Burn(ctx, created.Address); err != nil {
		t.Fatalf("a burn made offline: %v", err)
	}
	if world.resolve(created.Address).Known {
		t.Fatal("the label still receives")
	}
	if _, err := world.client.PublishBurnedLabels(ctx); err == nil {
		t.Fatal("a pass offline published")
	}
	api.set(nil, -1)
	if count, err := world.client.PublishBurnedLabels(ctx); err != nil || count != 1 {
		t.Fatalf("the pass published %d: %v", count, err)
	}
	if _, published := api.state(); !slices.Equal(published, []string{created.Label}) {
		t.Fatalf("published %v", published)
	}
}

// api's records lost with a restore come back within BounceKnownInterval, while a label the zone itself shows is never
// asked for again.
func TestMailBurnedLabelsLostByTheServerComeBack(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	api := newTestMailBurnedApi(t, world)
	ctx := context.Background()
	shown := testMailBounceBurner(t, world, "shop.example.org")
	lost := testMailBounceBurner(t, world, "news.example.net")
	for _, created := range []*MailBurnerCreated{shown, lost} {
		if err := world.client.Burn(ctx, created.Address); err != nil {
			t.Fatal(err)
		}
	}
	api.stateLock.Lock()
	delete(api.published, lost.Label)
	api.stateLock.Unlock()
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	bound := *binding
	bound.BouncingLabels = mailBouncingLabels(&DnsZone{Root: "root.example.", Label: "acme", RecordSets: []DnsZoneRecordSet{
		{Name: "*.acme.root.example.", Type: "MX", Kind: "system", Values: []string{"10 mx.acme.root.example."}},
		{Name: "acme.root.example.", Type: "MX", Kind: "system", Values: []string{"0 ."}},
		{Name: shown.Label + ".acme.root.example.", Type: "MX", Kind: "system", Values: []string{"0 ."}},
		{Name: lost.Label + ".acme.root.example.", Type: "TXT", Kind: "copy"},
	}})
	if !slices.Equal(bound.BouncingLabels, []string{shown.Label}) {
		t.Fatalf("the zone shows %v", bound.BouncingLabels)
	}
	world.client.Bind(&bound)
	if count, err := world.client.PublishBurnedLabels(ctx); err != nil || count != 0 {
		t.Fatalf("asked again at once: %d, %v", count, err)
	}
	world.clock.now = world.clock.now.Add(DefaultMailBurnerSettings().BounceKnownInterval)
	if count, err := world.client.PublishBurnedLabels(ctx); err != nil || count != 1 {
		t.Fatalf("a day later: %d, %v", count, err)
	}
	if _, published := api.state(); !slices.Contains(published, lost.Label) {
		t.Fatalf("published %v", published)
	}
}

// api's pace: a statement holds at most MailBurnedLabelsMaxCount labels, an answer that leaves some out ends the pass,
// a 429's wait is kept, and a refusal that names none is asked again an hour later.
func TestMailBurnedKeepsTheServersPace(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	api := newTestMailBurnedApi(t, world)
	ctx := context.Background()
	labels := []string{}
	for index := range 2*MailBurnedLabelsMaxCount + 1 {
		labels = append(labels, fmt.Sprintf("otter-%04d", index))
	}
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	api.set(nil, MailBurnedLabelsMaxCount+1)
	if count, err := world.client.publishBurned(ctx, binding, labels); err != nil || count != MailBurnedLabelsMaxCount+1 {
		t.Fatalf("published %d: %v", count, err)
	}
	if calls, _ := api.state(); calls != 2 {
		t.Fatalf("%d calls", calls)
	}
	api.set(&SidecarApiError{Route: sidecarMailBurnedRoute, Status: http.StatusTooManyRequests, Code: "mail_burned_pace", RetryAfterMs: 90_000}, 0)
	if _, err := world.client.publishBurned(ctx, binding, labels); err == nil {
		t.Fatal("no refusal")
	}
	api.set(nil, -1)
	if count, err := world.client.publishBurned(ctx, binding, labels); err != nil || count != 0 {
		t.Fatalf("published %d within the wait: %v", count, err)
	}
	world.clock.now = world.clock.now.Add(90 * time.Second)
	if count, err := world.client.publishBurned(ctx, binding, labels); err != nil || count != MailBurnedLabelsMaxCount {
		t.Fatalf("published %d after the wait: %v", count, err)
	}
	api.set(&SidecarApiError{Route: sidecarMailBurnedRoute, Status: http.StatusForbidden, Code: "mail_burned_refused"}, -1)
	if _, err := world.client.publishBurned(ctx, binding, []string{"heron-0001"}); err == nil {
		t.Fatal("no refusal")
	}
	calls, _ := api.state()
	world.clock.now = world.clock.now.Add(DefaultMailBurnerSettings().BounceRefusedInterval - time.Second)
	if _, err := world.client.publishBurned(ctx, binding, []string{"heron-0001"}); err != nil {
		t.Fatal(err)
	}
	if again, _ := api.state(); again != calls {
		t.Fatal("asked again within the hour")
	}
}

// Binds the labels the zone shows refused, as a pass that read it does.
func testMailBounceShown(t *testing.T, world *mailBurnerTestWorld, labels ...string) {
	t.Helper()
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	bound := *binding
	bound.BouncingLabels = labels
	world.client.Bind(&bound)
}

// A label DNS refuses mail at though its member deleted nothing takes mail again at the next pass; one that is burned,
// and one no record holds, stay as they are. A burn of that label later is published again.
func TestMailLabelNobodyBurnedTakesMailAgain(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	api := newTestMailBurnedApi(t, world)
	ctx := context.Background()
	live := testMailBounceBurner(t, world, "shop.example.org")
	paused := testMailBounceBurner(t, world, "news.example.net")
	burned := testMailBounceBurner(t, world, "old.example.com")
	if err := world.client.PauseBurner(ctx, paused.Address, true); err != nil {
		t.Fatal(err)
	}
	if err := world.client.Burn(ctx, burned.Address); err != nil {
		t.Fatal(err)
	}
	// another device of the network has DNS refuse the first two, and a label nobody has
	refused := []string{live.Label, paused.Label, burned.Label, "zebra-9999"}
	api.stateLock.Lock()
	for _, label := range refused {
		api.published[label] = true
	}
	api.stateLock.Unlock()
	testMailBounceShown(t, world, refused...)
	if count, err := world.client.TakeBackUnburnedLabels(ctx); err != nil || count != 2 {
		t.Fatalf("took back %d: %v", count, err)
	}
	left := []string{burned.Label, "zebra-9999"}
	slices.Sort(left)
	if _, published := api.state(); !slices.Equal(published, left) {
		t.Fatalf("dns still refuses %v", published)
	}
	if !world.resolve(live.Address).Known {
		t.Fatal("the live label stopped receiving")
	}

	// the zone shows what is left, and nothing more is asked
	testMailBounceShown(t, world, left...)
	calls, _ := api.state()
	if count, err := world.client.TakeBackUnburnedLabels(ctx); err != nil || count != 0 {
		t.Fatalf("the next pass took back %d: %v", count, err)
	}
	if again, _ := api.state(); again != calls {
		t.Fatal("the next pass asked again")
	}
	if err := world.client.Burn(ctx, live.Address); err != nil {
		t.Fatal(err)
	}
	if _, published := api.state(); !slices.Contains(published, live.Label) {
		t.Fatalf("a burn after a take-back: %v", published)
	}
}

// A member's device looks at its member's labels alone, and an Owner's at every member's.
func TestMailTakeBackIsTheMembersOrAnOwners(t *testing.T) {
	mine, others := NewId(), NewId()
	burners := []*MailBurnerInfo{
		{Label: "otter-4821", MailboxRepoId: mine, State: protocol.MailBurnerState_MAIL_BURNER_LIVE},
		{Label: "heron-0007", MailboxRepoId: mine, State: protocol.MailBurnerState_MAIL_BURNER_BURNED},
		{Label: "maple-1234", MailboxRepoId: others, State: protocol.MailBurnerState_MAIL_BURNER_PAUSED},
		{Label: "cedar-0042", MailboxRepoId: others, State: protocol.MailBurnerState_MAIL_BURNER_BURNED},
		{Label: "birch-0001", MailboxRepoId: mine, State: protocol.MailBurnerState_MAIL_BURNER_LIVE},
	}
	refused := []string{"otter-4821", "heron-0007", "maple-1234", "cedar-0042", "zebra-9999"}
	if labels := mailUnburnedLabels(burners, refused, mine, false); !slices.Equal(labels, []string{"otter-4821"}) {
		t.Errorf("a member's device: %v", labels)
	}
	if labels := mailUnburnedLabels(burners, refused, mine, true); !slices.Equal(labels, []string{"maple-1234", "otter-4821"}) {
		t.Errorf("an Owner's device: %v", labels)
	}

	world := newAclMailWorld(t)
	owner := world.fixture.admission(world.receiver).MemberId
	tagged := world.fixture.invitedDevice(owner)
	world.fixture.admission(tagged).MemberId, world.fixture.admission(tagged).TagIds = Id{}, []Id{NewId()}
	state := world.fixture.state(t)
	for name, c := range map[string]struct {
		sidecarId Id
		owners    bool
	}{
		"the Owner's device":    {sidecarId: world.receiver, owners: true},
		"another member's":      {sidecarId: world.scopeReceiver, owners: false},
		"a tagged device":       {sidecarId: tagged, owners: false},
		"a device never let in": {sidecarId: NewId(), owners: false},
	} {
		if owners := mailOwnersDevice(state, c.sidecarId); owners != c.owners {
			t.Errorf("%s: %t", name, owners)
		}
	}
}

// A refusal holds the next take-back for an hour and no burn; and a label whose burn by this device was taken back isn't
// asked for at every pass.
func TestMailTakeBackWaitsAloneAndEnds(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	api := newTestMailBurnedApi(t, world)
	ctx := context.Background()
	live := testMailBounceBurner(t, world, "shop.example.org")
	burned := testMailBounceBurner(t, world, "old.example.com")
	testMailBounceShown(t, world, live.Label)
	api.set(&SidecarApiError{Route: sidecarMailBurnedRoute, Status: http.StatusForbidden, Code: "mail_burned_refused"}, -1)
	if _, err := world.client.TakeBackUnburnedLabels(ctx); err == nil {
		t.Fatal("no refusal")
	}
	api.set(nil, -1)
	if count, err := world.client.TakeBackUnburnedLabels(ctx); err != nil || count != 0 {
		t.Fatalf("took back %d within the hour: %v", count, err)
	}
	api.stateLock.Lock()
	api.refused[burned.Label] = true
	api.stateLock.Unlock()
	if err := world.client.Burn(ctx, burned.Address); err != nil {
		t.Fatal(err)
	}
	calls, published := api.state()
	if calls != 2 || len(published) != 0 {
		t.Fatalf("%d calls published %v", calls, published)
	}
	if count, err := world.client.PublishBurnedLabels(ctx); err != nil || count != 0 {
		t.Fatalf("the next pass published %d: %v", count, err)
	}
	if again, _ := api.state(); again != calls {
		t.Fatal("asked again for a label it may not burn")
	}
	world.clock.now = world.clock.now.Add(DefaultMailBurnerSettings().BounceRefusedInterval)
	if count, err := world.client.TakeBackUnburnedLabels(ctx); err != nil || count != 1 {
		t.Fatalf("an hour later: %d, %v", count, err)
	}
}

// What an agent's mail_alias_delete calls reaches no Burner address, however it names one, and asks DNS for nothing.
func TestMailAliasDeletionReachesNoBurnerAddress(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	api := newTestMailBurnedApi(t, world)
	ctx := context.Background()
	created := testMailBounceBurner(t, world, "shop.example.org")
	localPart, _, _ := strings.Cut(created.Address, "@")
	for _, name := range []string{created.Address, created.Label, localPart, localPart + "@" + created.Label, "@" + created.Label, localPart + "." + created.Label} {
		world.gate.forgetUses()
		if err := world.client.DeleteAlias(ctx, name, MailConfigActionArgs{}); err == nil {
			t.Errorf("%q deleted an address", name)
		}
	}
	if !world.resolve(created.Address).Known {
		t.Error("the burner no longer receives")
	}
	if _, err := world.client.PublishBurnedLabels(ctx); err != nil {
		t.Fatal(err)
	}
	if calls, published := api.state(); calls != 0 || len(published) != 0 {
		t.Errorf("%d calls published %v", calls, published)
	}
}

// A verifier takes the signer's own statement for its own network and nothing else.
func TestVerifyMailBurnedRefusesWhatIsNoStatement(t *testing.T) {
	networkId, sidecarId, other := NewId(), NewId(), NewId()
	signer := newTestMailOutboxSigner(sidecarId)
	statement, err := SignMailBurned(networkId, sidecarId, []string{"otter-4821", "heron-0007", "otter-4821"}, false, signer.sign)
	if err != nil {
		t.Fatal(err)
	}
	labels, takenBack, err := VerifyMailBurned(statement, signer.publicKey(), networkId, sidecarId)
	if err != nil || takenBack || !slices.Equal(labels, []string{"heron-0007", "otter-4821"}) {
		t.Fatalf("%v, %t: %v", labels, takenBack, err)
	}
	statementBack, err := SignMailBurned(networkId, sidecarId, []string{"otter-4821"}, true, signer.sign)
	if err != nil {
		t.Fatal(err)
	}
	if labels, takenBack, err := VerifyMailBurned(statementBack, signer.publicKey(), networkId, sidecarId); err != nil || !takenBack || len(labels) != 1 {
		t.Errorf("a take-back: %v, %t: %v", labels, takenBack, err)
	}
	if _, _, err := VerifyMailBurned(statement, signer.publicKey(), other, sidecarId); !errors.Is(err, ErrMailBurnedMismatch) {
		t.Errorf("another network: %v", err)
	}
	if _, _, err := VerifyMailBurned(statement, signer.publicKey(), networkId, other); !errors.Is(err, ErrMailBurnedMismatch) {
		t.Errorf("another sidecar: %v", err)
	}
	if _, _, err := VerifyMailBurned(statement, newTestMailOutboxSigner(sidecarId).publicKey(), networkId, sidecarId); err == nil {
		t.Error("another key")
	}
	tooMany := []string{}
	for index := range MailBurnedLabelsMaxCount + 1 {
		tooMany = append(tooMany, fmt.Sprintf("otter-%04d", index))
	}
	for name, labels := range map[string][]string{
		"no label":           {},
		"too many":           tooMany,
		"a host":             {"www"},
		"a name below":       {"a.otter-4821"},
		"the wildcard":       {"*"},
		"upper case":         {"Otter-4821"},
		"the mail host":      {"mx"},
		"a five digit label": {"otter-48211"},
	} {
		if _, err := SignMailBurned(networkId, sidecarId, labels, false, signer.sign); !errors.Is(err, ErrMailBurnedMalformed) {
			t.Errorf("signed %s: %v", name, err)
		}
		// a device that signs it all the same
		body, err := proto.Marshal(&protocol.MailBurned{NetworkId: networkId[:], SidecarId: sidecarId[:], Labels: labels})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signer.sign(MailBurnedPurpose, bridge.SignedType_SIGNED_MAIL_BURNED, body)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := VerifyMailBurned(encoded, signer.publicKey(), networkId, sidecarId); !errors.Is(err, ErrMailBurnedMalformed) {
			t.Errorf("verified %s: %v", name, err)
		}
	}
}
