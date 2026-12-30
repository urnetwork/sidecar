//go:build !ios_extension && !sidecar_http && !js

// BR-ENC-1: New enclave in one tap, against the synthetic device of enclave_launch_test.go. The seller, the balance, the
// approval and the vault are fakes; the signed config, the sealed action and the gate's dispatch are real.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the seeded enclave was made at, and what the fake seller asks.
const testEnclaveAgainHour = 6_000_000

// A launch whose approval the test gives by hand, whose seller saves the settings file as the provisioner does, and whose
// enclaves have states.
type testEnclaveAgain struct {
	*testEnclaveLaunch
	credit    *ComputeBalance
	creditErr error
	quoteErr  error
	// what the person answers
	decisions chan bool
	// what holds a room back while it is made, nil for nothing
	making chan struct{}
	// called as a request is on its way, nil for nothing
	filing func()

	stateLock sync.Mutex
	filed     []Id
	withdrawn []Id
	runs      []EnclaveLaunchReview
	states    map[Id]protocol.EnclaveState
	hashes    map[Id][]byte
}

// The one device of the sponsor, with credit for months and no enclave yet.
func newTestEnclaveAgain(t *testing.T) *testEnclaveAgain {
	t.Helper()
	test := &testEnclaveAgain{
		testEnclaveLaunch: newTestEnclaveLaunch(t, false),
		credit:            &ComputeBalance{State: ComputeAccountStateActive, AvailableNanoUsd: 1_000_000_000_000},
		decisions:         make(chan bool, 1),
		states:            map[Id]protocol.EnclaveState{},
		hashes:            map[Id][]byte{},
	}
	test.launch.host = test
	test.verdict.tier = ModelTierLight
	test.launch.balance = func(context.Context) (*ComputeBalance, error) { return test.credit, test.creditErr }
	test.launch.withdraw = func(approvalId Id) error {
		test.stateLock.Lock()
		defer test.stateLock.Unlock()
		test.withdrawn = append(test.withdrawn, approvalId)
		test.decisions <- false
		return nil
	}
	return test
}

// The seller's answer, or that it has no such machine.
func (self *testEnclaveAgain) Quote(ctx context.Context, review EnclaveLaunchReview) (EnclaveLaunchQuote, error) {
	if self.quoteErr != nil {
		return EnclaveLaunchQuote{}, self.quoteErr
	}
	return self.testEnclaveLaunch.Quote(ctx, review)
}

// Files a request and waits for the person.
func (self *testEnclaveAgain) Decide(ctx context.Context, canonical []byte) (*bridge.Signed, error) {
	signed, err := self.testEnclaveLaunch.Decide(ctx, canonical)
	if err != nil {
		return nil, err
	}
	approvalId := NewId()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.filed = append(self.filed, approvalId)
	}()
	if self.filing != nil {
		self.filing()
	}
	enclaveRequestFiled(ctx, approvalId, sha256.Sum256(canonical))
	select {
	case approved := <-self.decisions:
		if !approved {
			return nil, ErrSidecarGateDenied
		}
		return signed, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// One room, saved as admitted with the terms the launch carries.
func (self *testEnclaveAgain) Run(ctx context.Context, review EnclaveLaunchReview, canonical []byte, effectKey []byte) ([]byte, error) {
	EnclaveSellerAsked(ctx)
	if self.making != nil {
		<-self.making
	}
	if self.runErr != nil {
		return nil, self.runErr
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.runs = append(self.runs, review)
	}()
	file := testEnclaveAgainFile(review.EnclaveId, review.Name)
	file.Shape, file.Provider, file.Egress = review.Shape, review.Provider, review.Egress
	file.Accepted = enclaveAcceptedTerms(ctx, review, self.launch.device.clock.Now().UnixMilli())
	if err := self.put(file); err != nil {
		return nil, err
	}
	return review.EnclaveId.Bytes(), nil
}

// The broker's word on an enclave, where the test gave it a state.
func (self *testEnclaveAgain) InspectEnclave(ctx context.Context, id Id, incarnation uint64) (*EnclaveInspection, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state, ok := self.states[id]
	if !ok {
		return nil, ErrEnclaveSettingsUnavailable
	}
	return &EnclaveInspection{View: &protocol.EnclaveView{
		EnclaveId: id.Bytes(), Incarnation: incarnation, State: state, Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, Shape: "cpu-1",
		Provider: EnclaveProviderCathedral, BootstrapSha256: self.hashes[id], PricePerHour: testEnclaveAgainHour,
	}}, nil
}

// An admitted enclave that a person made at the seller's first price.
func testEnclaveAgainFile(id Id, name string) *EnclaveSettingsFile {
	sidecarId := NewId()
	return &EnclaveSettingsFile{
		Version: enclaveSettingsVersion, EnclaveId: id, Name: name, Shape: "cpu-1", Role: "agents", Provider: EnclaveProviderCathedral, Egress: "auto",
		Accepted:     &EnclaveAcceptedTerms{HourNanoUsd: testEnclaveAgainHour, DisclosureVersion: 2, Egress: "auto", AtMs: 1_000},
		Incarnations: []*EnclaveProvisionState{{Incarnation: 1, Step: EnclaveStepRunning, Tries: 1, SidecarId: &sidecarId, StepMs: 1_000}},
	}
}

// Writes file as the sponsor's device does, with a bootstrap of its own.
func (self *testEnclaveAgain) put(file *EnclaveSettingsFile) error {
	networkId, err := IdFromBytes([]byte("a test network's"))
	if err != nil {
		return err
	}
	role, _ := enclaveSettingsRole(file.Role)
	for _, state := range file.Incarnations {
		root := sha256.Sum256([]byte("a payload"))
		bootstrap, err := NewEnclaveBootstrap(&EnclaveBootstrapArgs{
			EnclaveId: file.EnclaveId, Incarnation: state.Incarnation, NetworkId: networkId, Role: role, ImageVersion: "2027.1.3",
			PayloadRootSha256: root[:], BrokerUrl: "https://compute.example.test/v1", SidecarId: self.net.sponsorDevice.sidecarId,
		}, DefaultEnclaveFormatSettings())
		if err != nil {
			return err
		}
		state.Bootstrap = bootstrap
		hash := EnclaveBootstrapSha256(bootstrap)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.hashes[file.EnclaveId] = hash[:]
		}()
	}
	data, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings())
	if err != nil {
		return err
	}
	path := EnclaveSettingsPath(file.EnclaveId)
	name := path[len(enclaveSettingsDirectory):]
	if !slices.ContainsFunc(self.vault.listing.Entries, func(entry *EvsListEntry) bool { return string(entry.Name) == name }) {
		self.vault.listing.Entries = append(self.vault.listing.Entries, &EvsListEntry{Name: []byte(name), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE})
	}
	self.vault.put(path, self.net.sponsorDevice.sidecarId, data)
	return nil
}

// Seeds the enclave the person made through the form.
func (self *testEnclaveAgain) seed(t *testing.T, name string, change func(file *EnclaveSettingsFile)) Id {
	t.Helper()
	file := testEnclaveAgainFile(NewEnclaveId(), name)
	if change != nil {
		change(file)
	}
	if err := self.put(file); err != nil {
		t.Fatal(err)
	}
	return file.EnclaveId
}

// The offer as the page shows it, for one tap or for the form.
func (self *testEnclaveAgain) offer(t *testing.T, form string) *EnclaveAgainOffer {
	t.Helper()
	offer, err := self.launch.AgainOffer(t.Context())
	if err != nil || offer.Form != form {
		t.Fatalf("offer %+v, %v, expected the form %q", offer, err, form)
	}
	return offer
}

// Requests filed, taken back and rooms made.
func (self *testEnclaveAgain) counts() [3]int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return [3]int{len(self.filed), len(self.withdrawn), len(self.runs)}
}

// Waits for the end of a start, which must be state.
func (self *testEnclaveAgain) ends(t *testing.T, id Id, state string) *EnclaveAgainState {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for {
		start, ok := self.launch.starts.get(id)
		if !ok {
			t.Fatal("the start is gone")
		}
		if start.endMs != 0 {
			if start.state != state {
				t.Fatalf("the start ended as %s, expected %s", start.state, state)
			}
			return &EnclaveAgainState{State: start.state, Form: start.form}
		}
		select {
		case <-start.changed:
		case <-ctx.Done():
			t.Fatal("the start never ended")
		}
	}
}

// An enclave made a moment ago, stopped and started again is no launch under way: once it is removed, no list shows it as
// one that is being made, and its name is free.
func TestEnclaveStartedAgainIsNoLaunchUnderWay(t *testing.T) {
	test := newTestEnclaveAgain(t)
	test.seed(t, "build-box", nil)
	offer := test.offer(t, "")
	start, err := test.launch.Again(t.Context(), *offer, SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	test.decisions <- true
	test.ends(t, start.EnclaveId, EnclaveStartMade)

	test.quote.StoppedIncarnation = 1
	spec := EnclaveLaunchSpec{Name: offer.Name, StartId: start.EnclaveId}
	review, err := test.launch.Plan(t.Context(), spec)
	if err != nil || review.EnclaveId != start.EnclaveId || review.Incarnation != 2 {
		t.Fatalf("the start's review %+v, %v", review, err)
	}
	test.decisions <- true
	if err := test.launch.Launch(t.Context(), spec, *review, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if counts := test.counts(); counts != [3]int{2, 0, 2} {
		t.Fatalf("filed, taken back and made %v", counts)
	}
	// no settings file holds a removed one
	if cards := test.launch.startCards(nil, ""); len(cards) != 0 {
		t.Fatalf("listed after its removal: %+v", cards[0])
	}
}

// The first time opens the form, and so does everything that isn't an enclave this person made and that came up: an
// agent's, one never admitted, the network's indexer. A tap files nothing then.
func TestNewEnclaveNeedsTheFormTheFirstTime(t *testing.T) {
	for _, only := range []struct {
		name   string
		change func(file *EnclaveSettingsFile)
	}{
		{name: "an agent's", change: func(file *EnclaveSettingsFile) { file.Accepted = nil }},
		{name: "never admitted", change: func(file *EnclaveSettingsFile) {
			file.Incarnations[0].Step, file.Incarnations[0].SidecarId = EnclaveStepCreate, nil
		}},
		{name: "the indexer", change: func(file *EnclaveSettingsFile) { file.Role = "indexer" }},
	} {
		test := newTestEnclaveAgain(t)
		test.offer(t, EnclaveFormFirst)
		test.seed(t, "build-box", only.change)
		offer := test.offer(t, EnclaveFormFirst)
		if *offer != (EnclaveAgainOffer{Form: EnclaveFormFirst}) {
			t.Errorf("%s: terms beside the button %+v", only.name, offer)
		}
		var form *EnclaveFormError
		if start, err := test.launch.Again(t.Context(), *offer, SidecarActConfirmed); start != nil || !errors.As(err, &form) || form.Form != EnclaveFormFirst {
			t.Errorf("%s: %+v, %v", only.name, start, err)
		}
		if counts := test.counts(); counts != [3]int{} {
			t.Errorf("%s: %v", only.name, counts)
		}
	}
}

// One tap and the approval make another on the same machine, seller and price, with the next free name. It is in the list
// from the tap on, and the one after it counts on.
func TestNewEnclaveMakesTheNextOnTheSameTerms(t *testing.T) {
	test := newTestEnclaveAgain(t)
	test.seed(t, "build-box", nil)
	test.making = make(chan struct{})
	offer := test.offer(t, "")
	expected := EnclaveAgainOffer{Name: "build-box-2", Shape: "cpu-1", Provider: EnclaveProviderCathedral, Tier: ModelTierLight, Egress: "auto",
		HourNanoUsd: testEnclaveAgainHour, DisclosureVersion: 2}
	if *offer != expected {
		t.Fatalf("offer %+v", offer)
	}
	start, err := test.launch.Again(t.Context(), *offer, SidecarActConfirmed)
	if err != nil || start.Name != offer.Name || start.ApprovalId == (Id{}) || len(start.RequestSha256) != 2*sha256.Size {
		t.Fatal("start", start, err)
	}
	card := func(state string) {
		t.Helper()
		cards := test.launch.startCards(nil, "")
		if len(cards) != 1 || cards[0].EnclaveId != start.EnclaveId || cards[0].Name != offer.Name || cards[0].State != state || cards[0].HourNanoUsd != offer.HourNanoUsd {
			t.Fatalf("cards %+v, expected %s", cards, state)
		}
	}
	card(EnclaveStartRequested)
	if counts := test.counts(); counts != [3]int{1, 0, 0} {
		t.Fatal("something was made before the approval", counts)
	}
	test.decisions <- true
	if state, err := test.launch.AgainWait(t.Context(), start.EnclaveId); err != nil || state.State != EnclaveStartCreating {
		t.Fatal("approved", state, err)
	}
	card(EnclaveStartCreating)
	close(test.making)
	test.ends(t, start.EnclaveId, EnclaveStartMade)
	if len(test.runs) != 1 || test.runs[0].Name != offer.Name || test.runs[0].Shape != offer.Shape || test.runs[0].Provider != offer.Provider ||
		test.runs[0].HourNanoUsd != offer.HourNanoUsd || test.runs[0].ReserveMonth || test.runs[0].Role != "agents" {
		t.Fatalf("made %+v", test.runs)
	}
	if cards := test.launch.startCards([]*EnclaveSummary{{EnclaveId: start.EnclaveId}}, ""); len(cards) != 0 {
		t.Fatal("a saved enclave is listed twice", cards)
	}
	if next := test.offer(t, ""); next.Name != "build-box-3" {
		t.Fatal("next name", next.Name)
	}
}

// A start that failed at the seller is among the cards for a while, so that the person sees what became of their tap. No
// settings file holds it and nobody could remove it, so it leaves the list by itself.
func TestNewEnclaveThatFailedLeavesTheList(t *testing.T) {
	test := newTestEnclaveAgain(t)
	test.seed(t, "build-box", nil)
	test.runErr = ErrEnclaveNoProvider
	clock := test.launch.device.clock.(*mailReceiverTestClock)
	start, err := test.launch.Again(t.Context(), *test.offer(t, ""), SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	test.decisions <- true
	test.ends(t, start.EnclaveId, EnclaveStartFailed)
	for _, at := range []struct {
		name  string
		after time.Duration
		cards int
	}{
		{name: "as it failed", cards: 1},
		{name: "at the last moment", after: enclaveStartKeptFor - time.Millisecond, cards: 1},
		{name: "past it", after: time.Millisecond},
	} {
		clock.Advance(at.after)
		cards := test.launch.startCards(nil, "")
		if len(cards) != at.cards || at.cards == 1 && (cards[0].EnclaveId != start.EnclaveId || cards[0].State != EnclaveStartFailed) {
			t.Fatalf("%s: cards %+v", at.name, cards)
		}
	}
}

// What the person hasn't accepted leads to the form. Each change comes before the page is read, between the page and the
// tap, and between the tap and the approval: nothing is made in any of them.
func TestNewEnclaveNeedsTheFormOnceTheTermsChange(t *testing.T) {
	for _, changed := range []struct {
		name   string
		form   string
		change func(test *testEnclaveAgain)
	}{
		{name: "a higher price", form: EnclaveFormPrice, change: func(test *testEnclaveAgain) { test.quote.HourNanoUsd++ }},
		{name: "a text not read yet", form: EnclaveFormDisclosure, change: func(test *testEnclaveAgain) { test.verdict.Version = 3 }},
		{name: "another text, read elsewhere", form: EnclaveFormDisclosure, change: func(test *testEnclaveAgain) {
			test.verdict.Version, test.verdict.Acknowledged = 3, 3
		}},
		{name: "no such machine", form: EnclaveFormNoMachine, change: func(test *testEnclaveAgain) { test.quoteErr = ErrEnclaveShapeUnoffered }},
		{name: "nothing on sale", form: EnclaveFormNoMachine, change: func(test *testEnclaveAgain) { test.quoteErr = &EnclaveNoProviderError{} }},
		{name: "a price that can't be read", form: EnclaveFormUnread, change: func(test *testEnclaveAgain) { test.quoteErr = ErrComputeServiceAnswer }},
		{name: "the tier is off", form: EnclaveFormTier, change: func(test *testEnclaveAgain) {
			test.launch.check = func(context.Context, string, string) (*ComputeDisclosureVerdict, error) {
				return nil, &ComputeModelRefusedError{Rule: ComputeModelRuleTier}
			}
		}},
		{name: "no tier is known", form: EnclaveFormUnread, change: func(test *testEnclaveAgain) { test.verdict.tier = "" }},
		{name: "credit for under a day", form: EnclaveFormBalance, change: func(test *testEnclaveAgain) {
			test.credit = &ComputeBalance{State: ComputeAccountStateActive, AvailableNanoUsd: 2*enclaveDayHours*testEnclaveAgainHour - 1}
		}},
		{name: "an account that can't pay", form: EnclaveFormBalance, change: func(test *testEnclaveAgain) {
			test.credit = &ComputeBalance{State: ComputeAccountStateSuspended, AvailableNanoUsd: 1_000_000_000_000}
		}},
		{name: "a balance that can't be read", form: EnclaveFormUnread, change: func(test *testEnclaveAgain) { test.creditErr = ErrComputeServiceAnswer }},
	} {
		t.Log(changed.name)
		before := newTestEnclaveAgain(t)
		before.seed(t, "build-box", nil)
		shown := before.offer(t, "")
		changed.change(before)
		before.offer(t, changed.form)
		var form *EnclaveFormError
		if start, err := before.launch.Again(t.Context(), *shown, SidecarActConfirmed); start != nil || !errors.As(err, &form) || form.Form != changed.form {
			t.Fatalf("a tap on the old terms: %+v, %v", start, err)
		}
		if counts := before.counts(); counts != [3]int{} {
			t.Fatal("before the approval", counts)
		}

		during := newTestEnclaveAgain(t)
		during.seed(t, "build-box", nil)
		start, err := during.launch.Again(t.Context(), *during.offer(t, ""), SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		changed.change(during)
		during.decisions <- true
		if end := during.ends(t, start.EnclaveId, EnclaveStartRefused); end.Form != changed.form {
			t.Fatalf("after the approval %+v", end)
		}
		if counts := during.counts(); counts != [3]int{1, 0, 0} {
			t.Fatal("after the approval", counts)
		}
		if cards := during.launch.startCards(nil, ""); len(cards) != 0 {
			t.Fatal("a refused start stays in the list", cards)
		}
	}
}

// A lower price needs no form, and stands beside the button before anything is spent at it. The price seen must still be
// the price asked.
func TestNewEnclaveAtALowerPrice(t *testing.T) {
	test := newTestEnclaveAgain(t)
	test.seed(t, "build-box", nil)
	dear := test.offer(t, "")
	test.quote.HourNanoUsd--
	if start, err := test.launch.Again(t.Context(), *dear, SidecarActConfirmed); start != nil || !errors.Is(err, ErrEnclaveLaunchChanged) {
		t.Fatal("a price that nobody saw", start, err)
	}
	cheap := test.offer(t, "")
	if cheap.HourNanoUsd != testEnclaveAgainHour-1 {
		t.Fatal("price", cheap.HourNanoUsd)
	}
	start, err := test.launch.Again(t.Context(), *cheap, SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	test.decisions <- true
	test.ends(t, start.EnclaveId, EnclaveStartMade)
	// the price just accepted is what the next one is held to
	test.quote.HourNanoUsd++
	test.offer(t, EnclaveFormPrice)
}

// The page of the tiers comes first. The price is beside the button meanwhile, and a tap makes nothing.
func TestNewEnclaveWaitsForTheTiersPage(t *testing.T) {
	test := newTestEnclaveAgain(t)
	test.seed(t, "build-box", nil)
	check := test.launch.check
	test.launch.check = func(context.Context, string, string) (*ComputeDisclosureVerdict, error) {
		return nil, &DisclosureRequiredError{Id: ComputeDisclosureIdModelTiers, Scope: ComputeDisclosureScopePerson}
	}
	offer := test.offer(t, "")
	if !offer.NeedsTiers || offer.HourNanoUsd != testEnclaveAgainHour || offer.Name != "build-box-2" {
		t.Fatalf("offer %+v", offer)
	}
	if start, err := test.launch.Again(t.Context(), *offer, SidecarActConfirmed); start != nil || !errors.Is(err, ErrDisclosureRequired) || test.counts() != [3]int{} {
		t.Fatal("a tap before the page", start, err, test.counts())
	}
	test.launch.check = check
	accepted := test.offer(t, "")
	// this device has no policy, which the tier is read from while the page isn't accepted
	offer.NeedsTiers, offer.Tier = false, accepted.Tier
	if *accepted != *offer {
		t.Fatalf("the terms after the page %+v, before %+v", accepted, offer)
	}
}

// No agent, hook or unconfirmed call makes one or takes one back, whatever it knows of the terms.
func TestNewEnclaveIsAPersonsAct(t *testing.T) {
	test := newTestEnclaveAgain(t)
	test.seed(t, "build-box", nil)
	offer := test.offer(t, "")
	for _, origin := range []SidecarActOrigin{0, SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if start, err := test.launch.Again(t.Context(), *offer, origin); start != nil || !errors.Is(err, ErrSidecarGateDenied) {
			t.Fatal("origin", origin, start, err)
		}
	}
	if counts := test.counts(); counts != [3]int{} {
		t.Fatal(counts)
	}
	start, err := test.launch.Again(t.Context(), *offer, SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []SidecarActOrigin{0, SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if err := test.launch.AgainCancel(start.EnclaveId, origin); !errors.Is(err, ErrSidecarGateDenied) {
			t.Fatal("origin", origin, err)
		}
	}
	test.decisions <- true
	test.ends(t, start.EnclaveId, EnclaveStartMade)
}

// Two taps on what stood there once make one enclave.
func TestNewEnclaveTappedTwiceMakesOne(t *testing.T) {
	test := newTestEnclaveAgain(t)
	test.seed(t, "build-box", nil)
	offer := test.offer(t, "")
	type answer struct {
		start *EnclaveAgainStart
		err   error
	}
	answers := make(chan answer, 2)
	for range 2 {
		go func() {
			start, err := test.launch.Again(t.Context(), *offer, SidecarActConfirmed)
			answers <- answer{start: start, err: err}
		}()
	}
	var made *EnclaveAgainStart
	for range 2 {
		answer := <-answers
		switch {
		case answer.err == nil && made == nil:
			made = answer.start
		case !errors.Is(answer.err, ErrEnclaveLaunchChanged):
			t.Fatal("the second tap", answer.start, answer.err)
		}
	}
	if made == nil {
		t.Fatal("neither tap was taken")
	}
	test.decisions <- true
	test.ends(t, made.EnclaveId, EnclaveStartMade)
	if counts := test.counts(); counts != [3]int{1, 0, 1} {
		t.Fatal(counts)
	}
}

// Closing the device's confirmation takes the request back everywhere, and nothing is made. Once approved it goes on.
func TestNewEnclaveTakenBack(t *testing.T) {
	test := newTestEnclaveAgain(t)
	test.seed(t, "build-box", nil)
	start, err := test.launch.Again(t.Context(), *test.offer(t, ""), SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if err := test.launch.AgainCancel(start.EnclaveId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if end := test.ends(t, start.EnclaveId, EnclaveStartRefused); end.Form != "" {
		t.Fatal("a taken back tap leads to the form", end.Form)
	}
	if counts := test.counts(); counts != [3]int{1, 1, 0} || test.withdrawn[0] != start.ApprovalId {
		t.Fatal(counts, test.withdrawn)
	}
	// the name is free again
	again := test.offer(t, "")
	if again.Name != "build-box-2" {
		t.Fatal(again.Name)
	}
	start, err = test.launch.Again(t.Context(), *again, SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	test.decisions <- true
	test.ends(t, start.EnclaveId, EnclaveStartMade)
	if err := test.launch.AgainCancel(start.EnclaveId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if counts := test.counts(); counts != [3]int{2, 1, 1} {
		t.Fatal(counts)
	}
}

// The seller says no once the tap is approved. Nobody waits for the tap's end any more, so the list says that it failed.
func TestNewEnclaveTheSellerRefusedIsListed(t *testing.T) {
	test := newTestEnclaveAgain(t)
	test.seed(t, "build-box", nil)
	test.runErr = &EnclaveCapacityError{}
	start, err := test.launch.Again(t.Context(), *test.offer(t, ""), SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	test.decisions <- true
	test.ends(t, start.EnclaveId, EnclaveStartFailed)
	if cards := test.launch.startCards(nil, start.Name); len(cards) != 1 || cards[0].State != EnclaveStartFailed {
		t.Fatalf("the list shows %+v", cards)
	}
}

// The caller leaves as the request is on its way: nobody is asked for an approval that nothing waits for.
func TestNewEnclaveWithdrawsWhatNobodyWaitsFor(t *testing.T) {
	test := newTestEnclaveAgain(t)
	test.seed(t, "build-box", nil)
	offer := test.offer(t, "")
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	left := make(chan struct{})
	test.filing = func() {
		leave()
		<-left
	}
	if start, err := test.launch.Again(ctx, *offer, SidecarActConfirmed); !errors.Is(err, context.Canceled) {
		t.Fatal(start, err)
	}
	close(left)
	waiting, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for test.counts()[1] == 0 {
		select {
		case <-waiting.Done():
			t.Fatal("the request stays with the person's devices")
		default:
			runtime.Gosched()
		}
	}
	if counts := test.counts(); counts != [3]int{1, 1, 0} || test.withdrawn[0] != test.filed[0] {
		t.Fatal(counts, test.withdrawn, test.filed)
	}
}

// A day of the new one and of every other that draws on the same credit has to fit, with a month set aside in full. A
// stopped one, and one whose month is set aside already, draw nothing more.
func TestNewEnclaveLastsTheDay(t *testing.T) {
	const day = enclaveDayHours * testEnclaveAgainHour
	month, err := DefaultComputeEnclaveMonthSettings().Quote(testEnclaveAgainHour)
	if err != nil {
		t.Fatal(err)
	}
	for _, credit := range []struct {
		name     string
		month    bool
		other    protocol.EnclaveState
		reserved bool
		need     int64
	}{
		{name: "the first one stopped", other: protocol.EnclaveState_ENCLAVE_STATE_STOPPED, need: day},
		{name: "the first one running", other: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, need: 2 * day},
		{name: "the first one's state unknown", need: 2 * day},
		{name: "the first one has its month", other: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, reserved: true, need: day},
		{name: "a month for the new one too", month: true, other: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, need: month + day},
	} {
		for _, short := range []bool{false, true} {
			test := newTestEnclaveAgain(t)
			id := test.seed(t, "build-box", func(file *EnclaveSettingsFile) {
				if credit.month {
					file.Accepted.ReserveMonth, file.Accepted.ReserveNanoUsd = true, uint64(month)
				}
			})
			if credit.other != protocol.EnclaveState_ENCLAVE_STATE_UNSPECIFIED {
				test.states[id] = credit.other
			}
			test.credit = &ComputeBalance{State: ComputeAccountStateLow, AvailableNanoUsd: credit.need}
			if credit.reserved {
				test.credit.Reserves = []*ComputeReserve{{EnclaveId: id, Open: true}}
			}
			form := ""
			if short {
				test.credit.AvailableNanoUsd--
				form = EnclaveFormBalance
			}
			offer, err := test.launch.AgainOffer(t.Context())
			if err != nil || offer.Form != form || credit.month && offer.ReserveNanoUsd != uint64(month) {
				t.Errorf("%s, short %v: %+v, %v", credit.name, short, offer, err)
			}
		}
	}
}

// The newest enclave the person made gives the terms, whichever was started last.
func TestNewEnclaveUsesTheLastTerms(t *testing.T) {
	test := newTestEnclaveAgain(t)
	test.seed(t, "studio", func(file *EnclaveSettingsFile) { file.Accepted.AtMs = 3_000 })
	test.seed(t, "build-box", func(file *EnclaveSettingsFile) { file.Accepted.AtMs = 2_000 })
	// an agent's one has no accepted price, so the broker's word gives it
	id := test.seed(t, "studio-2", func(file *EnclaveSettingsFile) { file.Accepted = nil })
	test.states[id] = protocol.EnclaveState_ENCLAVE_STATE_RUNNING
	if offer := test.offer(t, ""); offer.Name != "studio-3" {
		t.Fatalf("offer %+v", offer)
	}
}

// The next free name counts on from a number that is there.
func TestEnclaveNextName(t *testing.T) {
	for _, next := range []struct {
		name  string
		taken []string
		want  string
	}{
		{name: "build-box", want: "build-box-2"},
		{name: "build-box", taken: []string{"build-box-2", "build-box-3"}, want: "build-box-4"},
		{name: "build-box-2", taken: []string{"build-box", "build-box-2"}, want: "build-box-3"},
		{name: "build-box-3", taken: []string{"build-box-3"}, want: "build-box-2"},
		{name: "box-1", want: "box-1-2"},
		{name: "box-02", want: "box-02-2"},
		{name: "-2", want: "-2-2"},
	} {
		taken := append([]string{next.name}, next.taken...)
		if got := enclaveNextName(next.name, func(name string) bool { return slices.Contains(taken, name) }); got != next.want {
			t.Errorf("after %s with %v: %s, want %s", next.name, next.taken, got, next.want)
		}
	}
}

// Only a launch that a person confirmed leaves terms for the next one, and a file with terms out of form isn't read.
func TestEnclaveAcceptedTermsComeFromAPerson(t *testing.T) {
	review := EnclaveLaunchReview{Role: "agents", Incarnation: 1, HourNanoUsd: testEnclaveAgainHour, DisclosureVersion: 2, Egress: "auto"}
	if terms := enclaveAcceptedTerms(t.Context(), review, 1_000); terms != nil {
		t.Fatal("an agent's launch left terms", terms)
	}
	person := context.WithValue(t.Context(), enclaveAcceptedContextKey{}, true)
	terms := enclaveAcceptedTerms(person, review, 1_000)
	if terms == nil || terms.check() != nil || terms.HourNanoUsd != review.HourNanoUsd || terms.AtMs != 1_000 {
		t.Fatal("a person's launch", terms)
	}
	for _, other := range []func(review *EnclaveLaunchReview){
		func(review *EnclaveLaunchReview) { review.Incarnation = 2 },
		func(review *EnclaveLaunchReview) { review.Role = "indexer" },
	} {
		changed := review
		other(&changed)
		if terms := enclaveAcceptedTerms(person, changed, 1_000); terms != nil {
			t.Fatal("a start or the indexer left terms", terms)
		}
	}
	for _, broken := range []EnclaveAcceptedTerms{
		{DisclosureVersion: 2, Egress: "auto", AtMs: 1},
		{HourNanoUsd: 1, Egress: "auto", AtMs: 1},
		{HourNanoUsd: 1, DisclosureVersion: 2, Egress: "direct", AtMs: 1},
		{HourNanoUsd: 1, DisclosureVersion: 2, Egress: "auto"},
		{HourNanoUsd: 1, DisclosureVersion: 2, Egress: "auto", AtMs: 1, ReserveMonth: true},
		{HourNanoUsd: 1, DisclosureVersion: 2, Egress: "auto", AtMs: 1, ReserveNanoUsd: 1},
	} {
		file := testEnclaveAgainFile(NewEnclaveId(), "build-box")
		file.Incarnations, file.Accepted = nil, &broken
		if _, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings()); !errors.Is(err, ErrEnclaveSettingsInvalid) {
			t.Errorf("%+v: %v", broken, err)
		}
	}
}
