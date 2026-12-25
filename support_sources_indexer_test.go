//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The network's grant for its indexer enclave, kept in memory: as the enclave reads it, or an Owner's device.
type testSupportIndexer struct {
	stateLock sync.Mutex
	isSelf    bool
	settable  bool
	grant     *SupportAutoGrant
	// what the network's acknowledgment lacks, nil for nothing
	disclosureErr error
	// what reading the grant answers in place of it
	err  error
	sets int
}

func (self *testSupportIndexer) SupportIndexerSelf() bool {
	return self.isSelf
}

func (self *testSupportIndexer) SupportIndexerGrant() (*SupportAutoGrant, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.grant, self.err
}

func (self *testSupportIndexer) SupportIndexerSettable() bool {
	return self.settable
}

func (self *testSupportIndexer) SupportIndexerDisclosure(ctx context.Context) error {
	return self.disclosureErr
}

func (self *testSupportIndexer) SetSupportIndexerGrant(ctx context.Context, grant *SupportAutoGrant) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.grant = grant
	self.sets += 1
	return nil
}

// What the network's policy holds of the grant from now on.
func (self *testSupportIndexer) policy(grant *SupportAutoGrant, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.grant, self.err = grant, err
}

// A support world on the network's indexer enclave: no vault to read a person's grant from, and the network's grant.
func newTestSupportIndexerWorld(t *testing.T) (*testSupportWorld, *testSupportIndexer) {
	t.Helper()
	world := newTestSupportWorld(t)
	indexer := &testSupportIndexer{isSelf: true}
	sources := *world.client.currentSources().SupportSources
	sources.Auto, sources.Indexer = &memberSupportAutoSource{sidecar: newSidecarBase(nil, validSidecarSettings())}, indexer
	world.client.SetSources(&sources)
	world.client.bundleHost = &SupportLogBundleHost{Version: "2026.11.24-1abc"}
	return world, indexer
}

// The network's grant for a day from now.
func (self *testSupportWorld) indexerGrant(period time.Duration) *SupportAutoGrant {
	now := self.clock.Now()
	return &SupportAutoGrant{GrantedSeconds: now.Unix(), ExpiresSeconds: now.Add(period).Unix()}
}

// The indexer enclave sends its own failures under the network's grant alone: none before it, each as the fixed sender
// the service takes, and none after it ends. It asks the service for no conversation, which its token cannot read, and
// leaves no vault entry, having no vault.
func TestSupportIndexerReportsUnderTheNetworksGrant(t *testing.T) {
	world, indexer := newTestSupportIndexerWorld(t)
	// the service refuses every read of events, as it does a token that carries feedback:auto alone
	world.service.eventsScope = "none"
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	if codes, waiting := world.postedCodes(), world.waitingAutomatic(); len(codes) != 0 || len(waiting) != 0 {
		t.Fatalf("with no grant: posted %v, waiting %v", codes, waiting)
	}
	world.clock.advance(time.Minute)
	indexer.policy(world.indexerGrant(24*time.Hour), nil)
	world.pass()
	if codes := world.postedCodes(); len(codes) != 0 {
		t.Fatalf("a failure before the grant went: %v", codes)
	}
	world.log.Event(SupportLogCodeAppFailed, SupportLogFieldAppFailure(1))
	world.pass()
	posts := world.service.snapshot()
	if codes := world.postedCodes(); !slices.Equal(codes, []string{"app.failed"}) || len(posts) != 1 || posts[0].tier != string(SupportTierAuto) {
		t.Fatalf("under the grant: posted %v, %+v", codes, posts)
	}
	body := &SupportReportBody{}
	if err := json.Unmarshal(posts[0].raw, body); err != nil {
		t.Fatal(err)
	}
	if sender := body.Sender; sender == nil || *sender != (SupportBodySender{Agent: "indexer", Where: "enclave"}) {
		t.Fatalf("the report names its sender as %+v", body.Sender)
	}
	if err := world.client.pass(); err != nil {
		t.Fatalf("a pass with nothing to send asked the service for a conversation: %v", err)
	}
	world.host.stateLock.Lock()
	drafts := len(world.host.drafts)
	world.host.stateLock.Unlock()
	if drafts != 0 {
		t.Fatalf("the enclave left %d entries for a vault it does not have", drafts)
	}

	// a report that waits as the network ends the grant never goes
	world.service.failNext = 1
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	if waiting := world.waitingAutomatic(); !slices.Equal(waiting, []string{SupportLogCodeStorageOpenFailed.String()}) {
		t.Fatalf("waiting %v", waiting)
	}
	world.clock.advance(time.Minute)
	indexer.policy(nil, ErrComputePolicyUnread)
	world.pass()
	if waiting := world.waitingAutomatic(); len(waiting) != 1 {
		t.Fatalf("while the policy could not be read: waiting %v", waiting)
	}
	indexer.policy(nil, nil)
	world.pass()
	if codes, waiting := world.postedCodes(), world.waitingAutomatic(); len(codes) != 1 || len(waiting) != 0 {
		t.Fatalf("after the network ended it: posted %v, waiting %v", codes, waiting)
	}

	// a grant holds for the most days a device takes, whatever the policy says, and no longer
	indexer.policy(world.indexerGrant(400*24*time.Hour), nil)
	world.clock.advance(world.client.settings.AutoGrantMaxPeriod)
	world.log.Event(SupportLogCodeAppFailed, SupportLogFieldAppFailure(1))
	world.pass()
	if codes, waiting := world.postedCodes(), world.waitingAutomatic(); len(codes) != 1 || len(waiting) != 0 {
		t.Fatalf("past the most days: posted %v, waiting %v", codes, waiting)
	}
}

// The network's grant covers its indexer enclave alone: no failure of a member's device and no agent's report goes under
// it, and the enclave takes none of a person's.
func TestSupportIndexerGrantCoversTheEnclaveAlone(t *testing.T) {
	world, _, _ := newTestSupportAutoWorld(t, nil)
	indexer := &testSupportIndexer{grant: world.indexerGrant(24 * time.Hour)}
	sources := *world.client.currentSources().SupportSources
	sources.Indexer = indexer
	world.client.SetSources(&sources)
	world.log.Event(SupportLogCodeAppFailed, SupportLogFieldAppFailure(1))
	world.pass()
	if codes, waiting := world.postedCodes(), world.waitingAutomatic(); len(codes) != 0 || len(waiting) != 0 {
		t.Fatalf("a member's device reported under the network's grant: posted %v, waiting %v", codes, waiting)
	}
	if _, err := world.agentReport("release-bot", "app.failed"); SupportRefusalOf(err) != SupportRefusalGrantRequired {
		t.Fatalf("an agent's report under the network's grant: %v", err)
	}
	// the person's own grant, where the enclave could read one, would not let the enclave's go either
	world.setAutoOnly(t)
	indexer.policy(nil, nil)
	indexer.isSelf = true
	world.log.Event(SupportLogCodeStorageOpenFailed)
	world.pass()
	if codes, waiting := world.postedCodes(), world.waitingAutomatic(); len(codes) != 0 || len(waiting) != 0 {
		t.Fatalf("the enclave reported under a person's grant: posted %v, waiting %v", codes, waiting)
	}
}

// An Owner or Admin turns the enclave's reports on for the days named and off again, apart from their own grants, once
// the network has acknowledged who reads them; no one else changes them, and each person sees whether they are on.
func TestSupportIndexerGrantIsTheNetworksAct(t *testing.T) {
	world, _, _ := newTestSupportAutoWorld(t, nil)
	indexer := &testSupportIndexer{}
	sources := *world.client.currentSources().SupportSources
	sources.Indexer = indexer
	world.client.SetSources(&sources)
	if view, err := world.client.AutomaticReports(t.Context()); err != nil || view.Indexer == nil || *view.Indexer != (SupportAutoIndexerView{}) {
		t.Fatalf("at first on a member's device: %+v, %v", view, err)
	}
	for _, on := range []bool{true, false} {
		if _, err := world.client.SetAutomaticReports(t.Context(), &SupportAutoSetArgs{On: on, Indexer: true}); !errors.Is(err, ErrSupportIndexerAdmin) {
			t.Fatalf("a member who is no admin set it to %v: %v", on, err)
		}
	}
	indexer.settable = true
	missing := &DisclosureRequiredError{Id: SupportDisclosureId, Version: 2, Scope: ComputeDisclosureScopeNetwork}
	indexer.disclosureErr = missing
	if _, err := world.client.SetAutomaticReports(t.Context(), &SupportAutoSetArgs{On: true, Indexer: true}); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("before the network's acknowledgment: %v", err)
	}
	indexer.disclosureErr = nil
	for _, refused := range []*SupportAutoSetArgs{{On: true, Indexer: true, Days: 91}, {On: true, Indexer: true, Days: -1}, {On: true, Indexer: true, Agent: "release-bot"}} {
		if _, err := world.client.SetAutomaticReports(t.Context(), refused); err == nil {
			t.Fatalf("%+v was taken", refused)
		}
	}
	if indexer.sets != 0 {
		t.Fatalf("%d refused acts changed the grant", indexer.sets)
	}

	now := world.clock.Now()
	view := world.setAuto(&SupportAutoSetArgs{On: true, Indexer: true, Days: 7})
	if view.On || !view.Indexer.On || !view.Indexer.CanSet || view.Indexer.GrantedMillis != now.Unix()*1000 || view.Indexer.ExpiresMillis != now.Add(7*24*time.Hour).Unix()*1000 {
		t.Fatalf("turned on: %+v with %+v", view, view.Indexer)
	}
	// the person's own grants and the network's stand apart
	world.setAutoOnly(t)
	if view := world.setAuto(&SupportAutoSetArgs{}); view.On || !view.Indexer.On {
		t.Fatalf("the person's off ended the network's: %+v with %+v", view, view.Indexer)
	}
	world.setAutoOnly(t)
	if view := world.setAuto(&SupportAutoSetArgs{Indexer: true}); !view.On || view.Indexer.On || indexer.grant != nil {
		t.Fatalf("the network's off: %+v with %+v, grant %+v", view, view.Indexer, indexer.grant)
	}
}

// Only the network's indexer enclave takes itself for it, by its signed admission: an agents' enclave of a member's and a
// member's device do not, and neither enclave may change the grant.
func TestSupportIndexerSourceKnowsTheEnclaveByItsAdmission(t *testing.T) {
	world := newTestEnclaveIndexerBoot(t)
	source := &networkSupportIndexerSource{sidecar: world.running}
	if !source.SupportIndexerSelf() || source.SupportIndexerSettable() {
		t.Fatalf("the indexer enclave: itself %v, may change the grant %v", source.SupportIndexerSelf(), source.SupportIndexerSettable())
	}
	if err := source.SetSupportIndexerGrant(t.Context(), &SupportAutoGrant{GrantedSeconds: 10, ExpiresSeconds: 20}); err == nil {
		t.Fatal("the enclave gave itself the grant")
	}
	agents := world.net.incarnation("agents beside the indexer")
	world.net.mustPost(world.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.net.enclaveAdmission(agents, world.net.member, NewEnclaveId()))
	for name, device := range map[string]testConfigDevice{"an agents' enclave": agents, "a member's device": world.net.sponsorDevice} {
		identity := *world.running.identity
		identity.SidecarId = device.sidecarId
		world.running.identity = &identity
		if source.SupportIndexerSelf() {
			t.Errorf("%s takes itself for the network's indexer enclave", name)
		}
	}
}
