//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testListenersSupportFirstPort = 4100

var errTestListenersSupport = errors.New(testSupportLogCanaryStrings[0])

type testListenersSupportAck struct {
	ack ListenersAck
	err error
}

type testListenersSupportPolicy struct {
	allows bool
	err    error
}

// This host supplies local inputs and write results. The publisher serializes the file and writes to the support ring.
type testListenersSupportHost struct {
	t           *testing.T
	ctx         context.Context
	clock       *supportLogTestClock
	settings    *ListenersSettings
	id          Id
	component   *ListenersComponent
	ack         atomic.Pointer[testListenersSupportAck]
	policy      atomic.Pointer[testListenersSupportPolicy]
	storeFailed atomic.Bool
	writes      chan *protocol.ListenersFile
	writeResult chan error
}

func (self *testListenersSupportHost) Publish(ctx context.Context) (*ListenersAck, error) {
	read := self.ack.Load()
	return &read.ack, read.err
}

func (self *testListenersSupportHost) Publishes(now time.Time) (bool, error) {
	read := self.policy.Load()
	return read.allows, read.err
}

func (self *testListenersSupportHost) WriteListenersFile(ctx context.Context, data []byte) error {
	file, err := ParseListenersFile(data, self.id, self.settings)
	if err != nil {
		self.t.Errorf("listeners fixture received an unreadable file: %v", err)
		return err
	}
	if self.writeResult == nil {
		return nil
	}
	select {
	case self.writes <- file:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case result := <-self.writeResult:
		return result
	case <-ctx.Done():
		return ctx.Err()
	}
}

// A desktop's empty socket table, with no OS resources or notifications.
type testListenersSupportDesktop struct{}

func (testListenersSupportDesktop) Dump(context.Context) ([]*ListenersSocket, error) { return nil, nil }
func (testListenersSupportDesktop) Owners(context.Context, []*ListenersSocket) error { return nil }
func (testListenersSupportDesktop) Destroyed() <-chan struct{}                       { return nil }
func (testListenersSupportDesktop) EphemeralFirstPort() uint16                       { return 49152 }
func (testListenersSupportDesktop) Close() error                                     { return nil }

func newTestListenersSupportHost(t *testing.T, log *SupportLog, desktop bool, discovery *BridgeDiscoveryComponent) *testListenersSupportHost {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(time.Minute))
	t.Cleanup(cancel)
	host := &testListenersSupportHost{t: t, ctx: ctx, clock: newSupportLogTestClock(), settings: DefaultListenersSettings()}
	var err error
	host.id, err = IdFromBytes(testSupportLogCanaryIds[0])
	if err != nil {
		t.Fatal(err)
	}
	store := newTestDnsMemoryStore()
	labels, err := OpenListenersLabels(store, host.settings)
	if err != nil {
		t.Fatal(err)
	}
	maps := []*bridge.BridgeRuleMap{}
	for i, text := range testSupportLogCanaryStrings {
		port := uint16(testListenersSupportFirstPort + i)
		if err := labels.SetLabel(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, port, &ListenersLabel{Text: text}); err != nil {
			t.Fatal(err)
		}
		maps = append(maps, &bridge.BridgeRuleMap{
			MapId:    testSupportLogCanaryIds[i%len(testSupportLogCanaryIds)],
			Protocol: 6,
			Ports:    []*bridge.BridgePortRange{{First: uint32(port), Last: uint32(port)}},
			Target:   []byte{192, 0, 2, 10},
		})
	}
	bound := &ListenersHost{Labels: labels, Inputs: func() *ListenersInputs { return &ListenersInputs{Maps: maps} }}
	if discovery != nil {
		bound.Labels = &listenersDiscoveryLabels{own: labels, discovery: discovery}
	}
	if desktop {
		bound.Discoverer = testListenersSupportDesktop{}
		host.storeFailed.Store(true)
		host.ack.Store(&testListenersSupportAck{err: errTestListenersSupport})
		host.policy.Store(&testListenersSupportPolicy{err: errTestListenersSupport})
	} else {
		host.ack.Store(&testListenersSupportAck{ack: ListenersAck{Stands: true}})
		host.policy.Store(&testListenersSupportPolicy{allows: true})
		host.writes, host.writeResult = make(chan *protocol.ListenersFile), make(chan error, 1)
	}
	host.component, err = NewListenersComponent(&ListenersComponentArgs{
		SidecarId:  func() (Id, bool) { return host.id, true },
		Settings:   host.settings,
		Clock:      host.clock,
		SupportLog: log,
		Store: func() (SidecarStore, error) {
			if host.storeFailed.Load() {
				return nil, errTestListenersSupport
			}
			return store, nil
		},
		Acknowledgments: host,
		Network:         host,
		Files:           host,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.component.Close)
	if _, err := host.component.Bind(bound); err != nil {
		t.Fatal(err)
	}
	if err := host.component.AwaitAcknowledgmentsForTest(ctx); err != nil {
		t.Fatal(err)
	}
	return host
}

func (self *testListenersSupportHost) sync() {
	self.t.Helper()
	if err := self.component.SyncForTest(self.ctx); err != nil {
		self.t.Fatal(err)
	}
	if self.writeResult == nil {
		if err := self.component.SettleWriteForTest(self.ctx); err != nil {
			self.t.Fatal(err)
		}
	}
}

func (self *testListenersSupportHost) reread(ack ListenersAck, err error) {
	self.t.Helper()
	self.ack.Store(&testListenersSupportAck{ack: ack, err: err})
	if err := self.component.RereadAcknowledgmentsForTest(self.ctx); err != nil {
		self.t.Fatal(err)
	}
	self.sync()
}

func (self *testListenersSupportHost) nextWrite(advance time.Duration) *protocol.ListenersFile {
	self.t.Helper()
	self.clock.advance(advance)
	self.sync()
	select {
	case file := <-self.writes:
		return file
	case <-self.ctx.Done():
		self.t.Fatal("the scheduled listeners write did not start")
		return nil
	}
}

func (self *testListenersSupportHost) finishWrite(err error) {
	self.t.Helper()
	self.writeResult <- err
	if err := self.component.SettleWriteForTest(self.ctx); err != nil {
		self.t.Fatal(err)
	}
}

func assertListenersSupportEvents(t *testing.T, log *SupportLog, want ...string) {
	t.Helper()
	var got []string
	for _, event := range testSupportLogBundle(t, log, &SupportLogBundleHost{}).Document.Events {
		if event.Component == "listeners" {
			got = append(got, event.Code)
			if len(event.Fields) != 0 {
				t.Fatalf("listeners.%s has diagnostic fields: %+v", event.Code, event.Fields)
			}
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("listeners events = %v, want %v", got, want)
	}
}

func init() {
	registerSupportLogCanaryDriver("listeners", testListenersSupportLogAcceptedChangedWrites)
}

func TestListenersSupportLogReportsAcceptedChangedWrites(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	testListenersSupportLogAcceptedChangedWrites(t, log)
}

func testListenersSupportLogAcceptedChangedWrites(t *testing.T, log *SupportLog) {
	host := newTestListenersSupportHost(t, log, false, nil)
	file := host.nextWrite(host.settings.PublishDelay)
	if !bytes.Equal(file.GetSidecar(), testSupportLogCanaryIds[0]) ||
		len(file.GetEntries()) != len(testSupportLogCanaryStrings) || file.GetEntries()[0].GetDesc() != testSupportLogCanaryStrings[0] {
		t.Fatal("the first listeners write did not carry the fixture identity and private labels")
	}
	assertListenersSupportEvents(t, log)
	host.finishWrite(nil)
	assertListenersSupportEvents(t, log, "published")

	refresh := host.nextWrite(host.settings.PublishRefreshInterval)
	if refresh.GetUpdated() <= file.GetUpdated() {
		t.Fatal("the unchanged list did not refresh")
	}
	host.finishWrite(nil)
	assertListenersSupportEvents(t, log, "published")

	err := host.component.Label(SidecarActConfirmed, false, protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, testListenersSupportFirstPort,
		&ListenersLabel{Text: testSupportLogCanaryStrings[1]})
	if err != nil {
		t.Fatal(err)
	}
	host.sync()
	changed := host.nextWrite(host.settings.PublishMinInterval)
	if changed.GetEntries()[0].GetDesc() != testSupportLogCanaryStrings[1] {
		t.Fatal("the attempted write did not carry the changed private label")
	}
	host.finishWrite(errTestListenersSupport)
	assertListenersSupportEvents(t, log, "published")

	host.nextWrite(host.settings.PublishMinInterval)
	host.finishWrite(nil)
	assertListenersSupportEvents(t, log, "published", "published")
	if counts := host.component.PublishCounts(); counts.Writes != 4 || counts.FailedWrites != 1 {
		t.Fatalf("expected four attempts and one failure, got %+v", counts)
	}
}

func TestListenersSupportLogReportsKnownGateTransitions(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	host := newTestListenersSupportHost(t, log, true, nil)
	host.sync()
	assertListenersSupportEvents(t, log)

	host.reread(ListenersAck{}, nil)
	assertListenersSupportEvents(t, log, "withheld_disclosure")
	host.reread(ListenersAck{}, errTestListenersSupport)
	host.reread(ListenersAck{}, nil)
	assertListenersSupportEvents(t, log, "withheld_disclosure")

	host.reread(ListenersAck{Network: true}, nil)
	wants := []string{"withheld_disclosure", "withheld_network_ack"}
	assertListenersSupportEvents(t, log, wants...)
	host.reread(ListenersAck{Stands: true}, nil)
	assertListenersSupportEvents(t, log, wants...)
	host.storeFailed.Store(false)
	host.sync()
	wants = append(wants, "withheld_device")
	assertListenersSupportEvents(t, log, wants...)

	if err := host.component.Confirm(SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	host.sync()
	assertListenersSupportEvents(t, log, wants...)
	if err := host.component.HideDevice(SidecarActConfirmed, false, true); err != nil {
		t.Fatal(err)
	}
	host.sync()
	wants = append(wants, "withheld_hidden")
	assertListenersSupportEvents(t, log, wants...)
	if err := host.component.HideDevice(SidecarActConfirmed, false, false); err != nil {
		t.Fatal(err)
	}
	host.sync()
	assertListenersSupportEvents(t, log, wants...)

	host.policy.Store(&testListenersSupportPolicy{})
	host.sync()
	wants = append(wants, "withheld_network")
	assertListenersSupportEvents(t, log, wants...)
	host.policy.Store(&testListenersSupportPolicy{err: errTestListenersSupport})
	host.sync()
	host.policy.Store(&testListenersSupportPolicy{})
	host.sync()
	assertListenersSupportEvents(t, log, wants...)

	host.policy.Store(&testListenersSupportPolicy{allows: true})
	host.sync()
	host.policy.Store(&testListenersSupportPolicy{})
	host.sync()
	wants = append(wants, "withheld_network")
	assertListenersSupportEvents(t, log, wants...)
}

func TestListenersSupportLogDistinguishesJoinedDiscoveryHides(t *testing.T) {
	const hidden = protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN
	t.Run("unread and corrupt", func(t *testing.T) {
		log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
		discovery, _, _ := newTestListenersDiscovery(t, false)
		host := newTestListenersSupportHost(t, log, false, discovery)
		host.clock.advance(host.settings.PublishDelay)
		host.sync()
		publication := host.component.currentBinding().publisher.Current()
		if publication.ready || publication.withheld() != hidden || host.component.PublishCounts().Writes != 0 {
			t.Fatal("an unread Discovery hide set must hold all writes")
		}
		assertListenersSupportEvents(t, log)

		store := newDiscoveryTestStore()
		writer, err := store.Create(bridgeDiscoveryStateName)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		if _, err := writer.Write([]byte("corrupt sealed settings")); err != nil {
			t.Fatal(err)
		}
		if err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
		discovery.loadState(store)
		file := host.nextWrite(0)
		if file.GetWithheld() != hidden || len(file.GetEntries()) != 0 {
			t.Fatal("a corrupt Discovery hide set must write a withheld file with no entries")
		}
		host.finishWrite(nil)
		assertListenersSupportEvents(t, log)

		labels := host.component.currentBinding().labels.(*listenersDiscoveryLabels)
		if err := labels.own.SetDeviceHidden(true); err != nil {
			t.Fatal(err)
		}
		host.sync()
		assertListenersSupportEvents(t, log, "withheld_hidden")
	})

	t.Run("verified visible and hidden", func(t *testing.T) {
		log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
		discovery, _, _ := newTestListenersDiscovery(t, false)
		host := newTestListenersSupportHost(t, log, false, discovery)
		discovery.loadState(newDiscoveryTestStore())
		host.sync()
		file := host.nextWrite(host.settings.PublishDelay)
		if file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED || len(file.GetEntries()) == 0 {
			t.Fatal("a verified visible set must allow the listeners list")
		}
		host.finishWrite(nil)
		assertListenersSupportEvents(t, log, "published")

		if err := discovery.Set(DaemonBridgeDiscoveryHide, DaemonBridgeDiscoveryDevice, false); err != nil {
			t.Fatal(err)
		}
		file = host.nextWrite(0)
		if file.GetWithheld() != hidden || len(file.GetEntries()) != 0 {
			t.Fatal("a committed Discovery device hide must withhold the list")
		}
		host.finishWrite(nil)
		host.sync()
		assertListenersSupportEvents(t, log, "published", "withheld_hidden")
	})
}
