//go:build !ios_extension && !sidecar_http

// Exercise the vault event producers with hostile inputs, then check the flushed ring's public representation.
package sidecar

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// Include all five producers in the common raw-ring and bundle scan.
func init() {
	registerSupportLogCanaryDriver("evs", testVaultEvsCanary)
	registerSupportLogCanaryDriver("gkm", testVaultGkmCanary)
	// The protected member page already exercises config admission.
	registerSupportLogCanaryDriver("config_follower", testVaultConfigCanary)
	registerSupportLogCanaryDriver("record", testVaultRecordCanary)
	registerSupportLogCanaryDriver("directory", testVaultDirectoryCanary)
}

// Neither the refused head's id nor an error's detail enters the ring.
func testVaultEvsCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	client := newEvsTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}), newEvsTestStore(t)).client
	client.args.SupportLog = log
	support := vaultSupport{log: log}
	for _, id := range testSupportLogCanaryIds {
		if _, err := client.Repo(Id(id)).readHeadSummary(t.Context(), Id(id), true); err == nil {
			t.Fatal("an unauthorized head read succeeded")
		}
	}
	for _, text := range testSupportLogCanaryStrings {
		support.evsResult(fmt.Errorf("%w: %s", ErrEvsHeadForked, text), false)
	}
	support.evsResult(nil, true)
	support.evsResult(nil, false)
	support.evsRetried()
}

// Drive the real refusal alarm with synthetic signer ids and hostile details.
func testVaultGkmCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	client := &GkmGroupClient{args: &GkmGroupClientArgs{SupportLog: log}, log: NewNoopLogger()}
	support := vaultSupport{log: log}
	for i, text := range testSupportLogCanaryStrings {
		id := Id(testSupportLogCanaryIds[i%len(testSupportLogCanaryIds)])
		manager := &gkmGroupManager{client: client, repoId: id}
		manager.alarmRefusedDeliveries(id, &GkmGeneration{}, []*gkmRefusedDelivery{{
			delivery: &GkmDelivery{SignerId: id},
			verdict:  GkmVerdict{Refused: true, Detail: text},
		}})
	}
	support.rekeyed()
}

// Repeated observations of a single held fork must not multiply its event.
func testVaultConfigCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	client := &ConfigClient{args: &ConfigClientArgs{SupportLog: log}, stopped: NewMonitorValue[*ConfigForkError](nil)}
	for i, text := range testSupportLogCanaryStrings {
		client.startFork.Store(&ConfigForkError{Reason: text, Entry: testSupportLogCanaryIds[i%len(testSupportLogCanaryIds)], UpgradeRequired: AuthFeature(i % 2)})
		client.noteStopped()
		client.noteStopped()
	}
	support := vaultSupport{log: log}
	support.configWithheld()
	support.configRolledBack()
	support.configBase()
}

// The signed bytes and route stay in the journal. Only the fact of an append reaches support.
func testVaultRecordCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	writer := newRecordWriter(&SidecarRecordArgs{SupportLog: log, Clock: log.clock})
	for i, text := range testSupportLogCanaryStrings {
		id := Id(testSupportLogCanaryIds[i%len(testSupportLogCanaryIds)])
		writer.enqueueRiding(&recordRoute{logId: id}, &RecordSealedEntry{Seq: uint64(i + 1), Signed: []byte(text)}, RecordKindCoverage, false)
		writer.countGap(&id, text)
	}
	writer.countGap(nil, RecordCoverageGapNoVault)
	writer.countGap(nil, RecordCoverageGapSpoolDrop)
}

// Fail closed without an authorized directory, including when a provider supplies unexpected detail.
func testVaultDirectoryCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	client := &DirectoryClient{support: vaultSupport{log: log}}
	if err := client.Sync(t.Context()); !errors.Is(err, ErrDirectoryNone) {
		t.Fatalf("unbound sync returned %v", err)
	}
	for _, text := range testSupportLogCanaryStrings {
		client.support.directoryRefresh(fmt.Errorf("%w: %s", ErrDirectoryReadLost, text))
	}
	client.support.directoryRefresh(nil)
}

// Opening the ring wakes its writer once even on a frozen clock. Observe the timer arms on each side of that flush.
type testVaultSupportClock struct {
	*supportLogTestClock
	armed chan struct{}
}

// Timers never fire. Only the opening signal and explicit bundles flush this fixture.
func (self *testVaultSupportClock) After(timeout time.Duration) <-chan time.Time {
	select {
	case self.armed <- struct{}{}:
	default:
	}
	return nil
}

// Count repeated activity in one flush, then start a fresh count on the next clock interval.
func testVaultSupportWindow(t *testing.T, component, counted, failure, field, class string) {
	t.Helper()
	clock := &testVaultSupportClock{supportLogTestClock: newSupportLogTestClock(), armed: make(chan struct{}, 2)}
	log := openTestSupportLog(t, t.TempDir(), nil, clock)
	// Wait until the asynchronous opening flush is over before measuring either window.
	for range 2 {
		select {
		case <-clock.armed:
		case <-t.Context().Done():
			t.Fatal("writer did not complete the opening flush")
		}
	}
	driver := component
	if driver == "config" {
		driver = "config_follower"
	}
	drive := testSupportLogCanaryDrivers[driver]
	for window := range 2 {
		drive(t, log)
		drive(t, log)
		document := testSupportLogBundle(t, log, nil).Document
		events := testSupportLogEvents(document, component+"."+counted)
		if len(events) != window+1 {
			t.Fatalf("%s wrote %d events after %d windows", counted, len(events), window+1)
		}
		expected := "2-9"
		if component == "record" {
			expected = "10-99"
		}
		if events[window].Fields["count"] != expected || events[window].T != clock.Now().Unix() {
			t.Fatalf("unexpected activity bucket or time: %+v", events[window])
		}
		found := false
		for _, event := range testSupportLogEvents(document, component+"."+failure) {
			if field == "" || event.Fields[field] == class {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing %s.%s %s %s", component, failure, field, class)
		}
		clock.advance(time.Minute)
	}
}

// A rejected head walk never reports the server's error text.
func TestSupportLogVaultEvs(t *testing.T) {
	testVaultSupportWindow(t, "evs", "sync_started", "sync_refused", "evs_refusal", "access")
}

// Refused deliveries are counted separately from the new keys this device made: since MLS went, a key arrives by its
// delivery alone, and no group is joined.
func TestSupportLogVaultGkm(t *testing.T) {
	testVaultSupportWindow(t, "gkm", "rekeyed", "delivery_refused", "", "")
}

// Holding for a feature is distinct from the verified base that applied.
func TestSupportLogVaultConfig(t *testing.T) {
	testVaultSupportWindow(t, "config", "base_applied", "feature_held", "", "")
}

// Only registered gap classes appear beside journal activity.
func TestSupportLogVaultRecord(t *testing.T) {
	testVaultSupportWindow(t, "record", "journal_appended", "coverage_gap", "record_gap", "spool_drop")
}

// Failed refreshes retain their class without a route or name.
func TestSupportLogVaultDirectory(t *testing.T) {
	testVaultSupportWindow(t, "directory", "refreshed", "refresh_refused", "directory_refusal", "absent")
}
