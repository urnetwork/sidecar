//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func testPayloadMultiLog(t *testing.T, f *testPayloadEnrollmentFixture) (*recordPayloadEnrollment, *testPayloadIngestStreams) {
	t.Helper()
	f.config.configLog.Store(f.world.net.log)
	record := &SidecarRecord{writer: newRecordWriter(f.args)}
	binding, err := f.follower.reserveRecordPayload(f.enrollment, f.config, f.evs, record, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(binding.release)
	streams := &testPayloadIngestStreams{}
	record.Bind(streams, nil)
	f.follower.moveTo(SidecarConfigFollowerStanding, "")
	return binding, streams
}

func testPayloadMultiLogWorld(t *testing.T) (*testPayloadEnrollmentFixture, Id, Id, Id) {
	t.Helper()
	f := newTestPayloadEnrollmentFixture(t)
	world := f.world
	net := world.net
	member := net.device("directory member first device", world.MemberId)
	team, ledger := testConfigId("payload team"), testConfigId("payload ledger")
	other := testConfigId("payload other vault")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: team.Bytes(), Kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD,
	})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
		Header: net.header(), RepoId: team.Bytes(), SidecarId: world.MemberDevice.Bytes(),
		Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
	})
	net.mustPost(member, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: ledger.Bytes(), Kind: protocol.RepoKind_REPO_KIND_RECORD,
	})
	net.mustPost(member, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: other.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	return f, team, ledger, other
}

// The same device ingests its own vault, the team record, a ledger and
// the directory. Its other readable vault remains outside ingestion.
// The only stream transport is the empty, local fixture.
func TestRecordPayloadMultiLog(t *testing.T) {
	f, team, ledger, other := testPayloadMultiLogWorld(t)
	world := f.world
	vault := world.VaultId
	binding, streams := testPayloadMultiLog(t, f)
	record := binding.record
	reader, ingest := record.reader, record.Ingester()
	erasing := record.erasingState()
	record.hookErasures()
	if !erasing.hooked || len(record.tendHooks) != 3 || reader.ordinarySync == nil || len(reader.syncHooks) != 0 ||
		record.log == nil || record.log.record != record || reader.pinSession != binding.owner.pinHost {
		t.Fatal("missing or duplicate private publication hooks")
	}
	if !reader.authNow().Reads(other, world.MemberDevice) || binding.owner.logId != vault {
		t.Fatal("the fixture needs a second readable vault")
	}
	if err := binding.syncLog(t.Context(), other); err != errRecordPayloadMode ||
		reader.logs[other] != nil || streams.calls != 0 || len(streams.listed) != 0 {
		t.Fatalf("a second vault entered ordinary sync, error %v", err)
	}
	if err := ingest.Ingest(t.Context(), vault); err != nil || !binding.owner.published ||
		!erasing.lateLogIds[vault] || reader.logs[vault].pinIndex == nil || len(record.log.views) != 0 ||
		streams.calls != 1 || len(streams.listed) != 1 || streams.listed[0] != vault {
		t.Fatalf("selected publication missed the private observer, error %v", err)
	}
	delete(erasing.lateLogIds, vault)
	seen := []Id{}
	stop := record.WatchSyncs(func(id Id) {
		if !erasing.lateLogIds[id] || record.log.views[team] == nil {
			t.Fatal("a generic watcher ran before the ordinary observers")
		}
		seen = append(seen, id)
	})
	// An outstanding vault lease must not serialize another log.
	if err := binding.owner.acquire(); err != nil {
		t.Fatal(err)
	}
	for i, id := range []Id{team, ledger, world.DirectoryId} {
		err := ingest.Ingest(t.Context(), id)
		log := reader.logs[id]
		if err != nil || log == nil || log.payloadReserved || log.pinIndex != nil || log.pins == nil || !log.complete ||
			len(seen) != i+1 || seen[i] != id || streams.calls != i+2 || len(streams.listed) != i+2 || streams.listed[i+1] != id {
			binding.owner.release()
			t.Fatalf("ordinary log %s missed its reader, observers or deposit listing, error %v", id, err)
		}
	}
	if err := binding.owner.release(); err != nil {
		t.Fatal(err)
	}
	stop()
	if len(record.log.views) != 1 || len(erasing.lateLogIds) != 3 || !binding.owner.published ||
		record.reader != binding.owner.reader || f.follower.sidecar.records.pinSession != reader.pinSession {
		t.Fatal("cross-log publication changed the reader, monitor or vault")
	}
	// Stopping a watcher leaves its generic hook registered. That still
	// excludes it from the archive and cannot trigger a resident retry.
	if err := ingest.Ingest(t.Context(), vault); !errors.Is(err, errRecordPayloadMode) ||
		erasing.lateLogIds[vault] || streams.calls != 5 || len(streams.listed) != 4 {
		t.Fatalf("generic registration bypassed reserved publication, error %v", err)
	}
}

func TestRecordPayloadMultiLogPublication(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	f.args.Settings.ExpiryDelay = 0
	binding, streams := testPayloadMultiLog(t, f)
	record, vault := binding.record, f.world.VaultId
	erasing := record.erasingState()
	chain := record.reader.chain
	store := chain.store
	late := errors.New("pin after commit")
	chain.store = &pinLateFailure{SidecarStore: store, fault: late}
	if err := binding.syncLog(t.Context(), vault); !errors.Is(err, late) || binding.owner.published ||
		len(erasing.lateLogIds) != 0 || streams.calls != 1 {
		t.Fatalf("failed pin published a marker, error %v", err)
	}
	chain.store = store
	now := f.args.Clock.Now()
	due, err := record.Retention().start.refresh(t.Context(), now)
	if err != nil || !due.Equal(now) || !binding.owner.published || !erasing.lateLogIds[vault] || streams.calls != 2 {
		t.Fatalf("retention retry missed the vault marker, error %v", err)
	}
	delete(erasing.lateLogIds, vault)
	streams.changed = func() { f.config.configLog.Store(nil) }
	if err := binding.syncLog(t.Context(), vault); err != ErrEvsNoConfig || len(erasing.lateLogIds) != 0 ||
		streams.calls != 3 || f.follower.sidecar.records.pinSession != nil {
		t.Fatalf("withdrawn publication marked the vault or kept its session, error %v", err)
	}
}

func TestRecordPayloadMultiLogRetirement(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	binding, streams := testPayloadMultiLog(t, f)
	ingest := binding.record.Ingester()
	id := f.world.DirectoryId
	streams.err = errors.New("directory listing failed")
	if err := ingest.Ingest(t.Context(), id); !errors.Is(err, streams.err) || streams.calls != 1 ||
		len(streams.listed) != 0 || len(binding.record.erasingState().lateLogIds) != 0 {
		t.Fatalf("failed ordinary sync reached a marker or deposits, error %v", err)
	}
	streams.err = nil
	streams.changed = binding.release
	if err := ingest.Ingest(t.Context(), id); !errors.Is(err, ErrSidecarClosed) || streams.calls != 2 ||
		len(streams.listed) != 0 || len(binding.record.erasingState().lateLogIds) != 0 ||
		f.follower.sidecar.records.pinSession != nil {
		t.Fatalf("retired ordinary refresh reached publication, error %v", err)
	}
	if err := binding.syncLog(t.Context(), id); err != ErrSidecarClosed || streams.calls != 2 {
		t.Fatalf("retired reader reached another stream, error %v", err)
	}
}

// Team membership alone gives this device no read. After an authorized
// start, losing the team role blocks deposit discovery without retiring
// the still-current vault or opening a second reader.
func TestRecordPayloadMultiLogAuthority(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	net := f.world.net
	team := testConfigId("payload team role")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: team.Bytes(), Kind: protocol.RepoKind_REPO_KIND_TEAM_RECORD,
	})
	change := func(role protocol.RepoAdminChange) {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
			Header: net.header(), RepoId: team.Bytes(), SidecarId: f.world.MemberDevice.Bytes(), Change: role,
		})
	}
	binding, streams := testPayloadMultiLog(t, f)
	ingest := binding.record.Ingester()
	if err := ingest.Ingest(t.Context(), team); !errors.Is(err, ErrRecordNotIngester) {
		t.Fatalf("unauthorized ingest returned %v", err)
	}
	if err := binding.syncLog(t.Context(), team); err != ErrRecordNotReader ||
		streams.calls != 0 || binding.record.reader.logs[team] != nil {
		t.Fatalf("unauthorized team reached ordinary sync, error %v", err)
	}
	change(protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD)
	streams.changed = func() { change(protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE) }
	if err := ingest.Ingest(t.Context(), team); err != ErrRecordNotReader || streams.calls != 1 ||
		len(streams.listed) != 0 || f.follower.sidecar.records.pinSession != binding.owner.pinHost {
		t.Fatalf("team withdrawal reached deposits or retired the vault, error %v", err)
	}
	streams.changed = nil
	if err := ingest.Ingest(t.Context(), f.world.VaultId); err != nil || streams.calls != 2 ||
		len(streams.listed) != 1 || streams.listed[0] != f.world.VaultId {
		t.Fatalf("lost the selected vault after a team role change, error %v", err)
	}
}

// Retiring the generation directly leaves the pin current until the
// binding observes it. Discovery must not start in that interval.
func TestRecordPayloadMultiLogObserver(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	binding, streams := testPayloadMultiLog(t, f)
	id := f.world.DirectoryId
	observed := false
	stop := binding.record.WatchSyncs(func(logId Id) {
		if logId != id || observed {
			t.Fatal("unexpected ordinary publication")
		}
		observed = true
		if err := binding.owner.close(); err != nil {
			t.Fatal(err)
		}
	})
	defer stop()
	if err := binding.record.Ingester().Ingest(t.Context(), id); err != ErrSidecarClosed || !observed ||
		streams.calls != 1 || len(streams.listed) != 0 || f.follower.sidecar.records.pinSession != nil {
		t.Fatalf("owner retired in an observer reached deposits or kept its session, error %v", err)
	}
}
