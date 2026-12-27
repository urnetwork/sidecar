//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// Lost, stopped and replaced machines have different authority. Exercise
// the signed vault path and both claimants on independent elapsed clocks.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only the device which won the card write gets a receipt. Reading the
// successor's own card on another pass cannot reconstruct that receipt.
func TestSessionEnclaveCardTransfer(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	ctx := world.ctx
	second := testConfigId("agents build1 incarnation 2")
	world.addIncarnation(second, env.enclave)
	world.revoke(env.first)
	client := world.client(second)
	rows := map[AgentName]enclaveCardTransfer{}
	names, err := client.takeOverEnclaveCards(ctx, rows)
	if err != nil || !slices.Equal(names, []AgentName{"builder"}) || len(rows) != 1 {
		t.Fatal("missing signed takeover", names, err)
	}
	got := rows["builder"]
	if got.previous.AgentId != env.builder.AgentId || got.previous.SidecarId != env.first ||
		got.current.SidecarId != second || got.current.AgentRepo != env.builder.InboxRepoId ||
		got.current.AgentId == got.previous.AgentId || got.version == 0 {
		t.Fatal("the replacement card did not preserve its predecessor")
	}
	view, err := sessionStandingCard(ctx, client, "builder", second, got.current.AgentId)
	if err != nil || view.Version != got.version || *view.Card != got.current {
		t.Fatal("card receipt changed at readback", err)
	}
	if _, err := sessionStandingCard(ctx, client, "builder", env.first, got.previous.AgentId); !errors.Is(err, ErrSessionClaimUnavailable) {
		t.Fatal("predecessor still accepted", err)
	}
	again := map[AgentName]enclaveCardTransfer{}
	if names, err := client.takeOverEnclaveCards(ctx, again); err != nil || len(names) != 0 || len(again) != 0 {
		t.Fatal("replayed card transfer", names, err)
	}
}

// The previous and current signing sidecars share an enclave, never a key.
func testEnclaveSessionPair(old, current Id) sessionEnclaveAdmissionPair {
	enclave := NewEnclaveId()
	return sessionEnclaveAdmissionPair{
		Previous: EnclaveLifecycleTarget{EnclaveId: enclave, Incarnation: 1, SidecarId: old},
		Current:  EnclaveLifecycleTarget{EnclaveId: enclave, Incarnation: 2, SidecarId: current},
		Member:   NewId(), Device: NewId(), Provider: EnclaveProviderCathedral, Loss: NewId(),
	}
}

// Keep a pair of runs on one card, plus an explicitly closed run. A
// predecessor that disappears stops renewing without releasing its lease.
func TestSessionNewIncarnationReopensHeldRuns(t *testing.T) {
	ctx := t.Context()
	runs := []Id{NewId(), NewId(), NewId()}
	writer, first, second := testSessionClaimPair(t, runs[0])
	prior, err := first.openCurrent()
	if err != nil {
		t.Fatal(err)
	}
	next, err := second.openCurrent()
	if err != nil {
		t.Fatal(err)
	}
	pair := testEnclaveSessionPair(prior.device, next.device)
	program := NewId()
	old := AgentCard{SidecarId: prior.device, Name: "builder", AgentId: NewId(), AgentRepo: NewId(),
		Started: first.clock.Now(), Program: program, Model: "test-model"}
	card := old
	card.AgentId, card.SidecarId = NewId(), next.device
	transfers := map[AgentName]enclaveCardTransfer{old.Name: {previous: old, current: card, version: 2}}
	host := &sessionEnclaveSuccessor{vault: next, pair: pair,
		continues: &SessionContinue{harness: &Harness{sessionClaims: second, settings: second.settings}}}
	agents := map[Id]Id{}
	for i, run := range runs {
		writer.server.know(sessionClaimPath(run), sessionEnclaveDirectory+"/"+run.String())
		lease, err := first.acquire(ctx, run)
		if err != nil {
			t.Fatal(err)
		}
		agents[run] = NewId()
		held := &sessionEnclaveRun{
			Format: 1, Network: testNetworkId, Vault: prior.repo.RepoId(), Member: pair.Member,
			Enclave: pair.Previous.EnclaveId, Incarnation: 1, Holder: prior.device, Run: run,
			Claim: sessionEnclaveClaim(lease.claim), Agent: agents[run], Name: old.Name, Card: old.AgentId,
			Started: old.Started, Program: &program, Model: old.Model, Depth: 1, MaxTurnCount: 8,
			Tools: []string{"read"}, Tainted: true, Marks: HarnessMarkLimitedUse | HarnessMarkPrivate,
		}
		version, err := prior.putEnclaveRun(ctx, held, 0, first.settings.SessionEnclaveRunByteCount)
		if err != nil {
			t.Fatal(err)
		}
		lease.enclaveVersion = version
		testSessionClaimSealed(t, writer, lease.claim)
		if i == len(runs)-1 {
			lease.release()
		} else {
			lease.cancel()
			<-lease.done
			lease.stopExpiry()
		}
	}
	firstHeld := host.candidate(ctx, runs[0], transfers)
	secondHeld := host.candidate(ctx, runs[1], transfers)
	if firstHeld == nil || secondHeld == nil || host.candidate(ctx, runs[2], transfers) != nil {
		t.Fatal("the successor did not recover exactly the two open leases")
	}
	if _, err := second.acquireVersion(ctx, runs[0], next, firstHeld.claimVersion); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatalf("took over before one local lease term: %v", err)
	}
	second.clock.(*harnessTestClock).Advance(first.settings.SessionClaimDuration)
	for _, candidate := range []*sessionEnclaveTransfer{firstHeld, secondHeld} {
		held := candidate.held
		spec := held.spec()
		if held.Agent != agents[held.Run] || !held.Tainted || held.Marks != harnessMarkAll ||
			spec.Profile != HarnessProfileEnclave || spec.Program == nil || *spec.Program != program ||
			!slices.Equal(spec.Tools, []string{"read"}) || spec.MaxTurnCount != 8 || spec.Name != "builder" ||
			spec.Instructions != "" || spec.Test != "" || candidate.card.current.AgentRepo != card.AgentRepo {
			t.Fatal("history scope changed at the transfer")
		}
		lease, err := second.acquireVersion(ctx, held.Run, next, candidate.claimVersion)
		if err != nil {
			t.Fatal(err)
		}
		lease.enclaveVersion = candidate.heldVersion
		lease.release()
		if host.candidate(ctx, held.Run, transfers) != nil {
			t.Fatal("a consumed witness was still eligible")
		}
		if _, err := second.acquireVersion(ctx, held.Run, next, candidate.claimVersion); !errors.Is(err, ErrSessionClaimUnavailable) {
			t.Fatal("a stale claim became usable again", err)
		}
	}
}

// The claim can be perfectly valid and the witnessed identity still
// wrong. An attacker cannot substitute a different signer or generation.
func TestSessionEnclaveWitnessRefusals(t *testing.T) {
	ctx := t.Context()
	run := NewId()
	writer, prior, successor := testSessionClaimPair(t, run)
	lease, err := prior.acquire(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	next, err := successor.openCurrent()
	if err != nil {
		t.Fatal(err)
	}
	pair := testEnclaveSessionPair(lease.vault.device, next.device)
	path := sessionEnclaveDirectory + "/" + run.String()
	writer.server.know(path)
	held := sessionEnclaveRun{Format: 1, Network: testNetworkId, Vault: next.repo.RepoId(), Member: pair.Member,
		Enclave: pair.Previous.EnclaveId, Incarnation: 1, Holder: lease.vault.device, Run: run,
		Claim: sessionEnclaveClaim(lease.claim), Agent: NewId(), Name: "writer", Card: NewId(),
		Started: prior.clock.Now(), Model: "test-model", Depth: 1, MaxTurnCount: 4}
	card := AgentCard{SidecarId: held.Holder, AgentId: held.Card, Name: held.Name, Started: held.Started}
	active := card
	active.SidecarId, active.AgentId = next.device, NewId()
	receipt := enclaveCardTransfer{previous: card, current: active, version: 2}
	if !held.matches(pair, receipt, &lease.claim) {
		t.Fatal("valid witness failed")
	}
	for reason, mutate := range map[string]func(*enclaveCardTransfer){
		"retired":    func(r *enclaveCardTransfer) { r.previous.Retired = prior.clock.Now() },
		"new holder": func(r *enclaveCardTransfer) { r.current.SidecarId = NewId() },
		"recycled":   func(r *enclaveCardTransfer) { r.current.AgentId = r.previous.AgentId },
		"renamed":    func(r *enclaveCardTransfer) { r.current.Name = "substitute" },
		"new inbox":  func(r *enclaveCardTransfer) { r.current.AgentRepo = NewId() },
		"moved":      func(r *enclaveCardTransfer) { r.current.Parent = "other" },
		"no receipt": func(r *enclaveCardTransfer) { r.version = 0 },
	} {
		bad := receipt
		mutate(&bad)
		if held.matches(pair, bad, &lease.claim) {
			t.Fatalf("accepted a card with %s", reason)
		}
	}
	for label, change := range map[string]func(*sessionEnclaveRun){
		"another member":    func(h *sessionEnclaveRun) { h.Member = NewId() },
		"another room":      func(h *sessionEnclaveRun) { h.Enclave = NewEnclaveId() },
		"new incarnation":   func(h *sessionEnclaveRun) { h.Incarnation++ },
		"another card":      func(h *sessionEnclaveRun) { h.Card = NewId() },
		"different program": func(h *sessionEnclaveRun) { id := NewId(); h.Program = &id },
		"another scope":     func(h *sessionEnclaveRun) { h.Restricted = true },
		"different run":     func(h *sessionEnclaveRun) { h.Run = NewId() },
		"other lease":       func(h *sessionEnclaveRun) { h.Claim[0] ^= 1 },
	} {
		bad := held
		change(&bad)
		if bad.matches(pair, receipt, &lease.claim) {
			t.Fatalf("accepted %s", label)
		}
	}
	forged := held
	forged.Holder = next.device
	data, err := json.Marshal(&forged)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{data, []byte("{}"), append([]byte(" "), data...)} {
		if _, err := writer.write(t, path, invalid); err != nil {
			t.Fatal(err)
		}
		if _, _, err := next.enclaveRun(ctx, run, successor.settings.SessionEnclaveRunByteCount); !errors.Is(err, ErrSessionClaimUnavailable) {
			t.Fatal("accepted malformed or misattributed bytes", err)
		}
	}
}

// The exact same admission bytes cannot give a later person or a
// withdrawn keeper control over a recorded start.
func TestSessionEnclaveRequiresSignedLossBeforeAdmission(t *testing.T) {
	pair := testEnclaveSessionPair(NewId(), NewId())
	row := func(id Id, at uint64) *bridge.SidecarRow {
		return &bridge.SidecarRow{SidecarId: id.Bytes(), MemberId: pair.Member.Bytes(), Capabilities: configCapabilityEnclave,
			TagIds:     [][]byte{EnclaveTagAtom().Bytes(), EnclaveIdTagAtom(pair.Previous.EnclaveId).Bytes()},
			AdmittedAt: at, AdmissionSigners: [][]byte{pair.Device.Bytes()}}
	}
	old, next := row(pair.Previous.SidecarId, 1), row(pair.Current.SidecarId, 3)
	if pair.admissions(old, next) {
		t.Fatal("accepted overlapping admissions")
	}
	old.RevokedAt = 2
	old.RevokeReason = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED
	if pair.admissions(old, next) {
		t.Fatal("accepted a removal")
	}
	old.RevokeReason = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
	if !pair.admissions(old, next) {
		t.Fatal("lost predecessor and valid successor refused")
	}
	next.AdmissionSigners = [][]byte{NewId().Bytes()}
	if pair.admissions(old, next) {
		t.Fatal("unrelated signer admitted")
	}
	oldState := &EnclaveProvisionState{Step: EnclaveStepRunning, Incarnation: 1, SidecarId: &pair.Previous.SidecarId}
	last := &EnclaveProvisionState{Step: EnclaveStepAdmitted, Incarnation: 2, SidecarId: &pair.Current.SidecarId, Bootstrap: []byte("test admission")}
	file := &EnclaveSettingsFile{Role: "agents", Incarnations: []*EnclaveProvisionState{oldState, last}}
	for _, mode := range []uint32{EnclaveStartPerson, EnclaveStartKeeper} {
		key, err := EnclaveStartEffectKey(mode, last.Bootstrap)
		if err != nil {
			t.Fatal(err)
		}
		last.EffectKey = enclaveWireKey(key[:])
		file.Keeper = nil
		if sessionEnclaveRestart(file, pair.Device) != (mode == EnclaveStartPerson) {
			t.Fatal("wrong authority for an unassigned keeper", mode)
		}
		file.Keeper = &pair.Device
		if !sessionEnclaveRestart(file, pair.Device) {
			t.Fatal("admitted successor unavailable", mode)
		}
	}
	last.Incarnation++
	if sessionEnclaveRestart(file, pair.Device) {
		t.Fatal("skipped generation admitted")
	}
}

// The observation must have the authenticated writer, exact machine,
// typed event and provider. Another stop reason defeats the transfer.
func TestSessionEnclaveLossIsIndependentOfRevocation(t *testing.T) {
	pair := testEnclaveSessionPair(NewId(), NewId())
	vault := NewId()
	event := func(kind, cause uint32) *RecordReadEntry {
		t.Helper()
		body, err := proto.Marshal(&protocol.EnclaveEntryBody{
			EnclaveId: pair.Previous.EnclaveId.Bytes(), Incarnation: pair.Previous.Incarnation,
			SidecarId: pair.Previous.SidecarId.Bytes(), Provider: pair.Provider, Event: kind, Cause: cause,
			Role: uint32(protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS),
		})
		if err != nil {
			t.Fatal(err)
		}
		id := NewId()
		header := &protocol.RecordHeader{LogId: vault.Bytes(), EntryId: id.Bytes(), WriterSidecarId: pair.Device.Bytes(),
			Source: uint32(RecordSourceObserved), Kind: uint32(RecordKindEnclave)}
		return &RecordReadEntry{EntryId: id, LogId: vault, Header: &StoredRecordHeader{Header: header},
			Body: body, State: RecordEntryLive}
	}
	writer := func(id Id) bool { return id == pair.Device }
	loss := event(enclaveRecordLost, enclaveRecordLoss)
	if id, ok := pair.observedLoss([]*RecordReadEntry{loss}, vault, writer); !ok || id != loss.EntryId {
		t.Fatal("verified loss missing")
	}
	for _, events := range [][]*RecordReadEntry{nil, {event(enclaveRecordLost, enclaveRecordPerson)},
		{loss, event(enclaveRecordStop, enclaveRecordBalance)}, {loss, event(enclaveRecordStop, enclaveRecordPerson)}} {
		if _, ok := pair.observedLoss(events, vault, writer); ok {
			t.Fatal("missing or conflicting loss accepted")
		}
	}
	for _, change := range []func(*RecordReadEntry){
		func(entry *RecordReadEntry) { entry.Body = nil },
		func(entry *RecordReadEntry) { entry.BodyInvalid = true },
		func(entry *RecordReadEntry) { entry.BodyGeneric = true },
		func(entry *RecordReadEntry) { entry.Flagged = true },
		func(entry *RecordReadEntry) { entry.EntryId = NewId() },
		func(entry *RecordReadEntry) { entry.Header.Header.Source = uint32(RecordSourceAgent) },
	} {
		uncertain := event(enclaveRecordLost, enclaveRecordLoss)
		change(uncertain)
		for _, entries := range [][]*RecordReadEntry{{loss, uncertain}, {uncertain, loss}} {
			if _, ok := pair.observedLoss(entries, vault, writer); ok {
				t.Fatal("a valid loss hid an uncertain observation")
			}
		}
	}
	// one whose writer's right was not judged is no witness, and its stop still counts
	uncheckedLoss := event(enclaveRecordLost, enclaveRecordLoss)
	uncheckedLoss.EntryId, uncheckedLoss.Right = Id{}, RecordEntryRightUnchecked
	if id, ok := pair.observedLoss([]*RecordReadEntry{uncheckedLoss, loss}, vault, writer); !ok || id != loss.EntryId {
		t.Fatal("an unchecked loss hid the verified one")
	}
	if _, ok := pair.observedLoss([]*RecordReadEntry{uncheckedLoss}, vault, writer); ok {
		t.Fatal("an unchecked loss accepted")
	}
	uncheckedStop := event(enclaveRecordStop, enclaveRecordPerson)
	uncheckedStop.Right = RecordEntryRightVouched
	if _, ok := pair.observedLoss([]*RecordReadEntry{loss, uncheckedStop}, vault, writer); ok {
		t.Fatal("a loss accepted over an unchecked stop")
	}
	loss.Header.Header.WriterSidecarId = NewId().Bytes()
	if _, ok := pair.observedLoss([]*RecordReadEntry{loss}, vault, writer); ok {
		t.Fatal("wrong signer accepted")
	}
}

// A recorder failure cannot keep the old device live. Silence does not
// call either the recorder or the revocation path.
func TestEnclaveLossRecordFailureStillRevokes(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	world.keeper.recordLoss = func(ctx context.Context, target EnclaveLifecycleTarget, stop EnclaveStopRecord) error {
		if target.EnclaveId != world.enclaveId || stop.Cause != EnclaveStopLoss {
			t.Fatal("changed loss subject")
		}
		world.effects = append(world.effects, "record")
		return context.DeadlineExceeded
	}
	world.facts.LastSeen = world.clock.Now().Add(-24 * time.Hour)
	if _, err := world.keeper.Housekeep(t.Context(), world.enclaveId); err != nil || len(world.effects) != 0 {
		t.Fatal("silence treated as loss", err)
	}
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	world.facts.ProviderLost = true
	if _, err := world.keeper.Housekeep(t.Context(), world.enclaveId); err != nil ||
		!slices.Equal(world.effects, []string{"record", "revoke", "start"}) {
		t.Fatal("lost record blocked independent revocation", world.effects, err)
	}
}
