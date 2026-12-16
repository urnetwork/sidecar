//go:build !ios_extension && !sidecar_http && !js

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A fixture host sharing its enrolled state and OS key store between the app and its next fill request.
type memberFillHost struct {
	store    sidecar.SidecarStore
	keyStore sidecar.SidecarKeyStore
	cold     bool
}

func (self *memberFillHost) Store() sidecar.SidecarStore       { return self.store }
func (self *memberFillHost) KeyStore() sidecar.SidecarKeyStore { return self.keyStore }
func (self *memberFillHost) TokenSource() sidecar.SidecarTokenSource {
	return nil
}
func (self *memberFillHost) HostCredentialStores() []sidecar.SidecarHostCredentialStore {
	return nil
}
func (self *memberFillHost) SidecarForegroundSettings() sidecar.SidecarForegroundSettings {
	return sidecar.SidecarForegroundSettings{ForegroundOnly: self.cold, InitiallyPaused: self.cold}
}

// Lets the injected time reach a fill's deadline while the grant's timer callback is still waiting to run.
type memberFillClock struct {
	*sidecartest.FakeClock
	heldUntil time.Time
	due       chan func()
}

func (self *memberFillClock) AfterFuncAt(at time.Time, callback func()) func() bool {
	if at.Equal(self.heldUntil) {
		return self.FakeClock.AfterFuncAt(at, func() {
			select {
			case self.due <- callback:
			default:
				callback()
			}
		})
	}
	return self.FakeClock.AfterFuncAt(at, callback)
}

// A cold fill can read its own persisted vault and TOTP once the member replica verifies its policy, even when Mail's
// first pass had no reader. Another window keeps the generation running when the first read's deadline passes.
func TestMemberForegroundColdFillReadsPersistedVault(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	// the exchange catches the gate up before it judges, so the key client's sync of the mailbox the owner creates
	// rides out no invalid_scope on the Net's still clock holding the repo's flow lock (testUrHostedEnginesSettings)
	engines := enginenet.NewEngines(t, net, testUrHostedEnginesSettings())
	prepared, err := net.StartSidecar("fill", nil)
	if err != nil {
		t.Fatal(err)
	}
	prepared.Close()
	backend, keyStore := sidecar.NewSidecarMemoryBackend(), sidecar.NewSidecarMemoryKeyStore()
	const fillMillis = 197
	clock := &memberFillClock{
		FakeClock: net.Clock(), heldUntil: net.Clock().Now().Add(fillMillis * time.Millisecond), due: make(chan func(), 1),
	}
	open := func(networkId *sidecar.Id, cold bool) (*sidecar.Sidecar, *sidecar.SidecarInstance) {
		t.Helper()
		settings := *prepared.Settings
		if cold {
			settings.Clock = clock
		}
		instance, err := sidecar.NewSidecarInstance(ctx, &sidecar.SidecarInstanceArgs{
			Backend: backend, KeyStore: keyStore, Settings: &settings,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(instance.Close)
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		host := &memberFillHost{store: instance.Store(networkId), keyStore: keyStore, cold: cold}
		running, err := sidecar.NewSidecar(ctx, host, nil, &settings)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), urTestTimeout)
			defer cancel()
			if err := running.CloseAndWait(closeCtx); err != nil {
				t.Error(err)
			}
		})
		return running, instance
	}
	warm, instance := open(nil, false)
	if err := sidecartest.AwaitSidecarState(ctx, warm, sidecar.SidecarStateUnenrolled); err != nil {
		t.Fatal(err)
	}
	networkId, memberId := sidecar.NewId(), sidecar.NewId()
	key := prepared.Api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: networkId})
	if err := warm.Enroll(ctx, &sidecar.SidecarEnrollCredential{AuthKey: key}); err != nil {
		t.Fatal(err)
	}
	if err := sidecartest.AwaitSidecarState(ctx, warm, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}
	keys, err := urDaemonGkmClient(warm)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engines.Bootstrap(ctx, &enginenet.BootstrapArgs{Sidecar: warm, Gkm: keys, OwnerMemberId: memberId}, nil); err != nil {
		t.Fatal(err)
	}
	follower := startUrConfigFollower(warm, sidecar.NewNoopLogger())
	if follower == nil {
		t.Fatal("the fixture did not start its config follower")
	}
	if _, err := follower.WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := engines.CreateRepo(ctx, &enginenet.CreateRepoArgs{
		Sidecar: warm, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_MAILBOX, OwnerMemberId: &memberId,
	}); err != nil {
		t.Fatal(err)
	}
	engine := follower.AclEngine()
	if !engine.State().ConsentedFor(warm.Identity().SidecarId, memberId) {
		t.Fatal("the fixture owner cannot use its vault")
	}
	evs, err := urDaemonEvsClient(warm)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := warm.Mail()
	if err != nil {
		t.Fatal(err)
	}
	ordinaryCtx, finishOrdinaryRead, checkOrdinaryRead, err := writer.ForegroundFillReadContext(ctx)
	if err != nil || ordinaryCtx != ctx || checkOrdinaryRead() != nil {
		t.Fatalf("a continuous host was subject to a fill check: %v", err)
	}
	finishOrdinaryRead()
	writer.Bind(&sidecar.MailBinding{Evs: evs, Engine: engine})
	totp := &protocol.VaultTotp{
		Secret: []byte("12345678901234567890"), Algorithm: protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA1, Digits: 6, Period: 30,
	}
	const title, origin = "example.org", "https://example.org"
	entry, err := writer.PutVaultEntry(ctx, &protocol.VaultEntry{Title: title, Urls: []string{origin}, Totp: totp})
	if err != nil {
		t.Fatal(err)
	}
	entryId, err := sidecar.IdFromBytes(entry.GetEntryId())
	if err != nil {
		t.Fatal(err)
	}
	if err := warm.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	instance.Close()

	cold, _ := open(&networkId, true)
	if err := sidecartest.AwaitSidecarState(ctx, cold, sidecar.SidecarStateOffline); err != nil {
		t.Fatal(err)
	}
	mailSettings := sidecar.DefaultMailSettings()
	mailSettings.UnboundCheckInterval = 7*time.Second + 123*time.Millisecond
	reader, err := cold.MailWith(mailSettings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cold.StartMail(); err != nil {
		t.Fatal(err)
	}
	if !cold.ForegroundPaused() {
		t.Fatal("a cold provider admitted work before the OS grant")
	}
	if _, _, _, err := reader.ForegroundFillReadContext(ctx); !errors.Is(err, sidecar.ErrMailUnbound) {
		t.Fatalf("a cold provider admitted a read without a grant: %v", err)
	}
	started := clock.Now()
	ended, release, err := cold.OpenForegroundWindow(sidecar.SidecarWindowFill, fillMillis)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// The first partial bind signals a change. Wait for the following pass too, when Mail actually parks on its timer.
	// The short fill cannot reach that timer before the target read asks for the verified binding.
	retryAt := started.Add(mailSettings.UnboundCheckInterval)
	for {
		pending, changed := clock.WatchTimers()
		retries := 0
		for _, at := range pending {
			if at.Equal(retryAt) {
				retries++
			}
		}
		if 2 <= retries {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("Mail did not settle into its unbound wait: %v", ctx.Err())
		case <-changed:
		}
	}
	if _, err := cold.OpenMemberReplica(ctx); err != nil {
		t.Fatal(err)
	}
	readCtx, finishRead, checkRead, err := reader.ForegroundFillReadContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer finishRead()
	entries, err := reader.VaultEntries(readCtx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("the cold fill did not list its persisted vault: %v", err)
	}
	listed := entries[0]
	if foundId, err := sidecar.IdFromBytes(listed.GetEntryId()); err != nil || foundId != entryId ||
		len(listed.GetUrls()) != 1 || listed.GetUrls()[0] != origin {
		t.Fatal("the cold fill could not discover its entry by origin")
	}
	read, err := reader.VaultEntry(readCtx, entryId)
	if err != nil || read.GetTitle() != title {
		t.Fatalf("the cold fill did not read its persisted entry: %v", err)
	}
	codes, err := reader.OneTimeCodes(readCtx, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	want, until, err := sidecar.MailTotpCode(totp, started)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 1 || codes[0].EntryId != entryId || codes[0].Source != sidecar.MailOneTimeCodeTotp || codes[0].Code != want || !codes[0].Until.Equal(until) {
		t.Fatal("the cold fill did not compute its persisted entry's code")
	}
	if err := checkRead(); err != nil {
		t.Fatalf("the current fill could not publish its data: %v", err)
	}
	if !clock.Now().Equal(started) {
		t.Fatal("the fill needed a later Mail pass")
	}
	_, releaseOverlap, err := cold.OpenForegroundWindow(sidecar.SidecarWindowFill, 2*fillMillis)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseOverlap()
	clock.Advance(fillMillis * time.Millisecond)
	var expire func()
	select {
	case expire = <-clock.due:
	default:
		t.Fatal("the first grant's expiry was not held by the clock")
	}
	select {
	case <-ended:
		t.Fatal("the grant callback ran before the test released it")
	default:
	}
	if readCtx.Err() != nil || cold.ForegroundPaused() {
		t.Fatal("the fixture lost the read context or generation before the synchronous check")
	}
	if err := checkRead(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the first fill could publish after its deadline: %v", err)
	}
	_, finishOverlapRead, checkOverlapRead, err := reader.ForegroundFillReadContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer finishOverlapRead()
	if err := checkOverlapRead(); err != nil {
		t.Fatalf("a new read could not use the later grant: %v", err)
	}
	expire()
	select {
	case <-ended:
	case <-ctx.Done():
		t.Fatal("the first grant did not end at its budget")
	}
	select {
	case <-readCtx.Done():
	case <-ctx.Done():
		t.Fatal("the read kept the overlapping grant's time")
	}
	if cold.ForegroundPaused() {
		t.Fatal("ending the first fill stopped the overlapping grant")
	}
	if err := cold.CloseAndWait(ctx); err != nil || !cold.ForegroundPaused() {
		t.Fatalf("closing the fill provider kept its app role running: %v", err)
	}
}
