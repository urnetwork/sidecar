// Lease ticket keys at T2 (owner decision 821, D-SOCK-23), on FakeSocketStore and FakeSocketGate: a registration's
// answer gives each ok entry its lease's ticket_key, the same at each heartbeat and a fresh one once the store lost
// the lease; a Find MACs each ticket under its picked lease's key, and gives no ticket for a lease that holds none;
// and a failed ticket counts only while its MAC holds under the key its lease holds now, so after a lost lease it is
// unverified, and a true signature beside a false MAC moves nothing.

package socketsservice_test

import (
	"bytes"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/socketsservice"
)

// One whole-set page of registrations as listener under setVersion, every status required ok: each entry's lease
// key by its name key.
func (self *testSocketProcess) registerKeyed(listener *testSocketSidecar, setVersion uint64, registrations ...*sidecar.SocketRegistration) map[string][]byte {
	self.world.t.Helper()
	sorted := testSocketSortRegistrations(registrations)
	code, result := self.register(listener.token, &sidecar.SocketRegistrationsArgs{SetVersion: setVersion, Registrations: sorted})
	if code != http.StatusOK || result.Error != nil || len(result.LeaseTicketKeys) != len(sorted) {
		self.world.t.Fatalf("registration answered %d, %+v", code, result)
	}
	leaseKeys := map[string][]byte{}
	for index, registration := range sorted {
		if result.Statuses[index] != sidecar.SocketRegistrationStatusOk {
			self.world.t.Fatalf("entry %d answered %s", index, result.Statuses[index])
		}
		if len(result.LeaseTicketKeys[index]) != sidecar.SocketTicketKeyByteCount {
			self.world.t.Fatalf("entry %d's lease key is %d bytes", index, len(result.LeaseTicketKeys[index]))
		}
		leaseKeys[string(registration.NameKey())] = result.LeaseTicketKeys[index]
	}
	return leaseKeys
}

// The scene's name's live leases, as the store holds them.
func (self *testSocketFindScene) leases(t *testing.T) []*socketsservice.SocketStoreListener {
	t.Helper()
	listed, err := self.world.fakeStore.ListListeners(self.world.ctx, self.networkId, self.listeners[0].blindedRegistration(t, self.nameToken).NameKey())
	if err != nil {
		t.Fatal(err)
	}
	return listed
}

// The answer gives each ok entry its own 32-byte key and a refused one none; a heartbeat gives the same keys; a lease
// the store lost takes a fresh key at the next page, while a new listen of a name takes one at once.
func TestSocketRegistrationsGiveEachLeaseItsTicketKey(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	networkId := testSocketId()
	listener := world.newSidecar(networkId)
	first := testSocketTokenPath(t, 1)
	second := testSocketTokenPath(t, 1)
	refused := testSocketTokenPath(t, 1)
	process.gate.SetIdentityKey(networkId, listener.sidecarId, listener.publicKey())
	process.gate.AllowListen(networkId, listener.sidecarId, first, testSocketGrant("listen"))
	process.gate.AllowListen(networkId, listener.sidecarId, second, testSocketGrant("listen"))
	process.gate.Load(networkId)
	firstRegistration := listener.blindedRegistration(t, first)
	secondRegistration := listener.blindedRegistration(t, second)

	// a refused entry beside the two: none for it
	withRefused := testSocketSortRegistrations([]*sidecar.SocketRegistration{
		firstRegistration, secondRegistration, listener.blindedRegistration(t, refused),
	})
	code, result := process.register(listener.token, &sidecar.SocketRegistrationsArgs{SetVersion: 1, Registrations: withRefused})
	if code != http.StatusOK || result.Error != nil || len(result.LeaseTicketKeys) != 3 {
		t.Fatalf("answered %d, %+v", code, result)
	}
	keys := map[string][]byte{}
	for index, registration := range withRefused {
		ok := result.Statuses[index] == sidecar.SocketRegistrationStatusOk
		if ok != !bytes.Equal(registration.NameToken, refused) {
			t.Fatalf("entry %d answered %s", index, result.Statuses[index])
		}
		if ok && len(result.LeaseTicketKeys[index]) != sidecar.SocketTicketKeyByteCount || !ok && len(result.LeaseTicketKeys[index]) != 0 {
			t.Fatalf("entry %d, %s, has a key of %d bytes", index, result.Statuses[index], len(result.LeaseTicketKeys[index]))
		}
		keys[string(registration.NameKey())] = result.LeaseTicketKeys[index]
	}
	firstKey, secondKey := keys[string(firstRegistration.NameKey())], keys[string(secondRegistration.NameKey())]
	if bytes.Equal(firstKey, secondKey) {
		t.Fatal("two leases share a key")
	}

	// a heartbeat: the same keys
	world.clock.Advance(15 * time.Second)
	heartbeat := process.registerKeyed(listener, 2, firstRegistration, secondRegistration)
	if !bytes.Equal(heartbeat[string(firstRegistration.NameKey())], firstKey) || !bytes.Equal(heartbeat[string(secondRegistration.NameKey())], secondKey) {
		t.Fatal("a heartbeat changed a lease's key")
	}

	// a new listen of the first name: a fresh key for it alone
	relisten := listener.blindedRegistration(t, first)
	relistened := process.registerKeyed(listener, 3, relisten, secondRegistration)
	if bytes.Equal(relistened[string(relisten.NameKey())], firstKey) || !bytes.Equal(relistened[string(secondRegistration.NameKey())], secondKey) {
		t.Fatal("a new listen kept its old key, or another lease lost its own")
	}

	// the store lost every lease: the next page gives fresh keys
	world.fakeStore.Wipe()
	world.clock.Advance(15 * time.Second)
	lost := process.registerKeyed(listener, 4, relisten, secondRegistration)
	if bytes.Equal(lost[string(relisten.NameKey())], relistened[string(relisten.NameKey())]) || bytes.Equal(lost[string(secondRegistration.NameKey())], secondKey) {
		t.Fatal("a lost lease kept its key")
	}
}

// Each ticket a Find gives, primary and backup, is MACed under its own listener's lease key, which admits it, and
// under no other listener's; its evidence verifies under the published key as before.
func TestSocketFindMacsEachTicketUnderItsLeaseKey(t *testing.T) {
	scene := newTestSocketFindScene(t, 2)
	world := scene.world
	process := scene.process
	// the key each listener's lease holds, which the scene's registration answered it
	leaseKeys := map[connect.Id][]byte{}
	for _, stored := range scene.leases(t) {
		leaseKeys[stored.Candidate.ListenerClientId] = stored.TicketKey
	}
	for _, listener := range scene.listeners {
		if len(leaseKeys[listener.clientId]) != sidecar.SocketTicketKeyByteCount {
			t.Fatalf("a listener's lease holds a key of %d bytes", len(leaseKeys[listener.clientId]))
		}
	}

	code, result := process.find(scene.dialer.token, scene.findArgs())
	if code != http.StatusOK || result.Error != nil || result.Primary == nil || result.Backup == nil {
		t.Fatalf("answered %d, %+v", code, result)
	}
	nowMillis := uint64(world.clock.Now().UnixMilli())
	for _, findTicket := range []*sidecar.SocketFindTicket{result.Primary, result.Backup} {
		ticket := world.verifyTicket(findTicket)
		own := leaseKeys[scene.listenerOf(t, ticket.GetListenerClientId()).clientId]
		if _, err := sidecar.AdmitSocketTicket(findTicket.Ticket, [][]byte{own}, world.ticketKeys.VerifyKeys(), nowMillis); err != nil {
			t.Fatalf("a ticket under its own lease's key: %v", err)
		}
		for clientId, other := range leaseKeys {
			if bytes.Equal(clientId.Bytes(), ticket.GetListenerClientId()) {
				continue
			}
			if _, err := sidecar.AdmitSocketTicket(findTicket.Ticket, [][]byte{other}, world.ticketKeys.VerifyKeys(), nowMillis); !errors.Is(err, sidecar.ErrSocketTicketMac) {
				t.Fatalf("a ticket under another lease's key: %v", err)
			}
		}
	}
}

// A lease that holds no ticket_key, as one written before keys were kept, takes no ticket: a Find whose only listener
// is keyless answers unavailable and signs nothing; its next heartbeat gives it a key, and the Find after signs.
func TestSocketFindGivesNoTicketForAKeylessLease(t *testing.T) {
	scene := newTestSocketFindScene(t, 1)
	world := scene.world
	process := scene.process
	listener := scene.listeners[0]
	registration := listener.blindedRegistration(t, scene.nameToken)
	// the store loses the lease, and an old writer puts it back with no key
	world.fakeStore.Wipe()
	sidecarId := listener.sidecarId
	if _, err := world.fakeStore.ApplyPage(world.ctx, &socketsservice.SocketStorePage{
		NetworkId:        scene.networkId,
		ListenerClientId: listener.clientId,
		SetVersion:       1,
		PolicyVersion:    scene.position,
		SidecarId:        &sidecarId,
		Registrations:    []*sidecar.SocketRegistration{registration},
	}); err != nil {
		t.Fatal(err)
	}
	signed := process.service.SignedTicketCount()
	code, result := process.find(scene.dialer.token, scene.findArgs())
	if code != http.StatusOK || result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeUnavailable || result.Primary != nil {
		t.Fatalf("a keyless lease's Find answered %d, %+v", code, result)
	}
	if count := process.service.SignedTicketCount() - signed; count != 0 {
		t.Fatalf("%d tickets signed for a keyless lease", count)
	}

	world.clock.Advance(15 * time.Second)
	leaseKeys := process.registerKeyed(listener, 2, registration)
	code, result = process.find(scene.dialer.token, scene.findArgs())
	if code != http.StatusOK || result.Error != nil || result.Primary == nil {
		t.Fatalf("after the heartbeat answered %d, %+v", code, result)
	}
	if !sidecar.SocketTicketMacHolds(result.Primary.Ticket, leaseKeys[string(registration.NameKey())]) {
		t.Fatal("the ticket is not MACed under the key the heartbeat gave")
	}
}

// §9.6's failed tickets under D-SOCK-23: a report whose evidence verifies but whose MAC does not hold under its
// lease's key is dropped; a holder's true report counts; and once the store lost the lease, which its next heartbeat
// writes with a fresh key, the same report goes unverified and moves nothing.
func TestSocketFindJudgesFailedTicketsByTheLeaseKey(t *testing.T) {
	scene := newTestSocketFindScene(t, 2)
	world := scene.world
	process := scene.process
	stored := scene.leases(t)
	code, result := process.find(scene.dialer.token, scene.findArgs())
	if code != http.StatusOK || result.Error != nil {
		t.Fatalf("answered %d, %+v", code, result)
	}
	report := func(ticketBytes []byte) {
		t.Helper()
		args := scene.findArgs()
		args.FailedTickets = []*sidecar.SocketFailedTicket{{Ticket: ticketBytes, Reason: sidecar.SocketFailedReasonTimeout}}
		if code, answer := process.find(scene.dialer.token, args); code != http.StatusOK || answer.Error != nil {
			t.Fatalf("a report answered %d, %+v", code, answer)
		}
	}
	counted := func() (float64, float64, float64) {
		return process.host.Metrics.Value("urnetwork_sockets_failure_reports_total", "timeout"),
			process.host.Metrics.Value("urnetwork_sockets_failure_reports_total", "dropped"),
			process.host.Metrics.Value("urnetwork_sockets_exclusions_total")
	}

	// the true signature, the MAC's last byte changed: its evidence verifies, its MAC does not
	falseMac := bytes.Clone(result.Primary.Ticket)
	falseMac[len(falseMac)-1] ^= 0x01
	if _, err := sidecar.VerifySocketTicket(falseMac, world.ticketKeys.VerifyKeys(), uint64(world.clock.Now().UnixMilli())); err != nil {
		t.Fatalf("the false MAC's evidence should verify, so the MAC is what drops it: %v", err)
	}
	report(falseMac)
	if timeouts, dropped, excluded := counted(); timeouts != 0 || dropped != 1 || excluded != 0 {
		t.Fatalf("a false MAC: %v counted, %v dropped, %v excluded", timeouts, dropped, excluded)
	}

	// the store loses the leases, and each listener's next heartbeat of the same listen writes its lease again under a
	// fresh key: the true report is now unverified
	world.fakeStore.Wipe()
	for _, lease := range stored {
		listener := scene.listenerOf(t, lease.Candidate.ListenerClientId.Bytes())
		process.registerOk(listener, 2, lease.Registration)
	}
	for _, lease := range scene.leases(t) {
		for _, before := range stored {
			if before.Candidate.ListenerClientId == lease.Candidate.ListenerClientId &&
				(*before.Registration.ListenId != *lease.Registration.ListenId || bytes.Equal(before.TicketKey, lease.TicketKey)) {
				t.Fatal("a lease written again is not the same listen under a fresh key")
			}
		}
	}
	report(result.Primary.Ticket)
	if timeouts, dropped, _ := counted(); timeouts != 0 || dropped != 2 {
		t.Fatalf("after a lost lease: %v counted, %v dropped", timeouts, dropped)
	}

	// a true report under the lease's own key counts, and excludes that listener for this dialer
	code, result = process.find(scene.dialer.token, scene.findArgs())
	if code != http.StatusOK || result.Error != nil {
		t.Fatalf("answered %d, %+v", code, result)
	}
	failedListener := world.verifyTicket(result.Primary).GetListenerClientId()
	report(result.Primary.Ticket)
	if timeouts, dropped, excluded := counted(); timeouts != 1 || dropped != 2 || excluded == 0 {
		t.Fatalf("a true report: %v counted, %v dropped, %v excluded", timeouts, dropped, excluded)
	}
	_, answer := process.find(scene.dialer.token, scene.findArgs())
	if answer == nil || answer.Error != nil || bytes.Equal(world.verifyTicket(answer.Primary).GetListenerClientId(), failedListener) {
		t.Fatalf("the reported listener is still the primary: %+v", answer)
	}
}

// A read may return just before Redis loses a lease and a heartbeat restores
// the same listen_id under a fresh key. The replacement cannot be excluded by
// the previous lease's report, even though the read verified it (QD-2052).
func TestSocketFindRechecksTheReportedLeaseAtPick(t *testing.T) {
	scene := newTestSocketFindScene(t, 2)
	world := scene.world
	stored := scene.leases(t)
	find := func(failed ...*sidecar.SocketFailedTicket) *sidecar.SocketFindResult {
		t.Helper()
		args := scene.findArgs()
		args.FailedTickets = failed
		picks := world.fakeStore.OpCount("Pick")
		reads := world.fakeStore.OpCount("LeaseTicketKeys")
		code, result := scene.process.find(scene.dialer.token, args)
		if code != http.StatusOK || result.Error != nil || result.Primary == nil {
			t.Fatalf("Find answered %d, %+v", code, result.Error)
		}
		if count := world.fakeStore.OpCount("Pick") - picks; count != 1 {
			t.Fatalf("Find made %d picks", count)
		}
		if count := world.fakeStore.OpCount("LeaseTicketKeys") - reads; count != min(1, len(failed)) {
			t.Fatalf("Find made %d lease reads for %d failed tickets", count, len(failed))
		}
		return result
	}
	report := func(answer *sidecar.SocketFindResult) *sidecar.SocketFailedTicket {
		return &sidecar.SocketFailedTicket{Ticket: answer.Primary.Ticket, Reason: sidecar.SocketFailedReasonTimeout}
	}

	original := find()
	if original.Backup == nil {
		t.Fatal("expected two listeners")
	}
	world.store.afterLeaseRead = func() error {
		return errors.New("lost the lease read")
	}
	if answer := find(report(original)); answer.Backup == nil {
		t.Fatal("a failed read excluded a listener")
	}

	replaced := false
	world.store.afterLeaseRead = func() error {
		world.fakeStore.Wipe()
		for _, lease := range stored {
			listener := scene.listenerOf(t, lease.Candidate.ListenerClientId.Bytes())
			scene.process.registerOk(listener, 2, lease.Registration)
		}
		replaced = true
		return nil
	}
	answer := find(report(original))
	if !replaced || answer.Backup == nil || scene.process.host.Metrics.Value("urnetwork_sockets_exclusions_total") != 0 {
		t.Fatal("the replacement inherited a report against the previous lease")
	}
	world.store.afterLeaseRead = nil
	if next := find(report(answer)); next.Backup != nil || scene.process.host.Metrics.Value("urnetwork_sockets_exclusions_total") != 1 {
		t.Fatal("the current lease's report did not exclude its listener")
	}
}
