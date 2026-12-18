//go:build !sidecar_http && !sidecar_page && !ios_extension

// The held store's authenticator, revocation reader and peer classifier (§11.13.1's caller row, D-EVS-74, §8.12) on
// TEAM's log, as acl_exchange_test.go's network holds it: an admitted sidecar's Principal carries exactly the scopes
// §7.8's exchange grants when each scope is asked alone, past the exchange's 64 a request; a revoked, parked,
// suspended or expired sidecar is refused, and one admitted under another key; an unadmitted client gets its own
// member's recovery wraps at gkm alone, on the network store, and another island's member device nothing; the
// revocation reader voids a Principal once the state no longer admits its sidecar or holds its member; the scopes are
// cached per sidecar and position; and the classes. Internal, since the network is the config tests' own.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A clock a test sets. The authenticator reads Now alone.
type storageAuthTestClock struct {
	stateLock sync.Mutex
	now       time.Time
}

func (self *storageAuthTestClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

func (self *storageAuthTestClock) After(timeout time.Duration) <-chan time.Time {
	return make(chan time.Time)
}

func (self *storageAuthTestClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	return func() bool { return true }
}

func (self *storageAuthTestClock) set(now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = now
}

// The store's gate as a test holds it: the net's newest state, or none.
type storageAuthTestStates struct {
	stateLock    sync.Mutex
	snapshot     *AclGateSnapshot
	changedCount int
}

func (self *storageAuthTestStates) State(networkId Id) (*AclGateSnapshot, AclGateStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.snapshot == nil || self.snapshot.Config.NetworkId() != networkId {
		return nil, AclGateUnknown
	}
	return self.snapshot, AclGateLoaded
}

func (self *storageAuthTestStates) Changed(networkId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.changedCount += 1
}

// Holds state as the gate's newest.
func (self *storageAuthTestStates) install(t *testing.T, state *ConfigState) {
	t.Helper()
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.snapshot = &AclGateSnapshot{Pin: state.Pin(), Config: state, Acl: acl}
}

// The exchange's network with 40 more repos its members write, so a sidecar's scopes pass the exchange's 64.
type storageAuthTestNet struct {
	*aclExchangeNet
	states        *storageAuthTestStates
	clock         *storageAuthTestClock
	networkStore  bool
	classifier    *StoragePeerClassifier
	authenticator *StorageAuthenticator
}

func newStorageAuthTestNet(t *testing.T) *storageAuthTestNet {
	net := &storageAuthTestNet{
		aclExchangeNet: newAclExchangeNet(t),
		states:         &storageAuthTestStates{},
		clock:          &storageAuthTestClock{},
	}
	net.withAclRows(func(rows *protocol.AclRows) {
		for i := 0; i < 40; i += 1 {
			repoId := NewId()
			rows.Repos = append(rows.Repos, &protocol.AclRepo{RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
			rows.Rules[0].Targets = append(rows.Rules[0].Targets, &protocol.AclTarget{RepoId: repoId.Bytes()})
		}
	})
	net.clock.set(time.UnixMilli(net.timeMs))
	net.classifier = NewStoragePeerClassifier(net.networkId, net.states, net.clock, &StoragePeerClassifierDeps{
		NetworkStore: func(state *ConfigState) bool { return net.networkStore },
	})
	net.authenticator = NewStorageAuthenticator(net.networkId, net.classifier, net.clock, nil)
	net.sync(t)
	return net
}

// The gate takes the net's newest state.
func (self *storageAuthTestNet) sync(t *testing.T) {
	t.Helper()
	self.states.install(t, self.log.State())
}

// A device's peer, its Hello binding the device's key.
func (self *storageAuthTestNet) peer(device testConfigDevice) *StoragePeer {
	return &StoragePeer{
		NetworkId:         self.networkId,
		ClientId:          testConfigId("client of " + device.sidecarId.String()),
		SidecarId:         device.sidecarId,
		IdentityPublicKey: device.publicKey(),
		MemberId:          device.memberId,
	}
}

// What the authenticator answers peer at audience.
func (self *storageAuthTestNet) authenticate(peer *StoragePeer, audience string) (*Principal, error) {
	return self.authenticator.Authenticate(WithStoragePeer(context.Background(), peer), audience, "any jwt, unread")
}

// The exchange's grant when each scope is asked alone, the config's admin only for a config writer from base 1:
// server's ProjectionExchangeScopeSource.Grant and enginenet's exchange, one scope a request.
func (self *storageAuthTestNet) exchangeOneByOne(t *testing.T, sidecarId Id, audience AclTokenAudience) []string {
	t.Helper()
	state := self.log.State()
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	configAdmin := state.Base() != nil && state.IsConfigWriter(sidecarId)
	granted := []string{}
	for _, repoId := range acl.RepoIds() {
		for _, role := range []string{"deposit", "r", "rw", "admin"} {
			if repoId == self.configId && role == "admin" && !configAdmin {
				continue
			}
			scope := aclExchangeScope(repoId, role)
			grant, err := AclExchangeScopes(state, &AclExchangeRequest{SidecarId: sidecarId, Audience: audience, Scopes: []string{scope}, Now: self.clock.Now()})
			if err != nil {
				t.Fatal(err)
			}
			granted = append(granted, grant.Scopes...)
		}
	}
	return granted
}

func TestStorageAuthScopesEqualTheExchangesOneByOne(t *testing.T) {
	net := newStorageAuthTestNet(t)
	state := net.log.State()
	for _, device := range []testConfigDevice{net.owner, net.phone, net.readOnly, net.ephemeral} {
		for _, audience := range []string{"evs", "gkm"} {
			peer := net.peer(device)
			principal, err := net.authenticate(peer, audience)
			if err != nil {
				t.Fatalf("%s at %s: %v", device.sidecarId, audience, err)
			}
			aclAudience, _ := storageAuthAudience(audience)
			want := net.exchangeOneByOne(t, device.sidecarId, aclAudience)
			if !slices.Equal(principal.Scopes, want) {
				t.Fatalf("%s at %s: scopes %v, want the exchange's %v", device.sidecarId, audience, principal.Scopes, want)
			}
			memberId := connect.Id(device.memberId)
			if principal.NetworkId != connect.Id(net.networkId) || principal.ClientId != connect.Id(peer.ClientId) ||
				principal.SidecarId == nil || *principal.SidecarId != connect.Id(device.sidecarId) ||
				principal.MemberId == nil || *principal.MemberId != memberId || principal.Audience != audience ||
				principal.ProjVersion != state.Pin().GetVersion() || !principal.IssuedAt.Equal(net.clock.Now()) ||
				!principal.ExpiresAt.Equal(net.clock.Now().Add(15*time.Minute)) {
				t.Fatalf("%s at %s: %+v", device.sidecarId, audience, principal)
			}
		}
	}
	// what the table says of these sidecars, so the comparison is not of two empty lists
	phone, err := net.authenticate(net.peer(net.phone), "evs")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(phone.Scopes, aclExchangeScope(net.notesId, "rw")) || slices.Contains(phone.Scopes, aclExchangeScope(net.configId, "rw")) || 64 >= len(phone.Scopes) {
		t.Fatalf("the phone's evs scopes %v", phone.Scopes)
	}
	owner, err := net.authenticate(net.peer(net.owner), "evs")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(owner.Scopes, aclExchangeScope(net.configId, "admin")) {
		t.Fatalf("the config writer's evs scopes lack the config's admin: %v", owner.Scopes)
	}
	readOnly, err := net.authenticate(net.peer(net.readOnly), "evs")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(readOnly.Scopes, aclExchangeScope(net.notesId, "rw")) || !slices.Contains(readOnly.Scopes, aclExchangeScope(net.notesId, "r")) {
		t.Fatalf("the read_only device's evs scopes %v", readOnly.Scopes)
	}
	ephemeral, err := net.authenticate(net.peer(net.ephemeral), "evs")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(ephemeral.Scopes, aclExchangeScope(net.configId, "rw")) {
		t.Fatalf("the ephemeral device's evs scopes %v", ephemeral.Scopes)
	}
}

func TestStorageAuthRefusesARevokedParkedSuspendedOrExpiredSidecar(t *testing.T) {
	net := newStorageAuthTestNet(t)
	member, laptop := net.consentedMember("storage m")
	phone, tablet, watch := net.device("storage m phone", member), net.device("storage m tablet", member), net.device("storage m watch", member)
	net.admitDevice(laptop, phone, 0)
	sinceN := net.n + 1
	net.admitDevice(phone, tablet, 0)
	net.admitDevice(net.owner, watch, 0)
	net.sync(t)
	minted := map[Id]*Principal{}
	for _, device := range []testConfigDevice{phone, tablet, watch, net.ephemeral} {
		principal, err := net.authenticate(net.peer(device), "evs")
		if err != nil {
			t.Fatalf("%s before: %v", device.sidecarId, err)
		}
		if err := net.authenticator.Check(context.Background(), principal); err != nil {
			t.Fatalf("%s's principal checked: %v", device.sidecarId, err)
		}
		minted[device.sidecarId] = principal
	}
	// the phone revoked as compromised, which parks the tablet it admitted after since_n
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(phone, sinceN))
	// the watch suspended (§8.8)
	net.withAclRows(func(rows *protocol.AclRows) {
		rows.Suspensions = append(rows.Suspensions, &protocol.AclSuspension{
			Subject: watch.sidecarId.Bytes(), SuspendId: testConfigId("storage suspend").Bytes(), SignerClass: 1, Signer: net.owner.sidecarId.Bytes(), At: net.n,
		})
	})
	net.sync(t)
	// and the ephemeral device past its not_after
	net.clock.set(time.UnixMilli(net.timeMs + 25*60*60*1000))
	state := net.log.State()
	if !state.Parked(tablet.sidecarId) || state.SidecarRow(phone.sidecarId).GetRevokedAt() == 0 || !state.Suspended(watch.sidecarId) {
		t.Fatal("the world is not as the test needs it")
	}
	for _, device := range []testConfigDevice{phone, tablet, watch, net.ephemeral} {
		for _, audience := range []string{"evs", "gkm"} {
			if principal, err := net.authenticate(net.peer(device), audience); !errors.Is(err, ErrAuthenticationRefused) {
				t.Fatalf("%s at %s: %+v, %v", device.sidecarId, audience, principal, err)
			}
		}
		if _, err := net.classifier.Classify(net.peer(device)); !errors.Is(err, ErrStoragePeerRefused) {
			t.Fatalf("%s classified: %v", device.sidecarId, err)
		}
		// writes recheck with no rev/: the state voids what was minted
		if err := net.authenticator.Check(context.Background(), minted[device.sidecarId]); !errors.Is(err, ErrRevocationVoidsToken) {
			t.Fatalf("%s's principal checked: %v", device.sidecarId, err)
		}
	}
	// the laptop that revoked stands
	if _, err := net.authenticate(net.peer(laptop), "evs"); err != nil {
		t.Fatalf("the laptop: %v", err)
	}
}

func TestStorageAuthRefusesABindingOtherThanTheAdmissions(t *testing.T) {
	net := newStorageAuthTestNet(t)
	impostor := net.peer(net.phone)
	impostor.IdentityPublicKey = net.readOnly.publicKey()
	if _, err := net.authenticate(impostor, "evs"); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("another device's key: %v", err)
	}
	// a remote peer comes with its Hello's key; only the holder's own sidecar in process may come with none
	keyless := net.peer(net.owner)
	keyless.IdentityPublicKey = nil
	if _, err := net.authenticate(keyless, "evs"); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("a remote peer with no key: %v", err)
	}
	keyless.InProcess = true
	if _, err := net.authenticate(keyless, "evs"); err != nil {
		t.Fatalf("the holder's own sidecar in process: %v", err)
	}
	// a key matching nothing even in process
	keyless.IdentityPublicKey = net.phone.publicKey()
	if _, err := net.authenticate(keyless, "evs"); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("an in-process peer with another key: %v", err)
	}
}

func TestStorageAuthRefusesARequestWithNoPeerOfTheStore(t *testing.T) {
	net := newStorageAuthTestNet(t)
	if _, err := net.authenticator.Authenticate(context.Background(), "evs", "a bearer of api's"); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("no peer: %v", err)
	}
	other := net.peer(net.owner)
	other.NetworkId = NewId()
	if _, err := net.authenticate(other, "evs"); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("another network's peer: %v", err)
	}
	noClient := net.peer(net.owner)
	noClient.ClientId = Id{}
	if _, err := net.authenticate(noClient, "evs"); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("a peer with no client: %v", err)
	}
	for _, audience := range []string{"", "dns", "certs", "mail", "sockets", "compute", "api"} {
		if _, err := net.authenticate(net.peer(net.owner), audience); !errors.Is(err, ErrAuthenticationRefused) {
			t.Fatalf("audience %q: %v", audience, err)
		}
	}
}

func TestStorageAuthGivesAnUnadmittedClientItsRecoveryWrapsAlone(t *testing.T) {
	net := newStorageAuthTestNet(t)
	joining := net.device("storage joining device", net.ownerMemberId)
	peer := net.peer(joining)
	// on the network store a joining device reads its member's recovery wraps at gkm and nothing else
	net.networkStore = true
	principal, err := net.authenticate(peer, "gkm")
	if err != nil {
		t.Fatal(err)
	}
	member := connect.Id(net.ownerMemberId)
	if principal.SidecarId != nil || principal.MemberId == nil || *principal.MemberId != member ||
		!slices.Equal(principal.Scopes, []string{"recovery:" + net.ownerMemberId.String()}) {
		t.Fatalf("the recovery principal %+v", principal)
	}
	if err := net.authenticator.Check(context.Background(), principal); err != nil {
		t.Fatalf("the recovery principal checked: %v", err)
	}
	if _, err := net.authenticate(peer, "evs"); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("an unadmitted client at evs: %v", err)
	}
	tagged := net.peer(joining)
	tagged.Tagged = true
	if _, err := net.authenticate(tagged, "gkm"); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("a tagged client's recovery read: %v", err)
	}
	stranger := net.peer(net.device("storage stranger", testConfigId("no member of this network")))
	if _, err := net.authenticate(stranger, "gkm"); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("a member the state does not hold: %v", err)
	}
	noMember := net.peer(joining)
	noMember.MemberId = Id{}
	if _, err := net.authenticate(noMember, "gkm"); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("a client api named no member of: %v", err)
	}
	// on an island another member device reaches neither
	net.networkStore = false
	for _, audience := range []string{"evs", "gkm"} {
		if _, err := net.authenticate(peer, audience); !errors.Is(err, ErrAuthenticationRefused) {
			t.Fatalf("another island's device at %s: %v", audience, err)
		}
	}
	// the member removed, the recovery principal is void
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: net.member.Bytes()})
	net.sync(t)
	memberDevice := net.peer(net.device("storage member's new device", net.member))
	net.networkStore = true
	if _, err := net.authenticate(memberDevice, "gkm"); !errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("a removed member's recovery read: %v", err)
	}
	removed := &Principal{NetworkId: connect.Id(net.networkId), ClientId: connect.Id(memberDevice.ClientId), Audience: "gkm"}
	removedMember := connect.Id(net.member)
	removed.MemberId = &removedMember
	if err := net.authenticator.Check(context.Background(), removed); !errors.Is(err, ErrRevocationVoidsToken) {
		t.Fatalf("a removed member's principal checked: %v", err)
	}
}

func TestStorageAuthAnswersNothingWhileTheStateIsNotLoaded(t *testing.T) {
	net := newStorageAuthTestNet(t)
	principal, err := net.authenticate(net.peer(net.owner), "evs")
	if err != nil {
		t.Fatal(err)
	}
	net.states.stateLock.Lock()
	net.states.snapshot = nil
	net.states.stateLock.Unlock()
	if _, err := net.authenticate(net.peer(net.owner), "evs"); err == nil || errors.Is(err, ErrAuthenticationRefused) {
		t.Fatalf("an unloaded state answered %v", err)
	}
	if err := net.authenticator.Check(context.Background(), principal); err == nil || errors.Is(err, ErrRevocationVoidsToken) {
		t.Fatalf("an unloaded state checked %v", err)
	}
	if _, err := net.classifier.Classify(net.peer(net.owner)); !errors.Is(err, ErrStoragePeerUnknown) {
		t.Fatalf("an unloaded state classified %v", err)
	}
	// each ask told the gate to load
	if net.states.changedCount < 3 {
		t.Fatalf("the gate was asked %d times", net.states.changedCount)
	}
}

func TestStorageAuthCachesScopesPerSidecarAndPosition(t *testing.T) {
	net := newStorageAuthTestNet(t)
	scopesOf := func() []string {
		t.Helper()
		principal, err := net.authenticate(net.peer(net.phone), "evs")
		if err != nil {
			t.Fatal(err)
		}
		return principal.Scopes
	}
	first := scopesOf()
	if second := scopesOf(); &second[0] != &first[0] {
		t.Fatal("the same sidecar at the same position computed its scopes again")
	}
	// past the cache's timeout they are computed again
	net.clock.set(net.clock.Now().Add(time.Minute))
	third := scopesOf()
	if &third[0] == &first[0] || !slices.Equal(third, first) {
		t.Fatal("the scopes were not computed again past the timeout")
	}
	// a new position computes them again, and a grant the new state drops is gone
	net.withAclRows(func(rows *protocol.AclRows) { rows.Rules = rows.Rules[1:] })
	net.sync(t)
	fourth := scopesOf()
	if &fourth[0] == &third[0] || slices.Contains(fourth, aclExchangeScope(net.notesId, "rw")) {
		t.Fatalf("at a new position the scopes %v", fourth)
	}
}

// The scope cache keeps what its bytes allow: the newest computed take the oldest's room, and an entry larger than all
// of it is computed for each request.
func TestStorageAuthBoundsItsScopesCache(t *testing.T) {
	net := newStorageAuthTestNet(t)
	scopesOf := func(device testConfigDevice) []string {
		t.Helper()
		principal, err := net.authenticate(net.peer(device), "evs")
		if err != nil {
			t.Fatal(err)
		}
		return principal.Scopes
	}
	settings := DefaultStorageAuthSettings()
	byteCount := settings.ScopesOverheadByteCount
	for _, scope := range scopesOf(net.phone) {
		byteCount += int64(len(scope)) + settings.ScopeOverheadByteCount
	}
	// room for the phone's scopes, which are more than the read_only device's, and no more
	settings.ScopesCacheMaxByteCount = byteCount
	net.authenticator = NewStorageAuthenticator(net.networkId, net.classifier, net.clock, settings)
	first := scopesOf(net.phone)
	if second := scopesOf(net.phone); &second[0] != &first[0] || net.authenticator.scopesByteCount != byteCount {
		t.Fatalf("the phone's scopes were not kept, the cache counting %d", net.authenticator.scopesByteCount)
	}
	readOnly := scopesOf(net.readOnly)
	if len(first) <= len(readOnly) {
		t.Fatal("the world is not as the test needs it")
	}
	if again := scopesOf(net.readOnly); &again[0] != &readOnly[0] || settings.ScopesCacheMaxByteCount < net.authenticator.scopesByteCount {
		t.Fatalf("the read_only device's scopes were not kept, the cache counting %d", net.authenticator.scopesByteCount)
	}
	if third := scopesOf(net.phone); &third[0] == &first[0] || !slices.Equal(third, first) {
		t.Fatal("the phone's scopes were kept past the room another's took")
	}
	// a byte short of the phone's
	settings.ScopesCacheMaxByteCount = byteCount - 1
	net.authenticator = NewStorageAuthenticator(net.networkId, net.classifier, net.clock, settings)
	first = scopesOf(net.phone)
	if second := scopesOf(net.phone); &second[0] == &first[0] || !slices.Equal(second, first) || len(net.authenticator.scopes) != 0 {
		t.Fatal("scopes larger than the cache were kept")
	}
}

func TestStoragePeerClassifierSortsEveryPeer(t *testing.T) {
	net := newStorageAuthTestNet(t)
	// a device an island admits by pairing, bit 5 in its row (storage-auth-reserve lets a SidecarAdmit carry it;
	// a base's rows carry it here)
	paired := net.device("storage paired device", net.ownerMemberId)
	net.admitDevice(net.owner, paired, 0)
	state := net.log.State()
	rows := state.Rows()
	for _, row := range rows.Sidecars {
		if Id(row.GetSidecarId()) == paired.sidecarId {
			row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
		}
	}
	if verdict := net.pushBase(net.owner, rows, net.n, state.Base().GetConfigVersion()+1, state.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	net.sync(t)
	position := net.log.State().Pin().GetVersion()
	otherIsland := net.peer(net.device("storage other island's device", net.ownerMemberId))
	agent := net.peer(net.device("storage agent", Id{}))
	agent.Tagged = true
	for _, check := range []struct {
		name         string
		peer         *StoragePeer
		networkStore bool
		want         StoragePeerClass
	}{
		{name: "the owner", peer: net.peer(net.owner), want: StoragePeerAdmitted},
		{name: "a member device", peer: net.peer(net.phone), want: StoragePeerAdmitted},
		{name: "a paired device", peer: net.peer(paired), want: StoragePeerPaired},
		{name: "another island's device", peer: otherIsland, want: StoragePeerMemberDevice},
		{name: "an agent filing its admission", peer: agent, want: StoragePeerUnadmitted},
		{name: "a device joining the network store", peer: otherIsland, networkStore: true, want: StoragePeerUnadmitted},
		{name: "an agent of the network store", peer: agent, networkStore: true, want: StoragePeerUnadmitted},
	} {
		net.networkStore = check.networkStore
		classified, err := net.classifier.Classify(check.peer)
		if err != nil {
			t.Fatalf("%s: %v", check.name, err)
		}
		if classified.Class != check.want || classified.Position != position || classified.ClientId != check.peer.ClientId {
			t.Fatalf("%s: %s at %d, want %s at %d", check.name, classified.Class, classified.Position, check.want, position)
		}
		if check.peer.Class != 0 {
			t.Fatalf("%s: the classifier changed the caller's peer", check.name)
		}
	}
	// a paired device reaches no evs or gkm route, and a principal of its sidecar is void
	net.networkStore = false
	for _, audience := range []string{"evs", "gkm"} {
		if _, err := net.authenticate(net.peer(paired), audience); !errors.Is(err, ErrAuthenticationRefused) {
			t.Fatalf("a paired device at %s: %v", audience, err)
		}
	}
	pairedId := connect.Id(paired.sidecarId)
	voided := &Principal{NetworkId: connect.Id(net.networkId), ClientId: connect.Id(NewId()), SidecarId: &pairedId, Audience: "evs"}
	if err := net.authenticator.Check(context.Background(), voided); !errors.Is(err, ErrRevocationVoidsToken) {
		t.Fatalf("a paired sidecar's principal checked: %v", err)
	}
}

// Pairing authenticates a presented key from the verified row even when the public-key store has no copy.
func TestStoragePeerClassifierAuthenticatesAPairedRowHash(t *testing.T) {
	net := newStorageAuthTestNet(t)
	paired := net.admitPaired("storage pair from the row hash")
	state := net.log.State()
	state.signingKeys = nil
	net.sync(t)

	classified, err := net.classifier.Classify(net.peer(paired))
	if err != nil {
		t.Fatal(err)
	}
	if classified.Class != StoragePeerPaired {
		t.Fatalf("the verified paired row classified as %s", classified.Class)
	}
}

func TestStoragePeerTravelsInTheContextAsACopy(t *testing.T) {
	peer := &StoragePeer{NetworkId: NewId(), ClientId: NewId(), SidecarId: NewId(), IdentityPublicKey: []byte{1, 2, 3}}
	ctx := WithStoragePeer(context.Background(), peer)
	peer.IdentityPublicKey[0] = 9
	peer.ClientId = NewId()
	got, ok := StoragePeerOf(ctx)
	if !ok || got.IdentityPublicKey[0] != 1 || got.ClientId == peer.ClientId {
		t.Fatalf("the context's peer %+v changed with the caller's", got)
	}
	got.IdentityPublicKey[1] = 9
	if again, _ := StoragePeerOf(ctx); again.IdentityPublicKey[1] != 2 {
		t.Fatal("a reader changed the context's peer")
	}
	if _, ok := StoragePeerOf(context.Background()); ok {
		t.Fatal("a peer in an empty context")
	}
	if WithStoragePeer(context.Background(), nil) != context.Background() {
		t.Fatal("a nil peer went into the context")
	}
}

// A pairing mark on a malformed or sponsored admission does not even permit island reach.
func TestStoragePeerMalformedPairIsRefused(t *testing.T) {
	net := newStorageAuthTestNet(t)
	device := net.admitPaired("device with a pairing")
	net.sync(t)
	peer := net.peer(device)
	if classified, err := net.classifier.Classify(peer); err != nil || classified.Class != StoragePeerPaired {
		t.Fatalf("expected a paired device before changing its row: %v", err)
	}
	tagged := peer.clone()
	tagged.Tagged = true
	if _, err := net.classifier.Classify(tagged); !errors.Is(err, ErrStoragePeerRefused) {
		t.Fatal("the api tag did not suppress the pairing")
	}
	for name, change := range map[string]func(*bridge.SidecarRow){
		"sponsor":              func(row *bridge.SidecarRow) { row.Sponsor = net.ownerMemberId.Bytes() },
		"delegation":           func(row *bridge.SidecarRow) { row.DelegationId = []byte{1} },
		"other capability":     func(row *bridge.SidecarRow) { row.Capabilities |= configCapabilityPersistentDisk },
		"no live position":     func(row *bridge.SidecarRow) { row.LiveSince = 0 },
		"future live position": func(row *bridge.SidecarRow) { row.LiveSince = net.n + 1 },
		"reason without revocation": func(row *bridge.SidecarRow) {
			row.RevokeReason = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
		},
	} {
		// Present a conflicting projection alongside the formerly valid ACL.
		state := configCopyState(net.log.State())
		state.sidecars = configCloneMap(state.sidecars)
		row := proto.Clone(state.sidecars[device.sidecarId]).(*bridge.SidecarRow)
		change(row)
		state.sidecars[device.sidecarId] = row
		net.states.snapshot.Config = state
		if _, err := net.classifier.Classify(peer); !errors.Is(err, ErrStoragePeerRefused) {
			t.Errorf("%s allowed a pairing: %v", name, err)
		}
	}
}

// An unpaired client has exactly the reach of a new pairing candidate. Its old rights never return.
func TestStoragePeerUnpairedOnlyReopensPairing(t *testing.T) {
	net := newStorageAuthTestNet(t)
	device := net.admitPaired("unpaired phone")
	revoke := func(reason bridge.SidecarRevokeReason) {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(device, reason))
		net.sync(t)
	}
	revoke(bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED)
	peer := net.peer(device)
	classified, err := net.classifier.Classify(peer)
	if err != nil || classified.Class != StoragePeerMemberDevice || !StorageRoutePairing.allows(classified.Class) {
		t.Fatalf("fresh pairing candidate: %v %v", classified, err)
	}
	for _, access := range []StorageRouteAccess{StorageRouteScoped, StorageRouteDriver, StorageRoutePairedMail, StorageRoutePreAdmission} {
		if access.allows(classified.Class) {
			t.Errorf("the unpaired client reached %v", access)
		}
	}
	refuse := func(peer *StoragePeer) {
		t.Helper()
		if _, err := net.classifier.Classify(peer); !errors.Is(err, ErrStoragePeerRefused) {
			t.Fatalf("classified a refused unpaired peer: %v", err)
		}
	}
	changed := peer.clone()
	changed.IdentityPublicKey = net.phone.publicKey()
	refuse(changed)
	changed.InProcess, changed.IdentityPublicKey = true, nil
	refuse(changed)
	changed = peer.clone()
	changed.Tagged = true
	refuse(changed)
	net.networkStore = true
	refuse(peer)
	net.networkStore = false
	revoke(bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)
	refuse(peer)
}

// Only the designated network store takes a standing same-key pair to the log's join check.
func TestStoragePeerPairedJoinIsBoundToTheCurrentDesignation(t *testing.T) {
	net := newStorageAuthTestNet(t)
	device := net.admitPaired("joining phone")
	peer := net.peer(device)
	holder := net.device("network holder", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	net.sync(t)
	net.networkStore = true
	refuse := func(peer *StoragePeer) {
		t.Helper()
		if _, err := net.classifier.Classify(peer); !errors.Is(err, ErrStoragePeerRefused) {
			t.Fatalf("joining peer should be refused: %v", err)
		}
	}
	refuse(peer)
	beforeDesignation := net.admission(device, nil, false, 0, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	net.sync(t)
	net.networkStore = false
	refuse(peer)
	net.networkStore = true
	changed := peer.clone()
	changed.IdentityPublicKey = net.phone.publicKey()
	refuse(changed)
	changed = peer.clone()
	changed.Tagged = true
	refuse(changed)
	classified, err := net.classifier.Classify(peer)
	if err != nil || classified.Class != StoragePeerJoining || !StorageRoutePreAdmission.allows(classified.Class) || classified.joinAt == nil {
		t.Fatalf("paired join: %v %v", classified, err)
	}
	for _, access := range []StorageRouteAccess{StorageRouteScoped, StorageRouteDriver, StorageRoutePairedMail, StorageRoutePairing} {
		if access.allows(classified.Class) {
			t.Errorf("the joiner reached %v", access)
		}
	}
	for _, audience := range []string{"evs", "gkm"} {
		if _, err := net.authenticate(peer, audience); !errors.Is(err, ErrAuthenticationRefused) {
			t.Fatalf("joining peer at %s: %v", audience, err)
		}
	}
	routes := NewConfigLogRoutes(NewConfigSequencer(nil, &ConfigSequencerSettings{Clock: net.clock}, nil), net.networkId, nil)
	refuseRequest := func(method, path string) {
		t.Helper()
		request := httptest.NewRequest(method, path, nil)
		recorder := httptest.NewRecorder()
		routes.ServeHTTP(recorder, request.WithContext(WithStoragePeer(request.Context(), classified)))
		if recorder.Code != http.StatusForbidden {
			t.Errorf("%s %s returned %d", method, path, recorder.Code)
		}
	}
	refuseRequest(http.MethodGet, "/network/config/projection")
	routes.verifyPairedJoin = func(context.Context, *StoragePeer) bool { return false }
	refuseRequest(http.MethodPost, "/network/config/delta")
	routes.verifyPairedJoin = func(context.Context, *StoragePeer) bool { return true }
	refuseRequest(http.MethodPost, "/network/config/projection")
	refuseRequest(http.MethodPost, "/network/config/reseed")
	refuseRequest(http.MethodGet, "/network/config/delta")
	caller := ConfigLogCaller{SidecarId: device.sidecarId, IdentityPublicKey: device.publicKey(), joinAt: classified.joinAt}
	state := net.log.State()
	if admitted, err := routes.admitted(state, caller); err != nil || admitted {
		t.Fatalf("verified join granted general admission or refused the projection: %t %v", admitted, err)
	}
	for _, absent := range []*ConfigState{nil, net.statesAt[net.n-1]} {
		if _, err := routes.admitted(absent, caller); err == nil {
			t.Fatal("a missing or stale designation allowed a join")
		}
	}
	statement := func(admit *protocol.SidecarAdmit) *bridge.Signed {
		raw := net.sign(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(raw, signed); err != nil {
			t.Fatal(err)
		}
		return signed
	}
	full := net.admission(device, nil, false, 0, 0)
	if err := storagePairedJoinDelta(state, caller, statement(full)); err != nil {
		t.Fatal(err)
	}
	recovery := statement(full)
	recovery.KeyId = make([]byte, 32)
	swap := net.admission(device, nil, false, 0, 0)
	swap.IdentityPublicKey = holder.publicKey()
	for _, refused := range []*bridge.Signed{
		recovery,
		{Type: uint32(bridge.SignedType_SIGNED_MEMBER_ADMIT)},
		statement(beforeDesignation),
		statement(swap),
		statement(net.admission(holder, nil, false, 0, 0)),
		statement(net.admission(device, nil, false, 0, configCapabilityPaired)),
		statement(net.admission(device, []Id{testConfigId("tag")}, false, net.timeMs+3600000, 0)),
	} {
		if err := storagePairedJoinDelta(state, caller, refused); err == nil {
			t.Fatal("a join allowed a different statement")
		}
	}
	net.mustPost(holder, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: net.header(), SidecarId: holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	net.sync(t)
	refuse(peer)
	if _, err := routes.admitted(net.log.State(), caller); err == nil {
		t.Fatal("the retired designation still allowed a join")
	}
}
