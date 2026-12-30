//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A file's Delegation as the keeper makes one, in a test network's log.
func (self *testConfigNet) keptGoApp(writer *goAppWriter) *goAppDelegation {
	self.t.Helper()
	held := &goAppDelegation{Sha256: writer.Sha256, TagId: GoAppTagAtom(self.ownerMemberId, writer.goApp()), EndMillis: self.timeMs + 30*testGoAppDay,
		SigningSeed: bytes.Repeat([]byte{7}, bridge.SigningSeedByteCount), ReaderSeed: bytes.Repeat([]byte{8}, authKeySeedByteCount)}
	signingKey, err := bridge.NewSigningKey(held.SigningSeed)
	if err != nil {
		self.t.Fatal(err)
	}
	readerKey, err := LoadGkmDelegationKey(held.ReaderSeed)
	if err != nil {
		self.t.Fatal(err)
	}
	verdict := self.mustPost(self.owner, bridge.SignedType_SIGNED_DELEGATION, &protocol.Delegation{Header: self.header(), Pubkey: signingKey.PublicKey(),
		ReaderXwingPublicKey: readerKey.PublicKey().Bytes(), TagIds: [][]byte{held.TagId.Bytes()}, MaxAdmits: goAppDelegationMaxAdmits,
		NotAfter: held.EndMillis, GoApp: writer.goApp()})
	held.Id = bytes.Clone(verdict.StatementId[:])
	return held
}

// CO-200, CO-201: a run's admission by the file's Delegation is one that the log takes, with the rights that the tag was
// granted and no longer than asked; and the Delegation serves only while it says no more than the person allows.
func TestGoAppDelegationAdmitsARun(t *testing.T) {
	net := newTestConfigNet(t)
	repoId, otherId := net.createGeneralRepo("the app's"), net.createGeneralRepo("another")
	_, laptop := net.consentedMember("m")
	held := net.keptGoApp(&goAppWriter{Name: "notes", Sha256: "a hash", Salt: []byte("salt")})
	now := func() time.Time { return time.UnixMilli(net.timeMs) }
	acl := func() *AclState {
		acl, err := net.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		return acl
	}
	if !acl().goAppMayShare(net.owner.sidecarId, repoId) || acl().goAppMayShare(laptop.sidecarId, repoId) || acl().goAppMayShare(net.owner.sidecarId, net.configRepoId()) {
		t.Error("who may share a repo with a Go app is another device")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{Header: net.header(), RepoId: repoId.Bytes(), Subject: held.TagId.Bytes(),
		Role: goAppGrantRole(true), Expires: held.EndMillis})
	if granted := acl().goAppGrants(held.TagId, now()); len(granted) != 1 || !granted[repoId] {
		t.Errorf("the tag was granted %v", granted)
	}

	end := net.timeMs + testGoAppDay
	start := func(name string) testConfigDevice {
		run := net.device(name, Id{})
		identity := &SidecarIdentity{NetworkId: net.networkId, SidecarId: run.sidecarId, IdentityPublicKey: testConfigIdentityKey(run)}
		admission, err := held.admit(net.log.State(), identity, end, net.timeMs+60*60*1000)
		if err != nil {
			t.Fatal(err)
		}
		if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, admission)); !verdict.Accepted() {
			t.Fatalf("the log refused %s: %v", name, verdict.Refusal)
		}
		return run
	}
	run := start("a run")
	if row := net.log.State().SidecarRow(run.sidecarId); !row.GetEphemeral() || row.GetNotAfter() != end || !net.log.State().GoAppAdmitted(run.sidecarId) {
		t.Errorf("the run's row: %v", row)
	}
	if rights := net.goAppRights(run, repoId); !rights.Has(AclEvsWrite) || rights.Has(AclEvsAdmin) || net.goAppRights(run, otherId) != 0 {
		t.Errorf("the run may do %b", rights)
	}
	if len(held.SigningSeed) == 0 || bytes.Equal(held.SigningSeed, make([]byte, len(held.SigningSeed))) {
		t.Fatal("an admission took the Delegation's key with it")
	}

	allowed := map[Id]bool{repoId: true}
	stands := func(held *goAppDelegation, deviceId Id, access map[Id]bool, now time.Time) bool {
		return held.stands(net.log.State(), deviceId, held.AppKey, access, now)
	}
	// a run that leaves ends its own sidecar, and the file's Delegation serves the next one with the key that it has
	left := start("a run that left")
	net.mustPost(left, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(left, goAppLeaveReason))
	if net.goAppRights(left, repoId) != 0 || net.log.State().SidecarRow(left.sidecarId).GetRevokedAt() == 0 || net.log.State().Delegation(held.Id).GetKeyDroppedAt() != 0 {
		t.Error("a run that left stands, or took the Delegation's key with it")
	}
	for name, one := range map[string]struct {
		got  bool
		want bool
	}{
		"as allowed":         {got: stands(held, net.owner.sidecarId, allowed, now()), want: true},
		"allowed more":       {got: stands(held, net.owner.sidecarId, map[Id]bool{repoId: true, otherId: false}, now()), want: true},
		"allowed to read":    {got: stands(held, net.owner.sidecarId, map[Id]bool{repoId: false}, now()), want: false},
		"allowed elsewhere":  {got: stands(held, net.owner.sidecarId, map[Id]bool{otherId: true}, now()), want: false},
		"on another device":  {got: stands(held, laptop.sidecarId, allowed, now()), want: false},
		"shortly before end": {got: stands(held, net.owner.sidecarId, allowed, time.UnixMilli(held.EndMillis-1000)), want: false},
		"for another Go app": {got: held.stands(net.log.State(), net.owner.sidecarId, "another", allowed, now()), want: false},
		"without its keys":   {got: stands(&goAppDelegation{Id: held.Id, TagId: held.TagId}, net.owner.sidecarId, allowed, now()), want: false},
	} {
		if one.got != one.want {
			t.Errorf("%s: it serves a run: %v", name, one.got)
		}
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, &protocol.DelegationRevoke{Header: net.header(), DelegationId: held.Id})
	if stands(held, net.owner.sidecarId, allowed, now()) || net.goAppRights(run, repoId) != 0 || net.log.State().SidecarRow(run.sidecarId).GetRevokedAt() == 0 {
		t.Error("after its end the Delegation serves a run, or its run goes on")
	}
}

// The tag names the exact file to the person's devices, and nothing that the vault holds under another tag is believed.
func TestGoAppWriterIsOfItsTag(t *testing.T) {
	world := newGoAppTestWorld(t)
	memberId := NewId()
	writer := &goAppWriter{AppKey: world.key, Name: "notes", Sha256: "a hash", DeviceId: NewId(), Salt: []byte("salt")}
	tagId := GoAppTagAtom(memberId, writer.goApp())
	rebuilt := *writer
	rebuilt.Sha256 = "another hash"
	if len(writer.goApp()) != goAppDelegationIdByteCount || bytes.Equal(writer.goApp(), rebuilt.goApp()) {
		t.Fatal("two files have one tag")
	}
	for _, path := range []string{goAppWriterPath(tagId), goAppWriterPath(NewId())} {
		if _, err := changeGoAppFile(t.Context(), world.store, path, func(current *goAppWriter) (bool, error) {
			*current = *writer
			return true, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if found, err := loadGoAppWriter(t.Context(), world.store, memberId, tagId); err != nil || found == nil || found.Name != "notes" {
		t.Errorf("the tag's Go app: %+v, %v", found, err)
	}
	names, err := world.store.list(t.Context(), goAppVaultWriterDirectory)
	if err != nil || len(names) != 2 {
		t.Fatalf("the vault holds %v, %v", names, err)
	}
	for _, name := range names {
		otherId, err := ParseId(name)
		if err != nil {
			t.Fatal(err)
		}
		if found, err := loadGoAppWriter(t.Context(), world.store, memberId, otherId); otherId != tagId && (err != nil || found != nil) {
			t.Errorf("a tag that isn't the file's: %+v, %v", found, err)
		}
	}
	if found, err := loadGoAppWriter(t.Context(), world.store, NewId(), tagId); err != nil || found != nil {
		t.Errorf("the tag of another member: %+v, %v", found, err)
	}
}

// Its two seeds are kept with it and are gone once it is to end.
func TestGoAppDelegationKeepsItsSeedsHere(t *testing.T) {
	networkId := NewId()
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := instance.createKeychain(networkId); err != nil {
		t.Fatal(err)
	}
	secrets := instance.secrets(networkId, goAppSecretsNamespace)
	held := &goAppDelegation{AppKey: "app", Sha256: "a hash", Id: []byte{1}, TagId: NewId(), SigningSeed: []byte{2}, ReaderSeed: []byte{3}, EndMillis: 4}
	if err := held.save(secrets); err != nil {
		t.Fatal(err)
	}
	if read, err := loadGoAppDelegation(secrets, "a hash"); err != nil || read == nil || !bytes.Equal(read.SigningSeed, held.SigningSeed) || read.TagId != held.TagId {
		t.Fatalf("it was read as %v, %v", read, err)
	}
	if read, err := loadGoAppDelegation(secrets, "another"); err != nil || read != nil {
		t.Errorf("another file's: %v, %v", read, err)
	}
	held.erase()
	if err := held.save(secrets); err != nil {
		t.Fatal(err)
	}
	if read, err := loadGoAppDelegation(secrets, "a hash"); err != nil || len(read.SigningSeed) != 0 || len(read.ReaderSeed) != 0 {
		t.Errorf("after it was to end it holds its seeds: %v", err)
	}
}

// A run signs its files' pushes and nothing else, and nothing at all once it left.
func TestGoAppRunSignsItsPushesAlone(t *testing.T) {
	keys, err := newSidecarIdentityKeys(bytes.NewReader(bytes.Repeat([]byte{9}, 256)))
	if err != nil {
		t.Fatal(err)
	}
	member := &goAppSidecarMember{identity: &SidecarIdentity{SidecarId: NewId()}, keys: keys}
	publicKey := keys.identityPublicKey()
	signed, err := member.sign(evsPushPurpose, bridge.SignedType_SIGNED_EVS_PUSH, []byte("push"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signed.GetSignerId(), member.identity.SidecarId.Bytes()) {
		t.Error("the push has another signer")
	}
	if err := bridge.VerifySigned(signed, evsPushPurpose, bridge.SignedType_SIGNED_EVS_PUSH, bridge.SignedKeyAlgSigning, publicKey); err != nil {
		t.Errorf("the push's signature: %v", err)
	}
	for _, signedType := range []bridge.SignedType{bridge.SignedType_SIGNED_REPO_GRANT, bridge.SignedType_SIGNED_DELEGATION, bridge.SignedType_SIGNED_SIDECAR_REVOKE, bridge.SignedType_SIGNED_SOCKET_REGISTRATION} {
		purpose, _ := sidecarIdentitySignedPurpose(signedType)
		if _, err := member.sign(purpose, signedType, []byte("x"), nil); err == nil {
			t.Errorf("a run signed %s", signedType)
		}
	}
	member.keys = nil
	if _, err := member.sign(evsPushPurpose, bridge.SignedType_SIGNED_EVS_PUSH, []byte("push"), nil); err == nil {
		t.Error("a run that left signed a push")
	}
}

type goAppTestWraps struct {
	GkmGroupApi
	recipients []string
}

func (self *goAppTestWraps) Wraps(ctx context.Context, repoId Id, groupId Id, generation uint64, query *GkmWrapsQuery) (*protocol.GkmWrapsReply, error) {
	self.recipients = append(self.recipients, query.Recipient)
	return &protocol.GkmWrapsReply{}, nil
}

// A key client that reads by a Delegation asks for the Delegation's wraps, and any other for its own.
func TestGkmClientOfADelegationReadsItsWraps(t *testing.T) {
	sidecarId, delegationId := NewId(), bytes.Repeat([]byte{4}, gkmDelegationIdByteCount)
	for _, one := range []struct {
		delegationId []byte
		want         string
	}{{delegationId: nil, want: "s:" + hex.EncodeToString(sidecarId.Bytes())}, {delegationId: delegationId, want: "d:" + hex.EncodeToString(delegationId)}} {
		wraps := &goAppTestWraps{}
		client := &GkmGroupClient{args: &GkmGroupClientArgs{SidecarId: sidecarId, DelegationId: one.delegationId, Api: wraps}}
		if _, err := (&gkmGroupManager{client: client, repoId: NewId()}).ownDeliveries(t.Context(), nil, NewId(), 1); err != nil {
			t.Fatal(err)
		}
		if len(wraps.recipients) != 1 || wraps.recipients[0] != one.want {
			t.Errorf("it asked for the wraps of %v, not %s", wraps.recipients, one.want)
		}
	}
}

// A run that ends while it follows a folder leaves no lease with evs, on a desktop too, whose own daemon keeps its leases.
func TestGoAppRunsLeasesEndWithIt(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	world.push(&evsTestChange{path: "a/1", content: []byte("a")})
	test := newEvsSubscribeTest(t, world, leases, newEvsTestStore(t))
	settings := DefaultGoAppSettings()
	settings.LeaveTimeout = 30 * time.Second
	*test.client.settings = *settings.memberEvs(test.client.settings)
	subscribeEvsTest(t, test, world, &EvsSubscribeArgs{Paths: []string{"a"}})
	if got := leases.fields(); len(got) != 1 {
		t.Fatalf("a run that follows a folder holds the leases %q", got)
	}
	test.client.Close()
	if got := leases.fields(); len(got) != 0 {
		t.Errorf("a run that ended holds the leases %q", got)
	}
}

// CO-200: a run that the log just let in waits for an exchange whose gate hasn't read that entry yet, though it answers as
// for a client that is gone. Once every gate must know the run, the same answer ends the run's sidecar. On the code before,
// the first file that a run asked for failed now and then.
func TestGoAppRunWaitsForTheGateThatDoesNotKnowItYet(t *testing.T) {
	net := newTestConfigNet(t)
	run := &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.owner.sidecarId, IdentityPublicKey: net.owner.publicKey()}
	synctest.Test(t, func(t *testing.T) {
		refusalCount := 3
		api := newTestSidecarApi(t, &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
			if refusalCount == 0 {
				return syntheticResponse(request, http.StatusOK, `{"access_token":"synthetic-service-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"N_A","expires_in":900}`, nil), nil
			}
			refusalCount -= 1
			return syntheticResponse(request, http.StatusBadRequest, `{"error":"invalid_grant","error_description":"Synthetic."}`, nil), nil
		}})
		installTestDpopSigner(t, api)
		// the log as this device has it admits the run
		client := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}}
		client.configLog.Store(net.log)
		device := &Sidecar{clock: RealClock{}, settings: DefaultSidecarSettings(), identity: run}
		device.configFollower.Store(&SidecarConfigFollower{client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
		network := &goAppSidecarNetwork{sidecar: device, delegations: &goAppDelegations{sidecar: device}}
		member := &goAppSidecarMember{network: network, identity: run, api: api}
		member.lag()
		if token, err := member.token(t.Context(), "https://gkm.example", nil); err != nil || token != "synthetic-service-token" || member.lapsed.Load() {
			t.Fatalf("right after it joined: %q %v, lapsed %t", token, err, member.lapsed.Load())
		}
		// a run that the log doesn't admit has no such wait
		gone := &goAppSidecarMember{network: network, identity: &SidecarIdentity{NetworkId: net.networkId, SidecarId: NewId()}, api: api}
		gone.lag()
		refusalCount = 1
		if token, err := gone.token(t.Context(), "https://gkm.example", nil); err == nil || !gone.lapsed.Load() {
			t.Errorf("a run that the log doesn't admit: %q %v, lapsed %t", token, err, gone.lapsed.Load())
		}
		// the bubble's time, which goes on by itself
		lag, cancel := context.WithTimeout(t.Context(), goAppGateLag)
		defer cancel()
		<-lag.Done()
		refusalCount = 1
		if token, err := member.token(t.Context(), "https://evs.example", nil); err == nil || !member.lapsed.Load() {
			t.Errorf("long after it joined: %q %v, lapsed %t", token, err, member.lapsed.Load())
		}
	})
}
