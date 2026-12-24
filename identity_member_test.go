//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// Who may go on with an enrolled identity (identity_member.go), on each path that binds its next generation.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Who a client token says it acts as: its user_id and its member_id, each left out when zero.
type testTokenOwner struct {
	userId   Id
	memberId Id
}

// A marked client token of networkId's clientId that owner holds.
func (self testTokenOwner) token(networkId Id, clientId Id) string {
	claims := ""
	if self.userId != (Id{}) {
		claims += fmt.Sprintf(`,"user_id":%q`, self.userId)
	}
	if self.memberId != (Id{}) {
		claims += fmt.Sprintf(`,"member_id":%q`, self.memberId)
	}
	now := time.Now()
	return testClientJwt(fmt.Sprintf(`{"jti":%q,"iat":%d,"exp":%d,"network_id":%q,"client_id":%q,"device_id":%q,"strict_exp":true,"admin_refused":true%s}`,
		NewId(), now.Unix(), now.Add(7*24*time.Hour).Unix(), networkId, clientId, NewId(), claims))
}

// A world whose identity owner enrolled, and whose generation 1 api then refused, as a device waits to be enrolled again.
func newMemberTestWorld(t *testing.T, owner testTokenOwner) *testEnrollWorld {
	t.Helper()
	return newMemberTestWorldOn(t, NewSidecarMemoryBackend(), owner)
}

func newMemberTestWorldOn(t *testing.T, backend SidecarStoreBackend, owner testTokenOwner) *testEnrollWorld {
	t.Helper()
	world := newRunningMemberTestWorld(t, backend, owner)
	world.endGeneration(t)
	return world
}

// A world whose identity owner enrolled, its generation 1 online.
func newRunningMemberTestWorld(t *testing.T, backend SidecarStoreBackend, owner testTokenOwner) *testEnrollWorld {
	t.Helper()
	world := newTestEnrollWorldOn(t, backend)
	world.mintFor(owner)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	return world
}

// Whose clients the auth keys of this world enroll from now on.
func (self *testEnrollWorld) mintFor(owner testTokenOwner) {
	self.api.stateLock.Lock()
	defer self.api.stateLock.Unlock()
	self.api.mint = func(clientId Id) string { return owner.token(self.api.networkId, clientId) }
}

// api refuses the running generation's token.
func (self *testEnrollWorld) endGeneration(t *testing.T) {
	t.Helper()
	self.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
	awaitSidecarStatus(t, self.sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateUnenrolled })
}

// Everything a refusal must leave as it was: the record, the reply and each keychain record of the identity.
func (self *testEnrollWorld) identityState(t *testing.T) string {
	t.Helper()
	secrets := self.instance.secrets(self.api.networkId, sidecarCoreSecretsNamespace)
	record, err := loadSidecarIdentity(secrets)
	if err != nil {
		t.Fatal(err)
	}
	defer record.keys.erase()
	byJwt, err := loadSidecarByJwt(secrets)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%+v %+v %x %x %x %s", self.instance.Networks(), self.sidecar.Enrollment(), record.binding,
		record.keys.identitySeed, record.keys.clientKeySeed, byJwt)
}

// What the acts since sent requested. The generation that ends polls on its own, which is no act's.
func (self *testEnrollWorld) actPathsSince(sent int) []string {
	return slices.DeleteFunc(self.api.requestedPaths()[sent:], func(path string) bool {
		return strings.HasPrefix(path, "/sidecar/sync/")
	})
}

// The journaled candidate, nil for none.
func (self *testEnrollWorld) pending(t *testing.T) []byte {
	t.Helper()
	encoded, err := self.instance.secrets(self.api.networkId, sidecarCoreSecretsNamespace).Get(sidecarPendingBindingName)
	if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatal(err)
	}
	return encoded
}

// The paths that bind an enrolled identity's next generation, each with a client of owner's.
var memberTestPaths = map[string]func(ctx context.Context, world *testEnrollWorld, owner testTokenOwner) error{
	"pair": func(ctx context.Context, world *testEnrollWorld, owner testTokenOwner) error {
		return world.sidecar.Pair(ctx, owner.token(world.api.networkId, NewId()))
	},
	"child": func(ctx context.Context, world *testEnrollWorld, owner testTokenOwner) error {
		return world.sidecar.Enroll(ctx, memberTestChild(world, owner))
	},
	"auth key": func(ctx context.Context, world *testEnrollWorld, owner testTokenOwner) error {
		world.mintFor(owner)
		return world.enroll(ctx)
	},
}

// A host's child credential that doesn't say whose sign-in it is.
func memberTestChild(world *testEnrollWorld, owner testTokenOwner) *SidecarEnrollCredential {
	return &SidecarEnrollCredential{
		ParentClientId: NewId(),
		MintChild: func(ctx context.Context, clientPublicKey []byte) (*SidecarAuthClientResult, error) {
			clientId := NewId()
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.clients = append(world.api.clients, clientId)
			return &SidecarAuthClientResult{
				ByClientJwt: owner.token(world.api.networkId, clientId), ClientId: clientId, AdminRefused: true, StrictExp: true,
			}, nil
		},
	}
}

// A team is one network of several people, and the next generation keeps the identity: the same member goes on with it
// on every path, under either claim, and nobody else does. A refusal binds nothing, changes nothing and leaves no
// client.
func TestOnlyTheSameMemberContinuesAnIdentity(t *testing.T) {
	owner, person, record := NewId(), NewId(), NewId()
	personal := testTokenOwner{userId: owner}
	// the same person once the network became a team in place, whose member keeps the user's id
	founder := testTokenOwner{userId: owner, memberId: owner}
	member := testTokenOwner{userId: person, memberId: NewId()}
	tagged := testTokenOwner{userId: record}
	for name, c := range map[string]struct {
		bound     testTokenOwner
		next      testTokenOwner
		continues bool
	}{
		"a personal network's owner": {bound: personal, next: personal, continues: true},
		// so does the owner on a server they tagged before the team, whose token names its owner too: the core can't tell; api
		// refuses it as other_member (TestApiRefusesTheOwnerOnAServerTaggedBeforeTheTeam)
		"the owner, once it is a team":            {bound: personal, next: founder, continues: true},
		"the owner, a sign-in of before the team": {bound: founder, next: personal, continues: true},
		"a member":                              {bound: member, next: member, continues: true},
		"another admin's key on a tagged one":   {bound: tagged, next: tagged, continues: true},
		"another member":                        {bound: founder, next: member},
		"another member, on an owner of before": {bound: personal, next: member},
		"the owner, on a member's":              {bound: member, next: founder},
		"a member who left and joined again":    {bound: member, next: testTokenOwner{userId: person, memberId: NewId()}},
		"a tag, on a member's":                  {bound: member, next: tagged},
		"a member, on a tagged one":             {bound: tagged, next: member},
		// a key made with the first Owner's credential, which names no member, enrolls a client that names the membership
		"a converted team's first Owner, on a tagged one": {bound: tagged, next: founder},
		"nobody, on a member's":                           {bound: member, next: testTokenOwner{}},
		"a member, on nobody's":                           {bound: testTokenOwner{}, next: member},
		"nobody, on nobody's":                             {bound: testTokenOwner{}, next: testTokenOwner{}},
	} {
		for path, bind := range memberTestPaths {
			world := newMemberTestWorld(t, c.bound)
			before, sidecarId := world.identityState(t), world.instance.Networks()[0].SidecarId
			sent := len(world.api.requestedPaths())
			err := bind(t.Context(), world, c.next)
			if c.continues {
				if err != nil {
					t.Fatalf("%s, %s: %v", name, path, err)
				}
				enrollment := world.sidecar.Enrollment()
				wantMemberId, _ := SidecarTokenMemberId(c.next.token(world.api.networkId, NewId()))
				if enrollment.Generation != 2 || enrollment.MemberId != wantMemberId.String() || world.instance.Networks()[0].SidecarId != sidecarId {
					t.Fatalf("%s, %s: %+v", name, path, enrollment)
				}
				continue
			}
			if !errors.Is(err, ErrSidecarOtherMember) {
				t.Fatalf("%s, %s: %v", name, path, err)
			}
			if after := world.identityState(t); after != before {
				t.Fatalf("%s, %s: the identity changed", name, path)
			}
			if world.pending(t) != nil {
				t.Fatalf("%s, %s: a candidate stayed", name, path)
			}
			paths := world.actPathsSince(sent)
			world.api.stateLock.Lock()
			clients, removed := slices.Clone(world.api.clients), slices.Clone(world.api.removed)
			world.api.stateLock.Unlock()
			if slices.Contains(paths, "/sidecar/bind") || path == "pair" && len(paths) != 0 {
				t.Fatalf("%s, %s: sent %v", name, path, paths)
			}
			// the app that minted a pairing's child removes it
			if path != "pair" && (len(clients) != 2 || len(removed) != 1 || removed[0] != clients[1]) {
				t.Fatalf("%s, %s: minted %v, removed %v", name, path, clients, removed)
			}
		}
	}
}

// A medium that takes no new write while set, and is read as before.
type memberTestBackend struct {
	SidecarStoreBackend
	refuse atomic.Bool
}

func (self *memberTestBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	if self.refuse.Load() {
		return nil, errMediumFault
	}
	return self.SidecarStoreBackend.CreateTemp()
}

// Whose client it is comes before the journal on every path: another member's is refused as that on a medium that
// takes no write, where a candidate on its way into the journal would read as pending.
func TestAnotherMembersClientReachesNoJournal(t *testing.T) {
	member, other := testTokenOwner{userId: NewId(), memberId: NewId()}, testTokenOwner{userId: NewId(), memberId: NewId()}
	for path, bind := range memberTestPaths {
		backend := &memberTestBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
		world := newMemberTestWorldOn(t, backend, member)
		backend.refuse.Store(true)
		refusedErr, ownErr := bind(t.Context(), world, other), bind(t.Context(), world, member)
		backend.refuse.Store(false)
		if !errors.Is(refusedErr, ErrSidecarOtherMember) || errors.Is(refusedErr, ErrSidecarBindingPending) {
			t.Fatalf("%s, another member: %v", path, refusedErr)
		}
		// the same member's does go to the journal, which the medium refuses
		if !errors.Is(ownErr, ErrSidecarBindingPending) {
			t.Fatalf("%s, the same member: %v", path, ownErr)
		}
	}
}

// A sidecar whose own token says nothing of whose it is names nobody, and a first enrollment asks nobody.
func TestEnrollmentNamesTheBoundMember(t *testing.T) {
	member := testTokenOwner{userId: NewId(), memberId: NewId()}
	world := newMemberTestWorld(t, member)
	if enrollment := world.sidecar.Enrollment(); enrollment.MemberId != member.memberId.String() {
		t.Fatalf("a member's sidecar: %+v", enrollment)
	}
	secrets := world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace)
	for name, byJwt := range map[string]string{
		"no owner":             testTokenOwner{}.token(world.api.networkId, NewId()),
		"another network's":    member.token(NewId(), NewId()),
		"a member_id of no id": testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"user_id":%q,"member_id":""}`, world.api.networkId, NewId(), NewId())),
	} {
		if err := persistSidecarByJwt(secrets, byJwt); err != nil {
			t.Fatal(err)
		}
		if enrollment := world.sidecar.Enrollment(); !enrollment.Enrolled || enrollment.MemberId != "" {
			t.Fatalf("%s: %+v", name, enrollment)
		}
	}
	if enrollment := newTestEnrollWorld(t).sidecar.Enrollment(); enrollment.Enrolled || enrollment.MemberId != "" {
		t.Fatalf("an unenrolled one: %+v", enrollment)
	}
}

// A bind whose answer was lost is its own member's to finish: another's sign-in, which its host names, resumes nothing
// and mints nothing, and neither does another's child.
func TestAnotherMemberResumesNoBinding(t *testing.T) {
	member, other := testTokenOwner{userId: NewId(), memberId: NewId()}, testTokenOwner{userId: NewId(), memberId: NewId()}
	world := newMemberTestWorld(t, member)
	child := member.token(world.api.networkId, NewId())
	world.api.stateLock.Lock()
	world.api.loseBindReply = true
	world.api.stateLock.Unlock()
	if err := world.sidecar.Pair(t.Context(), child); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("a lost answer: %v", err)
	}
	before, pending := world.identityState(t), world.pending(t)
	sent := len(world.api.requestedPaths())
	credential := &SidecarEnrollCredential{
		MemberId: other.memberId,
		MintChild: func(ctx context.Context, clientPublicKey []byte) (*SidecarAuthClientResult, error) {
			t.Error("another member's child was minted")
			return nil, errors.New("unexpected mint")
		},
	}
	if err := world.sidecar.Enroll(t.Context(), credential); !errors.Is(err, ErrSidecarOtherMember) {
		t.Fatalf("another member's host: %v", err)
	}
	if err := world.sidecar.Pair(t.Context(), other.token(world.api.networkId, NewId())); !errors.Is(err, ErrSidecarOtherMember) {
		t.Fatalf("another member's pairing: %v", err)
	}
	if paths := world.actPathsSince(sent); len(paths) != 0 {
		t.Fatalf("sent %v", paths)
	}
	if world.identityState(t) != before || !bytes.Equal(world.pending(t), pending) {
		t.Fatal("another member moved the pending binding")
	}
	if err := world.sidecar.Pair(t.Context(), child); err != nil {
		t.Fatalf("its own member's retry: %v", err)
	}
	if enrollment := world.sidecar.Enrollment(); enrollment.Generation != 2 || enrollment.MemberId != member.memberId.String() {
		t.Fatalf("after the retry: %+v", enrollment)
	}
}

// A candidate of another member's in the journal, as a core before this check could keep one, is dropped at the next
// start: never posted, its client removed, and the identity runs on as it was.
func TestAnotherMembersCandidateIsDropped(t *testing.T) {
	member, other := testTokenOwner{userId: NewId(), memberId: NewId()}, testTokenOwner{userId: NewId(), memberId: NewId()}
	world := newMemberTestWorld(t, member)
	clientId := NewId()
	world.api.stateLock.Lock()
	world.api.bindRefusal = &testApiRefusal{status: http.StatusServiceUnavailable}
	world.api.stateLock.Unlock()
	if err := world.sidecar.Pair(t.Context(), member.token(world.api.networkId, clientId)); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("a bind api did not answer: %v", err)
	}
	journal := map[string]json.RawMessage{}
	if err := json.Unmarshal(world.pending(t), &journal); err != nil {
		t.Fatal(err)
	}
	otherToken := other.token(world.api.networkId, clientId)
	journal["ByJwt"], _ = json.Marshal(otherToken)
	encoded, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace).Put(sidecarPendingBindingName, encoded); err != nil {
		t.Fatal(err)
	}
	before := world.identityState(t)
	if err := world.sidecar.CloseAndWait(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.instance.Close()
	world.api.stateLock.Lock()
	world.api.bindRefusal = nil
	sent := len(world.api.paths)
	world.api.stateLock.Unlock()

	world.instance = newInstanceOn(t, world.backend, newFakeKeyStore())
	world.sidecar = newTestRunningSidecar(t, world.instance, &world.api.networkId, testSidecarSettings(newTestSidecarPlatform()))
	world.sidecar.sidecarApi.setTransport(world.api)
	if err := world.instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	if world.pending(t) != nil || world.identityState(t) != before {
		t.Fatal("another member's candidate stayed, or changed the identity")
	}
	world.api.stateLock.Lock()
	defer world.api.stateLock.Unlock()
	if slices.Contains(world.api.paths[sent:], "/sidecar/bind") {
		t.Fatalf("sent %v", world.api.paths[sent:])
	}
	if len(world.api.removed) != 1 || world.api.removed[0] != clientId || world.api.removers[0] != otherToken {
		t.Fatalf("removed %v", world.api.removed)
	}
}

// The owner on a server they tagged before the network became a team: the core can't tell it from their own device, and api,
// whose row knows the tag, refuses it as other_member. That reads as the core's own refusal, which the host answers with ur
// logout: the candidate and its client are gone, the identity runs on where it ran, and a tagged key still goes on with it.
func TestApiRefusesTheOwnerOnAServerTaggedBeforeTheTeam(t *testing.T) {
	owner := NewId()
	founder := testTokenOwner{userId: owner, memberId: owner}
	for path, running := range map[string]bool{"pair": true, "auth key": false} {
		world := newRunningMemberTestWorld(t, NewSidecarMemoryBackend(), testTokenOwner{userId: owner})
		if !running {
			world.endGeneration(t)
		}
		sidecarId := world.instance.Networks()[0].SidecarId
		authority := newTestActAuthority()
		authority.sidecars[sidecarId] = &AclSidecar{TagIds: []Id{NewId()}, Row: &bridge.SidecarRow{SidecarId: sidecarId.Bytes()}}
		defer world.sidecar.InstallAuthority(authority)()
		world.api.stateLock.Lock()
		world.api.bindRefusal = &testApiRefusal{status: http.StatusForbidden, code: SidecarApiCodeOtherMember}
		sent := len(world.api.paths)
		world.api.stateLock.Unlock()
		before, generation := world.identityState(t), world.sidecar.runningGeneration()

		err := memberTestPaths[path](t.Context(), world, founder)
		if !errors.Is(err, ErrSidecarOtherMember) || errors.Is(err, ErrSidecarBindingPending) {
			t.Fatalf("%s: api's refusal: %v", path, err)
		}
		if !slices.Contains(world.actPathsSince(sent), "/sidecar/bind") {
			t.Fatalf("%s: the core refused it itself", path)
		}
		if world.identityState(t) != before || world.pending(t) != nil {
			t.Fatalf("%s: api's refusal changed the identity or left a candidate", path)
		}
		if running && (world.sidecar.runningGeneration() != generation || !atStatus(SidecarStateOnline, 1)(world.sidecar.Status())) {
			t.Fatalf("%s: the running generation did not go on: %+v", path, world.sidecar.Status())
		}
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			if len(world.api.removed) != 1 {
				t.Fatalf("%s: removed %v", path, world.api.removed)
			}
			if _, clientId, ok := sidecarJwtClient(world.api.removers[0]); !ok || clientId != world.api.removed[0] {
				t.Fatalf("%s: removed %s with another client's token", path, world.api.removed[0])
			}
			world.api.bindRefusal = nil
		}()

		if running {
			world.endGeneration(t)
		}
		if err := memberTestPaths["auth key"](t.Context(), world, testTokenOwner{userId: NewId()}); err != nil {
			t.Fatalf("%s: a tagged key after the refusal: %v", path, err)
		}
		if network := world.instance.Networks()[0]; network.Generation != 2 || network.SidecarId != sidecarId {
			t.Fatalf("%s: after the tagged key: %+v", path, network)
		}
	}
}

// A server enrolled before its network became a team names that owner, and a team's tagged key the owner of record. Its
// own admission under a tag lets the key go on with it. Without one nothing tells it from the owner's own device, and a
// person's pairing never goes by it.
func TestATaggedKeyContinuesAServerOfBeforeTheTeam(t *testing.T) {
	owner, record := NewId(), NewId()
	tagged := testTokenOwner{userId: record}
	for name, c := range map[string]struct {
		admission *AclSidecar
		path      string
		continues bool
	}{
		"admitted under a tag":            {admission: &AclSidecar{TagIds: []Id{NewId()}}, path: "auth key", continues: true},
		"admitted as the owner's":         {admission: &AclSidecar{MemberId: owner}, path: "auth key"},
		"no log read yet":                 {path: "auth key"},
		"a pairing, admitted under a tag": {admission: &AclSidecar{TagIds: []Id{NewId()}}, path: "pair"},
	} {
		world := newMemberTestWorld(t, testTokenOwner{userId: owner})
		if c.admission != nil {
			sidecarId := world.instance.Networks()[0].SidecarId
			c.admission.Row = &bridge.SidecarRow{SidecarId: sidecarId.Bytes()}
			authority := newTestActAuthority()
			authority.sidecars[sidecarId] = c.admission
			defer world.sidecar.InstallAuthority(authority)()
		}
		err := memberTestPaths[c.path](t.Context(), world, tagged)
		if c.continues && err != nil || !c.continues && !errors.Is(err, ErrSidecarOtherMember) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
