//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// A Community store recovered by its member's 12 words (storage_join_recover.go).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A holder's evs/store that also takes statements as an unadmitted peer's reach it: judged at the tip, appended and
// served from then on. lose answers the next posts with nothing after they landed.
type storageJoinRecoverTestStore struct {
	*storageJoinTestStore
	net *testConfigNet

	stateLock sync.Mutex
	posts     [][]byte
	lose      int
}

// Takes a statement at the tip, losing the answers the test says, and serves the log as the holder does.
func (self *storageJoinRecoverTestStore) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost || request.URL.Path != "/network/config/delta" {
		self.storageJoinTestStore.ServeHTTP(writer, request)
		return
	}
	delta := &sidecarConfigDeltaWire{}
	if err := json.NewDecoder(request.Body).Decode(delta); err != nil {
		http.Error(writer, "delta", http.StatusBadRequest)
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.posts = append(self.posts, bytes.Clone(delta.Signed))
	writer.Header().Set("Content-Type", "application/json")
	if refusal := configJudgeStatement(self.net.log, delta.Signed, time.UnixMilli(self.net.timeMs)); refusal != nil {
		refused := &ConfigSequencerError{Status: http.StatusForbidden, Code: "config_refused", Err: refusal}
		writer.WriteHeader(refused.Status)
		_ = json.NewEncoder(writer).Encode(refused.HttpErrorResultBody())
		return
	}
	verdict := self.net.push(self.net.makeEntry(bridge.AuthEntryKindStatement, delta.Signed))
	self.publish(self.net)
	if 0 < self.lose {
		self.lose -= 1
		panic(http.ErrAbortHandler)
	}
	_ = json.NewEncoder(writer).Encode(&sidecarConfigPinReply{N: verdict.Pin.GetVersion(), Chain: verdict.Pin.GetChain()})
}

// The statements posted so far.
func (self *storageJoinRecoverTestStore) postsSoFar() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.posts)
}

// holderId's evs/store answers with handler from now on.
func (self *storageJoinTestHolders) serveHandler(holderId Id, handler http.Handler) {
	listener := newStorageStreamListener()
	server := &http.Server{Handler: handler}
	go server.Serve(listener)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if previous := self.listeners[holderId]; previous != nil {
		previous.Close()
	}
	self.listeners[holderId] = listener
}

// §10.8's Recovery on Community, D-TEAM-37: the 12 words act on the store the person confirmed and not on the new
// device's own island, whose log binds no code. An AdminSet member's admission waits out the window there and another
// member's stands at once; a lost answer files nothing twice, a restart keeps the recovery, and the admission joins the
// store.
func TestTheWordsRecoverADeviceIntoTheConfirmedStore(t *testing.T) {
	cases := []struct {
		name     string
		owner    bool
		proposes bool
	}{
		{name: "the owner, in the AdminSet", owner: true, proposes: true},
		{name: "a member outside the AdminSet", owner: false, proposes: false},
	}
	for _, c := range cases {
		world := newStorageJoinTestWorld(t)
		memberId, signer := world.net.ownerMemberId, world.net.owner
		if !c.owner {
			memberId, signer = world.net.consentedMember("m")
		}
		words := recoverTestWords(t, 0x40)
		keys := recoverTestKeys(t, words)
		world.net.mustPost(signer, bridge.SignedType_SIGNED_RECOVERY_BIND, &protocol.RecoveryBind{
			Header: world.net.header(), MemberId: memberId.Bytes(), SigningKeySha256: keys.KeySha256(),
			SealedBody: []byte("sealed body: opened only by a reader holding RK_g"),
		})
		keys.Erase()
		store := &storageJoinRecoverTestStore{storageJoinTestStore: world.store, net: world.net, lose: 1}
		store.publish(world.net)

		phone := world.net.device("replacement phone", memberId)
		device := newStorageJoinTestDevice(t, world.net.networkId, phone)
		device.holders.serveHandler(world.holder.sidecarId, store)
		device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
		clock := &identityTestClock{current: time.UnixMilli(world.net.timeMs)}
		// what a restart installs again beside the keychain
		start := func() {
			secrets := device.instance.secrets(world.net.networkId, sidecarCoreSecretsNamespace)
			byJwt := testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"user_id":%q}`, world.net.networkId, NewId(), memberId))
			if err := persistSidecarByJwt(secrets, byJwt); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			device.sidecar.clock = clock
			device.sidecar.setIdentity(secrets, &SidecarIdentity{
				NetworkId: world.net.networkId, SidecarId: phone.sidecarId, IdentityPublicKey: phone.publicKey(),
			})
			device.ownIsland(newStorageJoinTestNet(t, "joined network", "replacement phone"))
		}
		recover := func() (*SidecarRecovery, error) {
			return device.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, words), SidecarActConfirmed)
		}
		confirm := func() {
			candidate := device.pass().Candidate(world.holder.sidecarId)
			if candidate == nil || !candidate.Verified {
				t.Fatalf("%s: the store did not verify: %+v", c.name, candidate)
			}
			if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, candidate.SafetyNumber, SidecarActConfirmed); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			device.pass()
		}
		start()

		// before the person compared the numbers the words go to no store
		device.pass()
		if result, err := recover(); err == nil || len(store.postsSoFar()) != 0 {
			t.Fatalf("%s: before the comparison: %+v, %v, %d posts", c.name, result, err, len(store.postsSoFar()))
		}

		// the answer to the post is lost, and the log it reads afterwards says where the statement stands
		confirm()
		filedMs := world.net.timeMs
		result, err := recover()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want := SidecarRecoveryAdmitted
		if c.proposes {
			want = SidecarRecoveryPending
		}
		if result.Phase != want || result.Proposal != c.proposes || result.MemberId != memberId || result.Entry != nil {
			t.Fatalf("%s: filed: %+v", c.name, result)
		}
		if c.proposes && (result.ProposalKind != bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY ||
			result.ActivatesAfter.Before(time.UnixMilli(filedMs).Add(DefaultConfigRecoverySettings().Window))) {
			t.Fatalf("%s: the window: %+v", c.name, result)
		}
		if posts := store.postsSoFar(); len(posts) != 1 {
			t.Fatalf("%s: %d posts", c.name, len(posts))
		}

		// a restart keeps the recovery; the island's log is no answer for it, before the comparison again and after
		device.restart()
		start()
		if result, err := recover(); err != nil || result.Phase != SidecarRecoveryPending || result.ProposalKind != 0 {
			t.Fatalf("%s: after a restart: %+v, %v", c.name, result, err)
		}
		if kept, err := device.sidecar.Recovery(); err != nil || kept == nil || !bytes.Equal(kept.StatementId, result.StatementId) {
			t.Fatalf("%s: the kept recovery: %+v, %v", c.name, kept, err)
		}
		if c.proposes {
			confirm()
			if again, err := recover(); err != nil || again.Phase != SidecarRecoveryPending || !again.ActivatesAfter.Equal(result.ActivatesAfter) {
				t.Fatalf("%s: read again: %+v, %v", c.name, again, err)
			}
			if inUse := device.inUse(); inUse.Mode != StorageModeIsland {
				t.Fatalf("%s: in the window InUse is %+v", c.name, inUse)
			}
			world.net.wait(DefaultConfigRecoverySettings().Window.Milliseconds())
			if verdict := world.net.activate(result.StatementId); !verdict.Accepted() {
				t.Fatalf("%s: the activation: %v", c.name, verdict.Refusal)
			}
			store.publish(world.net)
			clock.stateLock.Lock()
			clock.current = time.UnixMilli(world.net.timeMs)
			clock.stateLock.Unlock()
			device.pass()
		} else {
			confirm()
		}
		if posts := store.postsSoFar(); len(posts) != 1 {
			t.Fatalf("%s: the statement went %d times", c.name, len(posts))
		}

		// the admission joins the store as any other does
		holderId := world.holder.sidecarId
		if inUse := device.inUse(); !storageCurrentTestIs(inUse, StorageModeNetwork, &holderId) ||
			!bytes.Equal(inUse.GenesisSha256, storageJoinTestGenesis(world.net)) {
			t.Fatalf("%s: once admitted InUse is %+v, the join %+v", c.name, inUse, device.sidecar.StoreJoinStatus())
		}
	}
}

// A statement the holder refuses files nothing and leaves nothing behind, and one that never reached it goes again with
// the same bytes.
func TestARecoveryAtAStoreKeepsNothingRefusedAndRepeatsWhatNeverArrived(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	memberId, laptop := world.net.consentedMember("m")
	words := recoverTestWords(t, 0x40)
	keys := recoverTestKeys(t, words)
	world.net.mustPost(laptop, bridge.SignedType_SIGNED_RECOVERY_BIND, &protocol.RecoveryBind{
		Header: world.net.header(), MemberId: memberId.Bytes(), SigningKeySha256: keys.KeySha256(),
		SealedBody: []byte("sealed body: opened only by a reader holding RK_g"),
	})
	keys.Erase()
	store := &storageJoinRecoverTestStore{storageJoinTestStore: world.store, net: world.net}
	store.publish(world.net)
	phone := world.net.device("replacement phone", memberId)
	device := newStorageJoinTestDevice(t, world.net.networkId, phone)
	statuses := []int{http.StatusForbidden, http.StatusServiceUnavailable, 0}
	posts := [][]byte{}
	device.holders.serveHandler(world.holder.sidecarId, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			body, err := io.ReadAll(request.Body)
			if err != nil {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			posts = append(posts, body)
			status := statuses[0]
			statuses = statuses[1:]
			if status != 0 {
				writer.WriteHeader(status)
				return
			}
			request.Body = io.NopCloser(bytes.NewReader(body))
		}
		store.ServeHTTP(writer, request)
	}))
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	secrets := device.instance.secrets(world.net.networkId, sidecarCoreSecretsNamespace)
	byJwt := testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"user_id":%q}`, world.net.networkId, NewId(), memberId))
	if err := persistSidecarByJwt(secrets, byJwt); err != nil {
		t.Fatal(err)
	}
	device.sidecar.clock = &identityTestClock{current: time.UnixMilli(world.net.timeMs)}
	device.sidecar.setIdentity(secrets, &SidecarIdentity{
		NetworkId: world.net.networkId, SidecarId: phone.sidecarId, IdentityPublicKey: phone.publicKey(),
	})
	recover := func() (*SidecarRecovery, error) {
		return device.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, words), SidecarActConfirmed)
	}
	candidate := device.pass().Candidate(world.holder.sidecarId)
	if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, candidate.SafetyNumber, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	device.pass()

	if _, err := recover(); !errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("refused by the holder: %v", err)
	}
	if kept, err := device.sidecar.Recovery(); err != nil || kept != nil {
		t.Fatalf("a refused recovery left %+v, %v", kept, err)
	}

	// the holder is away for the second post, whose statement is the third's
	if result, err := recover(); err != nil || result.Phase != SidecarRecoveryPending {
		t.Fatalf("with the holder away: %+v, %v", result, err)
	}
	result, err := recover()
	if err != nil || result.Phase != SidecarRecoveryAdmitted || result.Entry == nil {
		t.Fatalf("once it is back: %+v, %v", result, err)
	}
	if len(posts) != 3 || bytes.Equal(posts[0], posts[1]) || !bytes.Equal(posts[1], posts[2]) {
		t.Fatalf("%d posts, the last two the same: %t", len(posts), len(posts) == 3 && bytes.Equal(posts[1], posts[2]))
	}
	row := world.net.log.State().SidecarRow(phone.sidecarId)
	if row == nil || !bytes.Equal(row.GetMemberId(), memberId.Bytes()) {
		t.Fatalf("the admission: %v", row)
	}
}

// A recovery filed at a store that ended there, vetoed by a device the person's network still has: the words file again at
// the store and say why, and the log's holder is never asked for the ended one again (identity_recover_end.go).
func TestAnEndedRecoveryAtAStoreIsFiledAgain(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	memberId := world.net.ownerMemberId
	words := recoverTestWords(t, 0x40)
	keys := recoverTestKeys(t, words)
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, &protocol.RecoveryBind{
		Header: world.net.header(), MemberId: memberId.Bytes(), SigningKeySha256: keys.KeySha256(),
		SealedBody: []byte("sealed body: opened only by a reader holding RK_g"),
	})
	keys.Erase()
	store := &storageJoinRecoverTestStore{storageJoinTestStore: world.store, net: world.net}
	store.publish(world.net)
	phone := world.net.device("replacement phone", memberId)
	device := newStorageJoinTestDevice(t, world.net.networkId, phone)
	device.holders.serveHandler(world.holder.sidecarId, store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	secrets := device.instance.secrets(world.net.networkId, sidecarCoreSecretsNamespace)
	byJwt := testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"user_id":%q}`, world.net.networkId, NewId(), memberId))
	if err := persistSidecarByJwt(secrets, byJwt); err != nil {
		t.Fatal(err)
	}
	device.sidecar.clock = &identityTestClock{current: time.UnixMilli(world.net.timeMs)}
	device.sidecar.setIdentity(secrets, &SidecarIdentity{
		NetworkId: world.net.networkId, SidecarId: phone.sidecarId, IdentityPublicKey: phone.publicKey(),
	})
	recover := func(words string) (*SidecarRecovery, error) {
		return device.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, words), SidecarActConfirmed)
	}
	candidate := device.pass().Candidate(world.holder.sidecarId)
	if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, candidate.SafetyNumber, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	device.pass()

	filed, err := recover(words)
	if err != nil || filed.Phase != SidecarRecoveryPending || !filed.Proposal || filed.ActivatesAfter.IsZero() {
		t.Fatalf("filed: %+v, %v", filed, err)
	}
	if _, err := recover(recoverTestWords(t, 0x41)); !errors.Is(err, ErrSidecarRecoveryOtherCode) {
		t.Fatalf("other words while it stands: %v", err)
	}
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: world.net.header(), ProposalId: filed.StatementId})
	store.publish(world.net)
	again, err := recover(words)
	if err != nil || again.Phase != SidecarRecoveryPending || bytes.Equal(again.StatementId, filed.StatementId) || again.ActivatesAfter.IsZero() ||
		!strings.HasPrefix(again.Waiting, recoveryEndVetoed) {
		t.Fatalf("after the veto: %+v, %v", again, err)
	}
	if posts := store.postsSoFar(); len(posts) != 2 || bytes.Equal(posts[0], posts[1]) {
		t.Fatalf("%d posts", len(posts))
	}
	if kept, err := device.sidecar.Recovery(); err != nil || kept == nil || !bytes.Equal(kept.StatementId, again.StatementId) {
		t.Fatalf("the kept recovery: %+v, %v", kept, err)
	}
}

// A recovery whose post never reached the store, and whose code a rebind there then retired: the newer words have its
// statement posted once more, which the store refuses, and file their own in its place. A refusal of that one keeps the
// recovery it would replace, so the device never signs on the word of a log that no anchor has checked.
func TestARebindAtAStoreLetsTheNewCodeRecover(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	memberId := world.net.ownerMemberId
	retired, words := recoverTestWords(t, 0x40), recoverTestWords(t, 0x41)
	keySha256 := func(words string) []byte {
		keys := recoverTestKeys(t, words)
		defer keys.Erase()
		return keys.KeySha256()
	}
	sealed := []byte("sealed body: opened only by a reader holding RK_g")
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, &protocol.RecoveryBind{
		Header: world.net.header(), MemberId: memberId.Bytes(), SigningKeySha256: keySha256(retired), SealedBody: sealed,
	})
	store := &storageJoinRecoverTestStore{storageJoinTestStore: world.store, net: world.net}
	store.publish(world.net)
	phone := world.net.device("replacement phone", memberId)
	device := newStorageJoinTestDevice(t, world.net.networkId, phone)
	// what the holder answers each post with, 0 for its log's own answer
	statuses := []int{http.StatusServiceUnavailable, 0, http.StatusForbidden, 0, 0}
	posts := [][]byte{}
	device.holders.serveHandler(world.holder.sidecarId, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost {
			body, err := io.ReadAll(request.Body)
			if err != nil || len(statuses) == 0 {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			posts = append(posts, body)
			status := statuses[0]
			statuses = statuses[1:]
			if status != 0 {
				writer.WriteHeader(status)
				return
			}
			request.Body = io.NopCloser(bytes.NewReader(body))
		}
		store.ServeHTTP(writer, request)
	}))
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	secrets := device.instance.secrets(world.net.networkId, sidecarCoreSecretsNamespace)
	byJwt := testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"user_id":%q}`, world.net.networkId, NewId(), memberId))
	if err := persistSidecarByJwt(secrets, byJwt); err != nil {
		t.Fatal(err)
	}
	device.sidecar.clock = &identityTestClock{current: time.UnixMilli(world.net.timeMs)}
	device.sidecar.setIdentity(secrets, &SidecarIdentity{
		NetworkId: world.net.networkId, SidecarId: phone.sidecarId, IdentityPublicKey: phone.publicKey(),
	})
	recover := func(words string) (*SidecarRecovery, error) {
		return device.sidecar.RecoverWithCode(t.Context(), recoverTestCode(t, words), SidecarActConfirmed)
	}
	candidate := device.pass().Candidate(world.holder.sidecarId)
	if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, candidate.SafetyNumber, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	device.pass()

	filed, err := recover(retired)
	if err != nil || filed.Phase != SidecarRecoveryPending || filed.Entry != nil {
		t.Fatalf("with the holder away: %+v, %v", filed, err)
	}
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_RECOVERY_REBIND, &protocol.RecoveryRebind{
		Header: world.net.header(), MemberId: memberId.Bytes(), PrevSha256: keySha256(retired), SigningKeySha256: keySha256(words),
		Reason: bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_ROUTINE, SealedBody: sealed,
	})
	store.publish(world.net)

	if result, err := recover(words); !errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("the newer words' own statement refused: %+v, %v", result, err)
	}
	if kept, err := device.sidecar.Recovery(); err != nil || kept == nil || !bytes.Equal(kept.StatementId, filed.StatementId) || !device.sidecar.RecoveryAwaitingAnchor() {
		t.Fatalf("the recovery after a refused refiling: %+v, %v", kept, err)
	}
	result, err := recover(words)
	if err != nil || result.Phase != SidecarRecoveryPending || result.Entry == nil || result.ActivatesAfter.IsZero() ||
		bytes.Equal(result.StatementId, filed.StatementId) || !strings.HasPrefix(result.Waiting, recoveryEndRefused) {
		t.Fatalf("the newer words: %+v, %v", result, err)
	}
	if len(posts) != 5 || !bytes.Equal(posts[0], posts[1]) || bytes.Equal(posts[1], posts[2]) || !bytes.Equal(posts[1], posts[3]) {
		t.Fatalf("%d posts", len(posts))
	}
}
