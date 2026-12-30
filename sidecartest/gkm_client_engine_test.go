package sidecartest

// gkm's client against gkmservice's engine on a fake host (KEYS-M2-18 with KEYS-M2-12 and KEYS-M2-13): the paths,
// scopes and bodies each side builds agree, so a device's upkeep lands its ReaderKey, a writer's delivery to it lands,
// and the device reads it back and opens it.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What gkm's newest verified state holds in this test: admitted sidecars and the rights each holds on one repo.
type gkmClientEngineState struct {
	stateLock     sync.Mutex
	sidecarFacts  map[sidecar.Id]*gkmservice.GkmSidecarFacts
	sidecarRights map[sidecar.Id]sidecar.AclEvsRights
}

func (self *gkmClientEngineState) CheckRevocation(ctx context.Context, principal *sidecar.Principal) error {
	return nil
}

// Makes sidecarId's row read_only, or no longer.
func (self *gkmClientEngineState) setReadOnly(sidecarId sidecar.Id, readOnly bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sidecarFacts[sidecarId].ReadOnly = readOnly
}

func (self *gkmClientEngineState) Sidecar(principal *sidecar.Principal, sidecarId sidecar.Id) (*gkmservice.GkmSidecarFacts, gkmservice.GkmAuthAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	facts, ok := self.sidecarFacts[sidecarId]
	if !ok {
		return nil, gkmservice.GkmAuthDenied
	}
	factsCopy := *facts
	return &factsCopy, gkmservice.GkmAuthAllowed
}

// Honored only when the sidecar holds every right of the set (QD-975).
func (self *gkmClientEngineState) HonorScope(principal *sidecar.Principal, repoId sidecar.Id, rights sidecar.AclEvsRights, now time.Time) gkmservice.GkmAuthAnswer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.sidecarRights[sidecar.Id(*principal.SidecarId)]
	if rights != 0 && held.Has(rights) {
		return gkmservice.GkmAuthAllowed
	}
	return gkmservice.GkmAuthDenied
}

func (self *gkmClientEngineState) Reads(principal *sidecar.Principal, repoId sidecar.Id, sidecarId sidecar.Id, now time.Time) gkmservice.GkmAuthAnswer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.sidecarRights[sidecarId].Has(sidecar.AclEvsRead) {
		return gkmservice.GkmAuthAllowed
	}
	return gkmservice.GkmAuthDenied
}

func (self *gkmClientEngineState) RepoReaders(principal *sidecar.Principal, repoId sidecar.Id, now time.Time) ([]sidecar.Id, gkmservice.GkmAuthAnswer) {
	return nil, gkmservice.GkmAuthAllowed
}

func (self *gkmClientEngineState) RepoWriters(principal *sidecar.Principal, repoId sidecar.Id, now time.Time) ([]sidecar.Id, gkmservice.GkmAuthAnswer) {
	return nil, gkmservice.GkmAuthAllowed
}

// No log in this test: every pin is refused, so nothing here claims or commits.
func (self *gkmClientEngineState) CheckPin(principal *sidecar.Principal, pin *bridge.AuthPin) gkmservice.GkmAuthAnswer {
	return gkmservice.GkmAuthDenied
}

func (self *gkmClientEngineState) DelegationReads(principal *sidecar.Principal, repoId sidecar.Id, delegationId []byte, now time.Time) gkmservice.GkmAuthAnswer {
	return gkmservice.GkmAuthDenied
}

// No holder dropped: every write here is §11.13's P1.
func (self *gkmClientEngineState) HoldersDropped(principal *sidecar.Principal, repoId sidecar.Id, pin *bridge.AuthPin, since time.Time, now time.Time) gkmservice.GkmAuthAnswer {
	return gkmservice.GkmAuthDenied
}

// No Delegation in this test's state.
func (self *gkmClientEngineState) DelegationKey(principal *sidecar.Principal, delegationId []byte) (*gkmservice.GkmDelegationKeyFacts, gkmservice.GkmAuthAnswer) {
	return nil, gkmservice.GkmAuthDenied
}

func (self *gkmClientEngineState) LateHolders(principal *sidecar.Principal, repoId sidecar.Id, recipient string, now time.Time) ([]sidecar.Id, gkmservice.GkmAuthAnswer) {
	return nil, gkmservice.GkmAuthAllowed
}

// The engine's handler as a client's transport.
type gkmHandlerTransport struct {
	handler http.Handler
}

func (self *gkmHandlerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	self.handler.ServeHTTP(recorder, request)
	return recorder.Result(), nil
}

// One device's client: its identity key and its GkmApi under tokens the fake host issues for exactly the scopes
// asked, as the exchange would.
type gkmClientEngineDevice struct {
	sidecarId sidecar.Id
	// the identity key, the double key of privateKey's seed (owner decision 821)
	publicKey  []byte
	privateKey ed25519.PrivateKey
	api        *sidecar.GkmApi
}

func (self *gkmClientEngineDevice) sign(purpose string, signedType bridge.SignedType, body []byte, agentId *sidecar.Id) (*bridge.Signed, error) {
	return &bridge.Signed{
		Body:      bytes.Clone(body),
		SignerId:  self.sidecarId.Bytes(),
		Signature: SigningKeyOf(self.privateKey).Sign(purpose, signedType, body),
		Type:      uint32(signedType),
	}, nil
}

func TestGkmClientReachesTheEngineForItsUpkeepAndADelivery(t *testing.T) {
	ctx := t.Context()
	clock := NewFakeClock(DefaultClockStart())
	host := NewFakeHost(ctx, clock, nil, nil, nil)
	networkId := connect.NewId()
	host.Gates.OpenService(sidecar.ServiceGateGkm, networkId)
	state := &gkmClientEngineState{
		sidecarFacts:  map[sidecar.Id]*gkmservice.GkmSidecarFacts{},
		sidecarRights: map[sidecar.Id]sidecar.AclEvsRights{},
	}
	engine, err := gkmservice.NewGkmEngine(ctx, host.ServiceHost(), nil, &gkmservice.GkmEngineDeps{AuthState: state})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	repoId, groupId := sidecar.NewId(), sidecar.NewId()
	firstCluster, err := host.Blobs.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	place, err := (&sidecar.EvsRepoPlace{ClusterId: firstCluster.ClusterId(), CreatorSidecarId: sidecar.NewId()}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	repoObject, _ := proto.Marshal(&protocol.EvsRepoObject{RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, State: protocol.EvsRepoState_EVS_REPO_ACTIVE, Format: sidecar.EvsRepoFormat2})
	formBody, _ := proto.Marshal(&protocol.GroupForm{RepoId: repoId.Bytes(), GroupId: groupId.Bytes(), Generation: 1})
	form, _ := proto.Marshal(&bridge.Signed{Body: formBody, Type: uint32(bridge.SignedType_SIGNED_GROUP_FORM)})
	groupOwner, _ := proto.Marshal(&protocol.GkmGroupOwner{RepoId: repoId.Bytes(), NetworkId: sidecar.NewId().Bytes()})
	for key, body := range map[string][]byte{
		sidecar.EvsPlaceKey(repoId):      place,
		gkmservice.GkmEvsRepoKey(repoId): repoObject,
		gkmservice.GkmFormKey(repoId, 1): form,
		// the group's owner marker, which every group route resolves through (DESIGN-DETAILS 6.2.2)
		gkmservice.GkmGroupOwnerKey(groupId): groupOwner,
	} {
		if _, err := firstCluster.PutIfNoneMatch(ctx, key, body, nil); err != nil {
			t.Fatal(err)
		}
	}

	newDevice := func(role string, rights sidecar.AclEvsRights) *gkmClientEngineDevice {
		_, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		publicKey := IdentityPublicKeyOf(privateKey)
		device := &gkmClientEngineDevice{sidecarId: sidecar.NewId(), publicKey: publicKey, privateKey: privateKey}
		memberId := sidecar.NewId()
		state.stateLock.Lock()
		state.sidecarFacts[device.sidecarId] = &gkmservice.GkmSidecarFacts{IdentityPublicKey: publicKey, MemberId: &memberId}
		state.sidecarRights[device.sidecarId] = rights
		state.stateLock.Unlock()
		connectSidecarId := connect.Id(device.sidecarId)
		device.api, err = sidecar.NewGkmApi(&sidecar.GkmApiArgs{
			GkmUrl:    "https://gkm.example",
			Transport: &gkmHandlerTransport{handler: engine.Handler()},
			ServiceToken: func(ctx context.Context, resource string, scopes []string) (string, error) {
				return host.Authenticator.Issue(&sidecar.Principal{
					NetworkId: networkId,
					ClientId:  connect.NewId(),
					SidecarId: &connectSidecarId,
					Audience:  gkmservice.GkmAudience,
					Scopes:    scopes,
					IssuedAt:  clock.Now(),
					ExpiresAt: clock.Now().Add(15 * time.Minute),
				}), nil
			},
			Clock: clock,
		})
		if err != nil {
			t.Fatal(err)
		}
		device.api.SetRepoScopes([]sidecar.GkmRepoScope{{RepoId: repoId, Role: role}})
		return device
	}
	reader := newDevice(sidecar.GkmScopeRoleRead, sidecar.AclEvsRead)
	writer := newDevice(sidecar.GkmScopeRoleWrite, sidecar.AclEvsWrite|sidecar.AclEvsRead)

	upkeep, err := sidecar.NewGkmUpkeep(ctx, &sidecar.GkmUpkeepArgs{
		SidecarId: reader.sidecarId,
		Api:       reader.api,
		Sign:      reader.sign,
		Secrets:   newGkmClientEngineSecrets(),
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer upkeep.Close()
	for {
		count, changed := upkeep.Passes()
		if 0 < count {
			break
		}
		<-changed
	}

	// the upkeep's ReaderKey reads back through the public route, under the reader's identity key
	served, err := writer.api.ReaderKey(ctx, reader.sidecarId)
	if err != nil || served == nil {
		t.Fatalf("the reader's ReaderKey: %v", err)
	}
	readerKey, err := sidecar.CheckGkmReaderKey(served, reader.sidecarId, reader.publicKey, clock.Now().UnixMilli())
	if err != nil {
		t.Fatalf("the served ReaderKey does not check: %v", err)
	}
	readerKeys, err := writer.api.ReaderKeys(ctx, []sidecar.Id{sidecar.NewId(), reader.sidecarId})
	if err != nil || len(readerKeys) != 2 || readerKeys[0] != nil || readerKeys[1] == nil {
		t.Errorf("the batch read: %v", err)
	}
	// the writer stages the first generation's key to that ReaderKey, and gkm takes the delivery
	holdersSha256 := sha256.Sum256(reader.sidecarId.Bytes())
	key, rotate, err := sidecar.NewGkmFirstGeneration(repoId, groupId, &sidecar.GkmGenerationArgs{
		Cause:         sidecar.GkmCauseRequest,
		Auth:          &bridge.AuthPin{Version: 1, Chain: holdersSha256[:]},
		Time:          clock.Now(),
		HoldersSha256: holdersSha256[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := sidecar.SealGkmDelivery(key, &sidecar.GkmDeliveryArgs{
		GroupId:            groupId,
		Type:               sidecar.GkmWrapTypeReader,
		Recipient:          reader.sidecarId.Bytes(),
		RecipientPublicKey: readerKey.Body.GetXwingPublicKey(),
		Kind:               sidecar.GkmDeliveryStaged,
	})
	if err != nil {
		t.Fatal(err)
	}
	signedDelivery, err := sidecar.SignGkmDelivery(delivery, sidecar.GkmWrapTypeReader, writer.sign)
	if err != nil {
		t.Fatal(err)
	}
	deliveryBytes, err := proto.Marshal(signedDelivery)
	if err != nil {
		t.Fatal(err)
	}
	batch := &protocol.GkmWrapBatch{Deliveries: [][]byte{deliveryBytes}}
	// the reader's r scope reaches the route, and gkm judges what it carries by the signature: this one is nobody's
	unsigned := proto.CloneOf(signedDelivery)
	unsigned.Signature[0] ^= 1
	unsignedBytes, err := proto.Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	refused, err := reader.api.UploadWraps(ctx, repoId, groupId, 1, key.Commitment(), &protocol.GkmWrapBatch{Deliveries: [][]byte{unsignedBytes}})
	if err != nil || len(refused.GetResults()) != 1 || refused.GetResults()[0].GetStatus() != http.StatusForbidden {
		t.Errorf("a delivery whose signature doesn't hold: %v %v", refused, err)
	}
	// any holder but a read_only one delivers (§8.12; owner decisions 113, 128)
	state.setReadOnly(reader.sidecarId, true)
	if _, err := reader.api.UploadWraps(ctx, repoId, groupId, 1, key.Commitment(), batch); !sidecar.IsGkmStatus(err, http.StatusForbidden) {
		t.Errorf("a read_only device's upload: %v", err)
	}
	state.setReadOnly(reader.sidecarId, false)
	reply, err := writer.api.UploadWraps(ctx, repoId, groupId, 1, key.Commitment(), batch)
	if err != nil || len(reply.GetResults()) != 1 || reply.GetResults()[0].GetStatus() != http.StatusCreated {
		t.Fatalf("the writer's upload: %v %v", reply, err)
	}
	// no generation stands, so there is nothing to read of it
	query := &sidecar.GkmWrapsQuery{Recipient: fmt.Sprintf("s:%x", reader.sidecarId.Bytes())}
	if wraps, err := reader.api.Wraps(ctx, repoId, groupId, 1, query); !sidecar.IsGkmStatus(err, http.StatusNotFound) {
		t.Errorf("a delivery read before its generation's claim: %v %v", wraps, err)
	}
	signedRotate, err := sidecar.SignGenRotate(rotate, writer.sign)
	if err != nil {
		t.Fatal(err)
	}
	// a claim is a writer's: the reader's right on the repo is r alone, which reaches none
	if err := reader.api.ClaimGeneration(ctx, repoId, groupId, 2, signedRotate); !sidecar.IsGkmStatus(err, http.StatusForbidden) {
		t.Errorf("a claim under r: %v", err)
	}
	rotateBytes, _ := proto.Marshal(signedRotate)
	if _, err := firstCluster.PutIfNoneMatch(ctx, gkmservice.GkmGenerationKey(groupId, 1), rotateBytes, nil); err != nil {
		t.Fatal(err)
	}
	// the reader reads it back and opens it with the key its upkeep holds
	wraps, err := reader.api.Wraps(ctx, repoId, groupId, 1, query)
	if err != nil || len(wraps.GetWraps()) != 1 {
		t.Fatalf("the reader's deliveries: %v %v", wraps, err)
	}
	identityKey := func(sidecarId sidecar.Id) ([]byte, error) { return writer.publicKey, nil }
	parsed, err := sidecar.ParseGkmDelivery(wraps.GetWraps()[0], sidecar.GkmWrapTypeReader, identityKey)
	if err != nil || parsed.SignerId != writer.sidecarId {
		t.Fatalf("the delivery read back: %v", err)
	}
	privateKey, err := upkeep.ReaderPrivateKey(parsed.Body.GetRecipientKeySha256())
	if err != nil {
		t.Fatalf("the key its upkeep holds: %v", err)
	}
	generation := &sidecar.GkmGeneration{Signed: signedRotate, SignerId: writer.sidecarId, Rotate: rotate}
	if opened, err := sidecar.OpenGkmDelivery(parsed, generation, reader.sidecarId.Bytes(), privateKey); err != nil || !bytes.Equal(opened.Commitment(), key.Commitment()) {
		t.Errorf("the delivery does not open: %v", err)
	}
	// another device's deliveries are no other's to read
	if _, err := writer.api.Wraps(ctx, repoId, groupId, 1, query); !sidecar.IsGkmStatus(err, http.StatusForbidden) {
		t.Errorf("a read of another device's deliveries: %v", err)
	}
}

// keychain.ur's namespace in memory, for the upkeep this test runs.
type gkmClientEngineSecrets struct {
	stateLock  sync.Mutex
	nameValues map[string][]byte
}

func newGkmClientEngineSecrets() *gkmClientEngineSecrets {
	return &gkmClientEngineSecrets{nameValues: map[string][]byte{}}
}

func (self *gkmClientEngineSecrets) Get(name string) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	value, ok := self.nameValues[name]
	if !ok {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return bytes.Clone(value), nil
}

func (self *gkmClientEngineSecrets) Put(name string, value []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nameValues[name] = bytes.Clone(value)
	return nil
}

func (self *gkmClientEngineSecrets) Delete(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.nameValues, name)
	return nil
}

func (self *gkmClientEngineSecrets) List(prefix string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for name := range self.nameValues {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}
