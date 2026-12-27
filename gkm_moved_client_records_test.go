//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var errGkmClientRecordTestInterrupted = errors.New("interrupted GKM client write")

type gkmInterruptedClientStore struct {
	SidecarStore
	name  string
	after bool
	skip  int
}

func (self *gkmInterruptedClientStore) Create(name string) (SidecarStoreWriter, error) {
	writer, err := self.SidecarStore.Create(name)
	if err != nil || name != self.name {
		return writer, err
	}
	if self.skip > 0 {
		self.skip--
		return writer, nil
	}
	return &gkmInterruptedClientWriter{SidecarStoreWriter: writer, after: self.after}, nil
}

type gkmInterruptedClientWriter struct {
	SidecarStoreWriter
	after bool
}

func (self *gkmInterruptedClientWriter) Commit() error {
	if self.after {
		if err := self.SidecarStoreWriter.Commit(); err != nil {
			return err
		}
	}
	return errGkmClientRecordTestInterrupted
}

type gkmClientRecordsTestApi struct {
	GkmGroupApi
	ladder   func(uint64) (*protocol.GkmGenerationsReply, error)
	recovery func(*protocol.GkmRecoveryWrapBatch) (*protocol.GkmWrapBatchReply, error)
}

func (self *gkmClientRecordsTestApi) MovedLadderPage(_ context.Context, _, _ Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	return self.ladder(since)
}

func (self *gkmClientRecordsTestApi) UploadMovedRecoveryWraps(_ context.Context, _, _, _ Id, _ uint64, _ []byte, batch *protocol.GkmRecoveryWrapBatch) (*protocol.GkmWrapBatchReply, error) {
	return self.recovery(batch)
}

func newGkmRecordsTestClient(t *testing.T, instance *SidecarInstance, signer *gkmTestSigner, api *gkmClientRecordsTestApi, sealed bool) *GkmGroupClient {
	t.Helper()
	args := &GkmGroupClientArgs{
		SidecarId: signer.sidecarId, NetworkId: testNetworkId, Api: api, Sign: signer.sign,
		Secrets: instance.secrets(testNetworkId, gkmUpkeepSecretsNamespace),
	}
	if sealed {
		args.Store = instance.Store(&testNetworkId)
	}
	client, err := NewGkmGroupClient(args)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func newGkmRecordsTestMovedForm(t *testing.T, repoId Id, sourceGroup Id, signer *gkmTestSigner, generation uint64, digest [sha256.Size]byte) *gkmVerifiedForm {
	t.Helper()
	groupId := NewId()
	moved := &GkmMovedLadder{MigrationId: NewId(), Digest: digest, Cause: GkmCauseRemove}
	body := &protocol.GroupForm{
		RepoId: repoId.Bytes(), GroupId: groupId.Bytes(), PreviousGroupId: sourceGroup.Bytes(),
		Auth: gkmTestAuth(20), Generation: generation, Moved: moved.Bytes(),
	}
	encoded, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, encoded, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := gkmSignedBytes(signed)
	if err != nil {
		t.Fatal(err)
	}
	return &gkmVerifiedForm{
		signedBytes: raw, signerId: signer.sidecarId, groupId: groupId, previousGroupId: sourceGroup,
		generation: generation, auth: body.GetAuth(), moved: moved,
	}
}

func TestGkmMovedClientProofSurvivesInterruptedPublication(t *testing.T) {
	for _, after := range []bool{false, true} {
		func(t *testing.T) {
			directory := t.TempDir()
			keyStore := newFakeKeyStore()
			instance, _ := scratchTestOsInstance(t, directory, keyStore)
			signer := newGkmTestSigner("proof publication")
			keys, generations := gkmTestLadder(t, signer)
			repoId := keys[0].RepoId()
			fold := NewGkmMovedLadderFold(repoId)
			var statements []*bridge.Signed
			var raws [][]byte
			for _, generation := range generations {
				raw, err := gkmSignedBytes(generation.Signed)
				if err != nil {
					t.Fatal(err)
				}
				if err := fold.Add(raw); err != nil {
					t.Fatal(err)
				}
				raws = append(raws, raw)
				statements = append(statements, generation.Signed)
			}
			form := newGkmRecordsTestMovedForm(t, repoId, keys[0].GroupId(), signer, uint64(len(statements)), fold.Digest())
			formDigest := sha256.Sum256(form.signedBytes)
			prefix := gkmRepoRecordName(repoId, "moved-ladder-v2/"+hex.EncodeToString(formDigest[:])+"/")
			var requests int
			api := &gkmClientRecordsTestApi{ladder: func(since uint64) (*protocol.GkmGenerationsReply, error) {
				requests++
				return &protocol.GkmGenerationsReply{Generations: statements[since:]}, nil
			}}
			client := newGkmRecordsTestClient(t, instance, signer, api, true)
			client.records.files = &gkmInterruptedClientStore{SidecarStore: client.records.files, name: prefix + "verified", after: after}
			if _, err := client.parseMovedGeneration(t.Context(), repoId, form, 1, raws[0], statements[0]); !errors.Is(err, errGkmClientRecordTestInterrupted) {
				t.Fatalf("interrupted proof publication: %v", err)
			}
			instance.Close()
			backend, err := NewSidecarOsBackend(directory)
			if err != nil {
				t.Fatal(err)
			}
			instance = newInstanceOn(t, backend, keyStore)
			if err := instance.Unlock(nil); err != nil {
				t.Fatal(err)
			}
			client = newGkmRecordsTestClient(t, instance, signer, api, true)
			bad := bytes.Clone(raws[0])
			bad[len(bad)-1] ^= 1
			if _, err := client.parseMovedGeneration(t.Context(), repoId, form, 1, bad, statements[0]); !errors.Is(err, ErrGkmAuthentication) {
				t.Fatalf("a nonmember after restart: %v", err)
			}
			if _, err := client.parseMovedGeneration(t.Context(), repoId, form, 1, raws[0], statements[0]); err != nil {
				t.Fatalf("the original entry after restart: %v", err)
			}
			if _, err := client.parseMovedGeneration(t.Context(), repoId, form, 1, raws[0], statements[1]); !errors.Is(err, ErrGkmAuthentication) {
				t.Fatalf("a different statement used a verified digest: %v", err)
			}
			wantRequests := 2
			if after {
				wantRequests = 1
			}
			if requests != wantRequests {
				t.Fatalf("sent %d ladder requests, wanted %d", requests, wantRequests)
			}
			files, err := client.records.files.List(prefix)
			if err != nil || len(files) != 2 {
				t.Fatalf("the verified marker and one digest page: %v, %v", files, err)
			}
			legacy := gkmLegacyMovedLadderPrefix(repoId, form)
			proofId := NewId()
			for index, raw := range raws {
				digest := sha256.Sum256(raw)
				if err := client.args.Secrets.Put(legacy+gkmPathId(proofId)+"/"+strconv.Itoa(index+1), digest[:]); err != nil {
					t.Fatal(err)
				}
			}
			if err := client.args.Secrets.Put(legacy+"verified", proofId.Bytes()); err != nil {
				t.Fatal(err)
			}
			if err := client.records.files.Remove(prefix + "verified"); err != nil {
				t.Fatal(err)
			}
			if _, err := client.parseMovedGeneration(t.Context(), repoId, form, 1, raws[0], statements[0]); err != nil || requests != wantRequests {
				t.Fatalf("legacy proof needed a request: %v", err)
			}
			other := *form
			other.signedBytes = []byte("a different verified form")
			other.generation--
			if _, err := client.parseMovedGeneration(t.Context(), repoId, &other, 1, raws[0], statements[0]); !errors.Is(err, ErrGkmAuthentication) {
				t.Fatalf("a different floor reused the legacy proof: %v", err)
			}
		}(t)
	}
}

func TestGkmMovedClientKeepsOrdinaryKeysAndPoison(t *testing.T) {
	instance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	signer := newGkmTestSigner("generation journal")
	keys, generations := gkmTestLadder(t, signer)
	repoId := keys[0].RepoId()
	api := &gkmClientRecordsTestApi{}
	legacy := newGkmRecordsTestClient(t, instance, signer, api, false)
	if err := legacy.putHeldGeneration(repoId, &gkmHeldGeneration{generation: generations[0], key: keys[0]}); err != nil {
		t.Fatal(err)
	}
	client := newGkmRecordsTestClient(t, instance, signer, api, true)
	if err := client.putHeldGeneration(repoId, &gkmHeldGeneration{generation: generations[2]}); err != nil {
		t.Fatal(err)
	}
	if names, err := client.records.files.List(gkmRepoRecordName(repoId, "")); err != nil || len(names) != 0 {
		t.Fatalf("ordinary generations escaped the keychain: %v, %v", names, err)
	}
	client = newGkmRecordsTestClient(t, instance, signer, api, true)
	newest, err := client.newestHeldGeneration(repoId)
	if err != nil || newest.generation.Rotate.GetGeneration() != 3 || newest.key != nil {
		t.Fatalf("newest statement after replay: %v, %v", newest, err)
	}
	opened, err := client.newestOpenedGeneration(repoId)
	if err != nil || opened.key.Generation() != 1 || !bytes.Equal(opened.key.repoKey, keys[0].repoKey) {
		t.Fatalf("newest opened legacy key: %v, %v", opened, err)
	}
	if err := client.putHeldGeneration(repoId, &gkmHeldGeneration{generation: generations[1], key: keys[1], poisoned: true}); err != nil {
		t.Fatal(err)
	}
	if err := client.putHeldGeneration(repoId, &gkmHeldGeneration{generation: generations[1]}); err != nil {
		t.Fatal(err)
	}
	opened, err = client.newestOpenedGeneration(repoId)
	if err != nil || opened.key.Generation() != 2 || !opened.poisoned || !bytes.Equal(opened.key.repoKey, keys[1].repoKey) {
		t.Fatalf("the indexed key and poison were not monotonic: %v, %v", opened, err)
	}
	fork, rotate, err := keys[0].NextGeneration(gkmTestArgs(GkmCauseRemove))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.putHeldGeneration(repoId, &gkmHeldGeneration{generation: gkmTestGeneration(t, signer, rotate), key: fork}); !errors.Is(err, ErrGkmAuthOffChain) {
		t.Fatalf("the held commitment was replaced: %v", err)
	}
	kept, err := client.heldGeneration(repoId, 2)
	if err != nil || !kept.poisoned || !bytes.Equal(kept.key.Commitment(), keys[1].Commitment()) {
		t.Fatalf("the fork changed the held generation: %v, %v", kept, err)
	}
}

func TestGkmMovedClientRecoveryConfirmsLegacyCiphertextAndReusesIt(t *testing.T) {
	instance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	signer := newGkmTestSigner("legacy recovery draft")
	keys, _ := gkmTestLadder(t, signer)
	key := keys[0]
	args := &GkmRecoveryArgs{
		MemberId: NewId(), GroupId: key.GroupId(), BindingKeySha256: gkmTestBytes("legacy recovery binding", sha256.Size),
		RecoveryPublicKey: gkmTestRecipientKey(t, "legacy recovery").PublicKey().Bytes(),
	}
	form := newGkmRecordsTestMovedForm(t, key.RepoId(), key.GroupId(), signer, 1, [sha256.Size]byte{})
	name := gkmMigrationRecoveryDraftName(key.RepoId(), gkmMigrationRecoveryIdentity(form.groupId, form, key, args))
	legacy, err := SealGkmRecoveryWrap(key, args)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	api := &gkmClientRecordsTestApi{recovery: func(batch *protocol.GkmRecoveryWrapBatch) (*protocol.GkmWrapBatchReply, error) {
		calls++
		if !bytes.Equal(batch.GetItems()[0].GetCiphertext(), legacy) {
			t.Fatal("the legacy ciphertext changed")
		}
		if calls == 1 {
			return nil, errGkmClientRecordTestInterrupted
		}
		return &protocol.GkmWrapBatchReply{Results: []*protocol.GkmWrapResult{{Status: http.StatusPreconditionFailed, Winner: legacy}}}, nil
	}}
	client := newGkmRecordsTestClient(t, instance, signer, api, true)
	if err := client.args.Secrets.Put(name, legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := client.deliverMovedMigrationRecovery(t.Context(), key.RepoId(), form, key, args, name, 4, false, false, nil); !errors.Is(err, errGkmClientRecordTestInterrupted) {
		t.Fatalf("lost upload reply: %v", err)
	}
	client.records.files = &gkmInterruptedClientStore{SidecarStore: client.records.files, name: name + "/moved", after: true, skip: 1}
	if _, err := client.deliverMovedMigrationRecovery(t.Context(), key.RepoId(), form, key, args, name, 4, false, false, nil); !errors.Is(err, errGkmClientRecordTestInterrupted) {
		t.Fatalf("lost replay confirmation: %v", err)
	}
	client = newGkmRecordsTestClient(t, instance, signer, api, true)
	for _, at := range []uint64{4, 9} {
		waiting, err := client.deliverMovedMigrationRecovery(t.Context(), key.RepoId(), form, key, args, name, at, false, false, nil)
		if err != nil || waiting != "" {
			t.Fatalf("exact replay at binding %d: %q, %v", at, waiting, err)
		}
	}
	if _, err := client.args.Secrets.Get(name); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("legacy draft still in the keychain: %v", err)
	}
	const header = gkmMovedRecoveryReplayHeaderByteCount
	record, err := client.records.read(name+"/moved", header+gkmHpkeWrapByteCount)
	if err != nil || len(record) != header+gkmHpkeWrapByteCount || record[1] != 1 || binary.BigEndian.Uint64(record[2:header]) != 9 {
		t.Fatalf("confirmed replay at binding 9: %v", err)
	}
	if waiting, err := client.deliverMovedMigrationRecovery(t.Context(), key.RepoId(), form, key, args, name, 4, false, false, nil); err != nil || waiting == "" || calls != 4 {
		t.Fatalf("an older binding changed the confirmed position: %q, %v", waiting, err)
	}
}

// A repo that arrives at a store has no wrap there yet, so the wrap that the device's own client of the store sends of the
// same key (rewrapRecoveryInFlow) may be the first at the path that a move's would take. The move knows it for its own by
// the record its key copy took over; the wrap of anybody else proves nothing.
func TestGkmMovedClientRecoveryTakesTheDevicesOwnRewrapForItsWrap(t *testing.T) {
	instance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	signer := newGkmTestSigner("own rewrap")
	keys, _ := gkmTestLadder(t, signer)
	key := keys[0]
	args := &GkmRecoveryArgs{
		MemberId: NewId(), GroupId: key.GroupId(), BindingKeySha256: gkmTestBytes("own rewrap binding", sha256.Size),
		RecoveryPublicKey: gkmTestRecipientKey(t, "own rewrap").PublicKey().Bytes(),
	}
	form := newGkmRecordsTestMovedForm(t, key.RepoId(), key.GroupId(), signer, 1, [sha256.Size]byte{})
	name := gkmMigrationRecoveryDraftName(key.RepoId(), gkmMigrationRecoveryIdentity(form.groupId, form, key, args))
	foreign, err := SealGkmRecoveryWrap(key, args)
	if err != nil {
		t.Fatal(err)
	}
	winner := foreign
	api := &gkmClientRecordsTestApi{recovery: func(batch *protocol.GkmRecoveryWrapBatch) (*protocol.GkmWrapBatchReply, error) {
		return &protocol.GkmWrapBatchReply{Results: []*protocol.GkmWrapResult{{Status: http.StatusPreconditionFailed, Winner: winner}}}, nil
	}}
	device := newGkmRecordsTestClient(t, instance, signer, api, true)
	moving, err := NewGkmGroupClient(&GkmGroupClientArgs{
		SidecarId: signer.sidecarId, NetworkId: testNetworkId, Api: api, Sign: signer.sign,
		Secrets: instance.secrets(testNetworkId, "test-move"), Store: instance.Store(&testNetworkId),
	})
	if err != nil {
		t.Fatal(err)
	}
	deliver := func() string {
		waiting, err := moving.deliverMovedMigrationRecovery(t.Context(), key.RepoId(), form, key, args, name, 4, false, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		return waiting
	}
	if waiting := deliver(); waiting == "" {
		t.Fatal("a wrap that nobody here sealed was taken for the move's")
	}
	sent, err := device.rewrapRecoveryOnce(key.RepoId(), form.groupId, key, args)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := device.rewrapRecoveryOnce(key.RepoId(), form.groupId, key, args); err != nil || !bytes.Equal(again, sent) {
		t.Fatalf("a second try sealed other bytes: %v", err)
	}
	copied := &storageMigrationSourceKeys{
		held: device.args.Secrets.(*keychainSecrets), scoped: moving.args.Secrets.(*keychainSecrets), files: device.records.files,
	}
	if err := copied.copyRewrap(key.RepoId()); err != nil {
		t.Fatal(err)
	}
	if waiting := deliver(); waiting == "" {
		t.Fatal("another device's wrap was taken for this device's own")
	}
	winner = sent
	if waiting := deliver(); waiting != "" {
		t.Fatalf("the wrap this device's own client sent: %s", waiting)
	}
	other := *args
	other.BindingKeySha256 = gkmTestBytes("another binding", sha256.Size)
	if own, err := moving.sentRecoveryRewrap(key.RepoId(), form.groupId, key, &other, sent); err != nil || own {
		t.Fatalf("the wrap of one binding was taken for another's: %t %v", own, err)
	}
}

func TestGkmMovedClientPromotesOneVerifiedKeychainAndForgetsOnlyItsScope(t *testing.T) {
	directory, keyStore := t.TempDir(), newFakeKeyStore()
	instance, _ := scratchTestOsInstance(t, directory, keyStore)
	signer := newGkmTestSigner("keychain scope")
	keys, generations := gkmTestLadder(t, signer)
	repoId := keys[0].RepoId()
	api := &gkmClientRecordsTestApi{}
	open := func(namespace string) *GkmGroupClient {
		client, err := NewGkmGroupClient(&GkmGroupClientArgs{
			SidecarId: signer.sidecarId, NetworkId: testNetworkId, Api: api, Sign: signer.sign,
			Secrets: instance.secrets(testNetworkId, namespace), Store: instance.Store(&testNetworkId),
		})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	source, destination := open("gkm"), open("gkm/migrate/destination")
	fold := NewGkmMovedLadderFold(repoId)
	for index, generation := range generations {
		raw, err := gkmSignedBytes(generation.Signed)
		if err != nil {
			t.Fatal(err)
		}
		if err := fold.Add(raw); err != nil {
			t.Fatal(err)
		}
		if err := source.putHeldGeneration(repoId, &gkmHeldGeneration{generation: generation, key: keys[index]}); err != nil {
			t.Fatal(err)
		}
	}
	count := uint64(len(keys))
	carry := &verifiedStorageMigrateGkmKeys{storageMigrateGkmKeys: storageMigrateGkmKeys{source: source, destination: destination}}
	wrong := fold.Digest()
	wrong[0] ^= 1
	if err := carry.seedMovedLadder(t.Context(), repoId, count, wrong); !errors.Is(err, ErrGkmReformRefused) {
		t.Fatalf("wrong digest: %v", err)
	}
	if records, err := destination.args.Secrets.List(""); err != nil || len(records) != 0 {
		t.Fatalf("unverified records reached the keychain: %v, %v", records, err)
	}
	if err := destination.putHeldGeneration(repoId, &gkmHeldGeneration{generation: generations[1], poisoned: true}); err != nil {
		t.Fatal(err)
	}
	if err := carry.seedMovedLadder(t.Context(), repoId, count, fold.Digest()); !errors.Is(err, ErrGkmReformRefused) {
		t.Fatalf("poisoned destination accepted a carry: %v", err)
	}
	if prior, err := destination.heldGeneration(repoId, 2); err != nil || !prior.poisoned || prior.key != nil {
		t.Fatalf("lost a poison marker: %v", err)
	}
	if err := destination.args.Secrets.Delete(gkmGenerationRecordName(repoId, 2)); err != nil {
		t.Fatal(err)
	}
	if err := carry.seedMovedLadder(t.Context(), repoId, count, fold.Digest()); err != nil {
		t.Fatal(err)
	}
	proofName := gkmRepoRecordName(repoId, "sample/proof")
	if err := destination.records.write(proofName, []byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := source.records.read(proofName, 1); !errors.Is(err, ErrGkmKeyMissing) {
		t.Fatalf("proof escaped its scope: %v", err)
	}
	instance.Close()
	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	instance = newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	source, destination = open("gkm"), open("gkm/migrate/destination")
	for index := range generations {
		name := gkmGenerationRecordName(repoId, uint64(index+1))
		want, err := source.args.Secrets.Get(name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := destination.args.Secrets.Get(name)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("ordinary keychain record %d changed: %v", index+1, err)
		}
	}
	for range 2 {
		if err := destination.ForgetRepo(t.Context(), repoId); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := destination.records.read(proofName, 1); !errors.Is(err, ErrGkmKeyMissing) {
		t.Fatalf("proof survived forget: %v", err)
	}
	if names, err := destination.args.Secrets.List(""); err != nil || len(names) != 0 {
		t.Fatalf("forgotten keychain records: %v, %v", names, err)
	}
	if held, err := source.heldGeneration(repoId, count); err != nil || held.key == nil {
		t.Fatalf("forget erased the source: %v", err)
	}
}

func TestGkmMovedClientOldAndNewKeychainBytesAgree(t *testing.T) {
	instance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	opened, err := instance.keychainFor(testNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string][]byte{
		"alpha/name":            bytes.Repeat([]byte{1}, sealChunkByteCount+3),
		"gkm/a/gen/1":           bytes.Repeat([]byte{2}, sealChunkByteCount+5),
		"gkm/a/gen/2":           {},
		"gkm/migrate/d/a/gen/1": bytes.Repeat([]byte{3}, sealChunkByteCount+7),
		"other/record":          []byte("ordinary"),
	}
	writer, err := opened.createSealed(keychainRecordsClass, keychainRecordsName)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write(encodeKeychainRecords(records)); err != nil {
		t.Fatal(err)
	}
	if err := writer.commitFile(); err != nil {
		t.Fatal(err)
	}
	if err := opened.loadRecords(); err != nil {
		t.Fatal(err)
	}
	records["alpha/name"] = []byte("short")
	if err := opened.secrets("alpha").Put("name", records["alpha/name"]); err != nil {
		t.Fatal(err)
	}
	for name, value := range records {
		got, err := opened.getRecord(name)
		if err != nil || !bytes.Equal(got, value) {
			t.Fatalf("%s changed after offsets moved: %v", name, err)
		}
	}
	reader, err := opened.openSealed(keychainRecordsClass, keychainRecordsName)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	raw, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(raw, encodeKeychainRecords(records)) {
		t.Fatalf("URKR file format changed: %v", err)
	}
}

func TestGkmMovedClientSingleFormRoutesKeepLegacyAndRejectDifferentGroups(t *testing.T) {
	transport := &gkmTestTransport{}
	api := newGkmTestApi(t, transport, newGkmTestTokens(), nil)
	scopes := gkmTestScopes(1, GkmScopeRoleAdmin)
	api.SetRepoScopes(scopes)
	repoId, groupId := scopes[0].RepoId, NewId()
	client := &GkmGroupClient{args: &GkmGroupClientArgs{Api: api}}
	encode := func(v proto.Message) []byte {
		raw, err := proto.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	form := &bridge.Signed{
		Body:      encode(&protocol.GroupForm{RepoId: repoId.Bytes(), GroupId: groupId.Bytes(), Generation: 1}),
		Signature: bytes.Repeat([]byte{1}, 17*1024),
	}
	latest := &protocol.GkmFormsReply{Forms: []*bridge.Signed{form}}
	pinned := &protocol.GkmGroupReply{Form: form}
	status := http.StatusOK
	transport.serve = func(request *gkmTestRequest) (int, http.Header, []byte) {
		switch {
		case request.path == "/gkm/repos/"+gkmUrlId(repoId)+"/forms" && request.query == "latest=1":
			return status, nil, encode(latest)
		case request.path == "/gkm/groups/"+gkmUrlId(groupId) && request.query == "":
			return status, nil, encode(pinned)
		default:
			t.Errorf("unexpected request %s?%s", request.path, request.query)
			return http.StatusForbidden, nil, nil
		}
	}
	for _, group := range []Id{{}, groupId} {
		if got, err := client.serviceForm(t.Context(), repoId, group); err != nil || !proto.Equal(got, form) {
			t.Fatalf("legacy single-form read: %v", err)
		}
	}
	latest.Forms = append(latest.Forms, form)
	if _, err := client.serviceForm(t.Context(), repoId, Id{}); !errors.Is(err, ErrGkmReplyInvalid) {
		t.Fatalf("accepted a forms list: %v", err)
	}
	latest.Forms = nil
	if got, err := client.serviceForm(t.Context(), repoId, Id{}); err != nil || got != nil {
		t.Fatalf("a zero-byte ordinary forms reply: %v", err)
	}
	pinned.Form = &bridge.Signed{Body: encode(&protocol.GroupForm{RepoId: repoId.Bytes(), GroupId: NewId().Bytes()})}
	if _, err := client.serviceForm(t.Context(), repoId, groupId); !errors.Is(err, ErrGkmReplyInvalid) {
		t.Fatalf("accepted a different group: %v", err)
	}
	status = http.StatusNotFound
	if signed, err := client.serviceForm(t.Context(), repoId, groupId); err != nil || signed != nil {
		t.Fatalf("missing pinned group: %v", err)
	}
	if signed, err := client.serviceForm(t.Context(), repoId, Id{}); err != nil || signed != nil {
		t.Fatalf("a repo that was never placed: %v", err)
	}
	status = http.StatusForbidden
	if _, err := client.serviceForm(t.Context(), repoId, Id{}); !IsGkmStatus(err, http.StatusForbidden) {
		t.Fatalf("a refused read: %v", err)
	}
	// each read is one request, and the refused one goes once more on its own route, with the role it needs alone (QD-1179)
	taken := transport.taken()
	if len(taken) != 9 || taken[8].path != taken[7].path || taken[8].query != taken[7].query {
		t.Fatalf("lookup retried through a different route: %d requests", len(taken))
	}
}

func TestGkmMovedClientDirectorySyncFailureKeepsTheVisibleIndex(t *testing.T) {
	world := enrolledCrashWorld(t)
	instance := world.open(world.keyStore())
	defer instance.Close()
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	secrets := instance.secrets(testNetworkId, "gkm")
	value := bytes.Repeat([]byte{9}, sealChunkByteCount+17)
	if err := secrets.Put("a/gen/1", value); err != nil {
		t.Fatal(err)
	}
	world.faultAt = world.steps + 3
	if err := secrets.Put("a/before", []byte("changes the offsets")); !errors.Is(err, errMediumFault) {
		t.Fatalf("expected directory sync failure: %v", err)
	}
	if got, err := secrets.Get("a/gen/1"); err != nil || !bytes.Equal(got, value) {
		t.Fatalf("stale generation index after rename: %v", err)
	}
	if err := secrets.Put("a/before", []byte("retry edit")); err != nil {
		t.Fatal(err)
	}
}

func TestGkmMovedClientRecoverySyncFailureRetriesBeforeSending(t *testing.T) {
	world := enrolledCrashWorld(t)
	instance := restartOpen(t, world, nil)
	signer := newGkmTestSigner("recovery sync retry")
	keys, _ := gkmTestLadder(t, signer)
	key := keys[0]
	args := &GkmRecoveryArgs{
		MemberId: NewId(), GroupId: key.GroupId(), BindingKeySha256: gkmTestBytes("sync retry binding", sha256.Size),
		RecoveryPublicKey: gkmTestRecipientKey(t, "sync retry").PublicKey().Bytes(),
	}
	form := newGkmRecordsTestMovedForm(t, key.RepoId(), key.GroupId(), signer, 1, [sha256.Size]byte{})
	name := gkmMigrationRecoveryDraftName(key.RepoId(), gkmMigrationRecoveryIdentity(form.groupId, form, key, args))
	var observed []byte
	api := &gkmClientRecordsTestApi{recovery: func(batch *protocol.GkmRecoveryWrapBatch) (*protocol.GkmWrapBatchReply, error) {
		ciphertext := batch.GetItems()[0].GetCiphertext()
		if observed == nil {
			observed = bytes.Clone(ciphertext)
			return nil, errGkmClientRecordTestInterrupted
		}
		if !bytes.Equal(observed, ciphertext) {
			t.Fatal("a lost answer and restart changed the ciphertext")
		}
		return &protocol.GkmWrapBatchReply{Results: []*protocol.GkmWrapResult{{Status: http.StatusPreconditionFailed, Winner: observed}}}, nil
	}}
	attempt := func() error {
		client := newGkmRecordsTestClient(t, instance, signer, api, true)
		waiting, err := client.deliverMovedMigrationRecovery(t.Context(), key.RepoId(), form, key, args, name, 3, false, false, nil)
		if waiting != "" && err == nil {
			t.Fatal("recovery did not settle")
		}
		return err
	}
	// The rename stands even on a failed directory sync. A second failed sync must
	// still block the upload of the now-readable draft.
	for range 2 {
		world.faultAt = world.steps + 3
		if err := attempt(); !errors.Is(err, errMediumFault) || observed != nil {
			t.Fatalf("unsynced ciphertext reached the service: %v", err)
		}
	}
	if err := attempt(); !errors.Is(err, errGkmClientRecordTestInterrupted) || observed == nil {
		t.Fatalf("lost first PUT: %v", err)
	}
	instance.Close()
	world.reboot(true)
	instance = restartOpen(t, world, nil)
	defer instance.Close()
	if err := attempt(); err != nil {
		t.Fatal(err)
	}
}

func TestGkmMovedClientSyncsConfirmedReplayBeforeRetiringLegacy(t *testing.T) {
	world := enrolledCrashWorld(t)
	instance := restartOpen(t, world, nil)
	signer := newGkmTestSigner("legacy replay sync")
	keys, _ := gkmTestLadder(t, signer)
	key := keys[0]
	args := &GkmRecoveryArgs{
		MemberId: NewId(), GroupId: key.GroupId(), BindingKeySha256: gkmTestBytes("legacy sync binding", sha256.Size),
		RecoveryPublicKey: gkmTestRecipientKey(t, "legacy sync").PublicKey().Bytes(),
	}
	form := newGkmRecordsTestMovedForm(t, key.RepoId(), key.GroupId(), signer, 1, [sha256.Size]byte{})
	name := gkmMigrationRecoveryDraftName(key.RepoId(), gkmMigrationRecoveryIdentity(form.groupId, form, key, args))
	api := &gkmClientRecordsTestApi{}
	client := newGkmRecordsTestClient(t, instance, signer, api, true)
	legacy, err := SealGkmRecoveryWrap(key, args)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.args.Secrets.Put(name, legacy); err != nil {
		t.Fatal(err)
	}
	attempt := func() error {
		_, err := client.deliverMovedMigrationRecovery(t.Context(), key.RepoId(), form, key, args, name, 4, false, true, nil)
		return err
	}
	for range 2 {
		world.faultAt = world.steps + 3
		if err := attempt(); !errors.Is(err, errMediumFault) {
			t.Fatalf("expected confirmation sync failure: %v", err)
		}
		if got, err := client.args.Secrets.Get(name); err != nil || !bytes.Equal(got, legacy) {
			t.Fatalf("a failed confirmation sync retired the prior draft: %v", err)
		}
	}
	if err := attempt(); err != nil {
		t.Fatal(err)
	}
	instance.Close()
	world.reboot(true)
	instance = restartOpen(t, world, nil)
	defer instance.Close()
	client = newGkmRecordsTestClient(t, instance, signer, api, true)
	if _, err := client.args.Secrets.Get(name); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("legacy draft survived retirement: %v", err)
	}
	const header = gkmMovedRecoveryReplayHeaderByteCount
	replay, err := client.records.read(name+"/moved", header+gkmHpkeWrapByteCount)
	if err != nil || len(replay) != header+len(legacy) || replay[1] != 1 || !bytes.Equal(replay[header:], legacy) {
		t.Fatalf("retirement left no durable exact replay: %v", err)
	}
}

type gkmReplayTestView struct {
	GkmAuthView
	signer *gkmTestSigner
}

func (self *gkmReplayTestView) IdentityKey(id Id) []byte {
	if id == self.signer.sidecarId {
		return self.signer.publicKey()
	}
	return nil
}

func TestGkmMovedClientLateAndOrdinaryRecoveryRetryDirectorySync(t *testing.T) {
	signer := newGkmTestSigner("retry outbound wraps")
	keys, generations := gkmTestLadder(t, signer)
	key := keys[0]
	recipient := NewId()
	public := gkmTestRecipientKey(t, "retry outbound").PublicKey().Bytes()
	args := gkmTestLateArgs(key.GroupId(), GkmWrapTypeReader, recipient.Bytes(), public)
	late := &gkmLateDelivery{
		migration: true, state: &gkmReplayTestView{signer: signer},
		top: &gkmHeldGeneration{generation: generations[0], key: key},
	}
	recovery := &GkmRecoveryArgs{
		MemberId: recipient, GroupId: key.GroupId(), RecoveryPublicKey: public,
		BindingKeySha256: gkmTestBytes("ordinary recovery binding", sha256.Size),
	}
	for _, kind := range []string{"late", "ordinary-recovery"} {
		func(t *testing.T) {
			world := enrolledCrashWorld(t)
			instance := restartOpen(t, world, nil)
			attempt := func() ([]byte, error) {
				client := newGkmRecordsTestClient(t, instance, signer, &gkmClientRecordsTestApi{}, true)
				if kind == "late" {
					return client.manager(key.RepoId()).lateDeliveryBytes(late, args)
				}
				return client.migrationRecoveryDraft(gkmMigrationRecoveryDraftName(key.RepoId(), "ordinary"), key, recovery)
			}
			for range 2 {
				world.faultAt = world.steps + 3
				if raw, err := attempt(); !errors.Is(err, errMediumFault) || raw != nil {
					t.Fatalf("returned upload bytes before sync: %v", err)
				}
			}
			sent, err := attempt()
			if err != nil || len(sent) == 0 {
				t.Fatalf("first send: %v", err)
			}
			instance.Close()
			world.reboot(true)
			instance = restartOpen(t, world, nil)
			defer instance.Close()
			if replay, err := attempt(); err != nil || !bytes.Equal(sent, replay) {
				t.Fatalf("restart changed the pending bytes: %v", err)
			}
		}(t)
	}
}

func TestGkmMovedClientOrdinaryRefreshFollowsStandingOnlyPage(t *testing.T) {
	for _, limit := range []int{1, 64} {
		func(t *testing.T) {
			instance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
			signer := newGkmTestSigner("ordinary bounded refresh")
			keys, generations := gkmTestLadder(t, signer)
			key := keys[0]
			var calls int
			api := &gkmClientRecordsTestApi{ladder: func(since uint64) (*protocol.GkmGenerationsReply, error) {
				calls++
				switch {
				case calls == 1 && since == 0:
					return &protocol.GkmGenerationsReply{Generations: []*bridge.Signed{generations[0].Signed}}, nil
				case calls == 2 && since == 1:
					return nil, errGkmClientRecordTestInterrupted
				default:
					t.Fatalf("unexpected page %d after %d", calls, since)
					return nil, nil
				}
			}}
			client := newGkmRecordsTestClient(t, instance, signer, api, true)
			client.settings.LadderBatchCount = limit
			if err := client.putHeldGeneration(key.RepoId(), &gkmHeldGeneration{generation: generations[0], key: key}); err != nil {
				t.Fatal(err)
			}
			if err := client.advancePins(key.RepoId(), func(pins *gkmRepoPins) {
				pins.groupId, pins.generation, pins.commitment = key.GroupId(), key.Generation(), key.Commitment()
			}); err != nil {
				t.Fatal(err)
			}
			err := client.manager(key.RepoId()).refreshGenerationsInFlow(t.Context(), nil)
			if !errors.Is(err, errGkmClientRecordTestInterrupted) || calls != 2 {
				t.Fatalf("refresh stopped at the pinned generation after %d calls: %v", calls, err)
			}
		}(t)
	}
}

func TestGkmMovedClientForgetRetriesParentSyncAfterRemoval(t *testing.T) {
	instance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	signer := newGkmTestSigner("forget sync retry")
	client := newGkmRecordsTestClient(t, instance, signer, &gkmClientRecordsTestApi{}, true)
	keys, generations := gkmTestLadder(t, signer)
	repoId := keys[0].RepoId()
	held := &gkmHeldGeneration{generation: generations[0], key: keys[0]}
	if err := client.putHeldGeneration(repoId, held); err != nil {
		t.Fatal(err)
	}
	if err := client.records.write(gkmRepoRecordName(repoId, "proof"), []byte{1}); err != nil {
		t.Fatal(err)
	}
	backend := instance.backend.(*osStoreBackend)
	store := client.records.files.(*sealedStore)
	target, err := backend.osPath(networkFilePath(testNetworkId, store.directory+"/"+gkmPathId(repoId)))
	if err != nil {
		t.Fatal(err)
	}
	failures := 0
	backend.directorySync = func(directory string) error {
		if directory == filepath.Dir(target) && failures < 2 {
			if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
				failures++
				return errMediumFault
			}
		}
		return syncOsDirectory(directory)
	}
	for range 2 {
		if err := client.ForgetRepo(t.Context(), repoId); !errors.Is(err, errMediumFault) {
			t.Fatalf("forget skipped a failed directory sync: %v", err)
		}
		if err := client.putHeldGeneration(repoId, held); !errors.Is(err, ErrGkmKeyMissing) {
			t.Fatalf("a writer crossed the shred marker: %v", err)
		}
		if _, err := client.heldGeneration(repoId, 1); err != nil {
			t.Fatalf("forget retired the last keychain copy before directory sync: %v", err)
		}
	}
	if err := client.ForgetRepo(t.Context(), repoId); err != nil {
		t.Fatal(err)
	}
	if _, err := client.heldGeneration(repoId, 1); !errors.Is(err, ErrGkmKeyMissing) {
		t.Fatalf("a forgotten keychain record survived: %v", err)
	}
}

// The clients a move opens keep a repo's keys under namespaces of their own. A shred takes those copies too, in the
// keychain and in the sealed files, and nothing puts them back; one a move's client runs takes its own alone.
func TestForgetRepoDropsTheCopiesMovesKeep(t *testing.T) {
	instance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	signer := newGkmTestSigner("forget moved copies")
	keys, generations := gkmTestLadder(t, signer)
	repoId, otherRepoId := keys[0].RepoId(), gkmTestId("another repo")
	held := &gkmHeldGeneration{generation: generations[0], key: keys[0]}
	namespaces := []string{gkmUpkeepSecretsNamespace, gkmMigrationSecretsNamespace("0a"), gkmMigrationSecretsNamespace("0b")}
	clients := []*GkmGroupClient{}
	for _, namespace := range namespaces {
		client, err := NewGkmGroupClient(&GkmGroupClientArgs{
			SidecarId: signer.sidecarId, NetworkId: testNetworkId, Api: &gkmClientRecordsTestApi{}, Sign: signer.sign,
			Secrets: instance.secrets(testNetworkId, namespace),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := client.putHeldGeneration(repoId, held); err != nil {
			t.Fatal(err)
		}
		for _, id := range []Id{repoId, otherRepoId} {
			if err := client.records.write(gkmRepoRecordName(id, "proof"), []byte{1}); err != nil {
				t.Fatal(err)
			}
			if err := client.args.Secrets.Put(gkmRepoRecordName(id, "note"), []byte{1}); err != nil {
				t.Fatal(err)
			}
		}
		clients = append(clients, client)
	}
	// which namespaces still hold the repo's key and its file
	requireHeld := func(step string, wanted ...bool) {
		t.Helper()
		for i, client := range clients {
			_, keyErr := client.heldGeneration(repoId, 1)
			_, fileErr := client.records.read(gkmRepoRecordName(repoId, "proof"), 1)
			if (keyErr == nil) != wanted[i] || (fileErr == nil) != wanted[i] {
				t.Errorf("%s, %s: the key %v, the file %v", step, namespaces[i], keyErr, fileErr)
			}
			if !wanted[i] {
				if names, err := client.args.Secrets.List(gkmRepoRecordName(repoId, "")); err != nil || len(names) != 0 {
					t.Errorf("%s, %s: %v %v", step, namespaces[i], names, err)
				}
			}
			if _, err := client.args.Secrets.Get(gkmRepoRecordName(otherRepoId, "note")); err != nil {
				t.Errorf("%s, %s: another repo's record: %v", step, namespaces[i], err)
			}
			if _, err := client.records.read(gkmRepoRecordName(otherRepoId, "proof"), 1); err != nil {
				t.Errorf("%s, %s: another repo's file: %v", step, namespaces[i], err)
			}
		}
	}
	requireHeld("before", true, true, true)
	if err := clients[1].ForgetRepo(t.Context(), repoId); err != nil {
		t.Fatal(err)
	}
	requireHeld("a move's own", true, false, true)
	if err := clients[0].ForgetRepo(t.Context(), repoId); err != nil {
		t.Fatal(err)
	}
	requireHeld("the network's", false, false, false)
	for i, client := range clients {
		if err := client.putHeldGeneration(repoId, held); !errors.Is(err, ErrGkmKeyMissing) {
			t.Errorf("%s: a key put back after the shred: %v", namespaces[i], err)
		}
	}
}

func TestGkmMovedClientFirstWrapCursorResumesBeyondPageBudget(t *testing.T) {
	directory, keyStore := t.TempDir(), newFakeKeyStore()
	instance, _ := scratchTestOsInstance(t, directory, keyStore)
	signer := newGkmTestSigner("first wrap cursor")
	keys, generations := gkmTestLadder(t, signer)
	repoId, groupId := keys[0].RepoId(), keys[0].GroupId()
	body, err := proto.Marshal(&protocol.GroupForm{RepoId: repoId.Bytes(), GroupId: groupId.Bytes(), Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	form, err := signer.sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	var reads []uint64
	api := &gkmClientRecordsTestApi{ladder: func(since uint64) (*protocol.GkmGenerationsReply, error) {
		reads = append(reads, since)
		page := &protocol.GkmGenerationsReply{}
		if since < uint64(len(generations)) {
			page.Generations = []*bridge.Signed{generations[since].Signed}
		}
		return page, nil
	}}
	open := func() *gkmGroupManager {
		client := newGkmRecordsTestClient(t, instance, signer, api, true)
		client.settings.GenerationPageMaxCount = 1
		client.settings.LadderBatchCount = 1
		return client.manager(repoId)
	}
	manager := open()
	for pass := 0; pass < len(generations)-1; pass++ {
		if _, head, _, err := manager.firstWrapHead(t.Context(), groupId, form, 0); !errors.Is(err, ErrGkmWait) || head != nil {
			t.Fatalf("accepted a partial listing on pass %d: %v", pass, err)
		}
		if _, err := manager.client.repoPins(repoId); !errors.Is(err, ErrGkmKeyMissing) {
			t.Fatalf("a cursor became a pin: %v", err)
		}
		if _, err := manager.client.newestHeldGeneration(repoId); !errors.Is(err, ErrGkmKeyMissing) {
			t.Fatalf("a cursor became a generation: %v", err)
		}
	}
	instance.Close()
	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	instance = newInstanceOn(t, backend, keyStore)
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	manager = open()
	reads = nil
	number, head, parent, err := manager.firstWrapHead(t.Context(), groupId, form, 0)
	if err != nil || number != 3 || !proto.Equal(head, generations[2].Signed) || !proto.Equal(parent, generations[1].Signed) {
		t.Fatalf("resumed head %d: %v", number, err)
	}
	if len(reads) == 0 || reads[0] != 1 {
		t.Fatalf("restart did not recheck its boundary: %v", reads)
	}
	// Replacing either the statement at the saved position or the form requires a new scan.
	for _, changed := range []string{"form", "boundary"} {
		reads = nil
		other := proto.Clone(form).(*bridge.Signed)
		if changed == "form" {
			other.Signature[0] ^= 1
		} else {
			generations[1].Signed.Signature[0] ^= 1
		}
		if _, _, _, err := manager.firstWrapHead(t.Context(), groupId, other, 0); !errors.Is(err, ErrGkmWait) {
			t.Fatalf("stale %s cursor: %v", changed, err)
		}
		if !slices.Contains(reads, uint64(0)) {
			t.Fatalf("reused a cursor with a changed %s: %v", changed, reads)
		}
		if err := manager.saveFirstWrapCursor(gkmRepoRecordName(repoId, "first-wrap"), 2, form, generations[1].Signed); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGkmMovedClientRejectsASecondNativeReplayRoot(t *testing.T) {
	instance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	secrets := instance.secrets(testNetworkId, "gkm/migrate/scope")
	root := instance.Store(&testNetworkId)
	scoped, err := root.Directory("other", "gkm")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newGkmClientRecords(testNetworkId, scoped, secrets); !errors.Is(err, errInvalidSettings) {
		t.Fatalf("accepted a second replay root for the same pins: %v", err)
	}
	implicit, err := newGkmClientRecords(testNetworkId, nil, secrets)
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := newGkmClientRecords(testNetworkId, root, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if err := implicit.write("proof", []byte{1}); err != nil {
		t.Fatal(err)
	}
	if got, err := explicit.read("proof", 1); err != nil || !bytes.Equal(got, []byte{1}) {
		t.Fatalf("explicit and derived roots differ: %v", err)
	}
}

func TestGkmMovedClientEmptyIndexedValueAuthenticatesAtChunkBoundary(t *testing.T) {
	instance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	opened, err := instance.keychainFor(testNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	name := "gkm/a/gen/1"
	records := map[string][]byte{"a/padding": {}, name: {}}
	records["a/padding"] = make([]byte, sealChunkByteCount-len(encodeKeychainRecords(records)))
	writer, err := opened.createSealed(keychainRecordsClass, keychainRecordsName)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write(encodeKeychainRecords(records)); err != nil {
		t.Fatal(err)
	}
	if err := writer.commitFile(); err != nil {
		t.Fatal(err)
	}
	if err := opened.loadRecords(); err != nil {
		t.Fatal(err)
	}
	if got, err := opened.getRecord(name); err != nil || len(got) != 0 {
		t.Fatalf("empty indexed value was not readable: %v", err)
	}
	backend := instance.backend.(*osStoreBackend)
	file, err := backend.osPath(networkFilePath(testNetworkId, keychainRecordsName))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	sealed[len(sealed)-1] ^= 1
	if err := os.WriteFile(file, sealed, osBackendFileMode); err != nil {
		t.Fatal(err)
	}
	if _, err := opened.getRecord(name); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("empty indexed value bypassed chunk authentication: %v", err)
	}
}
