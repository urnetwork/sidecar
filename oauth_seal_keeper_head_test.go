//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The device fixture provides keys and consent. The record's reads and writes go
// through the same signed EVS helpers as the ordinary keeper's Sidecar store.
type keeperHeadWitness struct {
	*testDeviceSealDevice
	client *EvsClient
	reads  []*deviceSealFile
	before func(ctx context.Context, writes []*deviceSealWrite, head *evsSecretWriteHead)
}

func (self *keeperHeadWitness) readFile(ctx context.Context, repoId Id, path string, maxByteCount int) (*deviceSealFile, error) {
	file, err := readDeviceSealFile(ctx, self.client, repoId, path, maxByteCount)
	if err == nil && file != nil && path == testDeviceSealRecordFile {
		self.reads = append(self.reads, file)
	}
	return file, err
}

func (self *keeperHeadWitness) write(ctx context.Context, repoId Id, writes []*deviceSealWrite, head *evsSecretWriteHead) error {
	self.before(ctx, writes, head)
	return writeDeviceSealPaths(ctx, self.client, repoId, writes, head)
}

func TestDeviceSealKeeperForwardsVerifiedHeadAndRecomputes(t *testing.T) {
	ctx := t.Context()
	writer := newEvsTestWriter(t)
	repoId := writer.world.repoId
	member := evsTestId("keeper head witness owner")
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_SECRET
	writer.world.config.repo.OwnerMemberId = member.Bytes()
	writer.world.headOnlyExact = true
	writer.server.format2 = true
	writer.server.know(testDeviceSealRecordFile)
	writer.test.client.EnableFormat2Reader()
	writer.test.client.SetFormat2Source(func() bool { return true })

	custody := newTestDeviceSealWorld(t)
	device := custody.device(&testDeviceSealDeviceArgs{member: &member, consented: true})
	custody.repos[repoId] = &testDeviceSealRepo{
		owner: member, kind: protocol.RepoKind_REPO_KIND_SECRET, files: map[string]*testDeviceSealFile{},
	}
	const firstLabel, competingLabel = "initial owner label", "competing owner label"
	value := []byte("synthetic credential for the keeper test")
	secret := &DeviceSealedSecret{Purpose: "keeper-head.example", Platform: DeviceSealPlatformAny}
	if err := secret.Seal(ctx, device.sealer, repoId, value); err != nil {
		t.Fatal(err)
	}
	newestKey := hex.EncodeToString(device.newReaderKey().sha256)
	put := func(label string, version uint64) {
		t.Helper()
		data, err := (&testDeviceSealRecord{Label: label, Secrets: []*DeviceSealedSecret{secret}}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := writeDeviceSealPaths(ctx, writer.test.client, repoId,
			[]*deviceSealWrite{{Path: testDeviceSealRecordFile, Content: data, IfVersion: version, Versionless: true}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	put(firstLabel, 0)
	readReseal := func(content []byte, label string) *testDeviceSealRecord {
		t.Helper()
		record := &testDeviceSealRecord{}
		if err := json.Unmarshal(content, record); err != nil {
			t.Fatal(err)
		}
		if record.Label != label || len(record.Secrets) != 1 || record.Secrets[0] == nil {
			t.Fatalf("reseal record carries %q, want %q", record.Label, label)
		}
		if entry := record.Secrets[0].Entry(device.id); entry == nil || entry.ReaderKeySha256 != newestKey {
			t.Fatal("the update did not re-seal to the keeper's newest reader key")
		}
		return record
	}

	store := &keeperHeadWitness{testDeviceSealDevice: device, client: sealColdWriter(t, writer)}
	attempts := 0
	store.before = func(_ context.Context, writes []*deviceSealWrite, head *evsSecretWriteHead) {
		attempts++
		if attempts > 2 || len(store.reads) != attempts {
			t.Fatalf("keeper started attempt %d after %d record reads", attempts, len(store.reads))
		}
		read := store.reads[attempts-1]
		if head == nil || head.version == 0 || *head != read.head {
			t.Fatal("keeper did not forward the exact verified record head")
		}
		if len(writes) != 1 || writes[0].Path != testDeviceSealRecordFile || writes[0].IfVersion != read.Version {
			t.Fatal("keeper write is not held to the observed record version")
		}
		switch attempts {
		case 1:
			readReseal(writes[0].Content, firstLabel)
			// The other writer commits after the keeper has planned, but before
			// the real store's exact-head precondition runs. No sleep or race.
			put(competingLabel, read.Version)
		case 2:
			if head.version != store.reads[0].head.version+1 || head.chain == store.reads[0].head.chain {
				t.Fatal("the retry did not use the competing writer's verified head")
			}
			readReseal(writes[0].Content, competingLabel)
		}
	}
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: device.sealer, Store: store, Kinds: []*DeviceSealRecordKind{testDeviceSealKind()}, Clock: custody.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keeper.Close)
	synced, err := keeper.SyncRepo(ctx, repoId)
	if err != nil || synced == nil || !synced.Wrote || synced.Conflicts != 1 || synced.Resealed != 1 || attempts != 2 {
		t.Fatalf("keeper did not reread and re-seal after one conflict: %+v, %v, %d attempts", synced, err, attempts)
	}
	after, err := readDeviceSealFile(ctx, store.client, repoId, testDeviceSealRecordFile, 4096)
	if err != nil || after == nil {
		t.Fatalf("read the committed keeper record: %v", err)
	}
	opened, _, err := readReseal(after.Content, competingLabel).Secrets[0].Open(ctx, device.sealer, repoId)
	if err != nil || !bytes.Equal(opened, value) {
		t.Fatalf("the keeper's committed record did not reopen: %v", err)
	}
	history, err := store.client.Verifier().Walk(ctx, repoId, writer.world.refId,
		store.reads[0].head.version, store.reads[0].head.chain, after.head.version)
	if err != nil || len(history) != 2 || len(writer.server.postedStatements) != 3 {
		t.Fatalf("want only the seed, competing write and fresh exact commit: %v", err)
	}
	if history[0].Chain != store.reads[1].head.chain || history[1].Chain != after.head.chain {
		t.Fatal("the committed chain does not match the keeper's verified reads")
	}
	push := history[1].Statement.Push
	exact := uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD)
	base := store.reads[1].head
	if push.GetFlags()&exact == 0 || push.GetBaseVersion() != base.version || !bytes.Equal(push.GetBaseChain(), base.chain[:]) {
		t.Fatal("the successful keeper push did not sign the reread head")
	}
}
