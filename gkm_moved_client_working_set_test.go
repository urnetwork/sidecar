//go:build !js && !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

func TestGkmMovedClientWorkingSet(t *testing.T) {
	mode, parent := evsHeapProbeCaseInChild(t, []string{"sealed-records", "whole-keychain"})
	if parent {
		return
	}
	const generationCount = 1024
	sourceInstance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	destinationInstance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	signer := newGkmTestSigner("long migration ladder")
	source := newGkmRecordsTestClient(t, sourceInstance, signer, &gkmClientRecordsTestApi{}, true)
	api := &gkmClientRecordsTestApi{}
	destination := newGkmRecordsTestClient(t, destinationInstance, signer, api, true)
	carry := &verifiedStorageMigrateGkmKeys{storageMigrateGkmKeys: storageMigrateGkmKeys{source: source, destination: destination}}

	type movedRepo struct {
		id     Id
		form   *gkmVerifiedForm
		digest [sha256.Size]byte
	}
	var repos []movedRepo
	// Build the old on-disk layout outside the measurement in a single write.
	opened, err := sourceInstance.keychainFor(testNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	var sourceBytes bytes.Buffer
	edit := keychainEdit{staged: map[string]keychainRecordPosition{}}
	for range 2 {
		repoId, groupId := NewId(), NewId()
		args := gkmTestArgs(GkmCauseRequest)
		args.DropNotAfter = args.Time.Add(12 * time.Hour)
		key, rotate, err := NewGkmFirstGeneration(repoId, groupId, args)
		fold := NewGkmMovedLadderFold(repoId)
		for version := 1; version <= generationCount; version++ {
			if err != nil {
				t.Fatal(err)
			}
			generation := gkmTestGeneration(t, signer, rotate)
			raw, encodeErr := gkmSignedBytes(generation.Signed)
			if encodeErr != nil {
				t.Fatal(encodeErr)
			}
			if err := fold.Add(raw); err != nil {
				t.Fatal(err)
			}
			value, encodeErr := (&gkmHeldGeneration{generation: generation, key: key}).encode()
			if encodeErr != nil {
				t.Fatal(encodeErr)
			}
			name := gkmUpkeepSecretsNamespace + "/" + gkmGenerationRecordName(repoId, uint64(version))
			edit.staged[name] = keychainRecordPosition{offset: int64(sourceBytes.Len()), size: int64(len(value)), digest: sha256.Sum256(value)}
			sourceBytes.Write(value)
			clear(value)
			key, rotate, err = key.NextGeneration(args)
		}
		digest := fold.Digest()
		repos = append(repos, movedRepo{id: repoId, digest: digest, form: newGkmRecordsTestMovedForm(t, repoId, groupId, signer, generationCount, digest)})
	}
	edit.source = bytes.NewReader(sourceBytes.Bytes())
	if err := opened.updateRecords(edit); err != nil {
		t.Fatal(err)
	}
	clear(sourceBytes.Bytes())
	edit = keychainEdit{}
	var runErr error
	growth := evsHeapGrowthWhile(t, func() {
		if mode == "whole-keychain" {
			// The former codec retained every decoded value and a full encoded copy.
			records := map[string][]byte{}
			for _, repo := range repos {
				for number := uint64(1); number <= generationCount; number++ {
					name := gkmGenerationRecordName(repo.id, number)
					value, err := source.args.Secrets.Get(name)
					if err != nil {
						runErr = err
						return
					}
					records[gkmUpkeepSecretsNamespace+"/"+name] = value
				}
			}
			raw := encodeKeychainRecords(records)
			runtime.KeepAlive(raw)
			runtime.KeepAlive(records)
			return
		}
		for _, repo := range repos {
			if err := carry.seedMovedLadder(t.Context(), repo.id, generationCount, repo.digest); err != nil {
				runErr = err
				return
			}
			api.ladder = func(since uint64) (*protocol.GkmGenerationsReply, error) {
				reply := &protocol.GkmGenerationsReply{}
				for generation := since + 1; generation <= min(since+64, generationCount); generation++ {
					held, err := source.heldGeneration(repo.id, generation)
					if err != nil {
						return nil, err
					}
					reply.Generations = append(reply.Generations, held.generation.Signed)
				}
				return reply, nil
			}
			top, err := destination.newestOpenedGeneration(repo.id)
			if err != nil {
				runErr = err
				return
			}
			if top.key.Generation() != generationCount {
				runErr = fmt.Errorf("newest held generation is %d", top.key.Generation())
				return
			}
			raw, err := gkmSignedBytes(top.generation.Signed)
			if err != nil {
				runErr = err
				return
			}
			if _, err := destination.parseMovedGeneration(t.Context(), repo.id, repo.form, generationCount, raw, top.generation.Signed); err != nil {
				runErr = err
				return
			}
		}
	})
	if runErr != nil {
		t.Fatal(runErr)
	}
	if mode == "sealed-records" && growth >= evsTestWorkingSetByteCount {
		t.Fatalf("sealed records grew the heap %d bytes", growth)
	}
	if mode == "whole-keychain" && growth < evsTestWorkingSetByteCount {
		t.Fatalf("whole-keychain rewrites grew the heap only %d bytes", growth)
	}
}
