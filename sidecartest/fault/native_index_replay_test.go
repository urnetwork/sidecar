//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind

package fault

import (
	"context"
	"crypto/sha256"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

// A control changes only a copy of one verified file delivered to FI-22.
// The ordinary source has already recorded the genuine signed bytes.
type nativeReplayMutation struct {
	*nativeIndexReplay
	kind    oracleIndexPathKind
	change  func(*SearchIndexFile, SearchIndexKeys) (bool, error)
	applied bool
}

func (self *nativeReplayMutation) IndexPushes(ctx context.Context) ([]*SearchIndexPush, error) {
	pushes, err := self.nativeIndexReplay.IndexPushes(ctx)
	if err != nil {
		return nil, err
	}
	for i, push := range pushes {
		for j, file := range push.Written {
			path, ok := oracleIndexParsePath(file.Path, DefaultOracleIndexFormatSettings())
			if !ok || path.kind != self.kind {
				continue
			}
			changed := *file
			changed.Plaintext = slices.Clone(file.Plaintext)
			changed.ContentSha256 = slices.Clone(file.ContentSha256)
			applied, err := self.change(&changed, self.nativeIndexReplay)
			if err != nil {
				return nil, err
			}
			if applied {
				copied := *push
				copied.Written = slices.Clone(push.Written)
				copied.Written[j] = &changed
				pushes[i] = &copied
				self.applied = true
				return pushes, nil
			}
		}
	}
	return pushes, nil
}

func hashNativeReplayControl(file *SearchIndexFile) {
	digest := sha256.Sum256(file.Plaintext)
	file.ContentSha256 = digest[:]
}

func TestFi22NativeReplayRejectsInvalidEvidence(t *testing.T) {
	cases := []struct {
		name   string
		build  Builder
		kind   oracleIndexPathKind
		want   string
		change func(*SearchIndexFile, SearchIndexKeys) (bool, error)
	}{
		{
			name:  "bucket fields in the names manifest",
			build: Fs107FullEntriesOnEvs, kind: oracleIndexPathNamesManifest, want: "bucket's fields",
			change: func(file *SearchIndexFile, _ SearchIndexKeys) (bool, error) {
				settings := DefaultOracleIndexFormatSettings()
				decoded, err := oracleIndexDecode(file.Path, file.Plaintext, settings)
				if err != nil {
					return false, err
				}
				decoded.manifest.Days = 30
				file.Plaintext, err = oracleIndexEncode(decoded, settings)
				if err != nil {
					return false, err
				}
				hashNativeReplayControl(file)
				return true, nil
			},
		},
		{
			name:  "names shard keyed padding",
			build: Fs107FullEntriesOnEvs, kind: oracleIndexPathNamesShard, want: "not its keyed pad of",
			change: func(file *SearchIndexFile, _ SearchIndexKeys) (bool, error) {
				file.Plaintext = append(file.Plaintext, 0)
				hashNativeReplayControl(file)
				return true, nil
			},
		},
		{
			name:  "canonical slot",
			build: Fs107FullEntriesOnEvs, kind: oracleIndexPathSlot, want: "canonical encoding",
			change: func(file *SearchIndexFile, _ SearchIndexKeys) (bool, error) {
				file.Plaintext = append(file.Plaintext, 1)
				hashNativeReplayControl(file)
				return true, nil
			},
		},
		{
			name:  "signed content hash",
			build: Fs107FullEntriesOnEvs, kind: oracleIndexPathSlot, want: "content_sha256 is not its plaintext's",
			change: func(file *SearchIndexFile, _ SearchIndexKeys) (bool, error) {
				file.ContentSha256[0] ^= 1
				return true, nil
			},
		},
		{
			name:  "shard partition",
			build: Fs108RemovalOnEvs, kind: oracleIndexPathAllShard, want: "blocks its keys by",
			change: func(file *SearchIndexFile, keys SearchIndexKeys) (bool, error) {
				settings := DefaultOracleIndexFormatSettings()
				shard, err := oracleIndexDecode(file.Path, file.Plaintext, settings)
				if err != nil || len(shard.blockKeyCounts) < 2 || shard.blockKeyCounts[0] < 2 {
					return false, err
				}
				shard.blockKeyCounts = append([]int{1, shard.blockKeyCounts[0] - 1}, shard.blockKeyCounts[1:]...)
				shard.padByteCount = 0
				file.Plaintext, err = oracleIndexEncode(shard, settings)
				if err != nil {
					return false, err
				}
				repoKey, err := keys.IndexRepoKey(shard.header.PadGeneration)
				if err != nil {
					return false, err
				}
				padKey, err := oracleIndexKey(repoKey)
				if err != nil {
					return false, err
				}
				pad := oracleIndexKeyedPad(padKey, file.Plaintext)
				file.Plaintext = append(file.Plaintext, make([]byte, pad)...)
				hashNativeReplayControl(file)
				return true, nil
			},
		},
		{
			name:  "keyed padding",
			build: Fs108RemovalOnEvs, kind: oracleIndexPathAllShard, want: "not its keyed pad of",
			change: func(file *SearchIndexFile, _ SearchIndexKeys) (bool, error) {
				file.Plaintext = append(file.Plaintext, 0)
				hashNativeReplayControl(file)
				return true, nil
			},
		},
	}
	for _, row := range cases {
		// each row on a net of its own, closed and its context ended before the next row starts
		func() {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			net := sidecartest.NewNet(ctx, nil)
			defer net.Close()
			schedule := row.build(net)
			schedule.Id = "native FI-22 " + row.name
			record := SearchRecordOf(net)
			if len(record.indexes) != 1 {
				t.Fatalf("%s: expected one registered native source, found %d", row.name, len(record.indexes))
			}
			native, ok := record.indexes[0].(*nativeIndexReplay)
			if !ok {
				t.Fatalf("%s: the registered source is not the native replay", row.name)
			}
			mutation := &nativeReplayMutation{nativeIndexReplay: native, kind: row.kind, change: row.change}
			record.indexes[0] = mutation
			result := Run(ctx, schedule, net)
			if !mutation.applied || len(result.Violations) != 1 || result.Violations[0].Invariant != "FI-22" ||
				!strings.Contains(result.Violations[0].Err.Error(), row.want) {
				t.Errorf("%s: FI-22 did not reject the changed native evidence: %s", row.name, result)
			}
		}()
	}
}

func TestFi22NativeReplayRejectsMissedCommit(t *testing.T) {
	ctx := t.Context()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	schedule := Fs107FullEntriesOnEvs(net)
	schedule.Id = "native FI-22 missed commit"
	// Drive the first two ordinary writes before the oracle can collect
	// the first slot. A snapshot of only the current tree must fail.
	const firstWrite = 2
	first, second := schedule.Steps[firstWrite], schedule.Steps[firstWrite+1]
	combined := &Step{Actor: first.Actor, Action: func(ctx context.Context, net *Net) error {
		if err := first.Action(ctx, net); err != nil {
			return err
		}
		return second.Action(ctx, net)
	}}
	schedule.Steps = slices.Replace(schedule.Steps, firstWrite, firstWrite+2, combined)
	result := Run(ctx, schedule, net)
	if result.FailedStep != firstWrite || len(result.Violations) != 1 || result.Violations[0].Invariant != "FI-22" ||
		!strings.Contains(result.Violations[0].Err.Error(), "missed a committed version") {
		t.Fatalf("FI-22 accepted incomplete native history: %s", result)
	}
}
