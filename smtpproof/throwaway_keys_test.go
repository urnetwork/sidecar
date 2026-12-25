// A throwaway key set, for a test's proofs on the production shapes. Its keys come from gnark's single-party setup,
// so whoever made them could make a proof of anything: it is a test's alone and says so in keyset.json's beacon. It
// has the form of a real set, so the prover, the edge and smtpproof/bench take it by the paths a release does, but
// its transcripts do not exist: a host that has not been given the cache made beside it cannot check it, and no
// release can pin it for a host that checks.
//
// SMTPPROOF_MAKE_THROWAWAY_KEYS=<directory> go test -run TestMakeThrowawayKeySet -timeout 0 makes one, laid out as a
// prover host's directory: keys/<id>/ and cache/, and the id in throwaway-key-set-id. It takes a few minutes a shape
// and goes on where it was ended.

package smtpproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
)

const (
	testThrowawayBeacon = "THROWAWAY TEST KEYS: one process made these and could forge under them. Never for a release."
	testThrowawayIdName = "throwaway-key-set-id"
)

// A name for a file that was never written, with a hash nothing has.
func testAbsentFile(name string) *keySetFile {
	sum := sha256.Sum256([]byte("no such file: " + name))
	return &keySetFile{Name: name, Sha256: hex.EncodeToString(sum[:]), ByteCount: 1}
}

func TestMakeThrowawayKeySet(t *testing.T) {
	directory := os.Getenv("SMTPPROOF_MAKE_THROWAWAY_KEYS")
	if directory == "" {
		t.Skip("set SMTPPROOF_MAKE_THROWAWAY_KEYS to a directory to make a test's own key set there")
	}
	proof := DefaultProofSettings()
	making := filepath.Join(directory, "making")
	if err := os.MkdirAll(making, 0o700); err != nil {
		t.Fatal(err)
	}
	cache := newKeyCache(filepath.Join(directory, keyHostCacheName))
	manifest := &keySetManifest{
		Version: keySetVersion,
		Beacon:  hex.EncodeToString([]byte(testThrowawayBeacon)),
		Phase1:  []*keySetPhase1{{DomainSize: uint64(proof.DomainSize), Contributions: []*keySetFile{testAbsentFile("throwaway-phase1")}}},
	}
	longest := time.Duration(0)
	for _, circuit := range productionKeySetCircuits(proof) {
		// a shape's entry is written once its keys are whole, so a run that was ended begins at the shape it was at
		path := filepath.Join(making, circuit.name+"-"+circuit.digest[:16]+".json")
		if encoded, err := os.ReadFile(path); err == nil {
			entry := &keySetShape{}
			if err := json.Unmarshal(encoded, entry); err != nil {
				t.Fatal(err)
			}
			if !cache.shapeReady(entry.CircuitSha256, entry.ProvingKey.Sha256) {
				t.Fatalf("%s: its files are not the ones made", circuit.name)
			}
			manifest.Shapes = append(manifest.Shapes, entry)
			continue
		}
		if deadline, limited := t.Deadline(); limited && time.Until(deadline) < 2*longest {
			t.Fatalf("not whole yet: %d of %d shapes, run it again", len(manifest.Shapes), len(proof.Shapes))
		}
		started := time.Now()
		entry := testMakeThrowawayShape(t, making, cache, circuit)
		encoded, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		if err := keyFetchWriteWhole(path, encoded); err != nil {
			t.Fatal(err)
		}
		manifest.Shapes = append(manifest.Shapes, entry)
		longest = max(longest, time.Since(started))
		t.Logf("%s: made in %s", circuit.name, time.Since(started).Round(time.Second))
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	id := sha256.Sum256(encoded)
	keys := filepath.Join(directory, keyHostKeySetsName, hex.EncodeToString(id[:]))
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, entry := range manifest.Shapes {
		content, err := os.ReadFile(filepath.Join(making, entry.VerifyingKey.Name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writeKeySetFile(keys, entry.VerifyingKey.Name, content); err != nil {
			t.Fatal(err)
		}
	}
	written, err := writeKeySetManifest(keys, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(written, id[:]) {
		t.Fatalf("keyset.json is %x, not %x", written, id)
	}
	if err := keyFetchWriteWhole(filepath.Join(directory, testThrowawayIdName), []byte(hex.EncodeToString(id[:]))); err != nil {
		t.Fatal(err)
	}
	t.Logf("the throwaway key set %x holds %d shapes", id, len(manifest.Shapes))
}

func testMakeThrowawayShape(t *testing.T, making string, cache *keyCache, circuit *keySetCircuit) *keySetShape {
	t.Helper()
	compiled, err := circuit.compile()
	if err != nil {
		t.Fatal(err)
	}
	encodedCircuit, digest, err := circuitDigest(compiled)
	if err != nil {
		t.Fatal(err)
	}
	if digest != circuit.digest {
		t.Fatalf("%s compiles to %s, not this build's %s", circuit.name, digest, circuit.digest)
	}
	keys, err := testShapeKeys(circuit.shape, compiled)
	if err != nil {
		t.Fatal(err)
	}
	encodedProvingKey, err := encodeContribution(keys.provingKey)
	if err != nil {
		t.Fatal(err)
	}
	provingKeySum := sha256.Sum256(encodedProvingKey)
	provingKeySha256 := hex.EncodeToString(provingKeySum[:])
	if err := cache.storeShape(digest, provingKeySha256, encodedCircuit, keys.provingKey); err != nil {
		t.Fatal(err)
	}
	encodedVerifyingKey, err := encodeContribution(keys.verifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	verifyingFile, err := writeKeySetFile(making, circuit.name+".vk", encodedVerifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	return &keySetShape{
		Name:          circuit.name,
		CircuitSha256: digest,
		DomainSize:    uint64(DefaultProofSettings().DomainSize),
		Contributions: []*keySetFile{testAbsentFile(circuit.name + "-throwaway-phase2")},
		ProvingKey:    &keySetKey{Sha256: provingKeySha256, ByteCount: int64(len(encodedProvingKey))},
		VerifyingKey:  verifyingFile,
	}
}

// The throwaway set in a directory TestMakeThrowawayKeySet made, opened as the edge opens a set.
func testOpenThrowawayKeySet(directory string) (*KeySet, error) {
	encoded, err := os.ReadFile(filepath.Join(directory, testThrowawayIdName))
	if err != nil {
		return nil, err
	}
	id, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return nil, err
	}
	keySet, err := OpenKeySet(filepath.Join(directory, keyHostKeySetsName, hex.EncodeToString(id)), id)
	if err != nil {
		return nil, err
	}
	if string(keySet.beacon) != testThrowawayBeacon {
		return nil, errors.New("not a throwaway key set")
	}
	return keySet, nil
}

// A production shape's throwaway keys, from the host's cache and the set's verifying key.
func testThrowawayShapeKeys(directory string, shape *partShape) (*shapeKeys, error) {
	keySet, err := testOpenThrowawayKeySet(directory)
	if err != nil {
		return nil, err
	}
	entry := keySet.shapeEntry(partShapeName(shape))
	if entry == nil {
		return nil, errNoKeys
	}
	compiled, provingKey, err := newKeyCache(filepath.Join(directory, keyHostCacheName)).loadShape(smtpShapeDigests[entry.Name], entry.ProvingKey.Sha256)
	if err != nil {
		return nil, err
	}
	content, err := keySet.readFile(entry.VerifyingKey)
	if err != nil {
		return nil, err
	}
	verifyingKey := groth16.NewVerifyingKey(ecc.BN254)
	if _, err := verifyingKey.ReadFrom(bytes.NewReader(content)); err != nil {
		return nil, err
	}
	return &shapeKeys{shape: shape, compiled: compiled, provingKey: provingKey, verifyingKey: verifyingKey}, nil
}
