//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The store export's format 1 (storage_export_manifest.go), frozen: a fixed export's directory name, object names, list
// lines, list digest, manifest body and Signed manifest, which this build must write byte for byte and read back.
// STORAGE_MANIFEST_VECTORS_WRITE=1 writes them, for a format that has not shipped; after M2 they never change. The
// signer's public key and the Signed manifest's signature are the signing seam's (bridge.TestSigningKey), so the
// seam's switch to the double key writes those two again, and nothing else of the file. Synthetic values only.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const storageManifestVectorsPath = "testdata/storage_manifest_v1/vectors.json"

// The label of the seam key that signs the vectors' manifest (bridge.TestSigningKey).
const storageManifestVectorSigner = "storage manifest v1 vector signer"

type storageManifestVectors struct {
	Comment         string   `json:"comment"`
	SignerLabel     string   `json:"signer_label"`
	SignerPublicKey string   `json:"signer_public_key"`
	SignerId        string   `json:"signer_id"`
	DirectoryName   string   `json:"directory_name"`
	ObjectNames     []string `json:"object_names"`
	Lines           []string `json:"lines"`
	ObjectsSha256   string   `json:"objects_sha256"`
	ManifestBody    string   `json:"manifest_body"`
	SignedManifest  string   `json:"signed_manifest"`
}

func storageManifestVectorId(value byte) Id {
	var id Id
	for i := range id {
		id[i] = value
	}
	return id
}

// The fixed export the vectors are of.
func storageManifestVectorBuild(t *testing.T) *storageManifestVectors {
	t.Helper()
	networkId, exportId, repoId, refId, signerId := storageManifestVectorId(0x11), storageManifestVectorId(0x22), storageManifestVectorId(0x33), storageManifestVectorId(0x44), storageManifestVectorId(0x55)
	sum := func(body string) []byte {
		value := sha256.Sum256([]byte(body))
		return value[:]
	}
	objects := []*StorageObject{
		{Key: "head/" + EvsKeyId(repoId) + "/" + EvsKeyId(refId), ByteCount: 4, Sha256: sum("head")},
		{Key: "log/" + EvsKeyId(repoId) + "/" + EvsKeyId(refId) + "/00000000000000000000", ByteCount: 0, Sha256: sum("")},
		{Key: "repo/" + EvsKeyId(repoId), ByteCount: 1234567890123, Sha256: sum("repo")},
		// a key no file name spells as it is: an upper-case letter, an edge dot, a space and a percent sign
		{Key: "slot/" + EvsKeyId(repoId) + "/.A b%", ByteCount: 4, Sha256: sum("slot")},
	}
	signer := bridge.TestSigningKey(storageManifestVectorSigner)
	vectors := &storageManifestVectors{
		Comment:         "store export format 1 (D-EVS-79, QD-1553; protocol/EVS-FORMAT.md's local stores): frozen with evs format 1 at M2",
		SignerLabel:     storageManifestVectorSigner,
		SignerPublicKey: hex.EncodeToString(signer.PublicKey()),
		SignerId:        hex.EncodeToString(signerId[:]),
		DirectoryName:   StorageExportDirectoryName(networkId, exportId),
	}
	var list bytes.Buffer
	writer := NewStorageExportListWriter(&list)
	for _, object := range objects {
		if err := writer.Add(object); err != nil {
			t.Fatal(err)
		}
		name, err := storageExportObjectName(vectors.DirectoryName, object.Key)
		if err != nil {
			t.Fatal(err)
		}
		vectors.ObjectNames = append(vectors.ObjectNames, name)
	}
	lines := strings.SplitAfter(list.String(), "\n")
	vectors.Lines = lines[:len(lines)-1]
	objectsSha256, count := writer.Sum()
	vectors.ObjectsSha256 = hex.EncodeToString(objectsSha256)
	manifest := &protocol.EvsStoreManifest{
		Format: 1, NetworkId: networkId.Bytes(), GenesisSha256: bytes.Repeat([]byte{0x66}, 32), ExportId: exportId.Bytes(),
		TimeMs: 1_800_000_000_000, Tip: &bridge.AuthPin{Version: 9, Chain: bytes.Repeat([]byte{0x77}, 32)},
		Repos: []*protocol.EvsStoreManifestRepo{{RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_RECORD,
			Refs: []*protocol.EvsStoreManifestRef{{RefId: refId.Bytes(), Version: 5, Chain: bytes.Repeat([]byte{0x88}, 32)}}}},
		ObjectsSha256: objectsSha256, ObjectCount: count,
	}
	body, err := MarshalStorageExportManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	vectors.ManifestBody = hex.EncodeToString(body)
	signed := &bridge.Signed{
		Body: body, SignerId: signerId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_EVS_STORE_MANIFEST),
		Signature: signer.Sign(StorageExportManifestPurpose, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body),
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	vectors.SignedManifest = hex.EncodeToString(signedBytes)
	return vectors
}

func TestStorageExportManifestVectors(t *testing.T) {
	built := storageManifestVectorBuild(t)
	if os.Getenv("STORAGE_MANIFEST_VECTORS_WRITE") == "1" {
		content, _ := json.MarshalIndent(built, "", "  ")
		if err := os.WriteFile(storageManifestVectorsPath, append(content, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	content, err := os.ReadFile(storageManifestVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	frozen := &storageManifestVectors{}
	if err := json.Unmarshal(content, frozen); err != nil {
		t.Fatal(err)
	}
	builtJson, _ := json.Marshal(built)
	frozenJson, _ := json.Marshal(frozen)
	if !bytes.Equal(builtJson, frozenJson) {
		t.Fatalf("format 1 changed:\nbuilt  %s\nfrozen %s", builtJson, frozenJson)
	}
	// and the frozen bytes read back and verify
	signedBytes, _ := hex.DecodeString(frozen.SignedManifest)
	signed, manifest, err := ParseStorageExportManifest(signedBytes)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, _ := hex.DecodeString(frozen.SignerPublicKey)
	if err := VerifyStorageExportManifest(signed, publicKey); err != nil {
		t.Fatal(err)
	}
	reader := NewStorageExportListReader(strings.NewReader(strings.Join(frozen.Lines, "")), nil)
	for i := 0; ; i += 1 {
		object, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		// every name spells its key and no other
		if key, ok := storageExportObjectKey(frozen.DirectoryName, frozen.ObjectNames[i]); !ok || key != object.Key {
			t.Fatalf("%s spells %q, not %q", frozen.ObjectNames[i], key, object.Key)
		}
	}
	if err := reader.Check(manifest); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStorageExportManifest(signed, bridge.TestSigningKey("another signer").PublicKey()); !errors.Is(err, ErrStorageExportInvalid) {
		t.Fatalf("another key: %v", err)
	}
	if networkId, exportId, ok := ParseStorageExportDirectoryName(frozen.DirectoryName); !ok || networkId != storageManifestVectorId(0x11) || exportId != storageManifestVectorId(0x22) {
		t.Fatalf("the directory's name read back as %s, %s", networkId, exportId)
	}
}

// A line has one form, a list one order, a directory one name, and a manifest its checked fields.
func TestStorageExportManifestRefusals(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	for _, line := range []string{
		"", "a/b", "a/b 1", "a/b 01 " + sha, "a/b -1 " + sha, "a/b +1 " + sha, "a/b 1 " + strings.ToUpper(sha), "a/b 1 " + sha[:62],
		"nofamily 1 " + sha, "format/x 1 " + sha, "a//b 1 " + sha, "a/b 1 " + sha + " ", "a/b 1  " + sha, "a/b\t1\t" + sha,
		EvsMigrationPathMapKeyPrefix + "arrival/part 1 " + sha,
		EvsMovedRefreshKeyPrefix + "arrival/witness 1 " + sha,
		// a state: only an index entry's, each in its one spelling, and after the hash
		"a/b 1 " + sha + " fresh", "idx/a 1 " + sha + " Fresh", "idx/a 1 " + sha + " carried", "idx/a 1 " + sha + " carried:",
		"idx/a 1 " + sha + " carried:0", "idx/a 1 " + sha + " carried:07", "idx/a 1 " + sha + "  removed", "idx/a 1 " + sha + " fresh fresh",
		"idx/a 1 fresh", "idx/a fresh " + sha,
	} {
		if _, err := ParseStorageExportListLine(line); !errors.Is(err, ErrStorageExportInvalid) {
			t.Fatalf("line %q: %v", line, err)
		}
	}
	// a key with spaces reads back whole, a space at its end among them: a line is read from its end
	for line, key := range map[string]string{"a/b c d 7 " + sha: "a/b c d", "a/b  7 " + sha: "a/b "} {
		object, err := ParseStorageExportListLine(line)
		if err != nil || object.Key != key || object.ByteCount != 7 {
			t.Fatalf("line %q: %v, %v", line, object, err)
		}
		if written, err := StorageExportListLine(object); err != nil || written != line+"\n" {
			t.Fatalf("line %q written back as %q: %v", line, written, err)
		}
	}
	digest, _ := hex.DecodeString(sha)
	for _, state := range []string{"fresh", "removed", "carried:7"} {
		object := &StorageObject{Key: "idx/a b", ByteCount: 7, Sha256: digest, EntryState: state}
		line, err := StorageExportListLine(object)
		if err != nil || line != "idx/a b 7 "+sha+" "+state+"\n" {
			t.Fatalf("an entry with the state %s is written %q: %v", state, line, err)
		}
		if read, err := ParseStorageExportListLine(strings.TrimSuffix(line, "\n")); err != nil || read.Key != object.Key || read.ByteCount != 7 || read.EntryState != state {
			t.Fatalf("line %q: %+v, %v", line, read, err)
		}
	}
	for _, object := range []*StorageObject{
		{Key: "idx/a", ByteCount: 1, Sha256: digest, EntryState: "gone"}, {Key: "seg/a", ByteCount: 1, Sha256: digest, EntryState: "fresh"},
	} {
		if _, err := StorageExportListLine(object); !errors.Is(err, ErrStorageExportInvalid) {
			t.Fatalf("%s with the state %s: %v", object.Key, object.EntryState, err)
		}
	}
	if _, err := StorageExportListLine(&StorageObject{Key: "a/b\nc", ByteCount: 1, Sha256: digest}); !errors.Is(err, ErrStorageKey) {
		t.Fatalf("a key with a line feed: %v", err)
	}
	for name, list := range map[string]string{
		"out of order": "a/c 1 " + sha + "\na/b 1 " + sha + "\n",
		"twice":        "a/b 1 " + sha + "\na/b 1 " + sha + "\n",
		"cut short":    "a/b 1 " + sha,
		"too long":     "a/" + strings.Repeat("b", 4096) + " 1 " + sha + "\n",
	} {
		reader := NewStorageExportListReader(strings.NewReader(list), nil)
		var err error
		for err == nil {
			_, err = reader.Next()
		}
		if !errors.Is(err, ErrStorageExportInvalid) {
			t.Fatalf("a list %s: %v", name, err)
		}
	}
	writer := NewStorageExportListWriter(io.Discard)
	if err := writer.Add(&StorageObject{Key: "a/c", ByteCount: 1, Sha256: digest}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Add(&StorageObject{Key: "a/b", ByteCount: 1, Sha256: digest}); !errors.Is(err, ErrStorageExportInvalid) {
		t.Fatalf("a list written out of order: %v", err)
	}
	directory := StorageExportDirectoryName(storageManifestVectorId(1), storageManifestVectorId(2))
	for _, name := range []string{"", "ur-store-", directory + "x", strings.ToUpper(directory), directory[:len(directory)-1], strings.Replace(directory, "-0202", "_0202", 1)} {
		if _, _, ok := ParseStorageExportDirectoryName(name); ok {
			t.Fatalf("directory %q parsed", name)
		}
	}
	for _, name := range []string{
		directory + "/objects", directory + "/a/.part-0011", directory + "/a/B", "other/a/b",
		// dots alone, plain or spelled in percent, in a folder somebody else made
		directory + "/a/../b", directory + "/../../x", directory + "/./a", directory + "/a/%2e%2e", directory + "/a/%2e", directory + "/%2e%2e/a",
	} {
		if key, ok := storageExportObjectKey(directory, name); ok {
			t.Fatalf("%s spelled the key %q", name, key)
		}
	}
	// no object takes the list's or the manifest's name
	for _, key := range []string{"objects/a", "manifest/a"} {
		if name, err := storageExportObjectName(directory, key); !errors.Is(err, ErrStorageKey) {
			t.Fatalf("%s is named %q: %v", key, name, err)
		}
	}
	valid := func() *protocol.EvsStoreManifest {
		return &protocol.EvsStoreManifest{
			Format: 1, NetworkId: storageManifestVectorId(1).Bytes(), ExportId: storageManifestVectorId(2).Bytes(),
			GenesisSha256: digest, ObjectsSha256: digest, Tip: &bridge.AuthPin{Version: 1, Chain: digest},
		}
	}
	signedOf := func(manifest *protocol.EvsStoreManifest, signedType bridge.SignedType, signerId []byte) []byte {
		body, _ := MarshalStorageExportManifest(manifest)
		signedBytes, _ := proto.Marshal(&bridge.Signed{Body: body, SignerId: signerId, Type: uint32(signedType)})
		return signedBytes
	}
	signerId := storageManifestVectorId(3).Bytes()
	if _, _, err := ParseStorageExportManifest(signedOf(valid(), bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, signerId)); err != nil {
		t.Fatal(err)
	}
	refusals := map[string][]byte{
		"no Signed":    []byte("not a Signed"),
		"another type": signedOf(valid(), bridge.SignedType_SIGNED_EVS_MOVED, signerId),
		"no signer":    signedOf(valid(), bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, nil),
	}
	for name, change := range map[string]func(manifest *protocol.EvsStoreManifest){
		"format 2":     func(manifest *protocol.EvsStoreManifest) { manifest.Format = 2 },
		"no network":   func(manifest *protocol.EvsStoreManifest) { manifest.NetworkId = nil },
		"no export id": func(manifest *protocol.EvsStoreManifest) { manifest.ExportId = []byte{1} },
		"no genesis":   func(manifest *protocol.EvsStoreManifest) { manifest.GenesisSha256 = nil },
		"no tip":       func(manifest *protocol.EvsStoreManifest) { manifest.Tip = nil },
		"repos out of order": func(manifest *protocol.EvsStoreManifest) {
			manifest.Repos = []*protocol.EvsStoreManifestRepo{{RepoId: storageManifestVectorId(9).Bytes()}, {RepoId: storageManifestVectorId(8).Bytes()}}
		},
		"refs twice": func(manifest *protocol.EvsStoreManifest) {
			ref := &protocol.EvsStoreManifestRef{RefId: storageManifestVectorId(7).Bytes()}
			manifest.Repos = []*protocol.EvsStoreManifestRepo{{RepoId: storageManifestVectorId(9).Bytes(), Refs: []*protocol.EvsStoreManifestRef{ref, ref}}}
		},
	} {
		manifest := valid()
		change(manifest)
		refusals[name] = signedOf(manifest, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, signerId)
	}
	for name, signedBytes := range refusals {
		if _, _, err := ParseStorageExportManifest(signedBytes); !errors.Is(err, ErrStorageExportInvalid) {
			t.Fatalf("a manifest with %s: %v", name, err)
		}
	}
}

// An enrolled device that holds no store, and follows no log that names a holder, exports nothing and writes nothing.
func TestStorageExportOfNoHeldStore(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	device := newTestStorageSidecar(t, instance, NewId())
	folder, err := NewStorageDirFolder(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := device.StorageExport(t.Context(), folder, nil); !errors.Is(err, ErrStorageExportIncomplete) {
		t.Fatalf("an export with no held store: %v", err)
	}
	if err := folder.ListFiles("", func(name string, byteCount int64) error {
		t.Errorf("the refused export wrote %s", name)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
