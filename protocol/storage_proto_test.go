// The storage family's wire (owner decisions 816 and 817; storage-wire): storage.proto held to the fields and values
// written here, every new message and field round-tripped with the values its readers depend on, the new field numbers
// pinned in bytes, and §6.11's two new signed types each verifying only under its own purpose. design_fence_test.go
// holds storage.proto's declarations to DESIGN.md §11.13.1's storage wire fence and the evs route bodies to
// testUnfencedFence, each of which moves with the design until store format 1 freezes at M2, so this keeps the numbers
// as written, and a change to both at once still fails.

package protocol

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testStorageProtoPath = "protocol/storage.proto"

// Each message's fields in declaration order: the manifest's as 11.13.1 writes them with storage-plan-manifest-shape's
// list hash and count in the objects' place, the status row's answer, and the resume row's record.
var testStorageFields = map[protoreflect.Name][]string{
	"EvsStoreManifest": {
		"1 format uint32", "2 network_id bytes", "3 genesis_sha256 bytes", "4 export_id bytes", "5 time_ms int64",
		"6 tip AuthPin", "7 repos repeated EvsStoreManifestRepo", "8 objects_sha256 bytes", "9 object_count uint64",
		"10 left_out_keys repeated string", "11 left_out_count uint64",
	},
	"EvsStoreManifestRepo": {"1 repo_id bytes", "2 kind RepoKind", "3 refs repeated EvsStoreManifestRef"},
	"EvsStoreManifestRef":  {"1 ref_id bytes", "2 version uint64", "3 chain bytes"},
	"EvsStoreStatus": {
		"1 store_byte_count uint64", "2 cap_byte_count uint64", "3 disk_byte_count uint64",
		"4 disk_free_byte_count uint64", "5 reserve_byte_count uint64", "6 migrations repeated EvsStoreMigration",
	},
	"EvsStoreMigration": {
		"1 migration_id bytes", "2 state StorageMigrationState", "3 byte_count uint64", "4 moved_byte_count uint64",
	},
	"StorageMigrateRecord": {
		"1 migration_id bytes", "2 state StorageMigrationState", "3 repos repeated StorageMigrateRepo",
	},
	"StorageMigrateRepo": {"1 repo_id bytes", "2 phase StorageMigrateRepoPhase", "3 cursor string"},
}

// Each enum's values in declaration order, zero unspecified.
var testStorageValues = map[protoreflect.Name][]string{
	"StorageMigrationState": {
		"0 STORAGE_MIGRATION_STATE_UNSPECIFIED", "1 STORAGE_MIGRATION_PENDING", "2 STORAGE_MIGRATION_CLASH",
		"3 STORAGE_MIGRATION_RUNNING", "4 STORAGE_MIGRATION_PAUSED", "5 STORAGE_MIGRATION_DONE",
		"6 STORAGE_MIGRATION_FAILED",
	},
	"StorageMigrateRepoPhase": {
		"0 STORAGE_MIGRATE_REPO_PHASE_UNSPECIFIED", "1 STORAGE_MIGRATE_REPO_INVENTORY", "2 STORAGE_MIGRATE_REPO_COPY",
		"3 STORAGE_MIGRATE_REPO_CUT", "4 STORAGE_MIGRATE_REPO_VERIFY", "5 STORAGE_MIGRATE_REPO_FREE",
		"6 STORAGE_MIGRATE_REPO_DONE", "7 STORAGE_MIGRATE_REPO_SKIPPED", "8 STORAGE_MIGRATE_REPO_FAILED",
	},
	// §9.9's StoreOpen header carries these in its kind byte
	"StoreOpenKind": {"0 STORE_OPEN_KIND_UNSPECIFIED", "1 STORE_OPEN_HTTP", "2 STORE_OPEN_HINTS"},
}

// The evs.proto messages the migration routes add, held the same way.
var testStorageEvsFields = map[protoreflect.Name][]string{
	"EvsMigrateRequest": {
		"1 statement bytes", "2 payload bytes", "3 parts repeated bytes", "4 slot_id bytes", "5 slot bytes",
		"6 part_number uint32", "7 part_places repeated EvsPlace", "8 moved bytes",
		"9 drops repeated EvsReseedDrop", "10 imported EvsImported",
	},
	"EvsObjectsReply":      {"1 objects repeated EvsListedObject", "2 after string"},
	"EvsListedObject":      {"1 key string", "2 byte_count uint64", "3 sha256 bytes", "4 entry_state string", "5 damaged bool"},
	"EvsMoveRequest":       {"1 migration_id bytes", "2 to EvsRepoState", "3 moved_to EvsStoreMode"},
	"EvsStoreObjectsReply": {"1 objects repeated EvsListedObject", "2 after string"},
}

// A field as listed: number, name, then its message's or enum's name or its kind, "repeated " first for a list.
func testStorageFieldLine(field protoreflect.FieldDescriptor) string {
	line := fmt.Sprintf("%d %s ", field.Number(), field.Name())
	if field.IsList() {
		line += "repeated "
	}
	switch {
	case field.Message() != nil:
		return line + string(field.Message().Name())
	case field.Enum() != nil:
		return line + string(field.Enum().Name())
	}
	return line + field.Kind().String()
}

// One message's fields as listed, with no oneof, nesting, reservation or explicit presence.
func testStorageCheckMessage(t *testing.T, message protoreflect.MessageDescriptor, want []string) {
	t.Helper()
	got := []string{}
	for i := range message.Fields().Len() {
		field := message.Fields().Get(i)
		got = append(got, testStorageFieldLine(field))
		if field.HasPresence() && field.Message() == nil {
			t.Errorf("%s.%s has explicit presence", message.Name(), field.Name())
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %q\nwant %q", message.Name(), got, want)
	}
	if message.Oneofs().Len() != 0 || message.Messages().Len() != 0 || message.Enums().Len() != 0 {
		t.Errorf("%s holds a oneof or nests a declaration", message.Name())
	}
	if message.ReservedRanges().Len() != 0 || message.ReservedNames().Len() != 0 {
		t.Errorf("%s reserves numbers", message.Name())
	}
}

// storage.proto holds what is listed and nothing else, each enum's zero its unspecified value.
func TestStorageProtoDescriptor(t *testing.T) {
	file := testFile(t, testStorageProtoPath)
	messages := file.Messages()
	if messages.Len() != len(testStorageFields) {
		t.Errorf("%s declares %d messages, and %d are listed", testStorageProtoPath, messages.Len(), len(testStorageFields))
	}
	for i := range messages.Len() {
		message := messages.Get(i)
		want, ok := testStorageFields[message.Name()]
		if !ok {
			t.Errorf("%s is not listed", message.Name())
			continue
		}
		testStorageCheckMessage(t, message, want)
	}
	enums := file.Enums()
	if enums.Len() != len(testStorageValues) {
		t.Errorf("%s declares %d enums, and %d are listed", testStorageProtoPath, enums.Len(), len(testStorageValues))
	}
	for i := range enums.Len() {
		enum := enums.Get(i)
		want, ok := testStorageValues[enum.Name()]
		if !ok {
			t.Errorf("%s is not listed", enum.Name())
			continue
		}
		got := []string{}
		for j := range enum.Values().Len() {
			value := enum.Values().Get(j)
			got = append(got, fmt.Sprintf("%d %s", value.Number(), value.Name()))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", enum.Name(), got, want)
		}
	}
}

// The migration routes' bodies in evs.proto, as listed, in the evs file beside the re-seed body they extend.
func TestStorageEvsRouteBodiesDescriptor(t *testing.T) {
	for name, want := range testStorageEvsFields {
		message := testMessage(t, string(name))
		if path := message.ParentFile().Path(); path != "protocol/evs.proto" {
			t.Errorf("%s is in %s", name, path)
		}
		testStorageCheckMessage(t, message, want)
	}
	// The take route's body is the re-seed body's first seven fields, then the merge's EvsMoved, then the re-seed
	// body's drops, which came later and so stand one number on, then an import's EvsReseed over the whole repo, which
	// a re-seed has no use for (11.13.1's boundary and older rows). The end of a ref's re-seed is the one field that a
	// move has no use for: a merge's EvsMoved names the ref's head and its 200 what is lost, and a whole move ends with
	// the repo's activation.
	reseed := testMessage(t, "EvsReseedRequest").Fields()
	migrate := testMessage(t, "EvsMigrateRequest").Fields()
	const shared = 7
	compared := 0
	for i := range reseed.Len() {
		field := reseed.Get(i)
		if field.Name() == "end" {
			if migrate.ByName("end") != nil {
				t.Error("EvsMigrateRequest has the end of a re-seed")
			}
			continue
		}
		of, line := i, testStorageFieldLine(field)
		if shared <= i {
			_, rest, _ := strings.Cut(line, " ")
			of, line = i+1, fmt.Sprintf("%d %s", int(field.Number())+1, rest)
		}
		compared += 1
		if migrate.Len() <= of {
			t.Errorf("EvsMigrateRequest lacks EvsReseedRequest's %q", line)
		} else if got := testStorageFieldLine(migrate.Get(of)); got != line {
			t.Errorf("EvsMigrateRequest's %q is not EvsReseedRequest's %q", got, line)
		}
	}
	// but for the end, all of the re-seed body's, and the move's own two, moved and imported
	if compared != reseed.Len()-1 || migrate.Len() != compared+2 {
		t.Errorf("EvsMigrateRequest has %d fields, EvsReseedRequest %d, %d of them compared", migrate.Len(), reseed.Len(), compared)
	}
}

// A 16-byte id or a 32-byte hash of one repeated byte.
func testStorageBytes(value byte, count int) []byte {
	return bytes.Repeat([]byte{value}, count)
}

// What each new message carries, with the values its readers act on, comes back from its deterministic encoding as it
// went, every field among them.
func TestStorageMessagesRoundTrip(t *testing.T) {
	migrationId := testStorageBytes(0x4d, 16)
	listed := []*EvsListedObject{
		{Key: "seg/" + strings.Repeat("ab", 32), ByteCount: 8 * 1024 * 1024, Sha256: testStorageBytes(0x51, 32)},
		{Key: "idx/" + strings.Repeat("cd", 16) + "/" + strings.Repeat("ef", 16) + "/00000000000000000002.e", ByteCount: 700, Sha256: testStorageBytes(0x53, 32), EntryState: "carried:1"},
		{Key: "stmt/" + strings.Repeat("cd", 16) + "/00000000000000000007", ByteCount: 900, Sha256: testStorageBytes(0x52, 32)},
	}
	messages := []proto.Message{
		&EvsStoreManifest{
			Format:        1,
			NetworkId:     testStorageBytes(0x01, 16),
			GenesisSha256: testStorageBytes(0x02, 32),
			ExportId:      testStorageBytes(0x03, 16),
			TimeMs:        1800000000000,
			Tip:           &bridge.AuthPin{Version: 41, Chain: testStorageBytes(0x04, 32)},
			Repos: []*EvsStoreManifestRepo{
				{
					RepoId: testStorageBytes(0x05, 16),
					Kind:   RepoKind_REPO_KIND_VAULT,
					Refs: []*EvsStoreManifestRef{
						{RefId: testStorageBytes(0x06, 16), Version: 7, Chain: testStorageBytes(0x07, 32)},
						{RefId: testStorageBytes(0x08, 16), Version: 1, Chain: testStorageBytes(0x09, 32)},
					},
				},
				{RepoId: testStorageBytes(0x0a, 16), Kind: RepoKind_REPO_KIND_CONFIG},
			},
			ObjectsSha256: testStorageBytes(0x0b, 32),
			ObjectCount:   1000003,
		},
		&EvsStoreStatus{
			StoreByteCount:    5 * 1024 * 1024 * 1024,
			CapByteCount:      8 * 1024 * 1024 * 1024,
			DiskByteCount:     512 * 1024 * 1024 * 1024,
			DiskFreeByteCount: 100 * 1024 * 1024 * 1024,
			ReserveByteCount:  1024 * 1024 * 1024,
			Migrations: []*EvsStoreMigration{{
				MigrationId:    migrationId,
				State:          StorageMigrationState_STORAGE_MIGRATION_RUNNING,
				ByteCount:      3 * 1024 * 1024 * 1024,
				MovedByteCount: 1024 * 1024 * 1024,
			}},
		},
		&StorageMigrateRecord{
			MigrationId: migrationId,
			State:       StorageMigrationState_STORAGE_MIGRATION_PAUSED,
			Repos: []*StorageMigrateRepo{
				{RepoId: testStorageBytes(0x0c, 16), Phase: StorageMigrateRepoPhase_STORAGE_MIGRATE_REPO_VERIFY, Cursor: listed[1].Key},
				{RepoId: testStorageBytes(0x0d, 16), Phase: StorageMigrateRepoPhase_STORAGE_MIGRATE_REPO_SKIPPED},
			},
		},
		&EvsMigrateRequest{Moved: testStorageBytes(0x0e, 120)},
		&EvsMigrateRequest{
			Statement:  testStorageBytes(0x0f, 200),
			Parts:      [][]byte{testStorageBytes(0x10, 64)},
			PartNumber: 2,
		},
		&EvsObjectsReply{Objects: listed, After: listed[1].Key},
		&EvsStoreObjectsReply{Objects: listed[:1]},
		&EvsMoveRequest{MigrationId: migrationId, To: EvsRepoState_EVS_REPO_MOVED, MovedTo: EvsStoreMode_EVS_STORE_ISLAND},
		&EvsMoveRequest{MigrationId: migrationId, To: EvsRepoState_EVS_REPO_ACTIVE},
		&EvsRepoObject{
			RepoId:      testStorageBytes(0x11, 16),
			State:       EvsRepoState_EVS_REPO_MOVED,
			NetworkId:   testStorageBytes(0x12, 16),
			MigrationId: migrationId,
			MovedTo:     EvsStoreMode_EVS_STORE_NETWORK,
		},
		&EvsRepoObject{RepoId: testStorageBytes(0x11, 16), State: EvsRepoState_EVS_REPO_ARRIVING, MigrationId: migrationId},
		&EvsRefusalReply{Code: EvsRefusalCode_EVS_REFUSAL_MOVED, MovedTo: EvsStoreMode_EVS_STORE_HOSTED},
		&EvsRefusalReply{PushId: testStorageBytes(0x13, 16), Code: EvsRefusalCode_EVS_REFUSAL_MOVING},
		&AuthKeyBundle{Version: 1, GenesisSha256: testStorageBytes(0x14, 32), HolderSidecarId: testStorageBytes(0x15, 16)},
		&SocketRegistrationClaim{
			NetworkId:    testStorageBytes(0x16, 16),
			Name:         "evs/store",
			ListenId:     testStorageBytes(0x17, 16),
			Protocol:     "evs-store",
			AppMode:      "network",
			StoreGenesis: testStorageBytes(0x18, 32),
		},
	}
	for _, message := range messages {
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		decoded := message.ProtoReflect().New().Interface()
		if err := proto.Unmarshal(encoded, decoded); err != nil {
			t.Errorf("%T: %v", message, err)
			continue
		}
		if !proto.Equal(decoded, message) {
			t.Errorf("%T came back as %v", message, decoded)
		}
		again, err := proto.MarshalOptions{Deterministic: true}.Marshal(decoded)
		if err != nil || !bytes.Equal(again, encoded) {
			t.Errorf("%T re-encoded differently: %v", message, err)
		}
	}
}

// The new fields of messages that were there before sit at the numbers the storage plan gives them, in bytes: an older
// reader of each keeps them as unknown fields, and no number collides with one it already reads.
func TestStorageFieldsTakeTheirNumbersOnTheWire(t *testing.T) {
	sixteen := testStorageBytes(0x21, 16)
	thirtyTwo := testStorageBytes(0x22, 32)
	cases := []struct {
		name    string
		message proto.Message
		want    []byte
	}{
		// field 8, bytes: tag 8 << 3 | 2
		{name: "AuthKeyBundle.holder_sidecar_id", message: &AuthKeyBundle{HolderSidecarId: sixteen}, want: append([]byte{0x42, 16}, sixteen...)},
		// field 7, bytes
		{name: "SocketRegistrationClaim.store_genesis", message: &SocketRegistrationClaim{StoreGenesis: thirtyTwo}, want: append([]byte{0x3a, 32}, thirtyTwo...)},
		// field 11, bytes, and field 12, varint
		{name: "EvsRepoObject.migration_id", message: &EvsRepoObject{MigrationId: sixteen}, want: append([]byte{0x5a, 16}, sixteen...)},
		{name: "EvsRepoObject.moved_to", message: &EvsRepoObject{MovedTo: EvsStoreMode_EVS_STORE_ISLAND}, want: []byte{0x60, 3}},
		// field 4, varint: the states as numbered
		{name: "EvsRepoObject.state arriving", message: &EvsRepoObject{State: EvsRepoState_EVS_REPO_ARRIVING}, want: []byte{0x20, 6}},
		{name: "EvsRepoObject.state moving", message: &EvsRepoObject{State: EvsRepoState_EVS_REPO_MOVING}, want: []byte{0x20, 7}},
		{name: "EvsRepoObject.state moved", message: &EvsRepoObject{State: EvsRepoState_EVS_REPO_MOVED}, want: []byte{0x20, 8}},
		// fields 10 and 11, varints; and field 2's codes, 138 a two-byte varint
		{name: "EvsRefusalReply.moved_to", message: &EvsRefusalReply{MovedTo: EvsStoreMode_EVS_STORE_HOSTED}, want: []byte{0x50, 1}},
		{name: "EvsRefusalReply.arriving", message: &EvsRefusalReply{Arriving: true}, want: []byte{0x58, 1}},
		{name: "EvsRefusalReply.code moved", message: &EvsRefusalReply{Code: EvsRefusalCode_EVS_REFUSAL_MOVED}, want: []byte{0x10, 77}},
		{name: "EvsRefusalReply.code moving", message: &EvsRefusalReply{Code: EvsRefusalCode_EVS_REFUSAL_MOVING}, want: []byte{0x10, 0x8a, 0x01}},
	}
	for _, c := range cases {
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(c.message)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(encoded, c.want) {
			t.Errorf("%s: %x, want %x", c.name, encoded, c.want)
		}
	}
}

// §6.11's two: an EvsMoved verifies only as evs-moved under SIGNED_EVS_MOVED, and a manifest only as store-export under
// SIGNED_EVS_STORE_MANIFEST, so neither statement stands for the other, nor for an EvsReseed, which shares its signer.
func TestStorageSignedTypesVerifyOnlyAsThemselves(t *testing.T) {
	if bridge.SignedType_SIGNED_EVS_MOVED != 0x1405 || bridge.SignedType_SIGNED_EVS_STORE_MANIFEST != 0x1406 {
		t.Fatalf("SIGNED_EVS_MOVED %#x, SIGNED_EVS_STORE_MANIFEST %#x", int32(bridge.SignedType_SIGNED_EVS_MOVED),
			int32(bridge.SignedType_SIGNED_EVS_STORE_MANIFEST))
	}
	// a fixed seed, so the test signs the same bytes on every run
	privateKey := testSigningKey(testStorageBytes(0x31, bridge.SigningSeedByteCount))
	publicKey := privateKey.PublicKey()
	moved, err := proto.MarshalOptions{Deterministic: true}.Marshal(&EvsMoved{
		RepoId: testStorageBytes(0x32, 16), RefId: testStorageBytes(0x33, 16), Version: 9, Chain: testStorageBytes(0x34, 32),
		MigrationId: testStorageBytes(0x35, 16), SourceGenesisSha256: testStorageBytes(0x36, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := proto.MarshalOptions{Deterministic: true}.Marshal(&EvsStoreManifest{
		Format: 1, NetworkId: testStorageBytes(0x37, 16), ExportId: testStorageBytes(0x38, 16), ObjectCount: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	kinds := []struct {
		purpose    string
		signedType bridge.SignedType
		body       []byte
	}{
		{purpose: "evs-moved", signedType: bridge.SignedType_SIGNED_EVS_MOVED, body: moved},
		{purpose: "store-export", signedType: bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body: manifest},
		{purpose: "evs-reseed", signedType: bridge.SignedType_SIGNED_EVS_RESEED, body: moved},
	}
	signed := func(purpose string, signedType bridge.SignedType, body []byte) *bridge.Signed {
		return &bridge.Signed{
			Body:      body,
			SignerId:  testStorageBytes(0x39, 16),
			Signature: privateKey.Sign(purpose, signedType, body),
			Type:      uint32(signedType),
		}
	}
	for _, kind := range kinds[:2] {
		statement := signed(kind.purpose, kind.signedType, kind.body)
		if err := bridge.VerifySigned(statement, kind.purpose, kind.signedType, bridge.SignedKeyAlgSigning, publicKey); err != nil {
			t.Errorf("%s: %v", kind.purpose, err)
		}
		for _, other := range kinds {
			if other.purpose == kind.purpose {
				continue
			}
			// presented as the other type, which the reader expects
			err := bridge.VerifySigned(statement, other.purpose, other.signedType, bridge.SignedKeyAlgSigning, publicKey)
			if !errors.Is(err, bridge.ErrSignedTypeMismatch) {
				t.Errorf("%s read as %s: %v", kind.purpose, other.purpose, err)
			}
			// relabeled to the other type, which its signature does not cover
			relabeled := proto.Clone(statement).(*bridge.Signed)
			relabeled.Type = uint32(other.signedType)
			err = bridge.VerifySigned(relabeled, other.purpose, other.signedType, bridge.SignedKeyAlgSigning, publicKey)
			if !errors.Is(err, bridge.ErrSignedSignature) {
				t.Errorf("%s relabeled as %s: %v", kind.purpose, other.purpose, err)
			}
		}
	}
}
