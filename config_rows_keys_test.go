// Rows hold a signing key's hash, never the key (D-TEAM-44; owner decision 821; QD-1729): what ConfigState.IdentityKey
// and DelegationKey find by a row's hash, and what they refuse.

package sidecar

import (
	"bytes"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The hash a row holds of publicKey (identity_key_sha256, pubkey_sha256).
func testSigningKeyHash(publicKey []byte) []byte {
	keyHash := bridge.SigningKeyHash(publicKey)
	return keyHash[:]
}

// A config head that holds one keys/ file, whatever its bytes.
type testRowsKeysHead struct {
	path string
	data []byte
}

func (self *testRowsKeysHead) ReadFile(path string) ([]byte, error) {
	if path == self.path {
		return bytes.Clone(self.data), nil
	}
	return nil, nil
}

// A net whose log reads keys through store, and a member device of the owner's that base 2's rows alone admit, so no
// entry the log applied carried its key.
func testRowsKeysNet(t *testing.T, store *SigningKeyStore) (*testConfigNet, testConfigDevice) {
	t.Helper()
	settings := testConfigLogSettings()
	settings.SigningKeys = store
	net := newTestConfigNetWith(t, "rows keys network", settings)
	device := net.device("rows-only device", net.ownerMemberId)
	state := net.log.State()
	rows := state.Rows()
	rows.Sidecars = append(rows.Sidecars, &bridge.SidecarRow{
		SidecarId: device.sidecarId.Bytes(), AdmissionSigners: [][]byte{net.owner.sidecarId.Bytes()}, AdmittedAt: 1, LiveSince: 1,
		IdentityKeySha256: testSigningKeyHash(device.publicKey()), IdentityAlg: configIdentityAlgDouble,
		MemberId: net.ownerMemberId.Bytes(),
	})
	if verdict := net.pushBase(net.owner, rows, net.n, state.Base().GetConfigVersion()+1, state.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	return net, device
}

func testRowsKeysRepoCreate(net *testConfigNet, label string) *protocol.RepoCreate {
	return &protocol.RepoCreate{Header: net.header(), RepoId: testConfigId(label).Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}
}

func testRowsKeysStore(t *testing.T, head SigningKeyConfigReader) *SigningKeyStore {
	t.Helper()
	store, err := NewSigningKeyStore(&SigningKeyStoreArgs{Config: func() SigningKeyConfigReader { return head }})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// A row's hash with no key behind it is no key: its sidecar signs nothing, until the store finds the key, which then
// verifies.
func TestConfigRowWhoseKeyIsUnknownRefusesItsSigner(t *testing.T) {
	store := testRowsKeysStore(t, nil)
	net, device := testRowsKeysNet(t, store)
	if key := net.log.State().IdentityKey(device.sidecarId); key != nil {
		t.Fatalf("a key no one holds: %x", key)
	}
	net.mustRefuse(device, bridge.SignedType_SIGNED_REPO_CREATE, testRowsKeysRepoCreate(net, "unknown key repo"), ErrConfigSigner)

	if _, err := store.Keep(device.publicKey()); err != nil {
		t.Fatal(err)
	}
	if key := net.log.State().IdentityKey(device.sidecarId); !bytes.Equal(key, device.publicKey()) {
		t.Fatalf("the kept key: %x", key)
	}
	net.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, testRowsKeysRepoCreate(net, "known key repo"))
}

// A key found by the row's hash at keys/<hex hash> verifies its signer; bytes there of another key, which do not hash
// to the row's, are refused and the signer with them.
func TestConfigRowKeyThatDoesNotMatchItsHashRefuses(t *testing.T) {
	device := testConfigDevice{sidecarId: testConfigId("rows-only device"), key: testConfigDeviceKey("rows-only device")}
	path := ConfigSigningKeyPath([bridge.SigningKeyHashSize]byte(testSigningKeyHash(device.publicKey())))

	other := testIdentityPublicKey(testConfigDeviceKey("another device"))
	forged := &testRowsKeysHead{path: path, data: other}
	net, device := testRowsKeysNet(t, testRowsKeysStore(t, forged))
	if key := net.log.State().IdentityKey(device.sidecarId); key != nil {
		t.Fatalf("a key whose hash is not the row's: %x", key)
	}
	net.mustRefuse(device, bridge.SignedType_SIGNED_REPO_CREATE, testRowsKeysRepoCreate(net, "forged key repo"), ErrConfigSigner)

	honest := &testRowsKeysHead{path: path, data: device.publicKey()}
	net, device = testRowsKeysNet(t, testRowsKeysStore(t, honest))
	if key := net.log.State().IdentityKey(device.sidecarId); !bytes.Equal(key, device.publicKey()) {
		t.Fatalf("the config head's key: %x", key)
	}
	net.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, testRowsKeysRepoCreate(net, "head key repo"))
}

// The log's rows hold hashes: an admission's row and a Delegation's, which IdentityKey and DelegationKey resolve
// through the keys the log kept from the statements that named them.
func TestConfigRowsHoldKeyHashes(t *testing.T) {
	net := newTestConfigNet(t)
	device := net.device("admitted device", net.ownerMemberId)
	net.admitDevice(net.owner, device, 0)
	state := net.log.State()
	row := state.SidecarRow(device.sidecarId)
	if !bytes.Equal(row.GetIdentityKeySha256(), testSigningKeyHash(device.publicKey())) {
		t.Errorf("identity_key_sha256 %x", row.GetIdentityKeySha256())
	}
	if !bytes.Equal(state.IdentityKey(device.sidecarId), device.publicKey()) {
		t.Error("the admitted key is not found by its row's hash")
	}
	owner := state.SidecarRow(net.owner.sidecarId)
	if !bytes.Equal(owner.GetIdentityKeySha256(), testSigningKeyHash(net.owner.publicKey())) ||
		!bytes.Equal(state.IdentityKey(net.owner.sidecarId), net.owner.publicKey()) {
		t.Errorf("the Genesis device's row: %v", owner)
	}
	for _, sidecar := range state.Rows().GetSidecars() {
		if len(sidecar.GetIdentityKeySha256()) != bridge.SigningKeyHashSize {
			t.Errorf("a row holding %d bytes for its key", len(sidecar.GetIdentityKeySha256()))
		}
	}
}

// §8.8's bound: a 5,000-sidecar network's rows, each admission's row as the log writes it, stay under 4 MiB, as they
// would not with the whole double key in each row (D-TEAM-44).
func TestConfigRowsOfFiveThousandSidecarsStayUnderTheBound(t *testing.T) {
	const sidecarCount = 5000
	rows := &bridge.ProjectionRows{}
	memberIds := [][]byte{}
	for i := range 50 {
		memberId := testConfigId(fmt.Sprintf("member %d", i)).Bytes()
		memberIds = append(memberIds, memberId)
		rows.Members = append(rows.Members, &bridge.MemberRow{MemberId: memberId, Role: bridge.MemberRole_MEMBER_ROLE_MEMBER})
	}
	doubleKey := bytes.Repeat([]byte{0x5a}, bridge.SigningPublicKeySize)
	for i := range sidecarCount {
		sidecarId := testConfigId(fmt.Sprintf("sidecar %d", i)).Bytes()
		admission := testSigningKeyHash([]byte(fmt.Sprintf("admission %d", i)))
		signer := memberIds[i%len(memberIds)]
		at := uint64(2 + i)
		rows.Sidecars = append(rows.Sidecars, &bridge.SidecarRow{
			SidecarId: sidecarId, AdmissionSha256: admission, AdmissionSigners: [][]byte{signer}, AdmittedAt: at,
			ConfirmSigner: signer, ConfirmedAt: at, OwnerConfirmSigner: signer, OwnerConfirmedAt: at, LiveSince: at,
			Capabilities:      1,
			IdentityKeySha256: testSigningKeyHash(append(bytes.Clone(doubleKey[:len(doubleKey)-4]), byte(i), byte(i>>8), 0, 0)),
			IdentityAlg:       configIdentityAlgDouble, MemberId: signer,
			Confirmations:  []*bridge.ConfirmationRow{{Kind: 1, Signer: signer, At: at}, {Kind: 2, Signer: signer, At: at}},
			AdmittedTimeMs: testConfigStartMs + int64(i),
		})
	}
	rowsBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if configRowsMaxByteCount <= len(rowsBytes) {
		t.Errorf("%d sidecars' rows are %d bytes, past §8.8's %d", sidecarCount, len(rowsBytes), configRowsMaxByteCount)
	}
	// the same rows each holding the whole key would not fit, which is why they hold its hash
	if wholeKeys := len(rowsBytes) + sidecarCount*(len(doubleKey)-bridge.SigningKeyHashSize); wholeKeys <= configRowsMaxByteCount {
		t.Errorf("whole keys would be %d bytes, inside the bound the hash is for", wholeKeys)
	}
}

// A gate that starts at a base finds the keys of the devices that base folded, in the entries it was handed from before
// it: it holds no config head and asks api for none. So it takes the base an admin's device signed, and what that
// device and a Delegation's key sign afterward, as a reader present all along does.
func TestAGateStartedPastAdmissionsKnowsTheirKeys(t *testing.T) {
	net, ci, _ := newTestConfigTagNet(t)
	admin := net.admitAdmin("folded")
	delegation := net.delegate(net.owner, "folded", []Id{ci}, 4, net.timeMs+60*60*1000)
	if verdict := net.fold(admin, net.n, net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	net.admitMember(admin, testConfigId("member after the fold"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	agent := net.device("agent after the fold", Id{})
	verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agent, true, net.timeMs+60*60*1000))
	if !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}

	// each process starts with no key kept
	settings := testConfigLogSettings()
	settings.SigningKeys = nil
	gate, err := RestoreConfigLogRowsOnly(settings, net.log.Retained(), net.rowsOnlySource(), nil)
	if err != nil {
		t.Fatal(err)
	}
	net.readersAgree([]*ConfigLog{gate})
	for _, device := range []testConfigDevice{net.owner, admin, agent} {
		if !bytes.Equal(gate.State().IdentityKey(device.sidecarId), device.publicKey()) {
			t.Errorf("the gate holds no key of %s", device.sidecarId)
		}
	}
}
