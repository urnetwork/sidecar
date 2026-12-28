//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A storage merged into another, on a second device of the person: which carried form may take the keys of the old log
// along (checkCarrier with Sidecar.GkmSourceAuth), and which of the two logs' keys a shred takes (ForgetRepoIn).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Saves log in the device's directory as its follower does, with the heads of the bases it stands on verified or not.
func saveGkmSourceLogTest(t *testing.T, device *storageJoinTestDevice, directory string, log *ConfigLog, networkId Id, fullTail bool, verified bool) SidecarStore {
	t.Helper()
	store, err := device.sidecar.LocalStore().Directory(directory, sidecarAuthlogClass)
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultConfigClientSettings()
	settings.RetainFullTail = fullTail
	client := &ConfigClient{
		args: &ConfigClientArgs{NetworkId: networkId, Store: store}, settings: settings, cancel: func() {},
		verifiedHeads: map[[sha256.Size]byte]*configVerifiedHead{},
	}
	facts := &ConfigHeadFacts{policySha256: make([]byte, sha256.Size), bridgeAdminSha256: make([]byte, sha256.Size)}
	for _, base := range []*configBase{log.State().base, log.State().previousBase} {
		if base != nil && verified {
			client.rememberHead(base.header.GetConfigHeadSha256(), base.header.GetConfigVersion(), base.chain, facts, false)
		}
	}
	client.configLog.Store(log)
	if err := client.save(nil, 0); err != nil {
		t.Fatal(err)
	}
	return store
}

// A form device signed, which carries the ladder of the log genesis names.
func newGkmMergeTestForm(t *testing.T, repoId Id, genesis [sha256.Size]byte, device testConfigDevice) *gkmVerifiedForm {
	t.Helper()
	groupId := NewId()
	moved := &GkmMovedLadder{MigrationId: NewId(), SourceGenesis: genesis, Cause: GkmCauseRemove}
	body, err := proto.Marshal(&protocol.GroupForm{
		RepoId: repoId.Bytes(), GroupId: groupId.Bytes(), Auth: gkmTestAuth(20), Generation: 1, Moved: moved.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := gkmSignedBytes(&bridge.Signed{
		Body: body, SignerId: device.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_GROUP_FORM),
		Signature: device.signingKey().Sign(gkmGroupFormPurpose, bridge.SignedType_SIGNED_GROUP_FORM, body),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &gkmVerifiedForm{
		signedBytes: raw, signerId: device.sidecarId, groupId: groupId, generation: 1, auth: gkmTestAuth(20), moved: moved,
	}
}

func TestStorageMergeKeysFollowOnlyTheOldLogsWord(t *testing.T) {
	old := newTestConfigNet(t)
	carrier := old.device("merge carrier", old.ownerMemberId)
	removed := old.device("merge removed", old.ownerMemberId)
	own := old.device("merge own", old.ownerMemberId)
	for _, device := range []testConfigDevice{carrier, removed, own} {
		old.admitDevice(old.owner, device, 0)
	}
	plain := old.admitMemberDevice("merge plain")
	repoId := old.createRepo("merged")
	// the log keeps no entry before the first of these bases, so each device's key is there by its hash alone
	old.fold(old.owner, old.n, 2)
	old.fold(old.owner, old.n, 3)
	before := old.newReader()
	// signed by a device whose key no entry after the base brings
	old.mustPost(carrier, bridge.SignedType_SIGNED_SIDECAR_REVOKE, old.revocation(removed, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	genesis := bridge.GenesisChain(old.signedGenesis)

	device := newStorageJoinTestDevice(t, old.networkId, own)
	sidecar := device.sidecar
	sidecar.ConfigFollower().settings.ConfigClient = &ConfigClientSettings{LogSettings: testConfigLogSettings()}
	client, err := NewGkmGroupClient(&GkmGroupClientArgs{
		SidecarId: own.sidecarId, NetworkId: old.networkId, Api: &gkmClientRecordsTestApi{},
		Sign:              newGkmTestSigner("merge own").sign,
		IdentityPublicKey: own.publicKey(),
		Secrets:           device.instance.secrets(old.networkId, gkmUpkeepSecretsNamespace),
		SourceAuth:        sidecar.GkmSourceAuth(),
	})
	if err != nil {
		t.Fatal(err)
	}
	// who may take the keys along, with the old log's state at pin, 0 for none
	require := func(step string, pin uint64, allowed ...testConfigDevice) {
		t.Helper()
		state := client.args.SourceAuth(genesis[:])
		if pin == 0 && state != nil || pin != 0 && (state == nil || state.Pin().GetVersion() != pin) {
			t.Fatalf("%s: the old log's state is %v, wanted it at %d", step, state, pin)
		}
		for _, signer := range []testConfigDevice{old.owner, carrier, removed, own, plain} {
			want := false
			for _, device := range allowed {
				want = want || device.sidecarId == signer.sidecarId
			}
			source, err := client.checkCarrier(repoId, newGkmMergeTestForm(t, repoId, genesis, signer))
			if want && (err != nil || (source == nil) != (pin == 0)) || !want && !errors.Is(err, ErrGkmNotWriter) {
				t.Errorf("%s: a form of %s: %v, wanted it taken: %v", step, signer.sidecarId, err, want)
			}
		}
	}

	require("no folder", 0, own)
	hosted := saveGkmSourceLogTest(t, device, sidecarAuthlogDirectoryName, old.log, old.networkId, true, true)
	require("a key nothing here has", 0, own)

	// the log this device follows now, which admits the person's devices too
	merged := newTestConfigNetOf(t, "merge into")
	for _, device := range []testConfigDevice{carrier, removed, own} {
		merged.admitDevice(merged.owner, device, 0)
	}
	following := &ConfigClient{cancel: func() {}}
	following.configLog.Store(merged.log)
	t.Cleanup(sidecar.setAuthority(following.Authority()))
	read := func() []byte {
		t.Helper()
		reader, err := hosted.Open(configClientFileName)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		file, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	file := read()
	require("the hosted folder", old.n, old.owner, carrier, own)
	if entries, err := hosted.List(""); err != nil || len(entries) != 1 || !bytes.Equal(read(), file) {
		t.Errorf("the folder was written: %v, %v", entries, err)
	}

	// an older copy of the log speaks for nobody the newer one removed
	joined := fmt.Sprintf("%s-joined-%x", sidecarAuthlogDirectoryName, genesis)
	saveGkmSourceLogTest(t, device, joined, before, old.networkId, true, true)
	require("an older copy beside it", old.n, old.owner, carrier, own)
	// a phone's, which keeps the newest entries and rows that fit its bytes: here all of them
	saveGkmSourceLogTest(t, device, sidecarAuthlogDirectoryName, old.log, old.networkId, false, true)
	require("a newer copy within a phone's bytes", old.n, old.owner, carrier, own)
	// and one whose rows did not fit
	rows := old.log.baseRows
	old.log.baseRows = nil
	saveGkmSourceLogTest(t, device, sidecarAuthlogDirectoryName, old.log, old.networkId, false, true)
	old.log.baseRows = rows
	require("a newer copy with no rows", 0, own)
	saveGkmSourceLogTest(t, device, sidecarAuthlogDirectoryName, old.log, old.networkId, true, false)
	require("a newer copy whose config head this device never verified", 0, own)
	if err := hosted.Remove(configClientFileName); err != nil {
		t.Fatal(err)
	}
	require("the older copy alone", before.State().n, old.owner, carrier, removed, own)

	// another log in the hosted folder is not the one asked for
	saveGkmSourceLogTest(t, device, sidecarAuthlogDirectoryName, merged.log, old.networkId, true, true)
	saveGkmSourceLogTest(t, device, joined, old.log, old.networkId, true, true)
	require("another log's folder beside it", old.n, old.owner, carrier, own)
	other := sha256.Sum256([]byte("a log this device never followed"))
	if state := client.args.SourceAuth(other[:]); state != nil {
		t.Errorf("a log this device never followed gives %v", state)
	}
}

// A phone keeps the whole log of a store it joined, and of any other the entries and the pin alone.
func TestAJoinedStoresLogIsKeptWhole(t *testing.T) {
	kept := DefaultConfigClientSettings()
	for _, settings := range []*ConfigClientSettings{nil, kept} {
		follower := &SidecarConfigFollower{settings: &SidecarConfigFollowerSettings{ConfigClient: settings}}
		for source, want := range map[SidecarAnchorSource]bool{SidecarAnchorStoreJoin: true, SidecarAnchorFirstUse: false} {
			if whole := follower.clientSettings(&SidecarAnchor{Source: source}).RetainFullTail; whole != want {
				t.Errorf("an anchor of source %d keeps the whole log: %v", source, whole)
			}
		}
	}
	if kept.RetainFullTail {
		t.Error("the follower's own settings changed")
	}
}

func TestStorageMergeForgetsOnlyInItsLog(t *testing.T) {
	instance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
	signer := newGkmTestSigner("merge forgets")
	keys, generations := gkmTestLadder(t, signer)
	repoId := keys[0].RepoId()
	oldLog, newLog := sha256.Sum256([]byte("the old log")), sha256.Sum256([]byte("the new log"))
	var enrolled []byte
	newClient := func(namespace string) *GkmGroupClient {
		t.Helper()
		client, err := NewGkmGroupClient(&GkmGroupClientArgs{
			SidecarId: signer.sidecarId, NetworkId: testNetworkId, Api: &gkmClientRecordsTestApi{}, Sign: signer.sign,
			Secrets:     instance.secrets(testNetworkId, namespace),
			EnrolledLog: func() ([]byte, error) { return enrolled, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	// keeps the repo's first generations, as records of log, nil for records that name none
	keep := func(client *GkmGroupClient, log []byte, count int) error {
		if log != nil {
			if err := client.putRecordsLog(repoId, log); err != nil {
				return err
			}
		}
		for i := range count {
			if err := client.putHeldGeneration(repoId, &gkmHeldGeneration{generation: generations[i], key: keys[i]}); err != nil {
				return err
			}
		}
		return nil
	}
	mustKeep := func(client *GkmGroupClient, log []byte, count int) {
		t.Helper()
		if err := keep(client, log, count); err != nil {
			t.Fatal(err)
		}
	}
	forget := func(client *GkmGroupClient, log []byte) {
		t.Helper()
		if err := client.ForgetRepoIn(t.Context(), repoId, log); err != nil {
			t.Fatal(err)
		}
	}
	requireHeld := func(step string, client *GkmGroupClient, want bool) {
		t.Helper()
		held, err := client.heldGeneration(repoId, 1)
		if want && (err != nil || held.key == nil) || !want && !errors.Is(err, ErrGkmKeyMissing) {
			t.Errorf("%s: the key is held: %v, wanted %v", step, err, want)
		}
	}

	// this device's records are of the new log already, and three moves left copies beside them
	network := newClient(gkmUpkeepSecretsNamespace)
	copyOfNew, copyOfOld, unnamed := newClient(gkmMigrationSecretsNamespace("0a")), newClient(gkmMigrationSecretsNamespace("0b")), newClient(gkmMigrationSecretsNamespace("0c"))
	mustKeep(network, newLog[:], 1)
	mustKeep(copyOfNew, newLog[:], 1)
	mustKeep(copyOfOld, oldLog[:], 1)
	mustKeep(unnamed, nil, 1)
	forget(network, oldLog[:])
	requireHeld("the new log's after a shred in the old one", network, true)
	requireHeld("a copy of the new log's", copyOfNew, true)
	requireHeld("a copy of the old log's", copyOfOld, false)
	requireHeld("a ladder on its way", unnamed, false)
	for name, client := range map[string]*GkmGroupClient{"the network's": network, "a copy": copyOfNew} {
		if err := keep(client, nil, 2); err != nil {
			t.Errorf("%s: a later key of the new log: %v", name, err)
		}
	}
	if err := keep(copyOfOld, oldLog[:], 1); !errors.Is(err, ErrGkmKeyMissing) {
		t.Errorf("a key of the old log put back after the shred: %v", err)
	}
	if err := keep(unnamed, nil, 1); !errors.Is(err, ErrGkmKeyMissing) {
		t.Errorf("a key of no named log put back after the shred: %v", err)
	}
	forget(network, newLog[:])
	requireHeld("the new log's after its own shred", network, false)
	requireHeld("its copy", copyOfNew, false)

	// a repo shredded in the old log and then given over: the new log's keys come in, and a shred run again spares them
	network = newClient(gkmMigrationSecretsNamespace("0d"))
	mustKeep(network, oldLog[:], 1)
	forget(network, oldLog[:])
	requireHeld("the old log's after its own shred", network, false)
	if err := keep(network, oldLog[:], 1); !errors.Is(err, ErrGkmKeyMissing) {
		t.Errorf("the old log's put back after the shred: %v", err)
	}
	mustKeep(network, newLog[:], 1)
	forget(network, oldLog[:])
	requireHeld("the new log's after the old one's shred ran again", network, true)
	forget(network, nil)
	requireHeld("every log's", network, false)
	if err := keep(network, newLog[:], 1); !errors.Is(err, ErrGkmKeyMissing) {
		t.Errorf("a key put back after a shred of every log: %v", err)
	}

	// a damaged marker ends no shred, and counts for every log from then on
	damaged := newClient(gkmMigrationSecretsNamespace("0f"))
	mustKeep(damaged, oldLog[:], 1)
	if err := damaged.records.write(gkmForgottenRecordName(repoId), []byte{gkmRecordVersion, 1}); err != nil {
		t.Fatal(err)
	}
	forget(damaged, oldLog[:])
	requireHeld("the old log's behind a damaged marker", damaged, false)
	if err := keep(damaged, newLog[:], 1); !errors.Is(err, ErrGkmKeyMissing) {
		t.Errorf("a key put back after a shred with a damaged marker: %v", err)
	}

	// records from before they named their log are of the one this device enrolled in
	enrolled = oldLog[:]
	older := newClient(gkmMigrationSecretsNamespace("0e"))
	mustKeep(older, nil, 1)
	forget(older, newLog[:])
	requireHeld("unnamed records after another log's shred", older, true)
	forget(older, oldLog[:])
	requireHeld("unnamed records after their log's shred", older, false)
	if err := older.ForgetRepoIn(t.Context(), repoId, []byte{1}); !errors.Is(err, ErrGkmMalformed) {
		t.Errorf("a log's name of one byte: %v", err)
	}
}

// A shred in the log that a store was given over to takes the store's keys of the repo too, as long as the entry stands,
// only after it, and only where the entry's device could have brought those keys along.
func TestStorageMergeShredTakesTheKeysGivenOver(t *testing.T) {
	signer := newGkmTestSigner("merge shred")
	keys, generations := gkmTestLadder(t, signer)
	repoId := keys[0].RepoId()
	set := bridge.SignedType_SIGNED_INDEXER_SET
	for _, c := range []struct {
		name string
		// the device is another one than the entry's
		other bool
		// what the device keeps of the store's log: nothing, or its tip, where the entry's device stands or doesn't
		knows, admitted bool
		none, ended     bool
		// the repo was shredded before the entry
		before bool
		goes   bool
	}{
		{name: "this device's entry", goes: true},
		{name: "this device's entry, and the store's log here", knows: true, admitted: true, goes: true},
		{name: "no entry", none: true},
		{name: "an entry whose designation ended", ended: true},
		{name: "an entry after the shred", before: true},
		{name: "an entry after the shred, by the store's log", other: true, knows: true, admitted: true, before: true},
		{name: "another device's entry", other: true},
		{name: "another device's entry, by the store's log", other: true, knows: true, admitted: true, goes: true},
		{name: "an entry of a device that the store's log doesn't hold", other: true, knows: true},
	} {
		t.Log(c.name)
		old, merged := newTestConfigNetOf(t, "merge shred from"), newTestConfigNetOf(t, "merge shred into")
		laptop := merged.designated("merge laptop")
		if c.admitted {
			old.admitDevice(old.owner, old.device("merge laptop", old.ownerMemberId), 0)
		}
		for _, net := range []*testConfigNet{old, merged} {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
				Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
			})
		}
		oldLog, newLog := old.log.State().GenesisSha256(), merged.log.State().GenesisSha256()
		shred := func() {
			merged.mustPost(merged.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
				Header: merged.header(), RepoId: repoId.Bytes(), DeletionId: testConfigId("merge shred").Bytes(), Now: true,
			})
		}
		if c.before {
			shred()
		}
		if !c.none {
			entry := merged.hostedMergeSet(laptop, "laptop")
			entry.Merge.SourceGenesisSha256 = oldLog
			merged.mustPost(laptop, set, entry)
		}
		if c.ended {
			merged.mustPost(laptop, set, merged.hostedMergeEnd(laptop, "laptop"))
		}
		if !c.before {
			shred()
		}

		own := laptop
		if c.other {
			own = merged.device("merge tablet", merged.ownerMemberId)
		}
		instance, _ := scratchTestOsInstance(t, t.TempDir(), newFakeKeyStore())
		open := func(namespace string) *GkmGroupClient {
			t.Helper()
			client, err := NewGkmGroupClient(&GkmGroupClientArgs{
				SidecarId: own.sidecarId, NetworkId: testNetworkId, Api: &gkmClientRecordsTestApi{}, Sign: signer.sign,
				IdentityPublicKey: own.publicKey(),
				Secrets:           instance.secrets(testNetworkId, namespace),
				SourceAuth: func(genesisSha256 []byte) GkmAuthView {
					if !c.knows || !bytes.Equal(genesisSha256, oldLog) {
						return nil
					}
					return old.log.State()
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := client.putRecordsLog(repoId, oldLog); err != nil {
				t.Fatal(err)
			}
			if err := client.putHeldGeneration(repoId, &gkmHeldGeneration{generation: generations[0], key: keys[0]}); err != nil {
				t.Fatal(err)
			}
			return client
		}
		network, moved := open(gkmUpkeepSecretsNamespace), open(gkmMigrationSecretsNamespace("0a"))
		network.AuthAdvanced(merged.log.State())
		if err := network.ForgetRepoIn(t.Context(), repoId, newLog); err != nil {
			t.Fatal(err)
		}
		for name, client := range map[string]*GkmGroupClient{"the device's": network, "a move's copy": moved} {
			held, err := client.heldGeneration(repoId, 1)
			if c.goes && !errors.Is(err, ErrGkmKeyMissing) || !c.goes && (err != nil || held.key == nil) {
				t.Errorf("%s: the key after the shred: %v, wanted it gone: %v", name, err, c.goes)
			}
			if c.goes {
				if err := client.putRecordsLog(repoId, oldLog); !errors.Is(err, ErrGkmKeyMissing) {
					t.Errorf("%s: the old log's records begun again: %v", name, err)
				}
			}
		}
	}
}
