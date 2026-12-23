//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a whole move reads of api after an answer that did not say (storage_migrate_whole_access.go's back and unclear
// rows; §7.9's upgrade row; D-TEAM-36), and when an upgrade's move is due (storage_migrate_upgrade.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api's adopted log by entry, or its refusal.
type testConfigAdopter struct {
	genesis []byte
	entries [][]byte
	err     error
}

var _ ConfigLogAdopter = (*testConfigAdopter)(nil)

func (self *testConfigAdopter) PostConfigAdopt(ctx context.Context, adoption *ConfigAdoption) (*bridge.AuthPin, error) {
	return nil, errors.New("this test reads alone")
}

func (self *testConfigAdopter) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	if self.err != nil {
		return nil, self.err
	}
	projection := &ConfigProjection{}
	if len(self.entries) == 0 {
		return projection, nil
	}
	projection.Tip = &bridge.AuthPin{Version: uint64(len(self.entries)), Chain: bytes.Repeat([]byte{1}, 32)}
	if after == 0 {
		projection.SignedGenesis = self.genesis
	}
	projection.Entries = self.entries[min(after, uint64(len(self.entries))):]
	return projection, nil
}

func TestStorageWholeReadsWhatApiHoldsAfterAnUnclearAnswer(t *testing.T) {
	entry := func(n uint64, body string) []byte {
		raw, err := proto.Marshal(&bridge.AuthEntry{N: n, Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	adoption := &ConfigAdoption{SignedGenesis: []byte("this genesis"), Entries: [][]byte{entry(1, "a"), entry(2, "b"), entry(3, "c")}}
	tip := &bridge.AuthPin{Version: 3, Chain: bytes.Repeat([]byte{1}, 32)}
	later := append(append([][]byte{}, adoption.Entries...), entry(4, "d"))
	for name, test := range map[string]struct {
		api  *testConfigAdopter
		want configLogHeld
	}{
		"no log":        {&testConfigAdopter{}, configLogHeldNone},
		"a local store": {&testConfigAdopter{err: &SidecarApiError{Status: http.StatusConflict, Code: storageLogLocalCode}}, configLogHeldNone},
		"the run":       {&testConfigAdopter{genesis: adoption.SignedGenesis, entries: adoption.Entries}, configLogHeldRun},
		"the run, continued": {
			&testConfigAdopter{genesis: adoption.SignedGenesis, entries: later}, configLogHeldRun},
		"another log": {&testConfigAdopter{genesis: []byte("another"), entries: adoption.Entries}, configLogHeldOther},
		"a fork at the tip": {
			&testConfigAdopter{genesis: adoption.SignedGenesis, entries: [][]byte{entry(1, "a"), entry(2, "b"), entry(3, "x")}}, configLogHeldOther},
		"a part of it": {&testConfigAdopter{genesis: adoption.SignedGenesis, entries: adoption.Entries[:2]}, configLogHeldPart},
	} {
		if held, err := configLogHeldAt(t.Context(), test.api, adoption, tip); err != nil || held != test.want {
			t.Errorf("%s: held %d, wanted %d: %v", name, held, test.want, err)
		}
	}
	// an answer that says nothing of the log never gives it back
	for _, err := range []error{
		errors.New("the connection closed"),
		&SidecarApiError{Status: http.StatusServiceUnavailable},
		&SidecarApiError{Status: http.StatusConflict, Code: "local_store_moved"},
	} {
		if _, got := configLogHeldAt(t.Context(), &testConfigAdopter{err: err}, adoption, tip); got == nil {
			t.Errorf("%v was read as an answer", err)
		}
	}
}

func TestStorageWholeAdoptRefusalsAreOnlyDefiniteAnswers(t *testing.T) {
	for status, want := range map[int]bool{
		http.StatusForbidden: true, http.StatusConflict: true, http.StatusBadRequest: true,
		http.StatusUnauthorized: false, http.StatusTooManyRequests: false, http.StatusRequestTimeout: false,
		http.StatusServiceUnavailable: false, http.StatusInternalServerError: false,
	} {
		if got := configAdoptRefused(&SidecarApiError{Status: status}); got != want {
			t.Errorf("%d read as refused %t", status, got)
		}
	}
	if configAdoptRefused(errors.New("the connection closed")) {
		t.Error("a lost answer read as a refusal")
	}
}

// An upgrade's move is due only on the device that holds the store in use and founded its log.
func TestStorageMoveUpgradeProposal(t *testing.T) {
	net := newTestConfigNet(t)
	other := net.device("a second device", net.ownerMemberId)
	net.admitDevice(net.owner, other, 0)
	state := net.log.State()
	genesis := state.genesisChain[:]
	thisId := net.owner.sidecarId
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeNetwork} {
		inUse := StorageStoreRef{Mode: mode, HolderId: &thisId, GenesisSha256: bytes.Clone(genesis)}
		proposal := storageMoveUpgradeProposal(thisId, inUse, true, state)
		if proposal == nil || proposal.Reason != SidecarMigrationUpgrade || len(proposal.Destinations) != 1 ||
			!storageRefHosted(proposal.Destinations[0]) || !bytes.Equal(proposal.Destinations[0].GenesisSha256, genesis) ||
			storageMigrateHolder(proposal.Source) != thisId {
			t.Fatalf("the upgrade of a held %s: %+v", mode, proposal)
		}
		if err := storageWholeBuilt(proposal.Source, proposal.Destinations[0]); err != nil {
			t.Fatalf("the proposed upgrade has no run: %v", err)
		}
		if storageMoveUpgradeProposal(thisId, inUse, false, state) != nil {
			t.Error("a move before the store in use was read")
		}
	}
	otherId := other.sidecarId
	if storageMoveUpgradeProposal(thisId, StorageStoreRef{Mode: StorageModeNetwork, HolderId: &otherId, GenesisSha256: bytes.Clone(genesis)}, true, state) != nil {
		t.Error("a move of a store another device holds")
	}
	if storageMoveUpgradeProposal(otherId, StorageStoreRef{Mode: StorageModeNetwork, HolderId: &otherId, GenesisSha256: bytes.Clone(genesis)}, true, state) != nil {
		t.Error("a move by a device that did not found the log")
	}
	if storageMoveUpgradeProposal(thisId, StorageStoreRef{Mode: StorageModeHosted}, true, state) != nil {
		t.Error("a move of the hosted store")
	}
	if storageMoveUpgradeProposal(thisId, StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: bytes.Repeat([]byte{7}, 32)}, true, state) != nil {
		t.Error("a move under another log")
	}
}
