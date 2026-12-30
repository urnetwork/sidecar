//go:build sidecar_testhooks

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The share routes of the api for one share that another network gives a network here: its invite, what the network here
// files of it, and the other network's own signed word that it is on. No device of the other network runs.
type testUrShareServer struct {
	t       *testing.T
	code    []byte
	shareId sidecar.Id
	// the device whose word on the share the invite's sealed table says to believe
	voucherId  sidecar.Id
	voucherKey *bridge.SigningSeamKey
	hostId     sidecar.Id

	stateLock          sync.Mutex
	sharingNetworkId   sidecar.Id
	acceptingNetworkId sidecar.Id
	targetTable        []byte
	aliasTable         []byte
	aliasTableVersion  int64
	acceptStatus       string
	given              []byte
}

// Serves on world's api a share of one host's network, given to network.
func newTestUrShareServer(world *testUrFollowWorld, network *sidecartest.AdmissionNet) *testUrShareServer {
	world.t.Helper()
	self := &testUrShareServer{
		t: world.t, code: bytes.Repeat([]byte{0xc5}, 32), shareId: network.Id("accepted share"),
		voucherId: network.Id("the other network's admin's device"), voucherKey: bridge.TestSigningKey("the other network's admin"),
		hostId:           network.Id("the other network's host"),
		sharingNetworkId: network.Id("the other network"), acceptingNetworkId: network.NetworkId(),
	}
	seal, err := sidecar.NewBridgeShareSeal(self.code, self.sharingNetworkId, nil)
	if err != nil {
		world.t.Fatal(err)
	}
	self.targetTable, err = seal.Seal(sidecar.BridgeShareLabelTargets, sidecar.Id{}, 1, &bridge.BridgeShareTargets{
		Targets: []*bridge.BridgeShareTarget{{
			HostSidecarId: self.hostId.Bytes(), HostIdentityPublicKey: bridge.TestSigningKey("the other network's host").PublicKey(),
			Prefix: &bridge.BridgeIpv4Prefix{Address: 192<<24 | 168<<16, Length: 24},
		}},
		Vouchers: self.vouchers(),
	}, nil)
	if err != nil {
		world.t.Fatal(err)
	}
	api, err := world.net.Api()
	if err != nil {
		world.t.Fatal(err)
	}
	api.Handle("POST /acl/accept-invite", self.accept)
	api.Handle("GET /network/bridge/share/{shareId}", func(writer http.ResponseWriter, request *http.Request) { self.answer(writer, self.row()) })
	api.Handle("GET /network/bridge/shares", func(writer http.ResponseWriter, request *http.Request) {
		listed := self.row()
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			listed["given_statement"] = self.given
		}()
		self.answer(writer, map[string]any{"shares": []any{listed}})
	})
	api.Handle("PUT /network/bridge/share/{shareId}/statement", func(writer http.ResponseWriter, request *http.Request) { self.answer(writer, map[string]any{}) })
	return self
}

func (self *testUrShareServer) vouchers() []*bridge.BridgeShareVoucher {
	keySha256 := bridge.SigningKeyHash(self.voucherKey.PublicKey())
	return []*bridge.BridgeShareVoucher{{SidecarId: self.voucherId.Bytes(), IdentityKeySha256: keySha256[:]}}
}

func (self *testUrShareServer) answer(writer http.ResponseWriter, value any) {
	writer.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(writer).Encode(value); err != nil {
		self.t.Errorf("a share route's answer: %v", err)
	}
}

func (self *testUrShareServer) row() map[string]any {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return map[string]any{
		"share_id": self.shareId, "network_id": self.sharingNetworkId, "invited_network_id": self.acceptingNetworkId,
		"target_table": self.targetTable, "target_table_version": 1,
		"alias_table": self.aliasTable, "alias_table_version": self.aliasTableVersion, "accept_status": self.acceptStatus,
	}
}

// A look at the invite, its claim, or the completion of the share.
func (self *testUrShareServer) accept(writer http.ResponseWriter, request *http.Request) {
	args := struct {
		CodeHash          []byte `json:"code_hash"`
		Look              bool   `json:"look"`
		AliasTable        []byte `json:"alias_table"`
		AliasTableVersion int64  `json:"alias_table_version"`
		AcceptStatus      string `json:"accept_status"`
	}{}
	codeHash := sha256.Sum256(self.code)
	if err := json.NewDecoder(request.Body).Decode(&args); err != nil || len(args.AliasTable) == 0 && !bytes.Equal(args.CodeHash, codeHash[:]) {
		http.Error(writer, "no such invite", http.StatusNotFound)
		return
	}
	switch {
	case args.Look:
		self.answer(writer, map[string]any{
			"network_id": self.sharingNetworkId, "network_name": "theirs", "target_table": self.targetTable, "target_table_version": 1,
			"expire_time": time.Now().Add(time.Hour),
		})
		return
	case 0 < len(args.AliasTable):
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.aliasTable, self.aliasTableVersion, self.acceptStatus = args.AliasTable, args.AliasTableVersion, args.AcceptStatus
		}()
	}
	self.answer(writer, self.row())
}

// The other network's admin turns the share on until until, as that network's device says it with its signature.
func (self *testUrShareServer) turnOn(now time.Time, until time.Time) {
	self.t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.BridgeShareStatement{
		ShareId: self.shareId.Bytes(), Side: bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN,
		NetworkId: self.sharingNetworkId.Bytes(), OtherNetworkId: self.acceptingNetworkId.Bytes(),
		TargetTableSha256: sidecar.BridgeShareTableSha256(self.targetTable), AliasTableSha256: sidecar.BridgeShareTableSha256(self.aliasTable),
		Devices:    []*bridge.BridgeShareDevice{{SidecarId: self.hostId.Bytes(), EndsMs: until.UnixMilli()}},
		LogVersion: 1, IssuedMs: now.UnixMilli(), Vouchers: self.vouchers(),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	kind := bridge.SignedType_SIGNED_SHARE_STATEMENT
	signature, err := self.voucherKey.SigningKey().Sign(bridge.SignedPurposeBridge, kind, body)
	if err != nil {
		self.t.Fatal(err)
	}
	if self.given, err = proto.Marshal(&bridge.Signed{
		Body: body, SignerId: self.voucherId.Bytes(), Signature: signature, Type: uint32(kind), PublicKey: self.voucherKey.PublicKey(),
	}); err != nil {
		self.t.Fatal(err)
	}
}
