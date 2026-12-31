//go:build !sidecar_http && !ios_extension

package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The move of a network's log from a device's store to this api (POST /network/config/adopt's steps; server's
// model/network_log_arrival.go), over the api's own sequencer. A network whose log came this way is no local store's
// any more (SetLocalStore).

// A network's one move.
type fakeApiLogMove struct {
	moveId        sidecar.Id
	state         string
	sidecarId     sidecar.Id
	genesisSha256 []byte
	tip           *bridge.AuthPin
}

// Called at each step of a move with the step's name (check, reserve, cancel, state, adopt), once before the api does
// anything and once after, before it answers: false ends the exchange there with no answer, as a lost connection does.
func (self *FakeApi) SetLogMoveGate(gate func(step string, after bool) bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.logMoveGate = gate
}

// Where the network's move stands and at which tip, "" for none.
func (self *FakeApi) LogMove(networkId sidecar.Id) (moveId sidecar.Id, state string, tip *bridge.AuthPin) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if move := self.logMoves[networkId]; move != nil {
		return move.moveId, move.state, move.tip
	}
	return sidecar.Id{}, "", nil
}

// What the api says of the network's storage moves (GET /network/storage/move), whose Moves become the last report of the
// device that moves. Nothing is known at that route for a network of which nothing was set.
func (self *FakeApi) SetStorageMoves(networkId sidecar.Id, moves *sidecar.StorageServedMoves) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.storageMoves == nil {
		self.storageMoves = map[sidecar.Id]*sidecar.StorageServedMoves{}
	}
	self.storageMoves[networkId] = moves
}

// A copy of what the api says of the network's storage moves, nil for nothing.
func (self *FakeApi) StorageMoves(networkId sidecar.Id) *sidecar.StorageServedMoves {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	moves := self.storageMoves[networkId]
	if moves == nil {
		return nil
	}
	copied := *moves
	return &copied
}

// What the api says of the asking client's network, nil once a refusal is written.
func (self *FakeApi) storageMovesOf(writer http.ResponseWriter, request *http.Request) (*fakeApiClient, *sidecar.StorageServedMoves) {
	client := self.client(request)
	if client == nil {
		fakeApiRefuse(writer, http.StatusUnauthorized, "unauthorized", "Unauthorized.", nil)
		return nil, nil
	}
	moves := self.StorageMoves(client.networkId)
	if moves == nil {
		http.NotFound(writer, request)
	}
	return client, moves
}

func (self *FakeApi) handleStorageMoves(writer http.ResponseWriter, request *http.Request) {
	if _, moves := self.storageMovesOf(writer, request); moves != nil {
		fakeApiWriteJson(writer, http.StatusOK, moves)
	}
}

func (self *FakeApi) handleStorageMoveReport(writer http.ResponseWriter, request *http.Request) {
	client, moves := self.storageMovesOf(writer, request)
	if moves == nil {
		return
	}
	report := &sidecar.StorageMoveReport{}
	if !self.readJson(writer, request, report) {
		return
	}
	moves.Moves = []*sidecar.StorageServedMove{{StorageMoveReport: *report, ClientId: client.clientId}}
	self.SetStorageMoves(client.networkId, moves)
	fakeApiWriteJson(writer, http.StatusOK, map[string]any{})
}

type fakeApiLogMoveArgs struct {
	Step         string      `json:"step"`
	MoveId       *sidecar.Id `json:"move_id"`
	ByteCount    int64       `json:"byte_count"`
	SeatCount    int64       `json:"seat_count"`
	Genesis      []byte      `json:"genesis"`
	Entries      [][]byte    `json:"entries"`
	Rows         [][]byte    `json:"rows"`
	ConfigPushes [][]byte    `json:"config_pushes"`
}

func fakeApiLogMoveRefuse(writer http.ResponseWriter, code string, tip *bridge.AuthPin) {
	extra := map[string]any{}
	if tip != nil {
		extra["tip"] = fakeApiPinJson(tip)
	}
	fakeApiRefuse(writer, http.StatusConflict, code, "The tip moved.", extra)
}

// The devices this api knows of networkId, each by its newest binding's client.
func (self *FakeApi) logMoveDevices(networkId sidecar.Id) []*sidecar.ConfigLogMoveDevice {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	devices := []*sidecar.ConfigLogMoveDevice{}
	for clientId, binding := range self.core.clientBindings {
		identity := self.core.identities[binding.sidecarId]
		if identity == nil || identity.networkId != networkId || identity.status != fakeApiIdentityActive ||
			identity.newest != binding.generation || self.removedClientIds[clientId] {
			continue
		}
		digest := bridge.SigningKeyHash(identity.identityPublicKey)
		devices = append(devices, &sidecar.ConfigLogMoveDevice{ClientId: clientId, SidecarId: binding.sidecarId, IdentityKeySha256: digest[:]})
	}
	return devices
}

func (self *FakeApi) handleConfigAdopt(writer http.ResponseWriter, request *http.Request) {
	client := self.client(request)
	if client == nil {
		fakeApiRefuse(writer, http.StatusUnauthorized, "unauthorized", "Unauthorized.", nil)
		return
	}
	args := &fakeApiLogMoveArgs{}
	if !self.readJson(writer, request, args) {
		return
	}
	step := args.Step
	if step == "" {
		step = "adopt"
	}
	self.stateLock.Lock()
	gate := self.logMoveGate
	self.stateLock.Unlock()
	if gate != nil && !gate(step, false) {
		panic(http.ErrAbortHandler)
	}
	status, answer := self.logMoveStep(request.Context(), client, step, args)
	if gate != nil && !gate(step, true) {
		panic(http.ErrAbortHandler)
	}
	answer(writer, status)
}

// One step's effect, and what writes its answer.
func (self *FakeApi) logMoveStep(ctx context.Context, client *fakeApiClient, step string, args *fakeApiLogMoveArgs) (int, func(writer http.ResponseWriter, status int)) {
	refuse := func(code string, tip *bridge.AuthPin) (int, func(http.ResponseWriter, int)) {
		return http.StatusConflict, func(writer http.ResponseWriter, _ int) { fakeApiLogMoveRefuse(writer, code, tip) }
	}
	forbid := func(code string) (int, func(http.ResponseWriter, int)) {
		return http.StatusForbidden, func(writer http.ResponseWriter, status int) {
			fakeApiRefuse(writer, status, code, "The statement fails at the tip.", nil)
		}
	}
	say := func(answer map[string]any) (int, func(http.ResponseWriter, int)) {
		return http.StatusOK, func(writer http.ResponseWriter, status int) { fakeApiWriteJson(writer, status, answer) }
	}
	networkId := client.networkId
	self.stateLock.Lock()
	move := self.logMoves[networkId]
	if move != nil {
		copied := *move
		move = &copied
	}
	local := self.core.localStoreNetworkIds[networkId]
	self.stateLock.Unlock()
	keep := func(kept *fakeApiLogMove) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.logMoves == nil {
			self.logMoves = map[sidecar.Id]*fakeApiLogMove{}
		}
		self.logMoves[networkId] = kept
	}
	hostedTip, err := self.configCore().Tip(ctx, networkId)
	if err != nil {
		hostedTip = nil
	}

	switch step {
	case "state":
		switch {
		case move == nil && (local || hostedTip == nil):
			return say(map[string]any{})
		case move == nil:
			genesis, err := self.configCore().Read(ctx, networkId, 0)
			if err != nil {
				return forbid("config_unadmitted")
			}
			digest := sha256.Sum256(genesis.SignedGenesis)
			return say(map[string]any{"state": "adopted", "tip": fakeApiPinJson(hostedTip), "genesis_sha256": digest[:]})
		}
		answer := map[string]any{"state": move.state, "move_id": move.moveId, "genesis_sha256": move.genesisSha256}
		if move.tip != nil {
			answer["tip"] = fakeApiPinJson(move.tip)
		}
		return say(answer)
	case "cancel":
		switch {
		case move != nil && move.state == "adopted", move == nil && !local && hostedTip != nil:
			return refuse("config_adopted", hostedTip)
		case move != nil && move.state == "writing":
			return refuse("move_writing", move.tip)
		case move != nil && move.state == "reserved" && args.MoveId != nil && *args.MoveId != move.moveId:
			return refuse("move_other", nil)
		}
		ended := &fakeApiLogMove{state: "ended"}
		if args.MoveId != nil {
			ended.moveId = *args.MoveId
		} else if move != nil {
			ended.moveId = move.moveId
		}
		keep(ended)
		return say(map[string]any{})
	}

	answer := map[string]any{}
	if step == "check" {
		answer["devices"] = self.logMoveDevices(networkId)
		answer["included_byte_count"] = int64(10_000_000_000)
		if len(args.Genesis) == 0 {
			return say(answer)
		}
	}
	// by the rules that this api's own log judges by, as api does (server's model/network_log_arrival.go)
	run, err := self.configCore().VerifyConfigHandoff(args.Genesis, args.Entries, args.Rows, args.ConfigPushes)
	if err != nil || run.State().NetworkId() != networkId {
		return forbid("config_refused")
	}
	if source, moving := run.State().HostedStorageSource(); !moving || source.SidecarId != client.sidecarId {
		return forbid("config_unadmitted")
	}
	missing := []sidecar.Id{}
	for _, device := range self.logMoveDevices(networkId) {
		if row := run.State().SidecarRow(device.SidecarId); row == nil || row.GetRevokedAt() != 0 {
			missing = append(missing, device.ClientId)
		}
	}
	tip := run.Tip()
	digest := sha256.Sum256(args.Genesis)
	answer["n"], answer["chain"] = tip.GetVersion(), tip.GetChain()
	switch {
	case step == "check":
		answer["missing"] = missing
		return say(answer)
	case args.MoveId == nil:
		return forbid("config_refused")
	case move != nil && move.state == "ended" && move.moveId == *args.MoveId:
		return refuse("move_ended", nil)
	case step == "reserve":
		switch {
		case move != nil && move.state == "adopted", !local:
			return refuse("config_adopted", hostedTip)
		case move != nil && move.state == "writing":
			return refuse("move_writing", move.tip)
		case move != nil && move.state == "reserved" && move.moveId != *args.MoveId:
			return refuse("move_other", nil)
		case 0 < len(missing):
			return http.StatusConflict, func(writer http.ResponseWriter, status int) {
				fakeApiRefuse(writer, status, "move_devices", "The tip moved.", map[string]any{"missing": missing})
			}
		}
		keep(&fakeApiLogMove{moveId: *args.MoveId, state: "reserved", sidecarId: client.sidecarId, genesisSha256: digest[:], tip: tip})
		return say(answer)
	}
	switch {
	case move == nil:
		return refuse("move_unknown", nil)
	case move.moveId != *args.MoveId:
		return refuse("move_other", nil)
	case !proto.Equal(move.tip, tip) || !bytes.Equal(move.genesisSha256, digest[:]):
		return refuse("config_tip_moved", move.tip)
	case move.state == "adopted":
		return say(answer)
	}
	writing := *move
	writing.state = "writing"
	keep(&writing)
	if err := self.configCore().WriteRun(ctx, networkId, run); err != nil {
		return http.StatusServiceUnavailable, func(writer http.ResponseWriter, status int) {
			fakeApiRefuse(writer, status, "unavailable", "The log is unavailable.", nil)
		}
	}
	adopted := writing
	adopted.state = "adopted"
	keep(&adopted)
	self.SetLocalStore(networkId, false)
	return say(answer)
}
