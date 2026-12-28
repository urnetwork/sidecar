//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The move of the network's authorization log to the hosted store, as api keeps it (POST /network/config/adopt's steps;
// owner decision 1322): the device's side of what storage_log_hosted.go does to its own log.
//
//	check     without the log, what a page may ask before the person agreed: what the storage would cost and which
//	          devices api knows. With it, after: whether api would take the log. It writes nothing
//	reserve   api judges the log and will take exactly its tip under the move's id
//	adopt     the same log, once the device has stopped at that tip. The same call again finishes one that was cut
//	cancel    gives a reservation up. Only its nil lets the device append again
//	state     where the move stands

const configAdoptRoute = "POST /network/config/adopt"

// Where a log's move to the hosted store stands there.
type ConfigLogMoveState string

const (
	// No move is known.
	ConfigLogMoveNone ConfigLogMoveState = ""
	// Its tip is reserved, and nothing of the log is written.
	ConfigLogMoveReserved ConfigLogMoveState = "reserved"
	// The log is being written. The same adoption again finishes it.
	ConfigLogMoveWriting ConfigLogMoveState = "writing"
	// The hosted store has the log, and appends to it.
	ConfigLogMoveAdopted ConfigLogMoveState = "adopted"
	// It had the log, which went home from there at the tip named: a store of the network's own goes on with it.
	ConfigLogMoveReleased ConfigLogMoveState = "released"
	// It was given up, and is never taken any more.
	ConfigLogMoveEnded ConfigLogMoveState = "ended"
)

// Codes of the route's 409s.
const (
	// Moving is not open on these servers.
	configLogMoveNotOpenCode = "move_not_open"
	// Another device's move stands.
	configLogMoveOtherCode = "move_other"
	// api knows no such move.
	configLogMoveUnknownCode = "move_unknown"
	// The move was given up: its id is spent.
	configLogMoveEndedCode = "move_ended"
	// The log is being written.
	configLogMoveWritingCode = "move_writing"
	// A device that api knows doesn't stand in the log.
	configLogMoveDevicesCode = "move_devices"
	// The hosted store has the network's log.
	configLogAdoptedCode = "config_adopted"
	// The log doesn't end at the reserved tip.
	configLogTipMovedCode = "config_tip_moved"
)

// A log's move as api answers it.
type ConfigLogMove struct {
	State ConfigLogMoveState
	// Zero where a hosted log came by no move.
	MoveId        Id
	Tip           *bridge.AuthPin
	GenesisSha256 []byte
}

// A device of the network as api knows it.
type ConfigLogMoveDevice struct {
	ClientId          Id     `json:"client_id"`
	SidecarId         Id     `json:"sidecar_id"`
	IdentityKeySha256 []byte `json:"identity_key_sha256"`
}

// What api says before a move.
type ConfigLogMoveCheck struct {
	// The judged log's tip, and the devices that don't stand in it. Neither without a log.
	Tip     *bridge.AuthPin
	Missing []Id
	Devices []*ConfigLogMoveDevice
	// What the plan keeps without credit, -1 for no end, what the credit lacks for the bytes asked about, and what a
	// decimal GB above the included ones costs a month.
	IncludedByteCount int64
	MissingNanoUsd    int64
	MonthNanoUsdPerGb int64
}

// A refusal of the route: the *SidecarApiError it wraps, with the tip and the devices it names.
type ConfigLogMoveError struct {
	*SidecarApiError
	Tip     *bridge.AuthPin
	Missing []Id
}

// The refusal beneath, where one is.
func (self *ConfigLogMoveError) Unwrap() error {
	return self.SidecarApiError
}

// Whether err is the route's 409 of that code.
func isConfigLogMoveCode(err error, code string) bool {
	var refusal *SidecarApiError
	return errors.As(err, &refusal) && refusal.Status == http.StatusConflict && refusal.Code == code
}

// One step of a log's move to the hosted service, as it is sent.
type configLogMoveWire struct {
	Step         string   `json:"step,omitempty"`
	MoveId       *Id      `json:"move_id,omitempty"`
	ByteCount    int64    `json:"byte_count,omitempty"`
	SeatCount    int64    `json:"seat_count,omitempty"`
	Genesis      []byte   `json:"genesis,omitempty"`
	Entries      [][]byte `json:"entries"`
	Rows         [][]byte `json:"rows"`
	ConfigPushes [][]byte `json:"config_pushes,omitempty"`
}

// Takes the log that the upload holds.
func (self *configLogMoveWire) carry(upload *ConfigReseedUpload) {
	self.Genesis, self.Entries, self.Rows, self.ConfigPushes = upload.SignedGenesis, upload.Entries, upload.Rows, upload.ConfigPushes
}

// The hosted service's answer to a step.
type configLogMoveReply struct {
	N     uint64 `json:"n"`
	Chain []byte `json:"chain"`

	Missing           []Id                   `json:"missing"`
	Devices           []*ConfigLogMoveDevice `json:"devices"`
	IncludedByteCount int64                  `json:"included_byte_count"`
	MissingNanoUsd    int64                  `json:"missing_nano_usd"`
	MonthNanoUsdPerGb int64                  `json:"month_nano_usd_per_gb"`

	State         string                 `json:"state"`
	MoveId        *Id                    `json:"move_id"`
	Tip           *sidecarConfigPinReply `json:"tip"`
	GenesisSha256 []byte                 `json:"genesis_sha256"`
}

// An answer that doesn't say what it has to.
func configLogMoveReplyError() error {
	return fmt.Errorf("sidecar api %s: %w", configAdoptRoute, ErrSidecarApiReply)
}

// The tip that an answer names on its own, which the log sent ends at.
func (self *configLogMoveReply) pin() (*bridge.AuthPin, error) {
	if self.N == 0 || len(self.Chain) != sha256.Size {
		return nil, configLogMoveReplyError()
	}
	return &bridge.AuthPin{Version: self.N, Chain: self.Chain}, nil
}

// Sends one step and reads its answer, or the refusal.
func (self *SidecarApi) sendConfigLogMove(ctx context.Context, wire *configLogMoveWire) (*configLogMoveReply, error) {
	refusal := &ConfigLogMoveError{}
	reply := &configLogMoveReply{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     configAdoptRoute,
		operation: "config_log_move",
		method:    "POST",
		url:       self.settings.ApiUrl + "/network/config/adopt",
		bearer:    true,
		observeRefusal: func(_ int, _ http.Header, body []byte) {
			named := configLogMoveReply{}
			if json.Unmarshal(body, &named) != nil {
				return
			}
			refusal.Missing = named.Missing
			if tip := named.Tip; tip != nil && tip.N != 0 && len(tip.Chain) == sha256.Size {
				refusal.Tip = &bridge.AuthPin{Version: tip.N, Chain: tip.Chain}
			}
		},
	}, wire, reply)
	if errors.As(err, &refusal.SidecarApiError) {
		return nil, refusal
	}
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// Asks what moving byteCount bytes would cost for a plan of seatCount seats, 0 for the plan there is, and with upload,
// which leaves this device for the first time then, whether api would take the log.
func (self *SidecarApi) CheckConfigLogMove(ctx context.Context, upload *ConfigReseedUpload, byteCount int64, seatCount int64) (*ConfigLogMoveCheck, error) {
	wire := &configLogMoveWire{Step: "check", ByteCount: byteCount, SeatCount: seatCount}
	if upload != nil {
		wire.carry(upload)
	}
	reply, err := self.sendConfigLogMove(ctx, wire)
	if err != nil {
		return nil, err
	}
	check := &ConfigLogMoveCheck{
		Missing: reply.Missing, Devices: reply.Devices,
		IncludedByteCount: reply.IncludedByteCount, MissingNanoUsd: reply.MissingNanoUsd, MonthNanoUsdPerGb: reply.MonthNanoUsdPerGb,
	}
	for _, device := range check.Devices {
		if device == nil || device.SidecarId == (Id{}) || len(device.IdentityKeySha256) != sha256.Size {
			return nil, configLogMoveReplyError()
		}
	}
	if upload != nil {
		if check.Tip, err = reply.pin(); err != nil {
			return nil, err
		}
	}
	return check, nil
}

// Reserves upload's tip for the move moveId, or moves the tip it reserved, and answers it.
func (self *SidecarApi) ReserveConfigLogMove(ctx context.Context, moveId Id, upload *ConfigReseedUpload) (*bridge.AuthPin, error) {
	wire := &configLogMoveWire{Step: "reserve", MoveId: &moveId}
	wire.carry(upload)
	reply, err := self.sendConfigLogMove(ctx, wire)
	if err != nil {
		return nil, err
	}
	return reply.pin()
}

// Hands the log over that moveId reserved, which this device has stopped at its tip, and answers the tip. The same call
// again finishes a hand-over that was cut, and answers the same once it is done.
func (self *SidecarApi) AdoptConfigLog(ctx context.Context, moveId Id, upload *ConfigReseedUpload) (*bridge.AuthPin, error) {
	wire := &configLogMoveWire{MoveId: &moveId}
	wire.carry(upload)
	reply, err := self.sendConfigLogMove(ctx, wire)
	if err != nil {
		return nil, err
	}
	return reply.pin()
}

// Gives moveId up, or whatever is reserved with nil. Nil says that api took nothing of the log and never will by that
// move; any error leaves the device's log stopped.
func (self *SidecarApi) CancelConfigLogMove(ctx context.Context, moveId *Id) error {
	_, err := self.sendConfigLogMove(ctx, &configLogMoveWire{Step: "cancel", MoveId: moveId})
	return err
}

// Where moveId stands, or the network's log with nil.
func (self *SidecarApi) ConfigLogMove(ctx context.Context, moveId *Id) (*ConfigLogMove, error) {
	reply, err := self.sendConfigLogMove(ctx, &configLogMoveWire{Step: "state", MoveId: moveId})
	if err != nil {
		return nil, err
	}
	move := &ConfigLogMove{State: ConfigLogMoveState(reply.State), GenesisSha256: reply.GenesisSha256}
	if reply.MoveId != nil {
		move.MoveId = *reply.MoveId
	}
	if reply.Tip != nil {
		pin := &configLogMoveReply{N: reply.Tip.N, Chain: reply.Tip.Chain}
		if move.Tip, err = pin.pin(); err != nil {
			return nil, err
		}
	}
	switch move.State {
	case ConfigLogMoveNone, ConfigLogMoveEnded:
	case ConfigLogMoveReserved, ConfigLogMoveWriting, ConfigLogMoveAdopted:
		if len(move.GenesisSha256) != sha256.Size {
			return nil, configLogMoveReplyError()
		}
	case ConfigLogMoveReleased:
		if len(move.GenesisSha256) != sha256.Size || !validConfigAdoptionPin(move.Tip) {
			return nil, configLogMoveReplyError()
		}
	default:
		return nil, configLogMoveReplyError()
	}
	return move, nil
}

// api's word on the log of this Genesis that this device's store has and knows of no stop of
// (StorageServiceArgs.HostedLog). A reservation of it is given up first: a disk brought back from before its stop would
// append beside the hand-over. ErrConfigHostedNotConnected until api answered this process once.
func (self *SidecarApi) HostedConfigLog(ctx context.Context, genesisSha256 []byte) (ConfigHostedLog, error) {
	move, err := self.ConfigLogMove(ctx, nil)
	switch {
	case storageLogNotAtHosted(err):
		// servers that know no moves say so of a network that keeps its log
		return ConfigHostedLog{}, nil
	case err != nil:
		var refusal *SidecarApiError
		if _, heardAt := self.lastApiTime(); heardAt.IsZero() && !errors.As(err, &refusal) {
			err = fmt.Errorf("%w: %w", ErrConfigHostedNotConnected, err)
		}
		return ConfigHostedLog{}, err
	case !bytes.Equal(move.GenesisSha256, genesisSha256):
		// no move, one that was given up, or another store's log
		return ConfigHostedLog{}, nil
	}
	arriving := ConfigHostedLog{State: ConfigHostedLogArriving, MigrationId: move.MoveId}
	switch move.State {
	case ConfigLogMoveAdopted:
		return ConfigHostedLog{State: ConfigHostedLogHeld, MigrationId: move.MoveId}, nil
	case ConfigLogMoveReleased:
		return ConfigHostedLog{State: ConfigHostedLogReleased, MigrationId: move.MoveId, Tip: move.Tip}, nil
	case ConfigLogMoveWriting:
		return arriving, nil
	case ConfigLogMoveReserved:
		err := self.CancelConfigLogMove(ctx, &move.MoveId)
		switch {
		case isConfigLogMoveCode(err, configLogMoveWritingCode), isConfigLogMoveCode(err, configLogAdoptedCode):
			// it went on meanwhile, and the next question reads how far
			return arriving, nil
		case err != nil:
			return ConfigHostedLog{}, err
		}
	}
	return ConfigHostedLog{}, nil
}
