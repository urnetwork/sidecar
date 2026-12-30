// ur record log (RECORD.md section 10.2, RECORD-M6-05): the verifiable log of a team record.
//
//	ur record log on --log=<log> [--interval=<duration>] [--witness=<name,url,vkey>]... [--network=<network>]
//	ur record log off --log=<log> [--network=<network>]
//	ur record log checkpoint [--log=<log>] [--network=<network>]
//	ur record log status [--log=<log>] [--network=<network>]
//	ur record log refused [<entry>] [--log=<log>] [--network=<network>]
//	ur record log forget <device> [--log=<log>] [--network=<network>]
//
// on and off are a log admin's, confirmed on /dev/tty, and their daemon methods are Confirm ones, so nothing but a
// confirmed control call reaches them (D-CORE-13). on names this device as the log's checkpointer, with a log key the
// daemon draws and keeps; status prints that key's two halves, Ed25519 and ML-DSA-44 (owner decision 821), as the
// verifier keys a recipient or a witness's operator pins, both, each witness with what it last answered, and each
// finding the monitor raised. --log takes "team", the default, or a log's id.

package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur record log calls.
const (
	urMethodRecordLogOn         = "record.log.on"
	urMethodRecordLogOff        = "record.log.off"
	urMethodRecordLogCheckpoint = "record.log.checkpoint"
	urMethodRecordLogStatus     = "record.log.status"
)

func init() {
	registerUrRecordPart(&urRecordPart{
		word: "log",
		usage: []string{
			"  ur record log on --log=<log> [--interval=<duration>] [--witness=<witness>]... [--network=<network>]",
			"  ur record log off --log=<log> [--network=<network>]",
			"  ur record log checkpoint [--log=<log>] [--network=<network>]",
			"  ur record log status [--log=<log>] [--network=<network>]",
			"  ur record log refused [<entry>] [--log=<log>] [--network=<network>]",
			"  ur record log forget <device> [--log=<log>] [--network=<network>]",
		},
		run: runUrRecordLog,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urRecordLogMethods)
}

// record.log.on's params.
type urRecordLogOnParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network         string                `json:"network,omitempty"`
	Log             string                `json:"log"`
	IntervalSeconds int64                 `json:"interval_seconds,omitempty"`
	Witnesses       []*urRecordLogWitness `json:"witnesses,omitempty"`
}

// One --witness: its cosigner name, its https submission prefix and its verifier key.
type urRecordLogWitness struct {
	Name string `json:"name"`
	Url  string `json:"url"`
	Vkey string `json:"vkey"`
}

// The params of off, checkpoint and status.
type urRecordLogParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string `json:"network,omitempty"`
	Log     string `json:"log"`
}

// record.log.checkpoint's reply.
type urRecordLogCheckpointReply struct {
	// 0 when no batch was due.
	Batch    uint64   `json:"batch"`
	Size     uint64   `json:"size,omitempty"`
	Cosigned []string `json:"cosigned,omitempty"`
}

// One witness in record.log.status's reply.
type urRecordLogWitnessStatus struct {
	Name          string `json:"name"`
	Url           string `json:"url"`
	Size          uint64 `json:"size,omitempty"`
	MissCount     int    `json:"miss_count,omitempty"`
	Refusal       string `json:"refusal,omitempty"`
	CosignedBatch uint64 `json:"cosigned_batch,omitempty"`
}

// What one device wrote that this one leaves out of the log, in record.log.status's reply.
type urRecordLogUnshown struct {
	SidecarId sidecar.Id `json:"sidecar_id"`
	// failed a check, with an alarm each
	RefusedCount int `json:"refused_count,omitempty"`
	// not checked, and a later entry of the device's that was checked goes on from it: shown, and starts nothing
	VouchedCount int `json:"vouched_count,omitempty"`
	// not checked: shown and named so, and starts nothing
	UncheckedCount int `json:"unchecked_count,omitempty"`
}

// What one device erased and this one can't check, in record.log.status's reply: hidden here, and not deleted.
type urRecordLogHidden struct {
	EraserSidecarId sidecar.Id `json:"eraser_sidecar_id"`
	EntryCount      int        `json:"entry_count"`
	// what it erased too and is shown all the same, since something acts on it
	ShownCount int `json:"shown_count,omitempty"`
}

// One device's deposits that stand in the log, since this device can't judge them, in record.log.status's reply.
type urRecordLogStanding struct {
	DepositorSidecarId sidecar.Id `json:"depositor_sidecar_id"`
	DepositCount       int        `json:"deposit_count"`
}

// One device's entries that this device's ingest refused and keeps here, in record.log.status's reply.
type urRecordLogRefused struct {
	DepositorSidecarId sidecar.Id `json:"depositor_sidecar_id"`
	EntryCount         int        `json:"entry_count"`
	NewestTimeMillis   int64      `json:"newest_time_ms"`
}

// record.log.status's reply: ids, sizes and public keys, never the log key.
type urRecordLogStatusReply struct {
	LogId             sidecar.Id                  `json:"log_id"`
	On                bool                        `json:"on"`
	Origin            string                      `json:"origin"`
	Checkpointer      *sidecar.Id                 `json:"checkpointer,omitempty"`
	LogKey            string                      `json:"log_key,omitempty"`
	LogMlDsaKey       string                      `json:"log_mldsa_key,omitempty"`
	IntervalSeconds   uint32                      `json:"interval_seconds,omitempty"`
	ThisDevice        bool                        `json:"this_device"`
	Witnesses         []*urRecordLogWitnessStatus `json:"witnesses,omitempty"`
	Batch             uint64                      `json:"batch"`
	Size              uint64                      `json:"size"`
	Root              string                      `json:"root,omitempty"`
	WaitingLeafCount  int                         `json:"waiting_leaf_count"`
	UnbackedLeafCount uint64                      `json:"unbacked_leaf_count,omitempty"`
	Stopped           string                      `json:"stopped,omitempty"`
	Findings          []string                    `json:"findings,omitempty"`
	Unshown           []*urRecordLogUnshown       `json:"unshown,omitempty"`
	Hidden            []*urRecordLogHidden        `json:"hidden,omitempty"`
	Standing          []*urRecordLogStanding      `json:"standing,omitempty"`
	Refused           []*urRecordLogRefused       `json:"refused,omitempty"`
}

// What the log methods act on: a daemon target that runs a Sidecar's record. network is the one a call names
// (standingRecordOf).
type urRecordLogTarget interface {
	recordLogOn(ctx context.Context, params *urRecordLogOnParams, confirmed bool) error
	recordLogOff(ctx context.Context, network string, log string, confirmed bool) error
	recordLogCheckpoint(ctx context.Context, network string, log string) (*urRecordLogCheckpointReply, error)
	recordLogStatus(ctx context.Context, network string, log string) (*urRecordLogStatusReply, error)
}

// The record of the network a call names, and the log name names there.
func (self *urDaemonNetwork) recordLog(ctx context.Context, network string, name string) (*sidecar.SidecarRecord, sidecar.Id, error) {
	_, record, err := self.standingRecordOf(ctx, network)
	if err != nil {
		return nil, sidecar.Id{}, err
	}
	if name == "" {
		name = sidecar.RecordLogNameTeam
	}
	logId, err := record.ResolveLog(name)
	return record, logId, err
}

func (self *urDaemonNetwork) recordLogOn(ctx context.Context, params *urRecordLogOnParams, confirmed bool) error {
	record, logId, err := self.recordLog(ctx, params.Network, params.Log)
	if err != nil {
		return err
	}
	args := &sidecar.RecordLogOnArgs{LogId: logId, Interval: time.Duration(params.IntervalSeconds) * time.Second, Confirmed: confirmed}
	for _, witness := range params.Witnesses {
		args.Witnesses = append(args.Witnesses, &sidecar.RecordLogWitnessArgs{Name: witness.Name, Url: witness.Url, Vkey: witness.Vkey})
	}
	return record.Log().On(ctx, args)
}

func (self *urDaemonNetwork) recordLogOff(ctx context.Context, network string, log string, confirmed bool) error {
	record, logId, err := self.recordLog(ctx, network, log)
	if err != nil {
		return err
	}
	return record.Log().Off(ctx, logId, confirmed)
}

func (self *urDaemonNetwork) recordLogCheckpoint(ctx context.Context, network string, log string) (*urRecordLogCheckpointReply, error) {
	record, logId, err := self.recordLog(ctx, network, log)
	if err != nil {
		return nil, err
	}
	result, err := record.Log().Checkpoint(ctx, logId, true)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return &urRecordLogCheckpointReply{}, nil
	}
	return &urRecordLogCheckpointReply{Batch: result.Batch, Size: result.Size, Cosigned: result.CosignedNames}, nil
}

func (self *urDaemonNetwork) recordLogStatus(ctx context.Context, network string, log string) (*urRecordLogStatusReply, error) {
	record, logId, err := self.recordLog(ctx, network, log)
	if err != nil {
		return nil, err
	}
	// the monitor runs at this sync, so the status is of what evs holds now
	if err := record.Reader().Sync(ctx, logId); err != nil {
		return nil, err
	}
	status, err := record.Log().Status(logId)
	if err != nil {
		return nil, err
	}
	reply := &urRecordLogStatusReply{
		LogId: status.LogId, On: status.On, Origin: status.Origin, Checkpointer: status.CheckpointerSidecarId, LogKey: status.LogKey,
		LogMlDsaKey: status.LogMlDsaKey, IntervalSeconds: status.IntervalSeconds, ThisDevice: status.ThisDevice, Batch: status.Batch, Size: status.Size,
		Root: hex.EncodeToString(status.Root), WaitingLeafCount: status.WaitingLeafCount, UnbackedLeafCount: status.UnbackedLeafCount,
		Stopped: status.Stopped, Findings: status.Findings,
	}
	for _, witness := range status.Witnesses {
		reply.Witnesses = append(reply.Witnesses, &urRecordLogWitnessStatus{
			Name: witness.Name, Url: witness.Url, Size: witness.Size, MissCount: witness.MissCount, Refusal: witness.Refusal, CosignedBatch: witness.CosignedBatch,
		})
	}
	for _, count := range record.Reader().UnshownCounts(logId) {
		reply.Unshown = append(reply.Unshown, &urRecordLogUnshown{
			SidecarId: count.SidecarId, RefusedCount: count.RefusedCount, VouchedCount: count.VouchedCount, UncheckedCount: count.UncheckedCount,
		})
	}
	for _, count := range record.Reader().HiddenCounts(logId) {
		reply.Hidden = append(reply.Hidden, &urRecordLogHidden{EraserSidecarId: count.EraserSidecarId, EntryCount: len(count.EntryIds), ShownCount: len(count.ShownEntryIds)})
	}
	for _, standing := range record.Ingester().StandingDeposits(logId) {
		reply.Standing = append(reply.Standing, &urRecordLogStanding{DepositorSidecarId: standing.DepositorSidecarId, DepositCount: standing.DepositCount})
	}
	refused, err := record.Ingester().RefusedCounts(logId)
	if err != nil {
		return nil, err
	}
	for _, count := range refused {
		reply.Refused = append(reply.Refused, &urRecordLogRefused{
			DepositorSidecarId: count.DepositorSidecarId, EntryCount: count.EntryCount, NewestTimeMillis: count.NewestTimeMillis,
		})
	}
	return reply, nil
}

// The log methods over target, when it runs a Sidecar's record.
func urRecordLogMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	logs, ok := target.(urRecordLogTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodRecordLogOn,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urRecordLogOnParams{}
				if err := decodeUrParams(call, params); err != nil || params.Log == "" {
					return nil, errors.New("turning a log on takes the log")
				}
				return nil, logs.recordLogOn(ctx, params, call.Confirmed)
			},
		},
		{
			Name:    urMethodRecordLogOff,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urRecordLogParams{}
				if err := decodeUrParams(call, params); err != nil || params.Log == "" {
					return nil, errors.New("turning a log off takes the log")
				}
				return nil, logs.recordLogOff(ctx, params.Network, params.Log, call.Confirmed)
			},
		},
		{
			Name: urMethodRecordLogCheckpoint,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urRecordLogParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, errors.New("a checkpoint takes at most the log")
				}
				return logs.recordLogCheckpoint(ctx, params.Network, params.Log)
			},
		},
		{
			Name: urMethodRecordLogStatus,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urRecordLogParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, errors.New("a status takes at most the log")
				}
				return logs.recordLogStatus(ctx, params.Network, params.Log)
			},
		},
	}
}

// One --witness as typed: name,url,vkey, split at its first two commas: a name holds none, and a url that holds one
// is not taken.
func parseUrRecordLogWitness(text string) (*urRecordLogWitness, error) {
	parts := strings.SplitN(text, ",", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, fmt.Errorf("--witness takes name,url,vkey, not %q", text)
	}
	return &urRecordLogWitness{Name: parts[0], Url: parts[1], Vkey: parts[2]}, nil
}

// Runs the part of ur record log its second word names.
func runUrRecordLog(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, log := urOptionString(options, "--network"), urOptionString(options, "--log")
	switch {
	case urOptionBool(options, "on"):
		params := &urRecordLogOnParams{Network: network, Log: log}
		if text := urOptionString(options, "--interval"); text != "" {
			interval, err := time.ParseDuration(text)
			if err != nil || interval <= 0 || interval%time.Second != 0 {
				return fmt.Errorf("--interval takes a duration of whole seconds, such as 1h, not %q", text)
			}
			params.IntervalSeconds = int64(interval / time.Second)
		}
		for _, text := range urOptionStrings(options, "--witness") {
			witness, err := parseUrRecordLogWitness(text)
			if err != nil {
				return err
			}
			params.Witnesses = append(params.Witnesses, witness)
		}
		question := fmt.Sprintf("Turn on the verifiable log of %s, with this device as its checkpointer", log)
		if 0 < len(params.Witnesses) {
			names := []string{}
			for _, witness := range params.Witnesses {
				names = append(names, witness.Name+" at "+witness.Url)
			}
			question += ", sending each checkpoint's origin, size and root to " + strings.Join(names, " and ")
		}
		confirmed, err := confirmOnTty(cli, question+"?")
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		if err := cli.callDaemon(ctx, urMethodRecordLogOn, params, true, nil); err != nil {
			return err
		}
		cli.printf("the verifiable log of %s is on\n", log)
		return nil
	case urOptionBool(options, "off"):
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("Turn off the verifiable log of %s from its next batch?", log))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		if err := cli.callDaemon(ctx, urMethodRecordLogOff, &urRecordLogParams{Network: network, Log: log}, true, nil); err != nil {
			return err
		}
		cli.printf("the verifiable log of %s is off\n", log)
		return nil
	case urOptionBool(options, "checkpoint"):
		reply := &urRecordLogCheckpointReply{}
		if err := cli.callDaemon(ctx, urMethodRecordLogCheckpoint, &urRecordLogParams{Network: network, Log: log}, false, reply); err != nil {
			return err
		}
		if reply.Batch == 0 {
			cli.printf("nothing waits for a checkpoint\n")
			return nil
		}
		cli.printf("batch %d filed at size %d", reply.Batch, reply.Size)
		if 0 < len(reply.Cosigned) {
			cli.printf(", cosigned by %s", strings.Join(reply.Cosigned, ", "))
		}
		cli.printf("\n")
		return nil
	case urOptionBool(options, "status"):
		reply := &urRecordLogStatusReply{}
		if err := cli.callDaemon(ctx, urMethodRecordLogStatus, &urRecordLogParams{Network: network, Log: log}, false, reply); err != nil {
			return err
		}
		printUrRecordLogStatus(cli, reply)
		return nil
	case urOptionBool(options, "refused"):
		return runUrRecordLogRefused(ctx, cli, network, log, urOptionString(options, "<entry>"))
	case urOptionBool(options, "forget"):
		return runUrRecordLogForget(ctx, cli, network, log, urOptionString(options, "<device>"))
	}
	return errors.New("ur record log takes on, off, checkpoint, status, refused or forget")
}

// The status, a line a fact.
func printUrRecordLogStatus(cli *urCli, reply *urRecordLogStatusReply) {
	state := "off"
	if reply.On {
		state = "on"
	}
	cli.printf("log %s: %s\n", reply.LogId, state)
	cli.printf("origin: %s\n", reply.Origin)
	if reply.Checkpointer != nil {
		where := ""
		if reply.ThisDevice {
			where = " (this device)"
		}
		cli.printf("checkpointer: %s%s, every %s\n", reply.Checkpointer, where, time.Duration(reply.IntervalSeconds)*time.Second)
		cli.printf("log key's Ed25519 half: %s\n", reply.LogKey)
		cli.printf("log key's ML-DSA-44 half: %s\n", reply.LogMlDsaKey)
	}
	cli.printf("batch %d, size %d", reply.Batch, reply.Size)
	if reply.Root != "" {
		cli.printf(", root %s", reply.Root)
	}
	cli.printf("; %d leaves wait\n", reply.WaitingLeafCount)
	if len(reply.Witnesses) == 0 && reply.On {
		cli.printf("no witness: each checkpoint is the team's own statement\n")
	}
	for _, witness := range reply.Witnesses {
		cli.printf("witness %s at %s: cosigned through batch %d", witness.Name, witness.Url, witness.CosignedBatch)
		if witness.Refusal != "" {
			cli.printf("; left out of the last %d notes: %s", witness.MissCount, witness.Refusal)
		}
		cli.printf("\n")
	}
	if 0 < reply.UnbackedLeafCount {
		cli.printf("%d leaves have no entry this device holds: expired or lost\n", reply.UnbackedLeafCount)
	}
	if reply.Stopped != "" {
		cli.printf("the checkpointer stopped: %s\n", reply.Stopped)
	}
	for _, finding := range reply.Findings {
		cli.printf("finding: %s\n", finding)
	}
	for _, unshown := range reply.Unshown {
		if 0 < unshown.UncheckedCount {
			cli.printf("%d entries from %s were not checked on this device: it was removed before this one read them\n", unshown.UncheckedCount, unshown.SidecarId)
		}
		if 0 < unshown.VouchedCount {
			cli.printf("%d entries from %s are vouched for by a later entry: shown, and nothing starts on them\n", unshown.VouchedCount, unshown.SidecarId)
		}
		if 0 < unshown.RefusedCount {
			cli.printf("%d entries in the stream of %s failed a check and are not shown\n", unshown.RefusedCount, unshown.SidecarId)
		}
	}
	for _, hidden := range reply.Hidden {
		if 0 < hidden.EntryCount {
			cli.printf("%d entries were erased by %s, which this device could not check: they are hidden, not deleted\n", hidden.EntryCount, hidden.EraserSidecarId)
			cli.printf("  to show them again or keep them erased: ur record show-again --log=%s\n", reply.LogId)
		}
		if 0 < hidden.ShownCount {
			cli.printf("%d entries were erased by %s, which this device could not check: something acts on them, so they stay shown\n", hidden.ShownCount, hidden.EraserSidecarId)
		}
	}
	for _, standing := range reply.Standing {
		cli.printf("%d batches from %s wait to be added: this device could not check them, and nothing is lost\n", standing.DepositCount, standing.DepositorSidecarId)
	}
	for _, refused := range reply.Refused {
		cli.printf("%d entries from %s were refused and are not in the record: this device keeps them for 30 days\n", refused.EntryCount, refused.DepositorSidecarId)
	}
	if 0 < len(reply.Refused) {
		cli.printf("  read them with ur record log refused, or delete a device's with ur record log forget <device>\n")
	}
}
