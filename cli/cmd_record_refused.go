// ur record log refused and ur record log forget (RECORD.md section 5.4's refused row): the entries this device's ingest
// refused, which are in no log and nowhere else, for the person who asks on this device.
//
//	ur record log refused [--log=<log>]           each entry kept here: when it was refused, its id, from whom and why
//	ur record log refused <entry> [--log=<log>]   what the entry says
//	ur record log forget <device> [--log=<log>]   deletes a device's, after a yes on the terminal
//
// Each takes --network=<network> where the daemon hosts several.
//
// Everything here is the person's alone: an agent's shell is refused each method by its row (daemon_method_rules.go),
// since what was refused may be written by anybody who once held a key, to be read as an instruction. What an entry says
// of its time and its writer is its sender's word, and the lines say so.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
)

// The control methods, each the person's alone.
const (
	urMethodRecordLogRefused       = "record.log.refused"
	urMethodRecordLogRefusedOpen   = "record.log.refused.open"
	urMethodRecordLogRefusedForget = "record.log.refused.forget"
)

// The most of an entry's fields a reply carries.
const urRecordRefusedFieldsByteCount = 1024 * 1024

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urRecordRefusedMethods)
}

// The params of the three: a log, and for open an entry of a device, for forget the device.
type urRecordRefusedParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network            string      `json:"network,omitempty"`
	Log                string      `json:"log"`
	DepositorSidecarId *sidecar.Id `json:"depositor_sidecar_id,omitempty"`
	EntryId            *sidecar.Id `json:"entry_id,omitempty"`
}

// One entry kept, in record.log.refused's reply.
type urRecordRefusedEntry struct {
	EntryId            sidecar.Id `json:"entry_id"`
	DepositorSidecarId sidecar.Id `json:"depositor_sidecar_id"`
	RefusedTimeMillis  int64      `json:"refused_time_ms"`
	ByteCount          int64      `json:"byte_count"`
	// bad_entry or depositor_kind
	Reason string `json:"reason"`
}

// record.log.refused's reply, oldest first.
type urRecordRefusedReply struct {
	LogId   sidecar.Id              `json:"log_id"`
	Entries []*urRecordRefusedEntry `json:"entries"`
}

// record.log.refused.open's reply: what the entry says, by its sender's word.
type urRecordRefusedOpenReply struct {
	Kind       string `json:"kind"`
	TimeMillis int64  `json:"time_ms"`
	// the body's fields as an export names them; none where the body doesn't open or its kind is not known here
	Fields map[string]json.RawMessage `json:"fields,omitempty"`
	// the fields are too many for a reply, and left out
	TooLarge bool `json:"too_large,omitempty"`
}

// record.log.refused.forget's reply.
type urRecordRefusedForgetReply struct {
	EntryCount int `json:"entry_count"`
}

// What the methods act on: a daemon target that runs a Sidecar's record.
type urRecordRefusedTarget interface {
	recordRefused(ctx context.Context, network string, log string) (*urRecordRefusedReply, error)
	recordRefusedOpen(ctx context.Context, network string, log string, depositorId sidecar.Id, entryId sidecar.Id) (*urRecordRefusedOpenReply, error)
	recordRefusedForget(ctx context.Context, network string, log string, depositorId sidecar.Id) (*urRecordRefusedForgetReply, error)
}

func (self *urDaemonNetwork) recordRefused(ctx context.Context, network string, log string) (*urRecordRefusedReply, error) {
	record, logId, err := self.recordLog(ctx, network, log)
	if err != nil {
		return nil, err
	}
	kept, err := record.Ingester().Refused(logId)
	if err != nil {
		return nil, err
	}
	reply := &urRecordRefusedReply{LogId: logId, Entries: []*urRecordRefusedEntry{}}
	for _, entry := range kept {
		reply.Entries = append(reply.Entries, &urRecordRefusedEntry{
			EntryId: entry.EntryId, DepositorSidecarId: entry.DepositorSidecarId, RefusedTimeMillis: entry.RefusedTimeMillis,
			ByteCount: entry.ByteCount, Reason: string(entry.Reason),
		})
	}
	return reply, nil
}

func (self *urDaemonNetwork) recordRefusedOpen(ctx context.Context, network string, log string, depositorId sidecar.Id, entryId sidecar.Id) (*urRecordRefusedOpenReply, error) {
	record, logId, err := self.recordLog(ctx, network, log)
	if err != nil {
		return nil, err
	}
	header, fields, err := record.Ingester().RefusedFields(logId, depositorId, entryId)
	if err != nil {
		return nil, err
	}
	reply := &urRecordRefusedOpenReply{Kind: header.Kind().String(), TimeMillis: header.Header.GetTimeMillis(), Fields: map[string]json.RawMessage{}}
	byteCount := 0
	for name, value := range fields {
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		if byteCount += len(encoded); urRecordRefusedFieldsByteCount < byteCount {
			reply.Fields, reply.TooLarge = nil, true
			return reply, nil
		}
		reply.Fields[name] = encoded
	}
	return reply, nil
}

func (self *urDaemonNetwork) recordRefusedForget(ctx context.Context, network string, log string, depositorId sidecar.Id) (*urRecordRefusedForgetReply, error) {
	record, logId, err := self.recordLog(ctx, network, log)
	if err != nil {
		return nil, err
	}
	counts, err := record.Ingester().RefusedCounts(logId)
	if err != nil {
		return nil, err
	}
	reply := &urRecordRefusedForgetReply{}
	for _, count := range counts {
		if count.DepositorSidecarId == depositorId {
			reply.EntryCount = count.EntryCount
		}
	}
	return reply, record.Ingester().ForgetRefused(logId, depositorId)
}

// The methods over target, when it runs a Sidecar's record.
func urRecordRefusedMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	refused, ok := target.(urRecordRefusedTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodRecordLogRefused,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urRecordRefusedParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, errors.New("the refused entries take at most the network and the log")
				}
				return refused.recordRefused(ctx, params.Network, params.Log)
			},
		},
		{
			Name: urMethodRecordLogRefusedOpen,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urRecordRefusedParams{}
				if err := decodeUrParams(call, params); err != nil || params.DepositorSidecarId == nil || params.EntryId == nil {
					return nil, errors.New("reading a refused entry takes the entry and the device it came from")
				}
				return refused.recordRefusedOpen(ctx, params.Network, params.Log, *params.DepositorSidecarId, *params.EntryId)
			},
		},
		{
			Name:    urMethodRecordLogRefusedForget,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urRecordRefusedParams{}
				if err := decodeUrParams(call, params); err != nil || params.DepositorSidecarId == nil {
					return nil, errors.New("deleting refused entries takes the device they came from")
				}
				return refused.recordRefusedForget(ctx, params.Network, params.Log, *params.DepositorSidecarId)
			},
		},
	}
}

// Why an entry was refused, for a person.
func urRecordRefusedReason(reason string) string {
	switch sidecar.SidecarRecordAlarm(reason) {
	case sidecar.SidecarRecordAlarmBadEntry:
		return "failed a check"
	case sidecar.SidecarRecordAlarmDepositorKind:
		return "of a kind that device may not send"
	}
	return urSearchSafe(reason)
}

// ur record log refused: the list, or with an entry's id what that entry says, once for each device that sent one of
// that id.
func runUrRecordLogRefused(ctx context.Context, cli *urCli, network string, log string, entry string) error {
	var entryId *sidecar.Id
	if entry != "" {
		id, err := sidecar.ParseId(entry)
		if err != nil {
			return fmt.Errorf("%q is no entry's id", entry)
		}
		entryId = &id
	}
	reply := &urRecordRefusedReply{}
	if err := cli.callDaemon(ctx, urMethodRecordLogRefused, &urRecordRefusedParams{Network: network, Log: log}, false, reply); err != nil {
		return err
	}
	if entryId == nil {
		if len(reply.Entries) == 0 {
			cli.printf("this device keeps no refused entry of this log\n")
			return nil
		}
		for _, kept := range reply.Entries {
			cli.printf("%s  %s  from %s  %d bytes, %s\n", time.UnixMilli(kept.RefusedTimeMillis).UTC().Format(time.RFC3339), kept.EntryId,
				kept.DepositorSidecarId, kept.ByteCount, urRecordRefusedReason(kept.Reason))
		}
		cli.printf("none is in the record, and this device deletes each 30 days after it refused it\n")
		return nil
	}
	found := false
	for _, kept := range reply.Entries {
		if kept.EntryId != *entryId {
			continue
		}
		found = true
		opened := &urRecordRefusedOpenReply{}
		if err := cli.callDaemon(ctx, urMethodRecordLogRefusedOpen, &urRecordRefusedParams{Network: network, Log: log, DepositorSidecarId: &kept.DepositorSidecarId, EntryId: entryId}, false, opened); err != nil {
			return err
		}
		printUrRecordRefused(cli, kept, opened)
	}
	if !found {
		return fmt.Errorf("this device keeps no refused entry %s of this log", entryId)
	}
	return nil
}

// What a refused entry says, its text as the terminal can show it safely.
func printUrRecordRefused(cli *urCli, kept *urRecordRefusedEntry, opened *urRecordRefusedOpenReply) {
	cli.printf("refused %s, sent by %s: %s\n", time.UnixMilli(kept.RefusedTimeMillis).UTC().Format(time.RFC3339), kept.DepositorSidecarId, urRecordRefusedReason(kept.Reason))
	cli.printf("nothing below was checked: it is only what the sender wrote\n")
	cli.printf("%s, dated %s\n", opened.Kind, time.UnixMilli(opened.TimeMillis).UTC().Format(time.RFC3339))
	switch {
	case opened.TooLarge:
		cli.printf("it is too large to show here\n")
	case len(opened.Fields) == 0:
		cli.printf("its content can't be shown\n")
	}
	for _, name := range slices.Sorted(maps.Keys(opened.Fields)) {
		text := string(opened.Fields[name])
		var prose string
		if json.Unmarshal(opened.Fields[name], &prose) == nil {
			text = prose
		}
		cli.printf("%s: %s", name, urTerminalBytes([]byte(text)))
	}
}

// ur record log forget: a device's refused entries deleted from this one, which nobody else holds.
func runUrRecordLogForget(ctx context.Context, cli *urCli, network string, log string, device string) error {
	depositorId, err := sidecar.ParseId(device)
	if err != nil {
		return fmt.Errorf("%q is no device's id: ur record log status names each", device)
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Delete what this device refused from %s? No other device has it", depositorId))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urRecordRefusedForgetReply{}
	if err := cli.callDaemon(ctx, urMethodRecordLogRefusedForget, &urRecordRefusedParams{Network: network, Log: log, DepositorSidecarId: &depositorId}, true, reply); err != nil {
		return err
	}
	cli.printf("deleted %d refused entries of %s\n", reply.EntryCount, depositorId)
	return nil
}
