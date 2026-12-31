// ur record show-again (RECORD.md section 8; DESIGN-UI.md D-UI-102): the answer to an erasure that a removed device signed
// and that nobody can check. It hides texts and deletes none.
//
//	ur record show-again [--log=<log>] [--network=<network>]
//	ur record show-again --device=<id> [--log=<log>] [--entry=<id>...] [--dry-run] [--network=<network>]
//
// Without --device it lists, for each such device, how many texts of the log it hides, in the author's vault unless --log
// names another, and says both answers. With --device it lists that device's hidden texts, those of --entry alone where
// given, asks on the terminal, and on a yes there shows just those again on every device. --dry-run lists and asks
// nothing. To keep them erased the person erases them (cmd_record_erase.go). The daemon refuses a caller with a harness
// process among its ancestors, by the pid it read off the socket, and no MCP tool reaches it.

package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The control methods ur record show-again calls, and the apps.
const (
	urMethodRecordHidden     = "record.hidden"
	urMethodRecordHiddenShow = "record.hidden.show"
)

func init() {
	registerUrRecordPart(&urRecordPart{
		word: "show-again",
		usage: []string{
			"  ur record show-again [--device=<id>] [--log=<log>] [--entry=<id>...] [--dry-run] [--network=<network>]",
		},
		run: runUrRecordShowAgain,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urRecordHiddenMethods)
}

// What the hidden methods take: record.hidden the log and entries, record.hidden.show the device and the list's digest too.
type urRecordHiddenParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string `json:"network,omitempty"`
	// Empty for the author's vault.
	Log string `json:"log,omitempty"`
	// Of what is hidden, these alone; all of it where empty.
	Entries []sidecar.Id `json:"entries,omitempty"`
	Device  *sidecar.Id  `json:"device,omitempty"`
	Review  string       `json:"review,omitempty"`
}

// What the hidden methods act on: a daemon target that runs a Sidecar's record. pid is the caller's, as the daemon read it.
type urRecordHiddenTarget interface {
	recordHidden(ctx context.Context, params *urRecordHiddenParams) (*sidecar.RecordHiddenList, error)
	recordShowAgain(ctx context.Context, params *urRecordHiddenParams, pid int, confirmed bool) (*sidecar.RecordShownAgain, error)
}

// The hosted record and the log params name, nil for the author's vault.
func (self *urDaemonNetwork) recordHiddenLog(ctx context.Context, params *urRecordHiddenParams) (*sidecar.Sidecar, *sidecar.SidecarRecord, *sidecar.Id, error) {
	running, record, err := self.standingRecordOf(ctx, params.Network)
	if err != nil || params.Log == "" {
		return running, record, nil, err
	}
	logId, err := record.ResolveLog(params.Log)
	return running, record, &logId, err
}

func (self *urDaemonNetwork) recordHidden(ctx context.Context, params *urRecordHiddenParams) (*sidecar.RecordHiddenList, error) {
	_, record, logId, err := self.recordHiddenLog(ctx, params)
	if err != nil {
		return nil, err
	}
	return record.HiddenTexts(ctx, logId, params.Entries)
}

func (self *urDaemonNetwork) recordShowAgain(ctx context.Context, params *urRecordHiddenParams, pid int, confirmed bool) (*sidecar.RecordShownAgain, error) {
	running, record, logId, err := self.recordHiddenLog(ctx, params)
	if err != nil {
		return nil, err
	}
	return record.ShowAgain(ctx, &sidecar.RecordShowAgainArgs{
		LogId: logId, EraserSidecarId: *params.Device, EntryIds: params.Entries, Review: params.Review, Confirmed: confirmed,
		HarnessAncestor: running.HarnessAncestor(ctx, pid), Statements: running.ConfirmedStatements(self.presenceCheck(ctx, running)),
	})
}

// The hidden methods over target, when it runs a Sidecar's record.
func urRecordHiddenMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	hidden, ok := target.(urRecordHiddenTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodRecordHidden,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urRecordHiddenParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				return hidden.recordHidden(ctx, params)
			},
		},
		{
			Name:    urMethodRecordHiddenShow,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urRecordHiddenParams{}
				if err := decodeUrParams(call, params); err != nil || params.Device == nil || params.Review == "" {
					return nil, errors.New("showing texts again takes the device whose erasure hid them and the review of the list")
				}
				return hidden.recordShowAgain(ctx, params, urCallPid(call), call.Confirmed)
			},
		},
	}
}

// What one device hides, as the person reads it before the question.
func printUrRecordHiddenDevice(out interface{ Write([]byte) (int, error) }, logId sidecar.Id, device *sidecar.RecordHiddenDevice) {
	fmt.Fprintf(out, "log %s: %d texts of %d conversations were erased by %s, which no device could check: they are hidden, not deleted\n",
		logId, len(device.EntryIds), device.RunCount, device.EraserSidecarId)
	for _, entryId := range device.EntryIds {
		fmt.Fprintf(out, "  %s\n", entryId)
	}
}

// Lists what is hidden, or with --device asks on the terminal and shows that device's texts again.
func runUrRecordShowAgain(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urRecordHiddenParams{Network: urOptionString(options, "--network"), Log: urOptionString(options, "--log")}
	var err error
	if params.Entries, err = parseUrRecordIds(urOptionStrings(options, "--entry")); err != nil {
		return err
	}
	if device := urOptionString(options, "--device"); device != "" {
		deviceId, err := parseUrRecordId(device)
		if err != nil {
			return err
		}
		params.Device = &deviceId
	}
	list := &sidecar.RecordHiddenList{}
	if err := cli.callDaemon(ctx, urMethodRecordHidden, params, false, list); err != nil {
		return err
	}
	if params.Device == nil {
		if len(list.Devices) == 0 {
			cli.printf("log %s: nothing is hidden\n", list.LogId)
			return nil
		}
		for _, device := range list.Devices {
			printUrRecordHiddenDevice(cli.printed(), list.LogId, device)
			cli.printf("to show them again: ur record show-again --log=%s --device=%s\n", list.LogId, device.EraserSidecarId)
		}
		cli.printf("to keep them erased, for good: ur record erase --log=%s --entry=<id>...\n", list.LogId)
		return nil
	}
	var hidden *sidecar.RecordHiddenDevice
	for _, device := range list.Devices {
		if device.EraserSidecarId == *params.Device {
			hidden = device
		}
	}
	if hidden == nil {
		cli.printf("log %s: %s hides none of these texts\n", list.LogId, params.Device)
		return nil
	}
	if urOptionBool(options, "--dry-run") {
		printUrRecordHiddenDevice(cli.printed(), list.LogId, hidden)
		return nil
	}
	if !list.CanShow {
		return errors.New("this device can't show them again: use one that approves for you, and in a team's record one of its Owners' or Admins'")
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	printUrRecordHiddenDevice(tty, list.LogId, hidden)
	tty.Close()
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Show these %d texts again, on all your devices?", len(hidden.EntryIds)))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing was changed: they stay hidden\n")
		return nil
	}
	// what was listed is what is shown
	shown := &sidecar.RecordShownAgain{}
	if err := cli.callDaemon(ctx, urMethodRecordHiddenShow, &urRecordHiddenParams{
		Network: params.Network, Log: list.LogId.String(), Entries: hidden.EntryIds, Device: params.Device, Review: hidden.Review,
	}, true, shown); err != nil {
		return err
	}
	cli.printf("%d texts of log %s are shown again\n", len(shown.EntryIds), shown.LogId)
	if shown.Waiting {
		cli.printf("this waits to be sent: they stay hidden until the storage is reached\n")
	}
	return nil
}
