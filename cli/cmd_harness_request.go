// ur harness request (DESIGN-COMPUTE §§7.10, 12.5, 16.5, QD-2083, QD-2084): the person asks another member to let them
// manage the agents on that member's device, or an agents' enclave that member sponsors, and sees where the request
// stands. Where the network's people ask for one session of a device at a time, this says so before it asks anything:
// `ur agents ask` does that.
//
//	ur harness request --device=<device> [--for=<duration>]
//	    asks, confirmed on the terminal, for management until --for from now, 1 hour where none is given. Run again it
//	    goes on with the request that stands: nobody is asked twice, and once its owner approved, it takes the grant
//	    and lists the agents, by id and state alone
//	ur harness request --device=<device> --status
//	    the same without asking anything new
//
// The device is named by its sidecar id, which `ur harness register-key` shows on it: no list here names another
// member's devices. Like every command that waits for an approval, it exits 1 until the request is granted. The
// daemon takes it from a person's own terminal alone, never from a harness or a pipe.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name:  "request",
		usage: "  ur harness request --device=<device> [--for=<duration> | --status] [--network=<net>]",
		run:   runUrHarnessRequest,
	})
}

var (
	errUrHarnessRequestDevice = errors.New("give the device's id, which `ur harness register-key` shows on that device")
	errUrHarnessRequestFor    = errors.New("give --for a duration of a second or more, such as 30m")
)

func runUrHarnessRequest(ctx context.Context, cli *urCli, options docopt.Opts) error {
	device, err := sidecar.ParseId(urOptionString(options, "--device"))
	if err != nil || device == (sidecar.Id{}) {
		return errUrHarnessRequestDevice
	}
	lasts := cli.settings.HarnessRequestDuration
	if text := urOptionString(options, "--for"); text != "" {
		if lasts, err = time.ParseDuration(text); err != nil || lasts < time.Second {
			return errUrHarnessRequestFor
		}
	}
	network := urOptionString(options, "--network")
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	dial, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
	client, err := cli.connectDaemon(dial, cli.hello(sidecar.DaemonModeControl), nil)
	cancel()
	if err != nil {
		return err
	}
	defer client.Close()
	remote := &urHarnessAttach{view: &urHarnessView{cli: cli, person: true, network: network}, client: client}
	return remote.requestManagement(ctx, tty, device, lasts, urOptionBool(options, "--status"))
}

// Reads the request that stands, and only where there is none asks the person
// whether to file one.
func (self *urHarnessAttach) requestManagement(ctx context.Context, tty urTty, device sidecar.Id, lasts time.Duration, status bool) error {
	call := func(expiresMs int64) (*sidecar.HarnessManagementRequest, error) {
		reply, err := self.request(ctx, sidecar.HarnessRemoteRequestManage, &sidecar.HarnessManagementAsk{Device: device.String(), ExpiresMs: expiresMs})
		if err != nil {
			return nil, err
		}
		if reply.Request == nil || reply.Request.Device != device.String() {
			return nil, sidecar.ErrHarnessRpcRefused
		}
		return reply.Request, nil
	}
	request, err := call(0)
	if err != nil {
		return err
	}
	if request.State == sidecar.HarnessManagementBySession {
		return fmt.Errorf("nothing was asked: device %s is another person's own, and in this network you ask for one session at a time; `ur agents team` lists the sessions people share, and `ur agents ask` asks to use one", device)
	}
	if request.State == sidecar.HarnessManagementNone {
		if status {
			return fmt.Errorf("you have no request for device %s", device)
		}
		expires := time.Now().Add(lasts)
		fmt.Fprintf(tty, "Ask the owner of device %s to let you manage its agents until %s?\n"+
			"You would see each agent's id and state, and could prompt, steer and stop it. You could not read its work, start an agent, or open a terminal or a file.\n[y/N] ",
			device, expires.Local().Format(time.RFC3339))
		answer, err := tty.readLine()
		if err != nil {
			return err
		}
		if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
			return errors.New("nothing was asked")
		}
		if request, err = call(expires.UnixMilli()); err != nil {
			return err
		}
	}
	until := time.UnixMilli(request.ExpiresMs).Local().Format(time.RFC3339)
	switch request.State {
	case sidecar.HarnessManagementWaiting:
		return fmt.Errorf("the owner of device %s was asked for management until %s (approval %s) and hasn't answered yet; run this again to see the answer",
			device, until, sidecar.HarnessSanitizeLine(request.ApprovalId))
	case sidecar.HarnessManagementApproved:
		return fmt.Errorf("the owner of device %s approved, and the network is taking it in; run this again in a moment", device)
	case sidecar.HarnessManagementRefused:
		return fmt.Errorf("the owner of device %s said no; you can ask again after %s", device, until)
	case sidecar.HarnessManagementNoRule:
		return fmt.Errorf("this network's rules don't let you ask to manage device %s, or not for so long; an Owner or Admin can add a requests rule for ssh, which `ur acl push` files", device)
	case sidecar.HarnessManagementGranted:
	default:
		return sidecar.ErrHarnessRpcRefused
	}
	self.view.cli.printf("you may manage the agents on device %s until %s\n", device, until)
	// the grant is there whether or not the device answers now
	self.name = "device:" + device.String()
	reply, err := self.request(ctx, "manage", nil)
	if refusal, ok := urHarnessLinkRefusal(err); ok && refusal.Reason == sidecar.HarnessLinkConfigBehind {
		return fmt.Errorf("device %s doesn't know of it yet, and the network is taking it in; run this again in a moment", device)
	}
	if err != nil {
		return fmt.Errorf("the device doesn't answer now: %w", err)
	}
	if len(reply.Agents) == 0 {
		self.view.cli.printf("it has no agents open\n")
	}
	for _, agent := range reply.Agents {
		self.view.cli.printf("agent %s  %s\n", agent.Id, sidecar.HarnessSanitizeLine(string(agent.Status)))
	}
	return nil
}
