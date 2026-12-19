// The sponsor selects exact held versions. Listing reads no file contents.
// A tty confirmation starts a separate kind 24 review on the sponsor's device.
package main

import (
	"context"
	"fmt"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	urEnclaveHeldMethod    = "enclave.held"
	urEnclaveReleaseMethod = "enclave.release"
)

// With no refs this command only lists the held inventory.
func init() {
	registerUrEnclaveSubcommand(&urEnclaveSubcommand{
		words: []string{"release"},
		usage: "  ur enclave release <name> [<ref>...] [--network=<net>]",
		run:   runUrEnclaveRelease,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEnclaveReleaseMethods)
}

// A release must return the original display and a nonempty selection.
type urEnclaveReleaseParams struct {
	Network   string                      `json:"network,omitempty"`
	EnclaveId sidecar.Id                  `json:"enclave_id"`
	List      *sidecar.HarnessReleaseList `json:"list,omitempty"`
	Refs      []string                    `json:"refs,omitempty"`
}

// The sponsor device's local controller.
type urEnclaveReleaseController interface {
	Held(context.Context, sidecar.Id) (*sidecar.HarnessReleaseList, error)
	Release(context.Context, *sidecar.HarnessReleaseList, []string, sidecar.SidecarActOrigin) error
}

// The paired network must identify a person before either request.
type urEnclaveReleaseTarget interface {
	enclaveRelease(context.Context, *sidecar.DaemonCall, string) (urEnclaveReleaseController, error)
}

// The same ancestry check protects metadata and the approval request.
func (self *urDaemonNetwork) enclaveRelease(ctx context.Context, call *sidecar.DaemonCall, network string) (urEnclaveReleaseController, error) {
	running, err := self.enclaveChoiceDevice(ctx, call, network)
	if err != nil {
		return nil, err
	}
	return running.HarnessRelease()
}

// Neither a read with a selection nor an unconfirmed write can file.
func urEnclaveReleaseMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urEnclaveReleaseTarget)
	if !ok {
		return nil
	}
	method := func(name string, confirm bool) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urEnclaveReleaseParams{}
			if err := decodeUrParams(call, params); err != nil || params.EnclaveId == (sidecar.Id{}) ||
				confirm != (params.List != nil) || confirm != (len(params.Refs) > 0) ||
				confirm && (!call.Confirmed || params.List.EnclaveId != params.EnclaveId) {
				return nil, sidecar.ErrEnclaveSettingsConflict
			}
			controller, err := host.enclaveRelease(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			if !confirm {
				return controller.Held(ctx, params.EnclaveId)
			}
			if _, err := params.List.Select(params.Refs); err != nil {
				return nil, err
			}
			if err := controller.Release(ctx, params.List, params.Refs, sidecar.SidecarActConfirmed); err != nil {
				return nil, err
			}
			return struct{}{}, nil
		}}
	}
	return []*sidecar.DaemonMethod{method(urEnclaveHeldMethod, false), method(urEnclaveReleaseMethod, true)}
}

// The terminal displays metadata only. The separate approval shows the text.
func runUrEnclaveRelease(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, name := urOptionString(options, "--network"), urOptionString(options, "<name>")
	id, err := urResolveEnclaveId(ctx, cli, network, name)
	if err != nil {
		return err
	}
	request := &urEnclaveReleaseParams{Network: network, EnclaveId: id}
	list := &sidecar.HarnessReleaseList{}
	if err := cli.callDaemon(ctx, urEnclaveHeldMethod, request, false, list); err != nil {
		return err
	}
	if !list.Matches(name, id) {
		return sidecar.ErrEnclaveSettingsConflict
	}
	refs, _ := options["<ref>"].([]string)
	shown := list.Held
	if len(refs) != 0 {
		shown, err = list.Select(refs)
		if err != nil {
			return err
		}
	}
	if len(shown) == 0 {
		cli.printf("No held versions.\n")
	}
	for _, version := range shown {
		status := "attribution unavailable"
		if version.CanReview() {
			status = fmt.Sprintf("tainted, writer %s, agent %s, run %s", version.WriterId, version.AgentId, version.RunId)
		}
		cli.printf("%s  %s  %s  version %d  %s\n", version.Ref, version.RepoId, sidecar.HarnessSanitizeLine(version.Path), version.Version, status)
	}
	if len(refs) == 0 {
		return nil
	}
	question := fmt.Sprintf("Request a separate release approval for %d held versions on %s (%s, incarnation %d, device %s)?",
		len(shown), sidecar.HarnessSanitizeLine(name), id, list.Incarnation, list.GuestId)
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("Versions remain held.\n")
		return nil
	}
	request.List, request.Refs = list, refs
	if err := cli.callDaemon(ctx, urEnclaveReleaseMethod, request, true, &struct{}{}); err != nil {
		return err
	}
	cli.printf("Release submitted for enclave %s.\n", id)
	return nil
}
