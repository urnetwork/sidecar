// ur approve on a computer that is in several networks, such as a person's own and a Team's (§5.8). Nothing of an
// approval's id says its network, so ur approve asks each of them, and the person needs no network's name to find what
// waits: the list is by network, a decision goes to the network the item was read from, and the question names it. The
// daemon's approve methods act on the network a person's call names, and on the only one here where it names none. An
// agent's call names none, so on such a computer it reads no other network's approvals. A computer in one network sends
// and prints what it did before.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// An approve method was asked for a named network from under an agent's program.
var errUrApproveNetworkPerson = errors.New("only a person's own call names the network whose approvals it asks for")

// The context key of the network that an approve method's call names.
type urApproveNetworkKey struct{}

// methods, each with the network its params name in its handler's context.
func urApproveNetworkMethods(methods []*sidecar.DaemonMethod) []*sidecar.DaemonMethod {
	for _, method := range methods {
		handler := method.Handler
		method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			named := &struct {
				Network string `json:"network"`
			}{}
			if 0 < len(call.Params) {
				if err := json.Unmarshal(call.Params, named); err != nil {
					return nil, errors.New("a network is named by its id or its name")
				}
			}
			if named.Network != "" {
				if call.UnderHarness(ctx) {
					return nil, errUrApproveNetworkPerson
				}
				ctx = context.WithValue(ctx, urApproveNetworkKey{}, named.Network)
			}
			return handler(ctx, call)
		}
	}
	return methods
}

// The Sidecar an approve method acts on: the network's that ctx names, and else the only one here (onlySidecar).
func (self *urDaemonNetwork) approveSidecar(ctx context.Context) (*sidecar.Sidecar, error) {
	network, _ := ctx.Value(urApproveNetworkKey{}).(string)
	if network == "" || self.daemon == nil {
		return self.onlySidecar()
	}
	networkId, err := self.daemon.ResolveNetwork(&sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, network)
	if err != nil {
		return nil, err
	}
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return nil, fmt.Errorf("no sidecar runs in network %s", networkId)
	}
	return running, nil
}

// The networks ur approve asks, by id: each one of this computer. Where there are not several, or the daemon doesn't
// say, it is "" alone, a call that names none.
func urApproveNetworks(ctx context.Context, cli *urCli) []string {
	status := &urStatusReply{}
	if err := cli.callDaemon(ctx, urMethodStatus, &urStatusParams{}, false, status); err != nil || len(status.Networks) < 2 {
		return []string{""}
	}
	networks := []string{}
	for _, network := range status.Networks {
		networks = append(networks, network.NetworkId.String())
	}
	return networks
}

// What read answers for each of networks, together. An error is what could not be read, by network, and what the others
// answered stands beside it.
func urOfEachNetwork[T any](networks []string, read func(network string) ([]T, error)) ([]T, error) {
	all, errs := []T{}, []error{}
	for _, network := range networks {
		items, err := read(network)
		if err != nil {
			errs = append(errs, urApproveNetworkError(network, err))
			continue
		}
		all = append(all, items...)
	}
	return all, errors.Join(errs...)
}

// err with the network it is of, where the call named one.
func urApproveNetworkError(network string, err error) error {
	if network == "" {
		return err
	}
	return fmt.Errorf("network %s: %w", network, err)
}

// The network of an item, for the person who is asked about it, where this computer is in several.
func printUrApproveNetwork(tty urTty, network string) {
	if network != "" {
		fmt.Fprintf(tty, "In network %s:\n", network)
	}
}

// The authority items that wait in networks.
func urPendingApprovals(ctx context.Context, cli *urCli, networks []string) ([]*urApprovalItem, error) {
	return urOfEachNetwork(networks, func(network string) ([]*urApprovalItem, error) {
		reply := &urApprovalsReply{}
		if err := cli.callDaemon(ctx, urMethodApprovalsList, &sidecar.DaemonApprovalsParams{Network: network}, false, reply); err != nil {
			return nil, err
		}
		for _, item := range reply.Items {
			item.Network = network
		}
		return reply.Items, nil
	})
}

// The network in which the device sidecarId waits to be let in.
func urWaitingDeviceNetwork(ctx context.Context, cli *urCli, networks []string, sidecarId sidecar.Id) (string, error) {
	if len(networks) == 1 {
		return networks[0], nil
	}
	for _, network := range networks {
		devices, err := urWaitingDevices(ctx, cli, network)
		if err != nil {
			return "", err
		}
		for _, device := range devices {
			if device.SidecarId == sidecarId {
				return network, nil
			}
		}
	}
	return "", fmt.Errorf("no device %s was found that waits in a network of this computer", sidecarId)
}
