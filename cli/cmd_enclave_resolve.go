// The daemon resolves a name in the chosen network's member settings. Its caller receives only the
// enclave id. Starting an enclave or changing its reservation still needs the person's approval.

package main

import (
	"context"
	"errors"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The read shared by the enclave commands.
const urEnclaveResolveMethod = "enclave.resolve"

// The control connection selects the network before dispatch.
type urEnclaveResolveParams struct {
	Network string `json:"network,omitempty"`
	Name    string `json:"name"`
}

// Only the durable id leaves the daemon.
type urEnclaveResolveReply struct {
	EnclaveId string `json:"enclave_id"`
}

// The running member device, or a local test stand-in.
type urEnclaveResolver interface {
	resolveEnclaveId(ctx context.Context, call *sidecar.DaemonCall, network string, name string) (sidecar.Id, error)
}

// Installs the read independently of any provider.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEnclaveResolveMethods)
}

// Use the selected network, then the control client's project, then the only
// hosted network. Never substitute the default for an explicit choice.
func (self *urDaemonNetwork) enclaveNetwork(call *sidecar.DaemonCall, network string) (*sidecar.Sidecar, error) {
	if self.daemon == nil {
		return nil, sidecar.ErrEnclaveSettingsUnavailable
	}
	id, err := self.daemon.ResolveNetwork(call.Hello, network)
	if err != nil {
		return nil, err
	}
	running, ok := self.daemon.SidecarForNetwork(id)
	if !ok || running == nil {
		return nil, sidecar.ErrEnclaveSettingsUnavailable
	}
	return running, nil
}

// The member's current verified settings include stopped enclaves.
func (self *urDaemonNetwork) resolveEnclaveId(ctx context.Context, call *sidecar.DaemonCall, network string, name string) (sidecar.Id, error) {
	running, err := self.enclaveNetwork(call, network)
	if err != nil {
		return sidecar.Id{}, err
	}
	store, err := running.EnclaveSettingsStore()
	if err != nil {
		return sidecar.Id{}, err
	}
	return store.ResolveName(ctx, name)
}

// A name cannot serve as a caller-supplied id.
func urEnclaveResolveMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	resolver, ok := target.(urEnclaveResolver)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urEnclaveResolveMethod,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urEnclaveResolveParams{}
			if err := decodeUrParams(call, params); err != nil || strings.TrimSpace(params.Name) == "" {
				return nil, errors.New("an enclave name is required")
			}
			id, err := resolver.resolveEnclaveId(ctx, call, params.Network, params.Name)
			if err != nil {
				return nil, err
			}
			if id == (sidecar.Id{}) {
				return nil, sidecar.ErrEnclaveNameMissing
			}
			return &urEnclaveResolveReply{EnclaveId: id.String()}, nil
		},
	}}
}

// Resolve before requesting an approval. Bind that approval and its use to this id.
func urResolveEnclaveId(ctx context.Context, cli *urCli, network string, name string) (sidecar.Id, error) {
	params := &urEnclaveResolveParams{Network: network, Name: name}
	reply := &urEnclaveResolveReply{}
	if err := cli.callDaemon(ctx, urEnclaveResolveMethod, params, false, reply); err != nil {
		return sidecar.Id{}, err
	}
	id, err := sidecar.ParseId(reply.EnclaveId)
	if err != nil || id == (sidecar.Id{}) || id.String() != reply.EnclaveId {
		return sidecar.Id{}, errors.New("the daemon returned no valid enclave id")
	}
	return id, nil
}
