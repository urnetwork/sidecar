//go:build linux && ur_enclave

// The receiving Harness belongs to the running enclave daemon, outside
// the agents' container. Only the private container socket gets this
// in-process dispatcher.
package cli

import (
	"context"
	"net/netip"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Install MCP and its run hooks without the desktop daemon's control,
// enrollment, filesystem, browser or local telemetry surfaces.
func buildUrEnclaveHarness(ctx context.Context, boot *urEnclaveBootState, binding *sidecar.EnclaveSshBinding,
	container *sidecar.EnclaveContainer, read func(context.Context) (*sidecar.EnclaveDaemonSponsorSettings, error),
	mark func()) (*urEnclaveHarness, error) {
	if boot == nil || boot.Sidecar == nil || binding == nil || container == nil || read == nil || mark == nil {
		return nil, sidecar.ErrHarnessContainerUnavailable
	}
	identity := boot.Sidecar.Identity()
	if identity == nil {
		return nil, sidecar.ErrSidecarNoIdentity
	}
	settings := boot.Settings
	dispatch, cancel := context.WithCancel(ctx)
	daemon, err := binding.ContainerDispatcher(dispatch)
	if err != nil {
		cancel()
		return nil, err
	}
	server := mcp.NewMcpServer(mcp.DaemonOf(daemon), mcp.NewMcpServerSettings(settings, sidecar.Version))
	server.Binder().TakeSpooledTaint(boot.Sidecar)
	ingest := mcp.NewIngest(&mcp.IngestArgs{Server: server, Record: settings.Record})
	var gateway *sidecar.GatewayContainerListener
	closeHost := sync.OnceFunc(func() {
		if gateway != nil {
			gateway.Close()
		}
		cancel()
		stop, finish := context.WithTimeout(context.Background(), settings.Enclave.Container.StopTimeout)
		defer finish()
		ingest.Close(stop)
		daemon.RemoveSidecar(identity.NetworkId)
	})
	if err := installUrMcpCatalog(dispatch, server, ingest, "", nil); err != nil {
		closeHost()
		return nil, err
	}
	if err := daemon.RegisterMode(sidecar.DaemonModeMcp, server.Serve); err != nil {
		closeHost()
		return nil, err
	}
	for _, method := range server.DaemonMethods() {
		if err := daemon.RegisterMethod(method); err != nil {
			closeHost()
			return nil, err
		}
	}
	// for the person's assistants outside URnetwork, off until they approve it (owner decision 1613). The container has no
	// method for it
	endAssistants := startUrEnclaveAssistants(dispatch, boot.Sidecar, mcp.NewMcpAssistants(server), mark, settings.Log)
	gateway, err = binding.ContainerGateway(daemon, server.Binder().GatewayRunBinder(), container)
	if err != nil {
		endAssistants()
		closeHost()
		return nil, err
	}
	return &urEnclaveHarness{
		Gateway: gateway,
		Host:    sidecar.NewEnclaveContainerDaemonHost(daemon, identity.NetworkId),
		InboxGuard: func(ctx context.Context, repo, path string) bool {
			id, err := sidecar.ParseId(repo)
			return err != nil || ctx.Err() != nil || boot.Sidecar.AgentsInboxRepo(id)
		},
		Serve: func(ctx context.Context, address netip.Addr) (*sidecar.EnclaveDaemonService, error) {
			if !address.IsValid() || dispatch.Err() != nil {
				return nil, sidecar.ErrEnclaveDaemonUnavailable
			}
			service, err := binding.StartHarness(ctx, container, read, mark)
			if err != nil {
				return nil, err
			}
			if err := gateway.Start(); err != nil {
				service.Close()
				return nil, err
			}
			return service, nil
		},
		Close: func() {
			endAssistants()
			closeHost()
		},
	}, nil
}
