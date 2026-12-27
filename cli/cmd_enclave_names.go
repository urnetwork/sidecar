//go:build linux && ur_enclave

package cli

import (
	"context"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/urnetwork/sidecar"
)

// How long until a cloud computer that couldn't take up its public names yet tries again.
const urEnclaveNamesWait = 5 * time.Second

// Public names for ports of the agents' container (DESIGN-COMPUTE.md §57.9): the same component as on a person's own
// computer, held to the container's address and to the enclave's internet access (sidecar.TlsPublishContainer). It has no
// certificate authority of its own: the key to a network's account for its own domain doesn't come here, so a name from
// here stands on the network's address alone. The answer's end takes every name down.
func startUrEnclaveNames(ctx context.Context, running *sidecar.Sidecar, container *sidecar.EnclaveContainer, runtime string, log sidecar.Logger) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			remove, err := installUrEnclaveNames(ctx, running, container.Plan().Network.ContainerAddress, runtime, log)
			if err == nil {
				<-ctx.Done()
				remove()
				return
			}
			if log.V(1).Enabled() {
				log.Infof("[enclave]public names are waiting for their verified state and keys: %s", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(urEnclaveNamesWait):
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// Adds the component once the network's state stands.
func installUrEnclaveNames(ctx context.Context, running *sidecar.Sidecar, address netip.Addr, runtime string, log sidecar.Logger) (func(), error) {
	follower := running.ConfigFollower()
	if follower == nil {
		return nil, sidecar.ErrTlsPublishUnavailable
	}
	if _, err := follower.WaitStanding(ctx); err != nil {
		return nil, err
	}
	engine := follower.AclEngine()
	if engine == nil {
		return nil, sidecar.ErrTlsPublishUnavailable
	}
	args, err := running.TlsComponentArgs()
	if err != nil {
		return nil, err
	}
	grants := sidecar.NewAclGrantFiler(running, engine)
	args.Publish = &sidecar.TlsPublishArgs{
		Grants:      grants,
		ClientNames: func() ([]string, error) { return follower.ClientNames(ctx) },
		// the container's address has none of the daemon's own ports
		DaemonPorts: func() []int { return nil },
		RecordProbeRefusal: func(reason sidecar.TlsProbeRefusal) {
			log.Warningf("[enclave]public name's target refused: %s", reason)
		},
		Container:                  &sidecar.TlsPublishContainer{Address: address, Internet: running.EnclaveInternet},
		ClientCertificateDirectory: filepath.Join(runtime, "names"),
	}
	component, err := sidecar.NewTlsComponent(ctx, args)
	if err != nil {
		if args.CloseCtSources != nil {
			args.CloseCtSources()
		}
		return nil, err
	}
	remove, err := running.AddComponent(component)
	if err != nil {
		component.Close()
		return nil, err
	}
	unregister := running.RegisterEffectLookup(sidecar.SidecarActionPublish, grants.Lookup)
	return func() {
		unregister()
		remove()
	}, nil
}
