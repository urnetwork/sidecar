//go:build !sidecar_http && !ios_extension

// The sockets of one Sidecar, as the daemon's forwards (daemon_socket.go) and the file shares of a daemon or an app
// (socket_share.go) use them. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// What one network's file shares run on: its Sidecar's sockets component (sidecarSocketBackend), or a test's.
type socketShareBackend interface {
	// Sidecar.Listen's registration on address; share lets share/ through, for ur share add's exclusive listen.
	listen(ctx context.Context, address *SocketAddress, settings *SocketListenSettings, share bool) (daemonSocketListener, error)
	// Sidecar.Dial's stream to address. A non-nil listenerSidecarId is ur share get's: share/ is let through, and a
	// listener whose verified Hello names another sidecar is refused before OPEN (§9.9).
	dial(ctx context.Context, address *SocketAddress, listenerSidecarId *Id) (*SocketConn, error)
	// The network's 10-character label, "" while none is set.
	label() string
	// The label, read from api first where none is set, as a listen or a dial reads it: a new device's first socket
	// call may be ur share add.
	readLabel(ctx context.Context) (string, error)
	// This sidecar's id, nil before enrollment.
	sidecarId() *Id
	// The network's sealed local state (§5.9), where shares keep their records.
	localStore() SidecarStore
	// The network's socket settings (SidecarSettings.Sockets).
	settings() *SidecarSocketSettings
}

// A listener as the daemon's sockets hold it: *SocketListener.
type daemonSocketListener interface {
	AcceptSocket(ctx context.Context) (*SocketConn, error)
	SetServing(serving bool)
	Drain(ctx context.Context) error
	Close() error
	inflightCount() int
	// When the grant it registered under ends, zero for none it asked (SocketListener's).
	GrantExpires() time.Time
}

// The production backend: a hosted Sidecar and its sockets component, which answer unavailable until the daemon's
// composition adds the component and its host installs labels, a K_sock ring and a policy (socket_component.go).
type sidecarSocketBackend struct {
	sidecar *Sidecar
}

// The Sidecar's sockets component, or unavailable.
func (self *sidecarSocketBackend) component() (*SocketComponent, error) {
	component := self.sidecar.socketComponent()
	if component == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	return component, nil
}

// See socketShareBackend: the component's listen, share/ let through for a share.
func (self *sidecarSocketBackend) listen(ctx context.Context, address *SocketAddress, settings *SocketListenSettings, share bool) (daemonSocketListener, error) {
	component, err := self.component()
	if err != nil {
		return nil, err
	}
	return component.listen(ctx, address, settings, share)
}

// See socketShareBackend: the component's dial, or its share dial holding the listener's sidecar.
func (self *sidecarSocketBackend) dial(ctx context.Context, address *SocketAddress, listenerSidecarId *Id) (*SocketConn, error) {
	component, err := self.component()
	if err != nil {
		return nil, err
	}
	if listenerSidecarId != nil {
		return dialShareWaiting(ctx, component.clock, func(ctx context.Context) (*SocketConn, error) {
			return component.dialShare(ctx, address, *listenerSidecarId)
		})
	}
	return component.dial(ctx, address, nil, false)
}

// How long a person's own get waits where the sockets service answers that it can't say yet, as it does for a device that was
// admitted moments ago, and where the sharer isn't listed, as in the moments after its start.
const (
	shareDialPatience = 10 * time.Second
	shareDialInterval = 500 * time.Millisecond
)

// Dials until a listener took it, the refusal is one that no moment changes, or the patience is over.
func dialShareWaiting(ctx context.Context, clock Clock, dial func(ctx context.Context) (*SocketConn, error)) (*SocketConn, error) {
	for end := clock.Now().Add(shareDialPatience); ; {
		conn, err := dial(ctx)
		if err == nil || !errors.Is(err, ErrSocketUnavailable) && !errors.Is(err, ErrSocketNoListener) || !clock.Now().Before(end) {
			return conn, err
		}
		wait := shareDialInterval
		var codeErr *SocketCodeError
		if errors.As(err, &codeErr) {
			wait = max(wait, codeErr.RetryAfter)
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-clock.After(wait):
		}
	}
}

// See socketShareBackend.
func (self *sidecarSocketBackend) label() string {
	component, err := self.component()
	if err != nil {
		return ""
	}
	_, _, labels := component.current()
	if labels == nil {
		return ""
	}
	return labels.Label
}

// See socketShareBackend.
func (self *sidecarSocketBackend) readLabel(ctx context.Context) (string, error) {
	component, err := self.component()
	if err != nil {
		return "", err
	}
	if err := component.prepareSocketNetwork(ctx, ""); err != nil {
		return "", err
	}
	_, _, labels := component.current()
	if labels == nil {
		return "", &SocketCodeError{Err: ErrSocketUnavailable}
	}
	return labels.Label, nil
}

// See socketShareBackend.
func (self *sidecarSocketBackend) sidecarId() *Id {
	identity := self.sidecar.Identity()
	if identity == nil {
		return nil
	}
	return &identity.SidecarId
}

// See socketShareBackend.
func (self *sidecarSocketBackend) localStore() SidecarStore {
	return self.sidecar.LocalStore()
}

// See socketShareBackend.
func (self *sidecarSocketBackend) settings() *SidecarSocketSettings {
	return self.sidecar.settings.Sockets
}
