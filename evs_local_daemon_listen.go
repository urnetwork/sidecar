//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Where git's two daemon fronts listen (§11.11's Binding; owner decisions 84, 130): every interface, or the addresses that
// the person named, for the listeners that stand and for those that open later. `ur mount listen` sets them
// (cli/cmd_mount_listen.go), since most people's daemon is started by ur or an app and takes no --listen of theirs. A
// daemon that was started with --listen keeps its own.

package sidecar

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// The daemon was started with --listen, which says where every one of its local services listens.
var ErrDaemonGitListenFixed = errors.New("git: this daemon was started with --listen")

// The instance's <state>.
func (self *Daemon) StateDirectory() string {
	return self.settings.StateDirectory
}

// The addresses as SetGitListen takes them: each an address of an interface, none twice. A name, a port, a zone or "every
// address" is refused, and none at all is every interface.
func CheckGitListen(addresses []string) ([]string, error) {
	checked := []string{}
	for _, text := range addresses {
		address, err := netip.ParseAddr(text)
		if err != nil || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() {
			return nil, fmt.Errorf("%w: %q is no address of this computer", ErrDaemonLocalArgs, text)
		}
		if name := address.Unmap().String(); !slices.Contains(checked, name) {
			checked = append(checked, name)
		}
	}
	return checked, nil
}

// Sets where git's http and ssh listen from now on, each interface for no address. What stands is closed, with the
// transfers on it, and opened there at once. One that should stand and doesn't is
// tried again. Where it can't open it stays closed, and the error says why.
func (self *Daemon) SetGitListen(addresses []string) error {
	checked, err := CheckGitListen(addresses)
	if err != nil {
		return err
	}
	if 0 < len(self.settings.Listen) {
		return ErrDaemonGitListenFixed
	}
	return errors.Join(self.GitHttp().setListen(checked), self.GitSsh().setListen(checked))
}

// SetGitListen's addresses, empty for every interface; and whether --listen has them.
func (self *Daemon) GitListen() (addresses []string, fixed bool) {
	if 0 < len(self.settings.Listen) {
		return slices.Clone(self.settings.Listen), true
	}
	return self.GitHttp().listenAddresses(), false
}

// The addresses that git's HTTP front listens on, a copy.
func (self *DaemonGitHttp) listenAddresses() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.listen)
}

// Has git's HTTP front listen on addresses from now on. One that ran on others ends and starts again.
func (self *DaemonGitHttp) setListen(addresses []string) error {
	self.startLock.Lock()
	defer self.startLock.Unlock()
	end := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.end != nil && slices.Equal(self.listen, addresses) {
			return nil
		}
		end := self.end
		self.listen, self.listener, self.end = addresses, nil, nil
		return end
	}()
	if end != nil {
		end()
	}
	// opens what is closed too, such as a port that was taken before
	if _, err := self.serveWithLock(); err != nil && !errors.Is(err, ErrDaemonGitHttpNoMount) {
		return err
	}
	return nil
}

// The addresses that git's SSH front listens on, a copy.
func (self *DaemonGitSsh) listenAddresses() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.listen)
}

// Has git's SSH front listen on addresses from now on. One that ran on others ends and starts again.
func (self *DaemonGitSsh) setListen(addresses []string) error {
	self.startLock.Lock()
	defer self.startLock.Unlock()
	end := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.end != nil && slices.Equal(self.listen, addresses) {
			return nil
		}
		end := self.end
		self.listen, self.end = addresses, nil
		if end != nil {
			self.listener, self.front = nil, nil
			self.opened = make(chan struct{})
		}
		return end
	}()
	if end != nil {
		end()
	}
	if _, err := self.serveWithLock(); err != nil && !errors.Is(err, ErrDaemonGitSshNoMount) && !errors.Is(err, ErrDaemonGitSshNoKey) {
		return err
	}
	return nil
}
