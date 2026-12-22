//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's git http listener (§11.11's Binding; owner decisions 84, 130; EVS1-M2-37): one front, on
// DaemonLocalGitHttp's port, for the mounts of every network the daemon hosts (evs_local_http.go).
//
//	opens     at the first mount that names a directory, by ur mount add or as a daemon loads its records; a daemon
//	          with implicit mounts alone opens no port, and serves none of them here
//	where     every interface unless --listen narrows it: plaintext on loopback, TLS elsewhere on the device's
//	          certificate for the address the client reached, never a name the client chose, so a LAN host cannot make
//	          the daemon mint a leaf per hello
//	pin       Fingerprint is the certificate's key, the same on every address and across a renewal, which ur mount
//	          prints for a client's http.pinnedPubkey
//	ends      with the daemon; a network's mounts leave with its evs client
//
// Desktop legs only. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// No hosted network has a mount that names a directory, so git's http listener stays closed.
var ErrDaemonGitHttpNoMount = errors.New("git http: no repo is mounted for a directory")

// One hosted network's mounts, with the Sidecar whose device certificate serves them off loopback.
type daemonGitHttpNetwork struct {
	running *Sidecar
	mounts  *EvsMounts
}

// The daemon's git http front and its listener: see the file header.
type DaemonGitHttp struct {
	daemon *Daemon
	ctx    context.Context
	// held across a whole Serve, which binds a port, so two never open two listeners; a lock of its own, never
	// stateLock, since it is held across that I/O
	startLock sync.Mutex

	stateLock sync.Mutex
	listener  *DaemonLocalListener
	networks  []*daemonGitHttpNetwork
}

// The daemon's git http front, made on first use, listening once Serve is given a mount.
func (self *Daemon) GitHttp() *DaemonGitHttp {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held, ok := self.gitHttp.(*DaemonGitHttp); ok {
		return held
	}
	held := &DaemonGitHttp{daemon: self, ctx: self.ctx}
	self.gitHttp = held
	return held
}

// Serves running's mounts beside the other networks', opening the listener at the first mount that names a directory;
// a later call answers the listener already open. ErrDaemonGitHttpNoMount while no mount names one, which leaves the
// port closed.
func (self *DaemonGitHttp) Serve(running *Sidecar, mounts *EvsMounts) (*DaemonLocalListenerStatus, error) {
	self.startLock.Lock()
	defer self.startLock.Unlock()
	self.keep(running, mounts)
	if listener := self.openListener(); listener != nil {
		status := listener.status()
		return &status, nil
	}
	if !self.anyMount() {
		return nil, ErrDaemonGitHttpNoMount
	}
	listener, err := self.daemon.LocalListen(&DaemonLocalListenArgs{
		Service: DaemonLocalGitHttp,
		Tls:     &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: self.certificate},
	})
	if err != nil {
		return nil, err
	}
	front := newEvsGitHttpFront(self.find, listener, nil, mounts.client.settings.RequestTimeout)
	context.AfterFunc(self.ctx, func() {
		front.Close()
		listener.Close()
	})
	go front.Serve(listener)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.listener = listener
	}()
	status := listener.status()
	return &status, nil
}

// Whether a request for host, a url's host with or without its port, reaches this front from this device: the open
// listener's port, at loopback or an address the listener is bound to or, on every interface, one of this device's.
// git's credential helper gives a mount's secret for such a host alone.
func (self *DaemonGitHttp) Answers(host string) bool {
	listener := self.openListener()
	if listener == nil {
		return false
	}
	name, port, err := net.SplitHostPort(host)
	if err != nil || port != strconv.Itoa(listener.Port()) {
		return false
	}
	if strings.EqualFold(name, "localhost") {
		return true
	}
	asked, err := netip.ParseAddr(name)
	if err != nil {
		return false
	}
	asked = asked.Unmap()
	if asked.IsLoopback() {
		return true
	}
	for _, address := range listener.Addrs() {
		tcpAddress, ok := address.(*net.TCPAddr)
		if !ok {
			continue
		}
		if tcpAddress.IP.IsUnspecified() {
			return daemonGitHttpOwnAddress(asked)
		}
		if bound, ok := netip.AddrFromSlice(tcpAddress.IP); ok && bound.Unmap() == asked {
			return true
		}
	}
	return false
}

// The pin of the certificate the front serves off loopback, in http.pinnedPubkey's form.
func (self *DaemonGitHttp) Fingerprint() (string, error) {
	// the pin is the key's, so any name's certificate gives it
	certificate, err := self.deviceCertificate("127.0.0.1")
	if err != nil {
		return "", err
	}
	return TlsCertificateFingerprint(certificate)
}

// Whether address is one of this device's interfaces'.
func daemonGitHttpOwnAddress(address netip.Addr) bool {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, own := range addresses {
		prefix, err := netip.ParsePrefix(own.String())
		if err == nil && prefix.Addr().Unmap() == address {
			return true
		}
	}
	return false
}

// Keeps running's mounts, in place of an earlier registry of the same Sidecar.
func (self *DaemonGitHttp) keep(running *Sidecar, mounts *EvsMounts) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, network := range self.networks {
		if network.running == running {
			network.mounts = mounts
			return
		}
	}
	self.networks = append(self.networks, &daemonGitHttpNetwork{running: running, mounts: mounts})
}

// The networks whose evs clients stand, the closed ones forgotten.
func (self *DaemonGitHttp) standing() []daemonGitHttpNetwork {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := self.networks[:0]
	standing := []daemonGitHttpNetwork{}
	for _, network := range self.networks {
		if network.mounts.workerCtx.Err() != nil {
			continue
		}
		kept = append(kept, network)
		standing = append(standing, *network)
	}
	clear(self.networks[len(kept):])
	self.networks = kept
	return standing
}

// Whether any network's mount names a directory.
func (self *DaemonGitHttp) anyMount() bool {
	for _, network := range self.standing() {
		for _, mount := range network.mounts.List() {
			if mount.Dir != "" {
				return true
			}
		}
	}
	return false
}

// The mount of repoId that names a directory: an implicit one has no listener (§11.11).
func (self *DaemonGitHttp) find(repoId Id) (*EvsMounts, *EvsLocalRepo, bool) {
	for _, network := range self.standing() {
		if mount, ok := network.mounts.Get(repoId); ok && mount.Dir != "" {
			return network.mounts, mount, true
		}
	}
	return nil, nil, false
}

// The certificate off loopback, for the local address the client reached.
func (self *DaemonGitHttp) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello.Conn == nil {
		return nil, ErrTlsCertificateNames
	}
	arrived, err := netip.ParseAddrPort(hello.Conn.LocalAddr().String())
	if err != nil {
		return nil, ErrTlsCertificateNames
	}
	return self.deviceCertificate(arrived.Addr().Unmap().String())
}

// The device's certificate for name, of the first network served.
func (self *DaemonGitHttp) deviceCertificate(name string) (*tls.Certificate, error) {
	networks := self.standing()
	if len(networks) == 0 {
		return nil, ErrDaemonGitHttpNoMount
	}
	return networks[0].running.TlsDeviceCertificate([]string{name})
}

// The listener Serve opened, nil before.
func (self *DaemonGitHttp) openListener() *DaemonLocalListener {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.listener
}
