//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension

// The TLS a mail app on another computer gets of the daemon's IMAP and submission (D-MAIL-11, D-TRUST-8, D-TRUST-14,
// owner decisions 130, 821), and what the person is told of the apps that fall short of it.
//
//	taken     TLS 1.3 alone. X25519MLKEM768 wherever the app has it, even where its first key share is another's, since
//	          Go's server asks again for a post-quantum one; X25519 alone after it, the algorithm table's named
//	          exception, since most mail apps run on a system's TLS library that has no ML-KEM yet
//	refused   an app with no TLS 1.3, and one with neither group: the handshake ends with TLS's own alert
//	told      ur mail status names each app that signed in over X25519, to the network it signed in to, and each one
//	          refused, which never said whose mail it wanted, to every network that serves mail apps. By address,
//	          service and problem, the last time alone: a sign-in, or what an IMAP session did last, since an app may
//	          hold one open for days
//	bounds    ToldDuration and ToldMaxCount, in memory: a daemon that starts again hears of an app at its next
//	          connection. Refusals never push out an app that signed in, since any LAN host can be refused
//
// A loopback connection is plaintext and never told of. Safe for concurrent use.

package sidecar

import (
	"cmp"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// What is told of mail apps, and for how long.
type MailAppTlsSettings struct {
	// How long after it was last connected an app is told of: 24 h, so one that was updated is soon named no longer.
	ToldDuration time.Duration
	// The most apps told of that signed in, and the most refused, the one longest silent leaving first: 32 each.
	ToldMaxCount int
}

// The defaults, a fresh value each call.
func DefaultMailAppTlsSettings() *MailAppTlsSettings {
	return &MailAppTlsSettings{ToldDuration: 24 * time.Hour, ToldMaxCount: 32}
}

// One app told of. The network is zero for a refused one.
type mailAppKey struct {
	networkId Id
	service   DaemonLocalService
	client    netip.Addr
	problem   string
}

// See the file header.
type MailAppTls struct {
	clock    Clock
	settings *MailAppTlsSettings

	stateLock sync.Mutex
	// each app's last time
	appTimes map[mailAppKey]time.Time
}

// Nil clock: real time. Nil settings: DefaultMailAppTlsSettings.
func NewMailAppTls(clock Clock, settings *MailAppTlsSettings) (*MailAppTls, error) {
	if settings == nil {
		settings = DefaultMailAppTlsSettings()
	}
	if settings.ToldDuration <= 0 || settings.ToldMaxCount <= 0 {
		return nil, errors.New("mail apps: what is told of them is bounded by positive values")
	}
	return &MailAppTls{clock: clockOrReal(clock), settings: settings, appTimes: map[mailAppKey]time.Time{}}, nil
}

// The config of service's listener off loopback, on certificate's.
func (self *MailAppTls) config(service DaemonLocalService, certificate func(hello *tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		GetCertificate:   certificate,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			self.greeted(service, hello)
			// this config stands, and its handshake refuses the app with the alert for what it lacks
			return nil, nil
		},
	}
}

// An app's hello: told of where the config refuses it.
func (self *MailAppTls) greeted(service DaemonLocalService, hello *tls.ClientHelloInfo) {
	problem := ""
	switch {
	case !slices.Contains(hello.SupportedVersions, tls.VersionTLS13):
		problem = MailAppProblemOldTls
	case !slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768) && !slices.Contains(hello.SupportedCurves, tls.X25519):
		problem = MailAppProblemNoKeyExchange
	default:
		return
	}
	self.tell(mailAppKey{service: service, client: mailImapClient(hello.Conn), problem: problem})
}

// An app signed in to networkId's mail on conn: told of where its session rests on X25519 alone. Answers what is told,
// which a session that lasts tells again (stillSignedIn), nil for nothing. Nil tells nothing.
func (self *MailAppTls) signedIn(service DaemonLocalService, networkId Id, conn net.Conn) *mailAppKey {
	session, ok := conn.(*tls.Conn)
	if self == nil || !ok || session.ConnectionState().CurveID == tls.X25519MLKEM768 {
		return nil
	}
	key := &mailAppKey{networkId: networkId, service: service, client: mailImapClient(conn), problem: MailAppProblemClassical}
	self.tell(*key)
	return key
}

// The session signedIn answered key for goes on: told of as of now. Nil: nothing to tell.
func (self *MailAppTls) stillSignedIn(key *mailAppKey) {
	if self != nil && key != nil {
		self.tell(*key)
	}
}

// Keeps key's time, within the bounds.
func (self *MailAppTls) tell(key mailAppKey) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.expireWithLock(now)
	self.appTimes[key] = now
	refused := key.networkId == Id{}
	count := 0
	oldest := key
	for told, last := range self.appTimes {
		if (told.networkId == Id{}) != refused {
			continue
		}
		count++
		if last.Before(self.appTimes[oldest]) {
			oldest = told
		}
	}
	if self.settings.ToldMaxCount < count {
		delete(self.appTimes, oldest)
	}
}

// Drops what is past ToldDuration.
func (self *MailAppTls) expireWithLock(now time.Time) {
	for key, last := range self.appTimes {
		if self.settings.ToldDuration <= now.Sub(last) {
			delete(self.appTimes, key)
		}
	}
}

// The apps networkId is told of, the latest first.
func (self *MailAppTls) told(networkId Id) []*MailAppConnection {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.expireWithLock(self.clock.Now())
	apps := []*MailAppConnection{}
	for key, last := range self.appTimes {
		if key.networkId != networkId && key.networkId != (Id{}) {
			continue
		}
		apps = append(apps, &MailAppConnection{
			Service: string(key.service), Address: key.client.String(), Problem: key.problem, LastMillis: last.UnixMilli(),
		})
	}
	slices.SortFunc(apps, func(a *MailAppConnection, b *MailAppConnection) int {
		return cmp.Or(cmp.Compare(b.LastMillis, a.LastMillis), cmp.Compare(a.Address, b.Address), cmp.Compare(a.Service, b.Service),
			cmp.Compare(a.Problem, b.Problem))
	})
	return apps
}

// The mail apps on other computers that the person is told of for client's network, none while it serves no mail app.
func (self *Daemon) MailApps(client *MailClient) []*MailAppConnection {
	if _, ok := client.ImapAccount(); !ok {
		return nil
	}
	return self.MailImap().apps.told(client.networkId)
}
