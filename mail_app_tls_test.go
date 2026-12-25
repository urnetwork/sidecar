//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !windows

package sidecar

// The TLS a mail app meets at the daemon's listeners (mail_app_tls.go).

import (
	"crypto/tls"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
)

// A connection a mail app at remote made.
type testMailAppConn struct {
	net.Conn
	remote string
}

// The mail app's address.
func (self *testMailAppConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(self.remote), Port: 50000}
}

// Both ends of a TCP connection over loopback, the app's first. Its buffers matter: where the server asks an app for
// another key share, each side writes at once, which hangs on net.Pipe.
func testMailAppSocket(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	near, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { near.Close() })
	far, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { far.Close() })
	return near, far
}

// The groups of a system's TLS library with no ML-KEM.
func testMailAppOldGroups() *tls.Config {
	return &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}, InsecureSkipVerify: true}
}

// What apps says of its network in short: each app's service, address and problem.
func testMailAppsTold(apps *MailAppTls, networkId Id) []string {
	told := []string{}
	for _, app := range apps.told(networkId) {
		told = append(told, app.Service+" "+app.Address+" "+app.Problem)
	}
	slices.Sort(told)
	return told
}

// Off loopback both of the daemon's listeners take TLS 1.3 alone, on X25519MLKEM768 wherever the app has it and on
// X25519 where it has not, and refuse the rest in the handshake, each refusal told to every network.
func TestDaemonMailTakesTls13WithTheNamedException(t *testing.T) {
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		settings.Listen = []string{"127.0.0.1"}
		// the OS picks the ports, so a run beside another never collides
		settings.Local.FirstPort = 0
	})
	clock := newTestMailCredentialClock(time.UnixMilli(int64(testMailImapBaseMillis)))
	network := newTestMailImapNetwork(t, clock, testMailId(0xa1), 1)
	imapd := started.daemon.MailImap()
	imapd.accounts = func() []*MailImapAccount { return []*MailImapAccount{network.account} }
	submission := started.daemon.MailSubmission()
	submission.accounts = func() []*MailSubmissionAccount {
		return []*MailSubmissionAccount{{NetworkId: network.account.NetworkId, Credential: network.account.Credential}}
	}
	if _, err := imapd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := submission.Start(); err != nil {
		t.Fatal(err)
	}
	served, _, _, err := EvsGitSelfSignedTls([]string{"192.0.2.7"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{}
	for service, listener := range map[DaemonLocalService]*DaemonLocalListener{DaemonLocalImap: imapd.openListener(), DaemonLocalSubmission: submission.openListener()} {
		// the listener's own config, on a certificate that needs no enrolled network
		config := listener.tlsConfig.Clone()
		config.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &served.Certificates[0], nil }
		for _, c := range []struct {
			name    string
			address string
			client  *tls.Config
			group   tls.CurveID
			alert   string
			problem string
		}{
			{name: "an app with ML-KEM", address: "192.0.2.21", client: &tls.Config{}, group: tls.X25519MLKEM768},
			{name: "an app with X25519 and the P curves", address: "192.0.2.22", client: testMailAppOldGroups(), group: tls.X25519},
			{name: "an app of TLS 1.2", address: "192.0.2.23", client: &tls.Config{MaxVersion: tls.VersionTLS12}, alert: "protocol version", problem: MailAppProblemOldTls},
			{name: "an app with the P curves alone", address: "192.0.2.24", client: &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384}},
				alert: "handshake failure", problem: MailAppProblemNoKeyExchange},
		} {
			func() {
				near, far := testMailAppSocket(t)
				handshake := make(chan error, 1)
				go func() {
					defer far.Close()
					handshake <- tls.Server(&testMailAppConn{Conn: far, remote: c.address}, config).HandshakeContext(t.Context())
				}()
				c.client.InsecureSkipVerify = true
				client := tls.Client(near, c.client)
				err := client.HandshakeContext(t.Context())
				if err != nil {
					// a server still waiting for this app ends too
					near.Close()
				}
				serverErr := <-handshake
				if c.alert != "" {
					if err == nil || !strings.Contains(err.Error(), c.alert) || serverErr == nil {
						t.Errorf("%s, %s: %v, and the server %v", service, c.name, err, serverErr)
					}
					want = append(want, string(service)+" "+c.address+" "+c.problem)
					return
				}
				if state := client.ConnectionState(); err != nil || serverErr != nil || state.Version != tls.VersionTLS13 || state.CurveID != c.group {
					t.Errorf("%s, %s: TLS %x on %v: %v, and the server %v", service, c.name, state.Version, state.CurveID, err, serverErr)
				}
			}()
		}
	}
	slices.Sort(want)
	// one that was taken is told of only once it signs in
	if told := testMailAppsTold(imapd.apps, network.account.NetworkId); !slices.Equal(told, want) {
		t.Errorf("told %q, not %q", told, want)
	}
}

// An app that signs in over X25519 alone is told to the network whose mail it opened, for reading and for sending; one
// with ML-KEM, one on loopback and a wrong password are not.
func TestMailAppWithoutPostQuantumIsToldToItsNetwork(t *testing.T) {
	reading, sending := newTestMailImapWorld(t, nil), newTestMailSubmissionWorld(t, nil)
	apps, err := NewMailAppTls(reading.clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	reading.server.apps, sending.server.apps = apps, apps
	served, _, _, err := EvsGitSelfSignedTls([]string{"192.0.2.7"}, reading.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	certificate := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &served.Certificates[0], nil }
	connect := func(fed *testMailImapListener, service DaemonLocalService, address string, client *tls.Config) net.Conn {
		near, far := testMailAppSocket(t)
		fed.offer(t, tls.Server(&testMailAppConn{Conn: far, remote: address}, apps.config(service, certificate)), false, true)
		return tls.Client(near, client)
	}
	signInImap := func(address string, client *tls.Config, password string) error {
		app := imapclient.New(connect(reading.fed, DaemonLocalImap, address, client), nil)
		defer app.Close()
		return app.Login(MailLocalCredentialUser, password).Wait()
	}
	network := reading.networks[0]
	if err := signInImap("192.0.2.21", &tls.Config{InsecureSkipVerify: true}, network.secret); err != nil {
		t.Fatalf("an app with ML-KEM: %v", err)
	}
	if err := signInImap("192.0.2.22", testMailAppOldGroups(), network.secret); err != nil {
		t.Fatalf("an app with X25519 alone: %v", err)
	}
	sender := smtp.NewClient(connect(sending.fed, DaemonLocalSubmission, "192.0.2.23", testMailAppOldGroups()))
	defer sender.Close()
	if err := sender.Auth(sasl.NewPlainClient("", MailLocalCredentialUser, sending.secret)); err != nil {
		t.Fatalf("a sending app with X25519 alone: %v", err)
	}
	sending.signedIn()
	for _, c := range []struct {
		networkId Id
		told      []string
	}{
		{networkId: network.account.NetworkId, told: []string{"imap 192.0.2.22 " + MailAppProblemClassical}},
		{networkId: testNetworkId, told: []string{"submission 192.0.2.23 " + MailAppProblemClassical}},
		{networkId: testMailId(0xa2), told: []string{}},
	} {
		if told := testMailAppsTold(apps, c.networkId); !slices.Equal(told, c.told) {
			t.Errorf("network %v is told %q, not %q", c.networkId, told, c.told)
		}
	}
	// the wrong password's cost passes on the clock the test moves
	refused := make(chan error, 1)
	go func() { refused <- signInImap("192.0.2.24", testMailAppOldGroups(), "a wrong password") }()
	select {
	case <-reading.moved.added:
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the wrong password costs nothing")
	}
	reading.moved.Advance(time.Minute)
	if err := <-refused; err == nil {
		t.Fatal("a wrong password signs in")
	}
	if told := testMailAppsTold(apps, network.account.NetworkId); len(told) != 1 {
		t.Errorf("a wrong password is told of as an app that signed in: %q", told)
	}
}

// An app that holds its session open past the day, as one in IDLE does, is told of for as long as it is connected, and
// for a day after what it did last.
func TestMailAppIsToldOfWhileItStaysConnected(t *testing.T) {
	world := newTestMailImapWorld(t, nil)
	apps, err := NewMailAppTls(world.clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.server.apps = apps
	served, _, _, err := EvsGitSelfSignedTls([]string{"192.0.2.7"}, world.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	near, far := testMailAppSocket(t)
	world.fed.offer(t, tls.Server(&testMailAppConn{Conn: far, remote: "192.0.2.22"},
		apps.config(DaemonLocalImap, func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &served.Certificates[0], nil })), false, true)
	app := imapclient.New(tls.Client(near, testMailAppOldGroups()), nil)
	defer app.Close()
	network := world.networks[0]
	if err := app.Login(MailLocalCredentialUser, network.secret).Wait(); err != nil {
		t.Fatal(err)
	}
	want := []string{"imap 192.0.2.22 " + MailAppProblemClassical}
	for _, c := range []struct {
		name string
		stay func() error
	}{
		{name: "a NOOP", stay: func() error { return app.Noop().Wait() }},
		{name: "a folder opened", stay: func() error { _, err := app.Select("INBOX", nil).Wait(); return err }},
		{name: "IDLE", stay: func() error {
			idle, err := app.Idle()
			if err != nil {
				return err
			}
			if err := idle.Close(); err != nil {
				return err
			}
			return idle.Wait()
		}},
	} {
		world.moved.Advance(DefaultMailAppTlsSettings().ToldDuration + time.Hour)
		if err := c.stay(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if told := testMailAppsTold(apps, network.account.NetworkId); !slices.Equal(told, want) {
			t.Errorf("25 h later, after %s, told %q, not %q", c.name, told, want)
		}
	}
	world.moved.Advance(DefaultMailAppTlsSettings().ToldDuration)
	if told := testMailAppsTold(apps, network.account.NetworkId); len(told) != 0 {
		t.Errorf("a day after what the app did last: %q", told)
	}
}

// What is told ends a day after an app's last connection and holds so many apps, a refused one never pushing out one
// that signed in.
func TestMailAppsToldAreBounded(t *testing.T) {
	clock := newTestMailCredentialClock(time.UnixMilli(int64(testMailImapBaseMillis)))
	settings := DefaultMailAppTlsSettings()
	settings.ToldMaxCount = 2
	apps, err := NewMailAppTls(clock, settings)
	if err != nil {
		t.Fatal(err)
	}
	networkId := testMailId(0xa1)
	apps.tell(mailAppKey{networkId: networkId, service: DaemonLocalImap, client: netip.MustParseAddr("192.0.2.20"), problem: MailAppProblemClassical})
	for _, address := range []string{"192.0.2.21", "192.0.2.22", "192.0.2.21", "192.0.2.23"} {
		clock.Advance(time.Second)
		apps.tell(mailAppKey{service: DaemonLocalImap, client: netip.MustParseAddr(address), problem: MailAppProblemOldTls})
	}
	if told, want := testMailAppsTold(apps, networkId), []string{"imap 192.0.2.20 " + MailAppProblemClassical, "imap 192.0.2.21 " + MailAppProblemOldTls,
		"imap 192.0.2.23 " + MailAppProblemOldTls}; !slices.Equal(told, want) {
		t.Fatalf("told %q, not %q", told, want)
	}
	clock.Advance(settings.ToldDuration - 2*time.Second)
	if told := testMailAppsTold(apps, networkId); len(told) != 2 || slices.Contains(told, "imap 192.0.2.20 "+MailAppProblemClassical) {
		t.Errorf("a day after the first app's connection: %q", told)
	}
	clock.Advance(2 * time.Second)
	if told := testMailAppsTold(apps, networkId); len(told) != 0 {
		t.Errorf("a day after the last connection: %q", told)
	}
	if _, err := NewMailAppTls(clock, &MailAppTlsSettings{ToldDuration: time.Hour}); err == nil {
		t.Error("settings with no bound are taken")
	}
}

// Each problem in words: whose app, what for, when, what is wrong and what helps, a newer daemon's problem too.
func TestMailAppConnectionText(t *testing.T) {
	for _, c := range []struct {
		app   *MailAppConnection
		words []string
	}{
		{app: &MailAppConnection{Service: "imap", Address: "192.0.2.22", Problem: MailAppProblemClassical, LastMillis: 1798104000000},
			words: []string{"192.0.2.22", "IMAP", "without post-quantum protection", "2026-12-24 09:20Z"}},
		{app: &MailAppConnection{Service: "submission", Address: "192.0.2.23", Problem: MailAppProblemOldTls}, words: []string{"192.0.2.23", "send mail", "refused", "TLS 1.2", "TLS 1.3"}},
		{app: &MailAppConnection{Service: "imap", Address: "2001:db8::24", Problem: MailAppProblemNoKeyExchange}, words: []string{"2001:db8::24", "refused", "X25519MLKEM768"}},
		{app: &MailAppConnection{Service: "imap", Address: "192.0.2.25", Problem: "another"}, words: []string{"192.0.2.25", "refused"}},
	} {
		text := c.app.Text()
		for _, words := range append(c.words, "Update that app") {
			if !strings.Contains(text, words) {
				t.Errorf("%s does not say %q: %q", c.app.Problem, words, text)
			}
		}
	}
}
