//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// The daemon's git http front (evs_local_http_daemon.go).

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The daemon's git http opens at the first mount that names a directory and serves that mount alone: an implicit one
// opens no port and is not served beside it. The clone is told to ask ur for the credential, and the credential
// helper answers for this listener's port alone.
func TestDaemonGitHttpServesTheMountsOfDirectories(t *testing.T) {
	started := startTestDaemon(t, func(settings *DaemonSettings) {
		// the OS picks the port, so a run beside another never collides on --port's default
		settings.Local.FirstPort = 0
		settings.Listen = []string{"127.0.0.1"}
	})
	front := started.daemon.GitHttp()
	running, _ := newTlsTestSidecar(t, newTlsTestClock())
	receiver := newEvsTestReceiver(t, newEvsTestPublisher(t))
	if _, err := front.Serve(running, receiver.mounts); !errors.Is(err, ErrDaemonGitHttpNoMount) {
		t.Fatalf("an implicit mount alone: %v", err)
	}
	if listeners := started.daemon.LocalListeners(); len(listeners) != 0 || front.Answers("127.0.0.1:80") {
		t.Fatalf("an implicit mount opened %+v", listeners)
	}

	dir := receiver.clone()
	mount, err := receiver.mounts.Add(context.Background(), evsTestId("a folder's repo"), &EvsMountArgs{Dir: dir, AgentLabel: "agent one", Person: true})
	if err != nil {
		t.Fatal(err)
	}
	status, err := front.Serve(running, receiver.mounts)
	if err != nil {
		t.Fatal(err)
	}
	if status.Service != DaemonLocalGitHttp || status.LanExposed || len(status.Addresses) != 1 {
		t.Fatalf("the listener %+v", status)
	}
	if again, err := front.Serve(running, receiver.mounts); err != nil || again.Addresses[0] != status.Addresses[0] {
		t.Fatalf("a second call %+v %v", again, err)
	}
	_, port, err := net.SplitHostPort(status.Addresses[0])
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		status.Addresses[0]: true, "localhost:" + port: true, "127.0.0.1": false, "127.0.0.1:1": false,
		"192.0.2.10:" + port: false, "name.example:" + port: false,
	} {
		if got := front.Answers(host); got != want {
			t.Errorf("answers for %s: %t", host, got)
		}
	}

	base := "http://" + status.Addresses[0]
	get := func(mount *EvsLocalRepo, password string) int {
		request, err := http.NewRequest(http.MethodGet, base+EvsGitHttpPath(mount.RepoId)+"/info/refs?service=git-upload-pack", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.SetBasicAuth(EvsGitHttpUser, password)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response.StatusCode
	}
	if code := get(mount, mount.HttpPassword()); code != http.StatusOK {
		t.Errorf("the folder's mount answered %d", code)
	}
	if code := get(mount, receiver.mount.HttpPassword()); code != http.StatusUnauthorized {
		t.Errorf("another mount's secret answered %d", code)
	}
	if code := get(receiver.mount, receiver.mount.HttpPassword()); code != http.StatusUnauthorized {
		t.Errorf("an implicit mount answered %d", code)
	}

	if err := mount.ConfigureCredential(context.Background(), base); err != nil {
		t.Fatal(err)
	}
	for setting, want := range map[string]string{"helper": "ur", "useHttpPath": "true"} {
		if out, ok := evsTestGitWith(t, nil, "-C", dir, "config", "credential."+base+"."+setting); !ok || strings.TrimSpace(out) != want {
			t.Errorf("the clone's credential %s is %q", setting, out)
		}
	}
	if err := receiver.mount.ConfigureCredential(context.Background(), base); err != nil {
		t.Errorf("an implicit mount's: %v", err)
	}
}

// Off loopback the front's certificate is the device's for the address the client reached, whatever name it asks for,
// and Fingerprint is the pin a client compares.
func TestDaemonGitHttpCertificateIsTheDevicesForTheAddress(t *testing.T) {
	started := startTestDaemon(t, nil)
	front := started.daemon.GitHttp()
	if _, err := front.Fingerprint(); !errors.Is(err, ErrDaemonGitHttpNoMount) {
		t.Fatalf("a pin with no network: %v", err)
	}
	running, _ := newTlsTestSidecar(t, newTlsTestClock())
	receiver := newEvsTestReceiver(t, newEvsTestPublisher(t))
	front.keep(running, receiver.mounts)
	pin, err := front.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	certificate, err := front.certificate(&tls.ClientHelloInfo{ServerName: "chosen.example", Conn: &testGitHttpConn{Conn: server, local: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 17000}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(certificate.Leaf.DNSNames) != 0 || len(certificate.Leaf.IPAddresses) != 1 || certificate.Leaf.IPAddresses[0].String() != "192.0.2.10" {
		t.Errorf("the certificate names %v %v", certificate.Leaf.DNSNames, certificate.Leaf.IPAddresses)
	}
	if served, err := TlsCertificateFingerprint(certificate); err != nil || served != pin {
		t.Errorf("the pin %s, served %s %v", pin, served, err)
	}
	receiver.mounts.closeMounts()
	if _, err := front.Fingerprint(); !errors.Is(err, ErrDaemonGitHttpNoMount) {
		t.Errorf("a network whose evs client closed is still served: %v", err)
	}
}

// Off loopback a handshake ends on TLS 1.3 and X25519MLKEM768 or not at all, whatever else a client offers.
func TestDaemonGitHttpTakesPostQuantumTlsAlone(t *testing.T) {
	started := startTestDaemon(t, nil)
	front := started.daemon.GitHttp()
	running, _ := newTlsTestSidecar(t, newTlsTestClock())
	receiver := newEvsTestReceiver(t, newEvsTestPublisher(t))
	front.keep(running, receiver.mounts)
	for _, c := range []struct {
		name   string
		client *tls.Config
		served bool
	}{
		{name: "a client with ML-KEM", client: &tls.Config{}, served: true},
		{name: "a client whose TLS has X25519 and the P curves", client: &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}}},
		{name: "a client of TLS 1.2", client: &tls.Config{MaxVersion: tls.VersionTLS12}},
	} {
		func() {
			near, far := net.Pipe()
			defer near.Close()
			defer far.Close()
			served := make(chan error, 1)
			go func() {
				defer far.Close()
				served <- tls.Server(&testGitHttpConn{Conn: far, local: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 17000}}, front.tlsConfig()).HandshakeContext(t.Context())
			}()
			// the certificate is the device's own, which a pin stands for
			c.client.InsecureSkipVerify = true
			client := tls.Client(near, c.client)
			err := client.HandshakeContext(t.Context())
			near.Close()
			if serverErr := <-served; (err == nil) != c.served || c.served && serverErr != nil {
				t.Errorf("%s: %v, and the front %v", c.name, err, serverErr)
			}
			if state := client.ConnectionState(); c.served && (state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768) {
				t.Errorf("%s: TLS %x on %v", c.name, state.Version, state.CurveID)
			}
		}()
	}
}

// A connection that arrived at local.
type testGitHttpConn struct {
	net.Conn
	local net.Addr
}

// Where the connection arrived.
func (self *testGitHttpConn) LocalAddr() net.Addr { return self.local }

// A listener on every interface answers to the address a request's connection arrived at, which no bound address
// names, and to no other: not another address, and not a name a page rebound.
func TestLocalHttpOnEveryInterfaceAnswersTheAddressReached(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, c := range []struct {
		name  string
		bound net.IP
		want  int
	}{
		{name: "every interface", bound: net.IPv4zero, want: http.StatusOK},
		{name: "one address", bound: net.IPv4(127, 0, 0, 1), want: http.StatusMisdirectedRequest},
	} {
		local := &DaemonLocalListener{service: DaemonLocalGitHttp, listeners: []net.Listener{&testGitHttpListener{Listener: listener, bound: c.bound}}}
		port := strconv.Itoa(local.Port())
		handler := local.HttpHandler(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {}), nil, func(request *http.Request) bool { return true })
		for host, want := range map[string]int{
			"192.0.2.10": c.want, "192.0.2.10:" + port: c.want, "192.0.2.10:1": http.StatusMisdirectedRequest,
			"192.0.2.11:" + port: http.StatusMisdirectedRequest, "rebound.example:" + port: http.StatusMisdirectedRequest,
		} {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Host = host
			request = request.WithContext(context.WithValue(request.Context(), http.LocalAddrContextKey, net.Addr(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: local.Port()})))
			answered := httptest.NewRecorder()
			handler.ServeHTTP(answered, request)
			if answered.Code != want {
				t.Errorf("%s, Host %s: %d, want %d", c.name, host, answered.Code, want)
			}
		}
	}
}

// A listener that says it is bound to bound.
type testGitHttpListener struct {
	net.Listener
	bound net.IP
}

// The bound address, at the port that is really listened on.
func (self *testGitHttpListener) Addr() net.Addr {
	return &net.TCPAddr{IP: self.bound, Port: self.Listener.Addr().(*net.TCPAddr).Port}
}

// The clone a repo is mounted for runs git-lfs's agent on the mount's own network, which a daemon that hosts several needs
// named: no person is there to name it when git-lfs runs the agent.
func TestEvsMountsLfsAgentNamesItsNetwork(t *testing.T) {
	receiver := newEvsTestReceiver(t, newEvsTestPublisher(t))
	agentPath := filepath.Join(t.TempDir(), "ur")
	if err := receiver.mounts.SetLfsAgentPath(agentPath); err != nil {
		t.Fatal(err)
	}
	dir, repoId := receiver.clone(), evsTestId("a folder's repo")
	if _, err := receiver.mounts.Add(context.Background(), repoId, &EvsMountArgs{Dir: dir, AgentLabel: "agent one"}); err != nil {
		t.Fatal(err)
	}
	for setting, want := range map[string]string{
		"path": agentPath, "args": "lfs-agent --repo=" + receiver.mounts.client.NetworkId().String() + "/id:" + repoId.String(),
	} {
		if out, ok := evsTestGitWith(t, nil, "-C", dir, "config", "lfs.customtransfer.ur."+setting); !ok || strings.TrimSpace(out) != want {
			t.Errorf("the clone's git-lfs agent has %s %q, want %q", setting, out, want)
		}
	}
}
