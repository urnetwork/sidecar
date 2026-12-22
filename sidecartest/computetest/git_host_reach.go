//go:build !js

// How a client reaches FakeGitHost (git_host.go), each keeping the names and port 443 a real host would have, under the
// fake's own authority, on P-384:
//
//   - Go code: HttpClient, or DialContext and RootCAs;
//   - the product's own egress: Egress, a sidecar.ServiceEgressDialer, and FetchSession, the Resolve and DialPinned a
//     fetch or an import leaves by. A host answers one address of 203.0.113.0/24, RFC 5737's documentation space;
//   - a running device's own egress, which trusts the public roots alone: Overlay, by which each host is a name private
//     to the network, its key pinned as the person saw it;
//   - a real git client, or any program that takes a proxy: ClientEnv, whose environment sends its connections through a
//     CONNECT proxy that reaches this host alone (ProxyUrl, Dials) and trusts CaFile;
//   - a program in another network namespace or container: Listen on an address it can dial, with the names in its hosts
//     file and CaFile in its roots.
//
// Safe for concurrent use.

package computetest

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// One connection asked of the proxy or of an egress window.
type FakeGitDial struct {
	// What asked: "proxy", "egress", "fetch" or "overlay".
	By      string
	Address string
	// Set where it named a host the fake doesn't serve, which was refused.
	Refused bool
}

type fakeGitReach struct {
	host     *FakeGitHost
	listener net.Listener
	server   *http.Server
	caFile   string

	group sync.WaitGroup

	stateLock sync.Mutex
	closed    bool
	conns     map[net.Conn]bool
	dials     []*FakeGitDial
	windows   []*sidecar.ServiceEgressDialArgs
}

func newFakeGitReach(host *FakeGitHost) (*fakeGitReach, error) {
	self := &fakeGitReach{host: host, conns: map[net.Conn]bool{}, caFile: filepath.Join(host.dir, "authority.pem")}
	if err := os.WriteFile(self.caFile, host.CaPem(), 0o644); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	self.listener = listener
	self.server = &http.Server{Handler: http.HandlerFunc(self.serveProxy)}
	self.group.Add(1)
	go func() {
		defer self.group.Done()
		self.server.Serve(listener)
	}()
	return self, nil
}

func (self *fakeGitReach) close() {
	self.server.Close()
	conns := func() []net.Conn {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		conns := []net.Conn{}
		for conn := range self.conns {
			conns = append(conns, conn)
		}
		return conns
	}()
	for _, conn := range conns {
		conn.Close()
	}
	self.group.Wait()
}

// Logs a dial and answers whether the host is one the fake serves.
func (self *fakeGitReach) note(by string, address string) bool {
	served := self.host.https.handler(fakeGitHostOf(address)) != nil
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dials = append(self.dials, &FakeGitDial{By: by, Address: address, Refused: !served})
	return served
}

// Counts a tunnel for close to wait for; false once closed.
func (self *fakeGitReach) join() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false
	}
	self.group.Add(1)
	return true
}

// Keeps a conn for close to end; false once closed.
func (self *fakeGitReach) hold(conn net.Conn) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false
	}
	self.conns[conn] = true
	return true
}

func (self *fakeGitReach) release(conn net.Conn) {
	conn.Close()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.conns, conn)
}

// A CONNECT proxy that tunnels to the hosts the fake serves and refuses every other request.
func (self *fakeGitReach) serveProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "computetest: the git host's proxy takes CONNECT alone", http.StatusMethodNotAllowed)
		return
	}
	// a server's Close forgets a connection taken over
	if !self.join() {
		http.Error(w, "computetest: the git host is closed", http.StatusServiceUnavailable)
		return
	}
	defer self.group.Done()
	if !self.note("proxy", r.Host) {
		http.Error(w, fmt.Sprintf("%v: %q", ErrFakeHostUnserved, r.Host), http.StatusBadGateway)
		return
	}
	server, err := self.host.https.dialContext(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		server.Close()
		http.Error(w, "computetest: a proxy connection that can't be taken over", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		server.Close()
		return
	}
	if !self.hold(client) || !self.hold(server) {
		client.Close()
		server.Close()
		return
	}
	defer self.release(client)
	defer self.release(server)
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		io.Copy(server, buffered)
		server.Close()
	}()
	io.Copy(client, server)
	client.Close()
	<-sent
}

// Every connection asked of the proxy, an egress window or a fetch session, in order.
func (self *FakeGitHost) Dials() []*FakeGitDial {
	self.reach.stateLock.Lock()
	defer self.reach.stateLock.Unlock()
	dials := []*FakeGitDial{}
	for _, dial := range self.reach.dials {
		copied := *dial
		dials = append(dials, &copied)
	}
	return dials
}

// The pool that trusts the host's certificates and nothing else.
func (self *FakeGitHost) RootCAs() *x509.CertPool {
	return self.https.authority.rootPool
}

// The authority's certificate, PEM.
func (self *FakeGitHost) CaPem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: self.https.authority.root.Raw})
}

// A file of it, until Close.
func (self *FakeGitHost) CaFile() string {
	return self.reach.caFile
}

// Dials a host of a site, on any port; any other fails with ErrFakeHostUnserved.
func (self *FakeGitHost) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	return self.https.dialContext(ctx, network, address)
}

// A client of the sites' hosts alone, following no redirect.
func (self *FakeGitHost) HttpClient() *http.Client {
	return self.https.httpClient()
}

// The CONNECT proxy's address, for a program on this machine.
func (self *FakeGitHost) ProxyUrl() string {
	return "http://" + self.reach.listener.Addr().String()
}

// Serves every site on one more address, "203.0.113.7:443" in a test's own network or "127.0.0.1:0", and answers the
// address it took.
func (self *FakeGitHost) Listen(address string) (net.Addr, error) {
	return self.https.listen(address)
}

// What a program on this machine needs in its environment to reach the host as a real one, whether it is git, curl or a
// Go, Node or Python client that honors a proxy: the proxy, the authority, and for git no configuration of the
// machine's but these. token, where given, answers git's question for a password on any of the sites; empty leaves git
// with none, and it never prompts. Append it to an environment that has PATH and HOME.
func (self *FakeGitHost) ClientEnv(token string) []string {
	settings := [][2]string{
		{"http.proxy", self.ProxyUrl()},
		{"http.sslCAInfo", self.CaFile()},
		// an empty helper drops those configured before it
		{"credential.helper", ""},
	}
	if token != "" {
		settings = append(settings, [2]string{"credential.helper", `!f() { test "$1" = get && printf 'username=x-access-token\npassword=%s\n' "$FAKE_GIT_TOKEN"; }; f`})
	}
	env := []string{
		"HTTPS_PROXY=" + self.ProxyUrl(), "https_proxy=" + self.ProxyUrl(), "NO_PROXY=", "no_proxy=",
		"SSL_CERT_FILE=" + self.CaFile(), "CURL_CA_BUNDLE=" + self.CaFile(), "NODE_EXTRA_CA_CERTS=" + self.CaFile(), "REQUESTS_CA_BUNDLE=" + self.CaFile(),
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS=",
		"FAKE_GIT_TOKEN=" + token,
		"GIT_CONFIG_COUNT=" + strconv.Itoa(len(settings)),
	}
	for i, setting := range settings {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, setting[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, setting[1]))
	}
	return env
}

// A repository's address to clone from, at the first site.
func (self *FakeGitHost) CloneUrl(fullName string) string {
	return self.sites[0].webBase() + "/" + fullName + ".git"
}

// The address host answers at in an egress window: 203.0.113.<1-254>, drawn from its name.
func FakeGitAddr(host string) netip.Addr {
	digest := sha256.Sum256([]byte("computetest git host " + strings.ToLower(host)))
	return netip.AddrFrom4([4]byte{203, 0, 113, 1 + digest[0]%254})
}

// One window: names and dials that reach the host's listener alone.
type fakeGitWindow struct {
	host    *FakeGitHost
	by      string
	args    *sidecar.ServiceEgressDialArgs
	country string
}

// The dialer sidecar.NewServiceEgress takes, for a connection whose service is this host.
func (self *FakeGitHost) Egress() sidecar.ServiceEgressDialer {
	return &fakeGitEgress{host: self}
}

type fakeGitEgress struct {
	host *FakeGitHost
}

// A window as asked, its exit the one to pin or one drawn for the host.
func (self *fakeGitEgress) Session(ctx context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: a window without its arguments", ErrFakeGitArgs)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	copied := *args
	copied.Exclude = slices.Clone(args.Exclude)
	reach := self.host.reach
	reach.stateLock.Lock()
	defer reach.stateLock.Unlock()
	reach.windows = append(reach.windows, &copied)
	return &fakeGitWindow{host: self.host, by: "egress", args: &copied, country: args.Country}, nil
}

// What each egress window was asked, in order.
func (self *FakeGitHost) EgressWindows() []*sidecar.ServiceEgressDialArgs {
	self.reach.stateLock.Lock()
	defer self.reach.stateLock.Unlock()
	windows := []*sidecar.ServiceEgressDialArgs{}
	for _, window := range self.reach.windows {
		copied := *window
		copied.Exclude = slices.Clone(window.Exclude)
		windows = append(windows, &copied)
	}
	return windows
}

// The way a device's overlay reaches the host, for Sidecar.InstallServiceEgressOverlay: every host served is a name
// private to the network, on a machine that is no sidecar of it.
func (self *FakeGitHost) Overlay() sidecar.ServiceEgressOverlay {
	return &fakeGitOverlay{host: self}
}

type fakeGitOverlay struct {
	host *FakeGitHost
}

func (self *fakeGitOverlay) PrivateName(host string) bool {
	return self.host.https.handler(host) != nil
}

func (self *fakeGitOverlay) Resolve(ctx context.Context, host string) (netip.Addr, bool, error) {
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, false, err
	}
	if !self.PrivateName(host) {
		self.host.reach.note("overlay", host)
		return netip.Addr{}, false, fmt.Errorf("%w: %q", ErrFakeHostUnserved, host)
	}
	return FakeGitAddr(host), false, nil
}

func (self *fakeGitOverlay) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	hosts := self.host.https.hosts()
	i := slices.IndexFunc(hosts, func(host string) bool { return FakeGitAddr(host) == address.Addr() })
	if i < 0 {
		self.host.reach.note("overlay", address.String())
		return nil, fmt.Errorf("%w: %s", ErrFakeHostUnserved, address)
	}
	named := net.JoinHostPort(hosts[i], strconv.Itoa(int(address.Port())))
	self.host.reach.note("overlay", named)
	return self.host.https.dialContext(ctx, "tcp", named)
}

// The session one fetch or import leaves by: sidecar.FetchSession's three methods.
func (self *FakeGitHost) FetchSession() interface {
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
	DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error)
	Close() error
} {
	return &fakeGitWindow{host: self, by: "fetch", args: &sidecar.ServiceEgressDialArgs{}}
}

func (self *fakeGitWindow) Exit() (sidecar.Id, string) {
	if self.args.Egress != sidecar.AclComputeEgressAuto {
		return sidecar.Id{}, ""
	}
	if self.args.ClientId != nil {
		return *self.args.ClientId, self.country
	}
	for i := 1; ; i += 1 {
		clientId, err := sidecar.IdFromBytes(fakeBytes(self.host.seed, "git host egress exit "+strconv.Itoa(i), 16))
		if err != nil || !slices.Contains(self.args.Exclude, clientId) {
			return clientId, self.country
		}
	}
}

func (self *fakeGitWindow) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host = fakeGitHostOf(host)
	if self.host.https.handler(host) == nil {
		self.host.reach.note(self.by, host)
		return nil, fmt.Errorf("%w: %q", ErrFakeHostUnserved, host)
	}
	return []netip.Addr{FakeGitAddr(host)}, nil
}

func (self *fakeGitWindow) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	host = fakeGitHostOf(host)
	address := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if !self.host.reach.note(self.by, address) {
		return nil, fmt.Errorf("%w: %q", ErrFakeHostUnserved, host)
	}
	if !slices.Contains(addrs, FakeGitAddr(host)) {
		return nil, fmt.Errorf("%w: %s at none of %v", sidecar.ErrServiceEgressAddressRefused, host, addrs)
	}
	return self.host.https.dialContext(ctx, "tcp", address)
}

// Nothing to release: the listener outlives every window.
func (self *fakeGitWindow) Close() error {
	return nil
}
