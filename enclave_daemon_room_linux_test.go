//go:build linux && ur_enclave && !ios_extension && !sidecar_http && !android && !sdk_mobile_bind

// The daemon's agents role over the real container, in a room (enclave_container_room_linux_test.go): the order, the
// private socket and the Harness's way in are startUrEnclaveHarness's. The boot's evidence and the network that a room
// joins aren't here: they need the processor's report and a server.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/urnetwork/sidecar/protocol"
)

const enclaveRoomCallerEnv = "UR_TEST_ROOM_CALLER"

// This binary runs in the container as ur does there: it looks a name up, opens the container's socket and makes one call.
func TestEnclaveRoomCaller(t *testing.T) {
	version := os.Getenv(enclaveRoomCallerEnv)
	if version == "" {
		t.Skip("runs inside the container of TestEnclaveDaemonRunsInTheRoom")
	}
	lookup, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if addresses, err := (&net.Resolver{PreferGo: true}).LookupHost(lookup, "printer.home.example"); err != nil || !slices.Equal(addresses, []string{"100.80.1.4"}) {
		t.Errorf("a name of the network: %v, %v", addresses, err)
	}
	conn, err := net.Dial("unix", DefaultEnclaveContainerSocketSettings().MountPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	encoder, decoder := json.NewEncoder(conn), json.NewDecoder(conn)
	for _, line := range []map[string]any{
		{"ur_local": 1, "version": version, "mode": DaemonModeMcp},
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "from the container"}},
	} {
		answer := map[string]any{}
		if err := encoder.Encode(line); err != nil {
			t.Fatal(err)
		}
		if err := decoder.Decode(&answer); err != nil {
			t.Fatal(err)
		}
		if answer["error"] != nil {
			t.Fatalf("refused: %v", answer["error"])
		}
	}
	fmt.Println("answered")
}

// Answers a name's IPv4 address, and says that it has no other.
func testEnclaveRoomDns(ctx context.Context, query []byte) ([]byte, error) {
	message := &dnsmessage.Message{}
	if err := message.Unpack(query); err != nil {
		return nil, err
	}
	message.Response, message.Additionals = true, nil
	question := message.Questions[0]
	if question.Type == dnsmessage.TypeA && question.Name.String() == "printer.home.example." {
		message.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{100, 80, 1, 4}},
		}}
	}
	return message.Pack()
}

// The overlay's resolver as the enclave's own reaches it: it answers one question.
func dialTestEnclaveRoomDns(ctx context.Context, network string, address string) (net.Conn, error) {
	client, overlay := net.Pipe()
	go func() {
		defer overlay.Close()
		query := make([]byte, enclaveResolverTcpByteCount)
		count, err := overlay.Read(query)
		if err != nil {
			return
		}
		if answer, err := testEnclaveRoomDns(ctx, query[:count]); err == nil {
			_, _ = overlay.Write(answer)
		}
	}()
	return client, nil
}

func TestEnclaveDaemonRunsInTheRoom(t *testing.T) {
	settings := enclaveRoomSettings(t)
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settings.UrPath = program
	// as the daemon's own: a folder of its alone under /run, the socket's folder in it
	private, err := os.MkdirTemp("/run", "ur-enclave-daemon-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(private)
	settings.Socket.Path = filepath.Join(private, "container", "ur.sock")
	firewall := NewEnclaveHostFirewall(nil)
	if err := firewall.Install(t.Context(), &EnclaveFirewallPlan{TunInterface: "ur-room", Mode: EnclaveEgressNone}); err != nil {
		t.Fatal(err)
	}
	const version = "v-room"
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	host := newEnclaveSocketTestHost(t, runs, ProcessIdentity{})

	args := testEnclaveDaemonArgs(t)
	args.Clock = nil
	args.Settings = DefaultEnclaveDaemonSettings()
	args.Settings.LivenessInterval = 200 * time.Millisecond
	var stopping, loggedOut atomic.Bool
	args.Lifecycle = func(context.Context) (protocol.EnclaveState, error) {
		if stopping.Load() {
			return protocol.EnclaveState_ENCLAVE_STATE_STOPPING, nil
		}
		return protocol.EnclaveState_ENCLAVE_STATE_RUNNING, nil
	}
	args.Logout = func(context.Context) error {
		loggedOut.Store(true)
		return nil
	}
	public := args.Joined.SshHostKey.Public().(ed25519.PublicKey)
	args.Agents.StartSSH = func(ctx context.Context, address netip.Addr, signer *EnclaveHostKeySigner) (*EnclaveDaemonService, error) {
		socket, err := ListenEnclaveHostKey(ctx, signer, nil)
		if err != nil {
			return nil, err
		}
		client, err := NewEnclaveHostKeyClient(socket.Path, socket.PublicKey, nil)
		if err != nil {
			socket.Close()
			return nil, err
		}
		if !bytes.Equal(client.Public().(ed25519.PublicKey), public) {
			t.Error("another host key")
		}
		done := make(chan struct{})
		return &EnclaveDaemonService{Done: done, Close: func() {
			socket.Close()
			close(done)
		}}, nil
	}
	var container *EnclaveContainer
	role := &enclaveHarnessRole{}
	args.Agents.StartHarness = func(ctx context.Context, address netip.Addr, _ func(context.Context) (*EnclaveDaemonSponsorSettings, error)) (*EnclaveDaemonService, error) {
		made, err := NewEnclaveContainer(&EnclaveContainerArgs{Settings: settings, Role: EnclaveContainerRoleAgents, Firewall: firewall})
		if err != nil {
			return nil, err
		}
		container = made
		socket, err := NewEnclaveContainerSocket(&EnclaveContainerSocketArgs{Settings: settings.Socket, Version: version, Container: container, Host: host})
		if err != nil {
			return nil, err
		}
		listener, err := socket.Listen()
		if err != nil {
			return nil, err
		}
		if err := container.Start(ctx); err != nil {
			listener.Close()
			return nil, err
		}
		supervisorDone, err := container.SupervisorDone()
		if err != nil {
			listener.Close()
			return nil, err
		}
		serve, cancel := context.WithCancel(ctx)
		resolver := newEnclaveResolver(serve, &enclaveResolverArgs{
			Route: func() (*WebFetchEnclaveRoute, error) { return nil, ErrEnclaveEgressNotApplied },
			Private: func() *EnclaveResolverPrivate {
				return &EnclaveResolverPrivate{Resolver: netip.MustParseAddrPort("100.80.0.1:53"), Zones: []string{"home.example"}}
			},
			Dial: dialTestEnclaveRoomDns,
		})
		network := container.Plan().Network
		named, err := resolver.Listen(serve, netip.AddrPortFrom(network.HostPrefix.Addr(), uint16(network.DnsPort)), network.ContainerAddress)
		if err != nil {
			cancel()
			listener.Close()
			return nil, err
		}
		served := make(chan struct{})
		go func() {
			defer close(served)
			socket.Serve(serve, listener)
		}()
		stopRole, err := role.start(&enclaveHarnessService{
			ctx: serve, container: container, mark: func() {}, check: func(context.Context) error { return nil },
		})
		if err != nil {
			cancel()
			return nil, err
		}
		return &EnclaveDaemonService{Done: supervisorDone, Dependencies: []<-chan struct{}{served, named.Done}, Close: func() {
			cancel()
			<-served
			<-named.Done
			resolver.Close()
			stopRole()
			stop, finish := context.WithTimeout(context.Background(), settings.StopTimeout)
			defer finish()
			if err := container.Stop(stop); err != nil {
				t.Errorf("the container doesn't stop: %v", err)
			}
		}}, nil
	}

	daemon, err := NewEnclaveDaemon(args)
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- daemon.Run(t.Context()) }()
	for end := time.Now().Add(time.Minute); daemon.Readiness() != (EnclaveReadiness{HarnessServing: true, CardsTakenOver: true}); time.Sleep(50 * time.Millisecond) {
		select {
		case err := <-ended:
			t.Fatalf("the daemon ended: %v", err)
		default:
		}
		if time.Now().After(end) {
			t.Fatalf("the daemon isn't ready: %+v", daemon.Readiness())
		}
	}

	// the Harness's way in, and from there ur's way out: the private socket, whose peer the kernel names
	var out bytes.Buffer
	script := fmt.Sprintf("%s=%s %s -test.run='^TestEnclaveRoomCaller$' -test.v 2>&1", enclaveRoomCallerEnv, version, settings.UrMountPath)
	process, err := role.Exec(t.Context(), &EnclaveContainerExec{User: "root", Argv: []string{"/bin/bash", "-c", script}, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatal(err)
	}
	if code, err := process.Wait(); err != nil || code != 0 || !strings.Contains(out.String(), "answered") {
		t.Errorf("ur in the container: %d %v %s", code, err, out.String())
	}
	if calls := host.took(); len(calls) != 1 || calls[0].tool != "from the container" || !calls[0].tainted {
		t.Errorf("what the daemon was asked: %+v", calls)
	}
	// from outside, even the daemon's own user is no caller there
	if conn, err := net.Dial("unix", settings.Socket.Path); err != nil {
		t.Error(err)
	} else {
		fmt.Fprintf(conn, `{"ur_local":1,"version":%q,"mode":"mcp"}`+"\n", version)
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if n, err := conn.Read(make([]byte, 1)); err == nil {
			t.Errorf("a caller outside the container was answered: %d", n)
		}
		conn.Close()
	}

	// the network's stop ends the container with the daemon
	stopping.Store(true)
	select {
	case err := <-ended:
		if err != nil {
			t.Errorf("the daemon ended: %v", err)
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("the daemon doesn't stop")
	}
	if mounted, err := enclaveContainerMounted(container.plan.RootPath); err != nil || mounted || !loggedOut.Load() {
		t.Errorf("after the stop: its root mounted %v %v, logged out %v", mounted, err, loggedOut.Load())
	}
	if _, err := container.runningLeader(); err == nil {
		t.Error("the container still runs")
	}
	if installed, err := firewall.Installed(); err != nil || len(installed.Containers) != 0 {
		t.Errorf("after the stop: the firewall holds %+v, %v", installed, err)
	}
}
