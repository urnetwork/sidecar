//go:build !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"slices"
	"testing"
)

// The two lines a caller sends at once, its hello and its one call, as DaemonHello.First has them sent.
func testHelloWithCall(t *testing.T, mode string, method string, params string) []byte {
	t.Helper()
	hello, err := encodeDaemonHello(&DaemonHello{Mode: mode, Version: testDaemonVersion})
	if err != nil {
		t.Fatal(err)
	}
	call, err := json.Marshal(&daemonRpcRequest{JsonRpc: "2.0", Id: json.RawMessage("1"), Method: method, Params: json.RawMessage(params)})
	if err != nil {
		t.Fatal(err)
	}
	return append(append(hello, call...), '\n')
}

// A hook sends its event with its hello and leaves once its time is up (§16.7; REC-6). Here it has left before the daemon
// takes its session, as before a busy one: the event is taken whole all the same. A call of a control session is not,
// since nobody is left for its answer.
func TestDaemonTakesTheEventOfAHookThatLeft(t *testing.T) {
	started := startTestDaemon(t, nil)
	took := []string{}
	if err := started.daemon.RegisterMethod(&DaemonMethod{Name: daemonHookMethod, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		took = append(took, call.Hello.Mode+" "+string(call.Params))
		return nil, nil
	}}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", filepath.Join(shortTestDirectory(t), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, mode := range []string{DaemonModeHook, DaemonModeControl} {
		caller, err := net.Dial("unix", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := caller.Write(testHelloWithCall(t, mode, daemonHookMethod, `{"byte_count":7}`)); err != nil {
			t.Fatal(err)
		}
		if err := caller.Close(); err != nil {
			t.Fatal(err)
		}
		session, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		// returns once the session is over
		started.daemon.serve(session)
	}
	if want := []string{DaemonModeHook + ` {"byte_count":7}`}; !slices.Equal(took, want) {
		t.Errorf("the daemon took %q of the callers that left, not %q", took, want)
	}
}

// The enclave's container socket takes the event of a hook that left before its hello was answered, as the daemon does.
func TestEnclaveContainerSocketTakesTheEventOfAHookThatLeft(t *testing.T) {
	test := newEnclaveSocketTest(t, nil, nil)
	hook, socket := net.Pipe()
	test.setPeer(socket, enclaveSocketTestPeer(enclaveSocketTestHook))
	done := make(chan error, 1)
	// admitted as Serve admits it
	test.socket.stateLock.Lock()
	test.socket.sessionCount += 1
	test.socket.stateLock.Unlock()
	place := &enclaveContainerSessionPlace{socket: test.socket}
	go func() {
		defer socket.Close()
		defer place.leave()
		done <- test.socket.serveConn(context.Background(), socket, place)
	}()
	hello, err := json.Marshal(map[string]any{"ur_local": daemonLocalProtocol, "mode": DaemonModeHook, "version": "v-test", "harness": "claude"})
	if err != nil {
		t.Fatal(err)
	}
	call := []byte(`{"jsonrpc":"2.0","id":1,"method":"` + enclaveContainerHookMethod + `","params":{"payload":"synthetic"}}`)
	// taken in one read, after which the socket's answer has no reader
	if _, err := hook.Write(slices.Concat(hello, []byte("\n"), call, []byte("\n"))); err != nil {
		t.Fatal(err)
	}
	hook.Close()
	<-done
	if !slices.Equal(test.host.dispatched, []string{enclaveContainerHookMethod}) {
		t.Errorf("the daemon took %q of the hook that left", test.host.dispatched)
	}
}
