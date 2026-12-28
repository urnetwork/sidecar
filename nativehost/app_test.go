//go:build !js && !android && !sidecar_http && !ios_extension && (!ios || macos) && (!sdk_mobile_bind || macos || (darwin && !ios))

package nativehost

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Where the desk of the test keeps its paired browsers, under one name.
type testAppStore struct {
	name  string
	value []byte
}

func (self *testAppStore) Get(name string) ([]byte, error) {
	if self.value == nil || self.name != name {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return self.value, nil
}

func (self *testAppStore) Put(name string, value []byte) error {
	self.name, self.value = name, value
	return nil
}

// The program as the browser started it with arguments, asked messages one after the other: its answers, and how it ended
// once the browser closed its stream.
func testAppHost(t *testing.T, args *AppHostArgs, messages ...string) ([]map[string]any, error) {
	t.Helper()
	stdin, browserEnd := io.Pipe()
	browserStart, stdout := io.Pipe()
	args.Stdin, args.Stdout = stdin, stdout
	ended := make(chan error, 1)
	go func() {
		err := RunAppHost(t.Context(), args)
		stdin.Close()
		stdout.Close()
		ended <- err
	}()
	answers := []map[string]any{}
	for _, message := range messages {
		if err := WriteFrame(browserEnd, []byte(message)); err != nil {
			break
		}
		frame, err := ReadFrame(browserStart, MaxFrameByteCount)
		if err != nil {
			break
		}
		answer := map[string]any{}
		if err := json.Unmarshal(frame, &answer); err != nil {
			t.Fatal(err)
		}
		answers = append(answers, answer)
	}
	browserEnd.Close()
	if rest, err := io.ReadAll(browserStart); err != nil || len(rest) != 0 {
		t.Fatalf("the program said more than it was asked: %q %v", rest, err)
	}
	return answers, <-ended
}

// The Mac app's way: the program that the browser starts relays to the app that runs, for our extension alone, says so where
// the app is closed, and the extension can't pass for another one.
func TestAppHostRelaysToTheApp(t *testing.T) {
	// a socket's path has about 100 bytes, which a test's own folder can fill
	folder, err := os.MkdirTemp("", "ur")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(folder) })
	store := &testAppStore{}
	network := &sidecar.MailBrowserNetwork{
		Id: sidecar.Id{5}, Name: "lee", Store: store,
		Mail: func() (sidecar.MailBrowserClient, error) { return nil, errors.New("this test's network has no vault") },
		Open: func() bool { return true },
		WhileOpen: func(ctx context.Context, done <-chan struct{}) (context.Context, func()) {
			return context.WithCancel(ctx)
		},
	}
	desk := sidecar.NewMailBrowserDesk(&sidecar.MailBrowserDeskArgs{
		Networks: func() []*sidecar.MailBrowserNetwork { return []*sidecar.MailBrowserNetwork{network} },
		Ask:      func(ctx context.Context, prompt *sidecar.PersonUnlockPrompt) error { return nil },
	})
	ids, err := PublishedIds()
	if err != nil {
		t.Fatal(err)
	}
	extension := ids.Chrome[0]
	opened := 0
	ask := func(caller string, messages ...string) ([]map[string]any, error) {
		return testAppHost(t, &AppHostArgs{
			Arguments: []string{chromeOriginPrefix + caller + "/"}, Folder: folder, OpenApp: func() error { opened += 1; return nil },
		}, messages...)
	}
	result := func(answer map[string]any) map[string]any {
		t.Helper()
		found, ok := answer["result"].(map[string]any)
		if !ok {
			t.Fatalf("no result: %v", answer)
		}
		return found
	}

	state := `{"jsonrpc":"2.0","id":1,"method":"` + sidecar.DaemonMethodMailBrowserState + `","params":{"extension":"someone else"}}`
	closed, err := ask(extension, state, `{"jsonrpc":"2.0","id":2,"method":"`+sidecar.MailBrowserOpenAppMethod+`"}`)
	if err != nil || len(closed) != 2 || result(closed[0])["text"] != sidecar.MailBrowserTextAppClosed || result(closed[1])["opened"] != true || opened != 1 {
		t.Fatalf("a closed app: %v %v", closed, err)
	}
	if answers, err := ask("abcdefghijklmnopabcdefghijklmnop", state); err == nil || len(answers) != 0 {
		t.Fatalf("another extension was answered: %v", answers)
	}

	check := checkAppPeer
	if runtime.GOOS != "darwin" {
		// only the Mac's app serves browsers itself, and its call names who asks
		check = func(conn net.Conn) error { return nil }
	}
	server, err := newAppServer(&AppServeArgs{Desk: desk, Folder: folder}, check)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := server.listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- server.serve(ctx, listener) }()
	asked, err := ask(extension, `{"jsonrpc":"2.0","id":1,"method":"`+sidecar.DaemonMethodMailBrowserPair+`","params":{"extension":"someone else"}}`)
	if err != nil || len(asked) != 1 || result(asked[0])["state"] != sidecar.MailBrowserWaiting {
		t.Fatalf("the app didn't answer: %v %v", asked, err)
	}
	list, err := desk.Browsers(network.Id)
	if err != nil || len(list.Waiting) != 1 || list.Waiting[0].Name != "Google Chrome" {
		t.Fatalf("who asks through the app: %+v %v", list, err)
	}
	if err := desk.Allow(t.Context(), network.Id, list.Waiting[0].Id, nil); err != nil {
		t.Fatal(err)
	}
	kept := struct {
		Browsers []struct {
			Extension string `json:"extension"`
		} `json:"browsers"`
	}{}
	if err := json.Unmarshal(store.value, &kept); err != nil || len(kept.Browsers) != 1 || kept.Browsers[0].Extension != extension {
		t.Fatalf("the extension named itself: %s %v", store.value, err)
	}
	refused, err := ask(extension, `{"jsonrpc":"2.0","id":7,"method":"vault.list"}`)
	if err != nil || len(refused) != 1 || refused[0]["error"] == nil {
		t.Fatalf("a method beside the browsers' was relayed: %v %v", refused, err)
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}
