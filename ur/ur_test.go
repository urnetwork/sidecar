//go:build !wasip1

package ur

import (
	"context"
	"encoding/json"
	"errors"
	"go/build"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// A call as the test's app sees it.
type testCall struct {
	stream *wire.Stream
	// as "ur.evs read"
	name string
	args string
}

// Stands for the app around the file: each call goes to answer on a goroutine of its own.
func testApp(t *testing.T, answer func(app *wire.Pipe, call *testCall)) {
	type sent struct {
		frames []byte
		area   string
		stream uint32
	}
	var app *wire.Pipe
	toApp, toFile, done := make(chan *sent, 1024), make(chan []byte, 1024), make(chan struct{})
	file := wire.NewPipe(&wire.PipeSettings{Send: func(frames []byte) { toApp <- &sent{frames: frames} }})
	app = wire.NewPipe(&wire.PipeSettings{IsHost: true, Send: func(frames []byte) { toFile <- slices.Clone(frames) }})
	before, beforeOpen := host, testOpen
	host, inGoApp = file, true
	testOpen = func(area string, stream uint32) { toApp <- &sent{area: area, stream: stream} }
	waitGroup := sync.WaitGroup{}
	serve := func(area string, stream *wire.Stream) {
		head := &wire.RequestHead{}
		if err := wire.ReadHead(stream, head); err != nil {
			// it was given up before it was asked
			return
		}
		answer(app, &testCall{stream: stream, name: area + " " + head.Call, args: string(head.Args)})
	}
	waitGroup.Go(func() {
		for {
			select {
			case one := <-toApp:
				if one.area != "" {
					stream, err := app.Opened(one.stream)
					if stream == nil || err != nil {
						t.Errorf("opening a stream: %v", err)
						continue
					}
					waitGroup.Go(func() { serve(one.area, stream) })
				} else if err := app.Receive(one.frames); err != nil {
					t.Errorf("the app's end: %v", err)
				}
			case frames := <-toFile:
				if err := file.Receive(frames); err != nil {
					t.Errorf("the file's end: %v", err)
				}
			case <-done:
				return
			}
		}
	})
	t.Cleanup(func() {
		app.Close(net.ErrClosed)
		file.Close(net.ErrClosed)
		close(done)
		waitGroup.Wait()
		host, inGoApp, testOpen = before, false, beforeOpen
	})
}

func (self *testCall) done(t *testing.T, result any, content string) {
	resultBytes, err := json.Marshal(result)
	if err != nil {
		t.Error(err)
	}
	if err := wire.WriteMessage(self.stream, &wire.AnswerHead{Result: resultBytes}, []byte(content)); err != nil {
		t.Errorf("answering %s: %v", self.name, err)
	}
	self.stream.CloseWrite()
}

func (self *testCall) refuse(head *wire.AnswerHead) {
	wire.WriteMessage(self.stream, head, nil)
	self.stream.Close()
}

func TestCallsAnswerOutsideOfAGoApp(t *testing.T) {
	if _, _, err := ReadFile("notes/list.txt"); !errors.Is(err, ErrNotGoApp) {
		t.Errorf("read: %v", err)
	}
	if _, err := ListenTls("tls/443/notes"); !errors.Is(err, ErrNotGoApp) {
		t.Errorf("listen: %v", err)
	}
	if _, err := Watch("notes/"); !errors.Is(err, ErrNotGoApp) {
		t.Errorf("watch: %v", err)
	}
	if _, err := DialContext(t.Context(), "tcp", "example.com:443"); !errors.Is(err, ErrNotGoApp) {
		t.Errorf("dial: %v", err)
	}
}

func TestEachCodeIsItsOwnError(t *testing.T) {
	code := wire.Code(0)
	testApp(t, func(app *wire.Pipe, call *testCall) { call.refuse(&wire.AnswerHead{Code: code}) })
	for _, c := range []struct {
		code wire.Code
		want error
	}{
		{wire.CodeRefused, ErrRefused}, {wire.CodeNotFound, fs.ErrNotExist}, {wire.CodeConflict, ErrConflict}, {wire.CodeTooMuch, ErrTooMuch},
		{wire.CodeOffline, ErrOffline}, {wire.CodeCannotListen, ErrCannotListen}, {wire.CodeInvalid, ErrInvalid}, {wire.CodeClosed, fs.ErrClosed},
		{wire.CodeFailed, ErrFailed}, {wire.CodeUncertain, ErrUncertain}, {wire.CodeNewerApp, ErrNewerApp}, {99, ErrFailed},
	} {
		code = c.code
		if _, _, err := ReadFile("notes/list.txt"); !errors.Is(err, c.want) {
			t.Errorf("code %d answers %v, not %v", c.code, err, c.want)
		}
	}
}

func TestAnErrorSaysWhichDevicesCan(t *testing.T) {
	testApp(t, func(app *wire.Pipe, call *testCall) {
		call.refuse(&wire.AnswerHead{Code: wire.CodeCannotListen, Message: "a page can't publish", Devices: []string{"studio", "mini"}})
	})
	_, err := ListenTls("tls/443/notes")
	failed := &Error{}
	if !errors.As(err, &failed) || !slices.Equal(failed.Devices, []string{"studio", "mini"}) ||
		err.Error() != "ur tls.listen tls/443/notes: a page can't publish (studio, mini can)" {
		t.Errorf("%v", err)
	}
}

// A file larger than a stream's room goes out and comes back, and the version of the read is what the write is made on.
func TestReadFileGivesTheVersionTheNextWriteIsMadeOn(t *testing.T) {
	large := strings.Repeat("milk and eggs\n", 40_000)
	testApp(t, func(app *wire.Pipe, call *testCall) {
		switch call.name {
		case "ur.evs read":
			if call.args != `{"path":"notes/list.txt"}` {
				t.Errorf("it asked %s", call.args)
			}
			call.done(t, &wire.EvsVersionResult{Version: "7"}, large)
		case "ur.evs write":
			content, err := io.ReadAll(call.stream)
			if string(content) != large+"tea" || err != nil || call.args != `{"path":"notes/list.txt","version":"7"}` {
				t.Errorf("it wrote %d bytes with %s, %v", len(content), call.args, err)
			}
			call.done(t, &wire.EvsVersionResult{Version: "queued:00"}, "")
		default:
			t.Errorf("it called %s", call.name)
		}
	})
	content, version, err := ReadFile("notes/list.txt")
	if string(content) != large || version != "7" || err != nil {
		t.Fatalf("%d bytes at %s, %v", len(content), version, err)
	}
	if version, err = WriteFile("notes/list.txt", append(content, "tea"...), version); !version.IsWaiting() || err != nil {
		t.Errorf("%s, %v", version, err)
	}
}

// An app that has seen enough answers before it has the whole file and takes no more of it: the answer counts.
func TestAWriteIsRefusedBeforeItsEnd(t *testing.T) {
	testApp(t, func(app *wire.Pipe, call *testCall) {
		call.refuse(&wire.AnswerHead{Code: wire.CodeTooMuch, Message: "too large"})
	})
	if _, err := WriteFile("large", make([]byte, 40*1024*1024), ""); !errors.Is(err, ErrTooMuch) || !strings.HasSuffix(err.Error(), "too large") {
		t.Errorf("%v", err)
	}
}

func TestAContextEndsTheWaitAndTellsTheApp(t *testing.T) {
	asked, gone := make(chan struct{}), make(chan struct{})
	testApp(t, func(app *wire.Pipe, call *testCall) {
		close(asked)
		call.stream.WaitClosed()
		close(gone)
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := SendMail(ctx, &Mail{To: []string{"kim@mail.example"}, Text: "hello"})
		done <- err
	}()
	<-asked
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	<-gone
	if _, err := SendMail(ctx, &Mail{}); !errors.Is(err, context.Canceled) {
		t.Errorf("a context that is over: %v", err)
	}
}

// http.Serve on a published name: visitors come under the listener, one who stops reading holds up nobody, and Shutdown
// takes the name back (WASM-10, WASM-18).
func TestAServerOnAPublishedName(t *testing.T) {
	visits, takenBack := make(chan func(*wire.Stream), 8), make(chan struct{})
	testApp(t, func(app *wire.Pipe, call *testCall) {
		if call.name != "ur.tls listen" || call.args != `{"address":"tls/443/notes","audience":"link"}` {
			t.Errorf("it called %s with %s", call.name, call.args)
		}
		resultBytes, _ := json.Marshal(&wire.ListenResult{Url: "https://notes.home.example", Audience: AudienceMembers})
		wire.WriteMessage(call.stream, &wire.AnswerHead{Result: resultBytes}, nil)
		go func() {
			call.stream.WaitClosed()
			close(takenBack)
		}()
		for {
			select {
			case visit := <-visits:
				stream, err := app.OpenUnder(call.stream)
				if err != nil {
					t.Error(err)
					return
				}
				wire.WriteMessage(stream, &wire.VisitorHead{}, nil)
				go visit(stream)
			case <-takenBack:
				return
			}
		}
	})
	listener, err := (&ListenConfig{Audience: AudienceLink}).ListenTls(t.Context(), "tls/443/notes")
	if err != nil {
		t.Fatal(err)
	}
	if listener.Url() != "https://notes.home.example" || listener.Audience() != AudienceMembers || !listener.Expires().IsZero() {
		t.Errorf("%s, %s, %s", listener.Url(), listener.Audience(), listener.Expires())
	}
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/large" {
			writer.Write(make([]byte, 16*wire.CreditByteCount))
			return
		}
		io.WriteString(writer, "for "+request.RemoteAddr)
	})}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()

	stalled, answered := make(chan *wire.Stream, 1), make(chan string, 1)
	visits <- func(stream *wire.Stream) {
		io.WriteString(stream, "GET /large HTTP/1.1\r\nHost: notes.home.example\r\n\r\n")
		stalled <- stream
	}
	stalledStream := <-stalled
	visits <- func(stream *wire.Stream) {
		io.WriteString(stream, "GET / HTTP/1.1\r\nHost: notes.home.example\r\nConnection: close\r\n\r\n")
		answer, err := io.ReadAll(stream)
		if err != nil {
			t.Error(err)
		}
		answered <- string(answer)
	}
	if answer := <-answered; !strings.HasPrefix(answer, "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(answer, "\r\n\r\nfor visitor") {
		t.Errorf("the visitor got %q", answer)
	}
	stalledStream.Close()
	if err := server.Shutdown(t.Context()); err != nil {
		t.Error(err)
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("serving ended with %v", err)
	}
	<-takenBack
}

// A dialled connection has what modules expect of net's: addresses, half a close, and deadlines that lose no byte.
func TestADialledConnection(t *testing.T) {
	testApp(t, func(app *wire.Pipe, call *testCall) {
		if call.name != "ur.device dial" || call.args != `{"network":"tcp","address":"example.com:443"}` {
			t.Errorf("it called %s with %s", call.name, call.args)
		}
		resultBytes, _ := json.Marshal(&wire.DialResult{LocalAddress: "192.0.2.1:40000", RemoteAddress: "192.0.2.7:443"})
		wire.WriteMessage(call.stream, &wire.AnswerHead{Result: resultBytes}, []byte("welcome"))
		said, err := io.ReadAll(call.stream)
		if err != nil {
			t.Error(err)
		}
		call.stream.Write(said)
		call.stream.CloseWrite()
	})
	conn, err := DialContext(t.Context(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if remote, ok := conn.RemoteAddr().(*net.TCPAddr); !ok || remote.String() != "192.0.2.7:443" || conn.LocalAddr().String() != "192.0.2.1:40000" {
		t.Errorf("from %v to %v", conn.LocalAddr(), conn.RemoteAddr())
	}
	greeting := make([]byte, 7)
	if _, err := io.ReadFull(conn, greeting); err != nil || string(greeting) != "welcome" {
		t.Errorf("%q, %v", greeting, err)
	}
	// a server aborts a read so, and asks for the net.Error without unwrapping what is inside
	conn.SetReadDeadline(time.Unix(1, 0))
	_, err = conn.Read(greeting)
	if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a deadline that passed: %v", err)
	}
	conn.SetReadDeadline(time.Time{})
	io.WriteString(conn, "goodbye")
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Error(err)
	}
	if rest, err := io.ReadAll(conn); err != nil || string(rest) != "goodbye" {
		t.Errorf("%q, %v", rest, err)
	}
	if err := conn.Close(); err != nil {
		t.Error(err)
	}
	if _, err := conn.Read(greeting); !errors.Is(err, net.ErrClosed) {
		t.Errorf("after the close: %v", err)
	}
	if _, err := DialContext(t.Context(), "udp", "192.0.2.7:53"); err == nil || !strings.Contains(err.Error(), "unknown network udp") {
		t.Errorf("udp: %v", err)
	}
}

// The app is asked again only once the program took what came before, so it merges what piles up; the end has its reason
// (WASM-15).
func TestWatchTakesWhatChanged(t *testing.T) {
	asked := make(chan string, 8)
	next := make(chan *wire.WatchEvents)
	// as the app writes the folder
	written := "notes"
	testApp(t, func(app *wire.Pipe, call *testCall) {
		asked <- call.name + " " + call.args
		resultBytes, err := json.Marshal(&wire.WatchResult{Folder: written})
		if err != nil {
			t.Error(err)
		}
		wire.WriteMessage(call.stream, &wire.AnswerHead{Result: resultBytes}, nil)
		for {
			if err := wire.ReadHead(call.stream, &wire.WatchNext{}); err != nil {
				asked <- "over"
				return
			}
			asked <- "next"
			events := <-next
			if events == nil {
				call.stream.CloseWithCode(wire.CodeRefused)
				return
			}
			wire.WriteMessage(call.stream, events, nil)
		}
	})
	expect := func(want string) {
		t.Helper()
		if got := <-asked; got != want {
			t.Fatalf("the app was asked %q, not %q", got, want)
		}
	}
	watcher, err := Watch("notes/", Since("7.2"), SkipOwn)
	if err != nil {
		t.Fatal(err)
	}
	expect(`ur.evs watch {"folder":"notes/","since":"7.2","skipOwn":true}`)
	expect("next")
	next <- &wire.WatchEvents{Events: []*wire.WatchEvent{
		{Op: wire.WatchCreated, Path: "2026/may.txt", Version: "8.1"}, {Op: wire.WatchRemoved, Path: "old.txt", Version: "8.2"}, {Op: wire.WatchRescan, Version: "9"},
	}}
	for i, want := range []Event{{Path: "notes/2026/may.txt", Op: Created, Version: "8.1"}, {Path: "notes/old.txt", Op: Removed, Version: "8.2"}, {Op: Rescan, Version: "9"}} {
		if event := <-watcher.Events; *event != want {
			t.Errorf("event %d is %+v", i, event)
		}
		if i < 2 && len(asked) != 0 {
			t.Error("it asked for more before the program took what came")
		}
	}
	expect("next")
	if err := watcher.Err(); err != nil {
		t.Errorf("while it goes on: %v", err)
	}
	next <- nil
	if event, ok := <-watcher.Events; ok || !errors.Is(watcher.Err(), ErrRefused) {
		t.Errorf("after the permission was taken back: %+v, %v", event, watcher.Err())
	}

	// an evs path goes to the app as it is written, and the events have the app's own way of writing it
	written = "/evs/family/2026"
	if watcher, err = Watch(" ur://family//2026"); err != nil {
		t.Fatal(err)
	}
	expect(`ur.evs watch {"folder":" ur://family//2026"}`)
	expect("next")
	next <- &wire.WatchEvents{Events: []*wire.WatchEvent{{Op: wire.WatchCreated, Path: "may.txt", Version: "2"}}}
	if event := <-watcher.Events; event.Path != "/evs/family/2026/may.txt" {
		t.Errorf("%+v", event)
	}
	expect("next")
	watcher.Close()
	next <- &wire.WatchEvents{}
	expect("over")

	// in a folder that was opened its paths are below that folder
	written = "/evs/plum/team"
	folder := OpenRepoFolder("plum", "/team")
	watcher, err = folder.Watch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	expect(`ur.evs watch {"folder":"/evs/plum/team"}`)
	expect("next")
	next <- &wire.WatchEvents{Events: []*wire.WatchEvent{{Op: wire.WatchWritten, Path: "plan.txt", Version: "3", Own: true}}}
	if event := <-watcher.Events; *event != (Event{Path: "plan.txt", Op: Written, Version: "3", Own: true}) {
		t.Errorf("%+v", event)
	}
	expect("next")
	watcher.Close()
	if event, ok := <-watcher.Events; ok || watcher.Err() != nil {
		t.Errorf("after its own close: %+v, %v", event, watcher.Err())
	}
	next <- &wire.WatchEvents{}
	expect("over")

	// a context ends a watch whose events nobody takes
	ctx, cancel := context.WithCancel(t.Context())
	if watcher, err = folder.Watch(ctx); err != nil {
		t.Fatal(err)
	}
	expect(`ur.evs watch {"folder":"/evs/plum/team"}`)
	expect("next")
	next <- &wire.WatchEvents{Events: []*wire.WatchEvent{{Op: wire.WatchWritten, Path: "plan.txt", Version: "4"}}}
	cancel()
	for range watcher.Events {
	}
	if err := watcher.Err(); !errors.Is(err, context.Canceled) {
		t.Errorf("after its context: %v", err)
	}
	expect("over")
}

// Every Go app carries what this package imports, so it is the standard library and protocol/wire alone (§58.5): the network's
// engine in a file was measured at 61.7 MB.
func TestItImportsNoEngine(t *testing.T) {
	context := build.Default
	context.GOOS, context.GOARCH, context.CgoEnabled = "wasip1", "wasm", false
	for _, directory := range []string{".", "../protocol/wire"} {
		files, err := context.ImportDir(directory, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, importPath := range files.Imports {
			first, _, _ := strings.Cut(importPath, "/")
			if strings.Contains(first, ".") && !(directory == "." && strings.HasSuffix(importPath, "/protocol/wire")) {
				t.Errorf("%s imports %s", directory, importPath)
			}
		}
	}
}
