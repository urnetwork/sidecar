//go:build !wasip1

package ur

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"slices"
	"testing"
	"time"
)

// Lets calls go out without a Go app around them; the test answers them itself.
func testInGoApp(t *testing.T) {
	inGoApp = true
	t.Cleanup(func() { inGoApp = false })
}

// The one open call of that name, waiting until it is out.
func testOpenCall(t *testing.T, name string) *openCall {
	t.Helper()
	guard := time.After(10 * time.Second)
	for {
		openCalls.stateLock.Lock()
		found := []*openCall{}
		for _, call := range openCalls.idCalls {
			if call.name == name {
				found = append(found, call)
			}
		}
		openCalls.stateLock.Unlock()
		if len(found) == 1 {
			return found[0]
		}
		select {
		case <-guard:
			t.Fatalf("%d open calls named %s", len(found), name)
		default:
		}
	}
}

func testAnswer(call *openCall, code int32, head any, content []byte) {
	headBytes, _ := json.Marshal(head)
	answer := binary.LittleEndian.AppendUint32(nil, uint32(len(headBytes)))
	answerCall(call.id, code, slices.Concat(answer, headBytes, content))
}

func TestCallsAnswerOutsideOfAGoApp(t *testing.T) {
	if _, _, err := ReadFile("notes/list.txt"); !errors.Is(err, ErrNotGoApp) {
		t.Fatalf("read: %v", err)
	}
	if _, err := ListenTls("tls/443/notes"); !errors.Is(err, ErrNotGoApp) {
		t.Fatalf("listen: %v", err)
	}
	if _, err := SendMail(context.Background(), &Mail{To: []string{"kim@mail.example"}}); !errors.Is(err, ErrNotGoApp) {
		t.Fatalf("mail: %v", err)
	}
}

func TestEachCodeIsItsOwnError(t *testing.T) {
	call := &openCall{name: "evs.read", thing: "notes/list.txt"}
	for _, c := range []struct {
		code int32
		want error
	}{
		{codeRefused, ErrRefused}, {codeNotFound, fs.ErrNotExist}, {codeConflict, ErrConflict}, {codeTooMuch, ErrTooMuch},
		{codeOffline, ErrOffline}, {codeCannotListen, ErrCannotListen}, {codeInvalid, ErrInvalid}, {codeClosed, fs.ErrClosed},
		{codeFailed, ErrFailed}, {codeUncertain, ErrUncertain}, {codeNewerApp, ErrFailed}, {codeEngineTooMuch, ErrTooMuch}, {99, ErrFailed},
	} {
		_, err := call.read(&answer{code: c.code}, nil)
		if !errors.Is(err, c.want) {
			t.Errorf("code %d answers %v, not %v", c.code, err, c.want)
		}
	}
	head := []byte(`{"message":"a page can't publish","devices":["studio","mini"]}`)
	content := append(binary.LittleEndian.AppendUint32(nil, uint32(len(head))), head...)
	_, err := call.read(&answer{code: codeCannotListen, content: content}, nil)
	failed := &Error{}
	if !errors.As(err, &failed) || !slices.Equal(failed.Devices, []string{"studio", "mini"}) ||
		err.Error() != "ur evs.read notes/list.txt: a page can't publish (studio, mini can)" {
		t.Fatalf("%v", err)
	}
}

func TestReadFileGivesTheVersionTheNextWriteIsMadeOn(t *testing.T) {
	testInGoApp(t)
	done := make(chan error, 1)
	go func() {
		content, version, err := ReadFile("notes/list.txt")
		if err == nil && (string(content) != "milk\n" || version != "7") {
			err = errors.New(string(content) + " at " + string(version))
		}
		if err == nil {
			version, err = WriteFile("notes/list.txt", []byte("milk\neggs\n"), version)
			if err == nil && !version.IsWaiting() {
				err = errors.New("the version waits: " + string(version))
			}
		}
		done <- err
	}()
	testAnswer(testOpenCall(t, "evs.read"), 0, map[string]any{"version": "7"}, []byte("milk\n"))
	testAnswer(testOpenCall(t, "evs.write"), 0, map[string]any{"version": "queued:00"}, nil)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestAContextEndsTheWaitAndTellsTheHost(t *testing.T) {
	testInGoApp(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := SendMail(ctx, &Mail{To: []string{"kim@mail.example"}, Text: "hello"})
		done <- err
	}()
	call := testOpenCall(t, "mail.send")
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	testAnswer(testOpenCall(t, "app.cancel"), 0, map[string]any{}, nil)
	// its late answer finds nobody, and harms nobody
	testAnswer(call, codeRefused, map[string]any{}, nil)
}

func TestAReadDeadlineLosesNoByte(t *testing.T) {
	testInGoApp(t)
	conn := newTlsConn(3, "tls/443/notes")
	read := func(size int) (string, error) {
		p := make([]byte, size)
		n, err := conn.Read(p)
		return string(p[:n]), err
	}
	done := make(chan error, 1)
	go func() {
		_, err := read(16)
		done <- err
	}()
	call := testOpenCall(t, "tls.read")
	// a server aborts a read so, before it takes the connection over
	conn.SetReadDeadline(time.Unix(1, 0))
	if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	testAnswer(call, 0, map[string]any{}, []byte("GET / HTTP/1.1"))
	if _, err := read(16); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a deadline that passed: %v", err)
	}
	conn.SetReadDeadline(time.Time{})
	if text, err := read(5); err != nil || text != "GET /" {
		t.Fatalf("%q %v", text, err)
	}
	if text, err := read(16); err != nil || text != " HTTP/1.1" {
		t.Fatalf("%q %v", text, err)
	}
	go func() {
		text, err := read(16)
		if text != "" {
			err = errors.New("read " + text)
		}
		done <- err
	}()
	testAnswer(testOpenCall(t, "tls.read"), 0, map[string]any{"end": true}, nil)
	if err := <-done; !errors.Is(err, io.EOF) {
		t.Fatalf("%v", err)
	}
}

func TestClosingEndsWhatWaits(t *testing.T) {
	testInGoApp(t)
	listener := &TlsListener{id: 1, address: "tls/443/notes", closed: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := listener.Accept()
		done <- err
	}()
	accepting := testOpenCall(t, "tls.accept")
	listener.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept: %v", err)
	}
	testAnswer(testOpenCall(t, "tls.close"), 0, map[string]any{}, nil)
	testAnswer(accepting, codeClosed, map[string]any{}, nil)

	conn := newTlsConn(2, "tls/443/notes")
	go func() {
		_, err := conn.Read(make([]byte, 1))
		done <- err
	}()
	reading := testOpenCall(t, "tls.read")
	conn.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read: %v", err)
	}
	testAnswer(testOpenCall(t, "tls.close"), 0, map[string]any{}, nil)
	testAnswer(reading, codeClosed, map[string]any{}, nil)
	if _, err := conn.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write: %v", err)
	}
}
