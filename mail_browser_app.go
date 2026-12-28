//go:build !js && !android && !sidecar_http && !ios_extension && (!ios || macos) && (!sdk_mobile_bind || macos || (darwin && !ios))

// Burner in the person's web browser where an app holds the logins itself and runs no daemon: the Mac app (mail_browser.go
// has the rules, nativehost the browser's side of it).
//
//	the app       listens on a socket in the folder that its own programs alone share, the app group's container, and
//	              answers there what the extension asks, by the same desk that ur daemon has
//	the program   the app's own, started by the browser: it shows no window, says which extension the browser started it
//	              for, and passes each request to the app and each answer back. It keeps nothing
//
// Who asks is told by the extension's store: a program in macOS's sandbox can't read what started another one. The
// extension's id comes from the browser's own arguments, through the app's own program, and the system keeps others out of
// the folder. A secret takes the person's unlock here as everywhere.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/nativehost"
)

// The socket's name in the app's folder: short, since a socket's whole path has about 100 bytes.
const mailBrowserSocketName = "b.sock"

// The largest message either way, and how long a program that is there may take to say who asks.
const (
	mailBrowserMessageByteCount = 256 * 1024
	mailBrowserHelloTimeout     = 10 * time.Second
)

// How many programs of browsers are served at a time: each that waits for an unlock is one.
const mailBrowserConnMaxCount = 32

// The program's first message.
type mailBrowserHello struct {
	Extension string `json:"extension"`
}

// A request as the extension sends it, and nothing more.
type mailBrowserMessage struct {
	JsonRpc string          `json:"jsonrpc"`
	Id      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// The app's answer to the native host, in JSON-RPC's form.
type mailBrowserAnswer struct {
	JsonRpc string          `json:"jsonrpc"`
	Id      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *DaemonRpcError `json:"error,omitempty"`
}

// The browser that an extension's id names, as the person reads it: each store has its own.
func mailBrowserOfExtension(ids *nativehost.Ids, extension string) string {
	switch {
	case slices.Contains(ids.Firefox, extension):
		return "firefox"
	case slices.Index(ids.Chrome, extension) == 0:
		return "chrome"
	case slices.Contains(ids.Chrome, extension):
		return "msedge"
	}
	return ""
}

// Serves the browsers on a socket in folder until ctx ends: the app calls it once. A socket that an ended app left is
// replaced, and one that answers belongs to another copy of the app, which goes on serving.
func (self *MailBrowserDesk) ServeApp(ctx context.Context, folder string) error {
	path := filepath.Join(folder, mailBrowserSocketName)
	if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
		conn.Close()
		return errors.New("another copy of the app serves the browsers")
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return err
	}
	return self.serveApp(ctx, listener, checkMailBrowserPeer)
}

// Takes connections on the app's socket from the browser's native host, a bounded number at a time, until the context ends.
func (self *MailBrowserDesk) serveApp(ctx context.Context, listener net.Listener, check func(conn net.Conn) error) error {
	ids, err := nativehost.PublishedIds()
	if err != nil {
		listener.Close()
		return err
	}
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	slots := make(chan struct{}, mailBrowserConnMaxCount)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer conn.Close()
			if err := check(conn); err != nil {
				self.log.Warningf("[mail]a program that isn't the person's asked for logins: %s", err)
				return
			}
			self.serveAppConn(ctx, conn, ids)
		}()
	}
}

// Answers one program's requests, one at a time and in order, until its stream ends, which ends a prompt that it waits for.
func (self *MailBrowserDesk) serveAppConn(ctx context.Context, conn net.Conn, ids *nativehost.Ids) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { conn.Close() })
	helloRead := self.clock.AfterFunc(mailBrowserHelloTimeout, func() { conn.Close() })
	first, err := nativehost.ReadFrame(conn, mailBrowserMessageByteCount)
	helloRead()
	if err != nil {
		return
	}
	hello := &mailBrowserHello{}
	if err := json.Unmarshal(first, hello); err != nil {
		return
	}
	caller := &MailBrowserCaller{Program: mailBrowserOfExtension(ids, hello.Extension), Done: ctx.Done()}
	if caller.Program == "" {
		return
	}
	messages := make(chan []byte)
	go func() {
		defer cancel()
		for {
			message, err := nativehost.ReadFrame(conn, mailBrowserMessageByteCount)
			if err != nil {
				return
			}
			select {
			case messages <- message:
			case <-ctx.Done():
				return
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case message := <-messages:
			answer := self.answerApp(ctx, message, hello.Extension, caller)
			err := nativehost.WriteFrame(conn, answer)
			clear(answer)
			if err != nil {
				return
			}
		}
	}
}

// The answer to one message of the extension's.
func (self *MailBrowserDesk) answerApp(ctx context.Context, message []byte, extension string, caller *MailBrowserCaller) []byte {
	request := &mailBrowserMessage{}
	refuse := func(code int, text string) []byte {
		id := request.Id
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		encoded, err := json.Marshal(&mailBrowserAnswer{JsonRpc: "2.0", Id: id, Error: &DaemonRpcError{Code: code, Message: text}})
		if err != nil {
			return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}}`)
		}
		return encoded
	}
	if err := json.Unmarshal(message, request); err != nil || request.JsonRpc != "2.0" || len(request.Id) == 0 {
		return refuse(-32600, "invalid request")
	}
	if !slices.Contains(MailBrowserMethods(), request.Method) {
		return refuse(-32601, "the native host does not relay this method")
	}
	asked := &MailBrowserRequest{}
	if 0 < len(request.Params) {
		if err := json.Unmarshal(request.Params, asked); err != nil {
			return refuse(-32602, "invalid params")
		}
	}
	// the browser's word on which extension asks, in place of whatever the request says
	asked.Extension = extension
	if self.args.Use != nil {
		// the person asks: a keychain that the idle time closed opens, as for a call of ur daemon's
		self.args.Use(ctx)
	}
	reply, err := self.Serve(ctx, request.Method, asked, caller)
	if err != nil {
		return refuse(DaemonRpcFailed, "the app did not answer")
	}
	result := []byte{}
	if fill, ok := reply.(*MailBrowserFill); ok {
		result = fill.appendUnlocked(make([]byte, 0, fill.unlockedByteCount()))
		fill.clearUnlocked()
	} else if result, err = json.Marshal(reply); err != nil {
		return refuse(-32603, "internal error")
	}
	defer clear(result)
	// by hand, since encoding/json's own buffers would keep a secret
	answer := make([]byte, 0, len(result)+len(request.Id)+64)
	answer = append(append(append(answer, `{"jsonrpc":"2.0","id":`...), request.Id...), `,"result":`...)
	return append(append(answer, result...), '}')
}

// What the app's program is given by the browser that started it.
type MailBrowserAppHostArgs struct {
	// The program's own, without its name.
	Arguments []string
	Stdin     io.Reader
	Stdout    io.Writer
	// The folder that the app serves in (ServeApp).
	Folder string
	// Opens the app for the person who pressed so, nil for an app that can't.
	OpenApp func() error
}

// Relays the browser to the app until the browser's stream ends. A browser that is not asking for URnetwork's extension gets
// no byte.
func RunMailBrowserAppHost(ctx context.Context, args *MailBrowserAppHostArgs) error {
	ids, err := nativehost.PublishedIds()
	if err != nil {
		return err
	}
	extension := ids.Caller(args.Arguments)
	if extension == "" {
		return errors.New("the native host serves only URnetwork's extension")
	}
	relay := &mailBrowserAppRelay{args: args, extension: extension}
	defer relay.close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	messages := make(chan []byte)
	var readErr error
	go func() {
		defer cancel()
		for {
			message, err := nativehost.ReadFrame(args.Stdin, mailBrowserMessageByteCount)
			if err != nil {
				if !errors.Is(err, io.EOF) {
					readErr = err
				}
				return
			}
			select {
			case messages <- message:
			case <-ctx.Done():
				return
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return readErr
		case message := <-messages:
			answer := relay.answer(ctx, message)
			if answer == nil {
				continue
			}
			err := nativehost.WriteFrame(args.Stdout, answer)
			clear(answer)
			if err != nil {
				return err
			}
		}
	}
}

// The native host's side toward the app: which extension it speaks for and its connection, once opened.
type mailBrowserAppRelay struct {
	args      *MailBrowserAppHostArgs
	extension string
	// the app's end, dialed at the first request and again after it is lost
	conn net.Conn
}

// Drops the connection to the app, so that the next question opens a new one.
func (self *mailBrowserAppRelay) close() {
	if self.conn != nil {
		self.conn.Close()
		self.conn = nil
	}
}

// The answer to message, nil for a notification.
func (self *mailBrowserAppRelay) answer(ctx context.Context, message []byte) []byte {
	request := &mailBrowserMessage{}
	if err := json.Unmarshal(message, request); err != nil {
		return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}}`)
	}
	if len(request.Id) == 0 {
		return nil
	}
	own := func(result any) []byte {
		encoded, err := json.Marshal(result)
		if err != nil {
			return nil
		}
		answer, err := json.Marshal(&mailBrowserAnswer{JsonRpc: "2.0", Id: request.Id, Result: encoded})
		if err != nil {
			return nil
		}
		return answer
	}
	if request.Method == MailBrowserOpenAppMethod {
		opened := self.args.OpenApp != nil && self.args.OpenApp() == nil
		return own(&MailBrowserOpened{Opened: opened})
	}
	answer, err := self.ask(ctx, message)
	if err != nil {
		self.close()
		return own(MailBrowserAway(request.Method, MailBrowserTextAppClosed, self.args.OpenApp != nil))
	}
	return answer
}

// Passes one of the extension's messages to the app and returns its answer, connecting and saying which extension asks first.
func (self *mailBrowserAppRelay) ask(ctx context.Context, message []byte) ([]byte, error) {
	if self.conn == nil {
		conn, err := (&net.Dialer{Timeout: mailBrowserHelloTimeout}).DialContext(ctx, "unix", filepath.Join(self.args.Folder, mailBrowserSocketName))
		if err != nil {
			return nil, err
		}
		self.conn = conn
		hello, err := json.Marshal(&mailBrowserHello{Extension: self.extension})
		if err != nil {
			return nil, err
		}
		if err := nativehost.WriteFrame(conn, hello); err != nil {
			return nil, err
		}
	}
	conn := self.conn
	// the browser's end takes the app's with it, and the person's prompt
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := nativehost.WriteFrame(conn, message); err != nil {
		return nil, err
	}
	answer, err := nativehost.ReadFrame(conn, nativehost.MaxFrameByteCount)
	if err != nil {
		return nil, fmt.Errorf("the app did not answer: %w", err)
	}
	return answer, nil
}
