//go:build !js && !android && !sidecar_http && !ios_extension && (!ios || macos) && (!sdk_mobile_bind || macos || (darwin && !ios))

// Burner in the person's web browser where an app holds the logins itself and runs no daemon: the Mac app. The root's
// mail_browser.go has the rules and its desk answers; here is the way from the browser to that desk.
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

package nativehost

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

	"github.com/urnetwork/sidecar"
)

// The socket's name in the app's folder: short, since a socket's whole path has about 100 bytes.
const appSocketName = "b.sock"

// The largest message either way, and how long a program that is there may take to say who asks.
const (
	appMessageByteCount = 256 * 1024
	appHelloTimeout     = 10 * time.Second
)

// How many programs of browsers are served at a time: each that waits for an unlock is one.
const appConnMaxCount = 32

// The program's first message.
type appHello struct {
	Extension string `json:"extension"`
}

// A request as the extension sends it, and nothing more.
type appMessage struct {
	JsonRpc string          `json:"jsonrpc"`
	Id      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// The answer to one request of the extension, as JSON-RPC has it.
type appAnswer struct {
	JsonRpc string                  `json:"jsonrpc"`
	Id      json.RawMessage         `json:"id"`
	Result  json.RawMessage         `json:"result,omitempty"`
	Error   *sidecar.DaemonRpcError `json:"error,omitempty"`
}

// The browser that an extension's id names, as the person reads it: each store has its own.
func browserOfExtension(ids *Ids, extension string) string {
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

// What an app serves the browsers with.
type AppServeArgs struct {
	Desk *sidecar.MailBrowserDesk
	// The folder that the app and its own programs alone share, which has the socket.
	Folder string
	// Nil logs nothing.
	Log sidecar.Logger
}

// Serves the browsers on a socket in the folder until ctx ends: the app calls it once. A socket that an ended app left is
// replaced, and one that answers belongs to another copy of the app, which goes on serving.
func ServeApp(ctx context.Context, args *AppServeArgs) error {
	self, err := newAppServer(args, checkAppPeer)
	if err != nil {
		return err
	}
	listener, err := self.listen()
	if err != nil {
		return err
	}
	return self.serve(ctx, listener)
}

// The app's end of the socket.
type appServer struct {
	args *AppServeArgs
	ids  *Ids
	log  sidecar.Logger
	// refuses a program at the other end that isn't this person's
	check func(conn net.Conn) error
}

// The app's end for the programs that check takes.
func newAppServer(args *AppServeArgs, check func(conn net.Conn) error) (*appServer, error) {
	ids, err := PublishedIds()
	if err != nil {
		return nil, err
	}
	self := &appServer{args: args, ids: ids, log: args.Log, check: check}
	if self.log == nil {
		self.log = sidecar.NewNoopLogger()
	}
	return self, nil
}

// See ServeApp.
func (self *appServer) listen() (net.Listener, error) {
	path := filepath.Join(self.args.Folder, appSocketName)
	if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
		conn.Close()
		return nil, errors.New("another copy of the app serves the browsers")
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

// Serves the browsers' relays that connect to listener, each once check took it, until ctx ends.
func (self *appServer) serve(ctx context.Context, listener net.Listener) error {
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	slots := make(chan struct{}, appConnMaxCount)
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
			if err := self.check(conn); err != nil {
				self.log.Warningf("[mail]a program that isn't the person's asked for logins: %s", err)
				return
			}
			self.serveConn(ctx, conn)
		}()
	}
}

// Answers one program's requests, one at a time and in order, until its stream ends, which ends a prompt that it waits for.
func (self *appServer) serveConn(ctx context.Context, conn net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	context.AfterFunc(ctx, func() { conn.Close() })
	conn.SetReadDeadline(time.Now().Add(appHelloTimeout))
	first, err := ReadFrame(conn, appMessageByteCount)
	if err != nil {
		return
	}
	conn.SetReadDeadline(time.Time{})
	hello := &appHello{}
	if err := json.Unmarshal(first, hello); err != nil {
		return
	}
	caller := &sidecar.MailBrowserCaller{Program: browserOfExtension(self.ids, hello.Extension), Done: ctx.Done()}
	if caller.Program == "" {
		return
	}
	messages := make(chan []byte)
	go func() {
		defer cancel()
		for {
			message, err := ReadFrame(conn, appMessageByteCount)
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
			answer := self.answer(ctx, message, hello.Extension, caller)
			err := WriteFrame(conn, answer)
			clear(answer)
			if err != nil {
				return
			}
		}
	}
}

// The answer to one message of the extension's.
func (self *appServer) answer(ctx context.Context, message []byte, extension string, caller *sidecar.MailBrowserCaller) []byte {
	request := &appMessage{}
	refuse := func(code int, text string) []byte {
		id := request.Id
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		encoded, err := json.Marshal(&appAnswer{JsonRpc: "2.0", Id: id, Error: &sidecar.DaemonRpcError{Code: code, Message: text}})
		if err != nil {
			return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request"}}`)
		}
		return encoded
	}
	if err := json.Unmarshal(message, request); err != nil || request.JsonRpc != "2.0" || len(request.Id) == 0 {
		return refuse(-32600, "invalid request")
	}
	if !slices.Contains(sidecar.MailBrowserMethods(), request.Method) {
		return refuse(-32601, "the native host does not relay this method")
	}
	asked := &sidecar.MailBrowserRequest{}
	if 0 < len(request.Params) {
		if err := json.Unmarshal(request.Params, asked); err != nil {
			return refuse(-32602, "invalid params")
		}
	}
	// the browser's word on which extension asks, in place of whatever the request says
	asked.Extension = extension
	result, err := self.args.Desk.ServeJson(ctx, request.Method, asked, caller)
	if err != nil {
		return refuse(sidecar.DaemonRpcFailed, "the app did not answer")
	}
	defer clear(result)
	// by hand, since encoding/json's own buffers would keep a secret
	answer := make([]byte, 0, len(result)+len(request.Id)+64)
	answer = append(append(append(answer, `{"jsonrpc":"2.0","id":`...), request.Id...), `,"result":`...)
	return append(append(answer, result...), '}')
}

// What the app's program is given by the browser that started it.
type AppHostArgs struct {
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
func RunAppHost(ctx context.Context, args *AppHostArgs) error {
	ids, err := PublishedIds()
	if err != nil {
		return err
	}
	extension := ids.Caller(args.Arguments)
	if extension == "" {
		return errors.New("the native host serves only URnetwork's extension")
	}
	relay := &appRelay{args: args, extension: extension}
	defer relay.close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	messages := make(chan []byte)
	var readErr error
	go func() {
		defer cancel()
		for {
			message, err := ReadFrame(args.Stdin, appMessageByteCount)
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
			err := WriteFrame(args.Stdout, answer)
			clear(answer)
			if err != nil {
				return err
			}
		}
	}
}

// The program that a browser starts, between the extension and the app.
type appRelay struct {
	args      *AppHostArgs
	extension string
	// the app's end, dialed at the first request and again after it is lost
	conn net.Conn
}

// Closes the connection to the app, where there is one.
func (self *appRelay) close() {
	if self.conn != nil {
		self.conn.Close()
		self.conn = nil
	}
}

// The answer to message, nil for a notification.
func (self *appRelay) answer(ctx context.Context, message []byte) []byte {
	request := &appMessage{}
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
		answer, err := json.Marshal(&appAnswer{JsonRpc: "2.0", Id: request.Id, Result: encoded})
		if err != nil {
			return nil
		}
		return answer
	}
	if request.Method == sidecar.MailBrowserOpenAppMethod {
		opened := self.args.OpenApp != nil && self.args.OpenApp() == nil
		return own(&sidecar.MailBrowserOpened{Opened: opened})
	}
	answer, err := self.ask(ctx, message)
	if err != nil {
		self.close()
		return own(sidecar.MailBrowserAway(request.Method, sidecar.MailBrowserTextAppClosed, self.args.OpenApp != nil))
	}
	return answer
}

// Sends message to the app, which is dialed first where no connection stands, and answers its reply.
func (self *appRelay) ask(ctx context.Context, message []byte) ([]byte, error) {
	if self.conn == nil {
		conn, err := (&net.Dialer{Timeout: appHelloTimeout}).DialContext(ctx, "unix", filepath.Join(self.args.Folder, appSocketName))
		if err != nil {
			return nil, err
		}
		self.conn = conn
		hello, err := json.Marshal(&appHello{Extension: self.extension})
		if err != nil {
			return nil, err
		}
		if err := WriteFrame(conn, hello); err != nil {
			return nil, err
		}
	}
	conn := self.conn
	// the browser's end takes the app's with it, and the person's prompt
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := WriteFrame(conn, message); err != nil {
		return nil, err
	}
	answer, err := ReadFrame(conn, MaxFrameByteCount)
	if err != nil {
		return nil, fmt.Errorf("the app did not answer: %w", err)
	}
	return answer, nil
}
