// Package ur is how a Go app reaches its network (DESIGN-COMPUTE.md §58.5, CO-196): it publishes a name of the person's
// network, keeps files in EVS and follows them, sends mail, and dials, each from its own main.
//
//	func main() {
//		listener, err := ur.ListenTls("tls/443/notes")
//		if err != nil {
//			log.Fatal(err)
//		}
//		log.Fatal(http.Serve(listener, handler))
//	}
//
// A Go app acts as itself, never as the person, and holds no key. The first use of a thing, a folder, a name or a
// recipient, asks the person, and the call waits for the answer. A no is ErrRefused, or for a repository of the network
// that the Go app was let into nowhere fs.ErrNotExist, as one that isn't there. The answer belongs to the exact file: once
// it is built again, it asks again.
//
// Each process has a device and a sidecar of its own, which run outside of the file. This package holds two small remotes
// for them and no engine. Every call has a stream on the pipe that joins the two (protocol/wire). An area opens its streams by
// an import of its own (bridge_wasip1.go), and Go's linker drops those that a program never reaches, so the file's import
// list says what it can do at all. A file that needs an area its app doesn't have isn't started there. Anywhere but in a
// Go app each call answers ErrNotGoApp.
//
// Everything here is safe for concurrent use. The package imports the standard library alone, since every Go app carries
// what it imports.
package ur

import (
	"errors"
	"io/fs"
	"strings"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// Why a call failed: errors.Is(err, ur.ErrConflict) and the like. An error of the bridge is an *Error.
var (
	// the person said no, or a rule of the network does
	ErrRefused = errors.New("refused")
	// somebody wrote the file since the version that this write is made on: read it again
	ErrConflict = errors.New("the file changed since it was read")
	// more than the app takes at once
	ErrTooMuch = errors.New("over a limit")
	// the device that keeps the network's storage is away, and this one kept nothing of what was asked
	ErrOffline = errors.New("the network's storage is away")
	// a page in a browser can't be reached from outside; Error.Devices names the person's devices that can
	ErrCannotListen = errors.New("this place can't publish")
	// a name, an address or a setting that isn't one
	ErrInvalid = errors.New("invalid")
	// it may have been done or not: look before doing it again
	ErrUncertain = errors.New("it isn't certain whether this was done")
	// this app doesn't know what is asked of it: a newer one does
	ErrNewerApp = errors.New("this needs a newer app")
	// it went wrong for another reason, which the message says
	ErrFailed = errors.New("failed")
	// this program doesn't run as a Go app
	ErrNotGoApp = errors.New("ur works in a Go app alone: start it with ur go run")
)

var codeErrors = map[wire.Code]error{
	wire.CodeRefused:      ErrRefused,
	wire.CodeNotFound:     fs.ErrNotExist,
	wire.CodeConflict:     ErrConflict,
	wire.CodeTooMuch:      ErrTooMuch,
	wire.CodeOffline:      ErrOffline,
	wire.CodeCannotListen: ErrCannotListen,
	wire.CodeInvalid:      ErrInvalid,
	wire.CodeClosed:       fs.ErrClosed,
	wire.CodeFailed:       ErrFailed,
	wire.CodeUncertain:    ErrUncertain,
	wire.CodeNewerApp:     ErrNewerApp,
}

func codeError(code wire.Code) error {
	if err := codeErrors[code]; err != nil {
		return err
	}
	return ErrFailed
}

// A call that the bridge answered with an error. Unwrap gives one of the errors above, fs.ErrNotExist, fs.ErrExist or
// fs.ErrClosed.
type Error struct {
	// the call, as "evs.read"
	Call string
	// what it was about: a path, a name or an address
	Thing string
	// the app's own words, where it has more to say
	Message string
	// of ErrCannotListen: the person's devices that can publish now
	Devices []string

	cause error
}

func (self *Error) Error() string {
	text := strings.Builder{}
	text.WriteString("ur " + self.Call)
	if self.Thing != "" {
		text.WriteString(" " + self.Thing)
	}
	text.WriteString(": ")
	if self.Message != "" {
		text.WriteString(self.Message)
	} else {
		text.WriteString(self.cause.Error())
	}
	if 0 < len(self.Devices) {
		text.WriteString(" (" + strings.Join(self.Devices, ", ") + " can)")
	}
	return text.String()
}

func (self *Error) Unwrap() error {
	return self.cause
}
