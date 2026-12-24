// Package ur is how a Go app reaches the sidecar it runs in (DESIGN-COMPUTE.md §58.5, CO-196): it publishes a name of
// the person's network, keeps files in EVS, and sends mail, each from its own main.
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
// recipient, asks the person, and the call waits for the answer. A no is ErrRefused. The answer belongs to the exact
// file: once it is built again, it asks again.
//
// Each call is an import of the file's own (bridge_wasip1.go), and Go's linker drops the ones a program never reaches,
// so the file's import list says what it can do at all. Anywhere but in a Go app each call answers ErrNotGoApp.
//
// Everything here is safe for concurrent use. The package imports the standard library alone, since every Go app carries
// what it imports.
package ur

import (
	"errors"
	"io/fs"
	"strings"
)

// What the bridge's calls look like. A file that needs a call its app doesn't have isn't started there, so a program
// needs no check of its own.
const BridgeVersion = 1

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
	// it went wrong for another reason, which the message says
	ErrFailed = errors.New("failed")
	// this program doesn't run as a Go app
	ErrNotGoApp = errors.New("ur works in a Go app alone: start it with ur go run")
)

// How the host names each reason. The numbers are the bridge's format; go_app_call.go in the root holds the same.
const (
	codeRefused      = 1
	codeNotFound     = 2
	codeConflict     = 3
	codeTooMuch      = 4
	codeOffline      = 5
	codeCannotListen = 6
	codeInvalid      = 7
	codeClosed       = 8
	codeFailed       = 9
	codeUncertain    = 10
	codeNewerApp     = 11
	// the engine's own: too many calls or bytes are open, and the app never saw this one
	codeEngineTooMuch = -1
)

var codeErrors = map[int32]error{
	codeRefused:       ErrRefused,
	codeNotFound:      fs.ErrNotExist,
	codeConflict:      ErrConflict,
	codeTooMuch:       ErrTooMuch,
	codeOffline:       ErrOffline,
	codeCannotListen:  ErrCannotListen,
	codeInvalid:       ErrInvalid,
	codeClosed:        fs.ErrClosed,
	codeFailed:        ErrFailed,
	codeUncertain:     ErrUncertain,
	codeNewerApp:      ErrFailed,
	codeEngineTooMuch: ErrTooMuch,
}

// A call that the bridge answered with an error. Unwrap gives one of the errors above, fs.ErrNotExist or fs.ErrClosed.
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
