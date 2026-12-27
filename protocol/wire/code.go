package wire

import "strconv"

// Why a call failed or a stream was closed. The numbers are the format's; 0 is no error.
type Code int32

const (
	// the person said no, or a rule does
	CodeRefused  Code = 1
	CodeNotFound Code = 2
	// somebody wrote since the version that was read
	CodeConflict Code = 3
	CodeTooMuch  Code = 4
	// the device that holds the network's storage is away, and this one kept nothing of what is asked
	CodeOffline Code = 5
	// this place can't be reached from outside; the answer names the devices that can
	CodeCannotListen Code = 6
	CodeInvalid      Code = 7
	CodeClosed       Code = 8
	CodeFailed       Code = 9
	// it may have been done
	CodeUncertain Code = 10
	// this app is older than what the file asks
	CodeNewerApp Code = 11
)

var codeNames = map[Code]string{
	CodeRefused: "refused", CodeNotFound: "not_found", CodeConflict: "conflict", CodeTooMuch: "over_limit", CodeOffline: "offline",
	CodeCannotListen: "cannot_listen", CodeInvalid: "invalid", CodeClosed: "closed", CodeFailed: "failed", CodeUncertain: "uncertain",
	CodeNewerApp: "newer_app",
}

func (self Code) String() string {
	if name := codeNames[self]; name != "" {
		return name
	}
	return "code " + strconv.Itoa(int(self))
}
