package curl

import (
	"errors"
	"fmt"
	"io/fs"
)

// Curl's exit statuses, those that can come of a call here.
type Status int

const (
	StatusOk                  Status = 0
	StatusUnsupportedProtocol Status = 1
	StatusUsage               Status = 2
	StatusBadAddress          Status = 3
	StatusNoHost              Status = 6
	StatusNoConnection        Status = 7
	StatusWeirdReply          Status = 8
	// What the network's rules don't let through. Curl has it for a server that denies access.
	StatusDenied      Status = 9
	StatusPartial     Status = 18
	StatusHttpError   Status = 22
	StatusWrite       Status = 23
	StatusUpload      Status = 25
	StatusRead        Status = 26
	StatusTimeout     Status = 28
	StatusRange       Status = 33
	StatusTls         Status = 35
	StatusRedirects   Status = 47
	StatusEmptyReply  Status = 52
	StatusSend        Status = 55
	StatusReceive     Status = 56
	StatusCertificate Status = 60
	StatusEncoding    Status = 61
	StatusFileSize    Status = 63
	StatusRewind      Status = 65
	StatusLogin       Status = 67
)

// What curl says of a status where nothing more is known.
var statusTexts = map[Status]string{
	StatusUnsupportedProtocol: "Unsupported protocol",
	StatusUsage:               "Failed initialization",
	StatusBadAddress:          "URL using bad/illegal format or missing URL",
	StatusNoHost:              "Could not resolve hostname",
	StatusNoConnection:        "Could not connect to server",
	StatusWeirdReply:          "Weird server reply",
	StatusDenied:              "Access denied to remote resource",
	StatusPartial:             "Transferred a partial file",
	StatusHttpError:           "HTTP response code said error",
	StatusWrite:               "Failed writing received data to disk/application",
	StatusUpload:              "Upload failed (at start/before it took off)",
	StatusLogin:               "Login denied",
	StatusRead:                "Failed to open/read local data from file/application",
	StatusTimeout:             "Timeout was reached",
	StatusRange:               "Requested range was not delivered by the server",
	StatusTls:                 "SSL connect error",
	StatusRedirects:           "Number of redirects hit maximum amount",
	StatusEmptyReply:          "Server returned nothing (no headers, no data)",
	StatusSend:                "Failed sending data to the peer",
	StatusReceive:             "Failure when receiving data from the peer",
	StatusCertificate:         "SSL peer certificate or SSH remote key was not OK",
	StatusEncoding:            "Unrecognized or bad HTTP Content or Transfer-Encoding",
	StatusFileSize:            "Maximum file size exceeded",
	StatusRewind:              "Send failed since rewinding of the data stream failed",
}

// Why a transfer ended without its answer: the status, and the words after its number.
type Failure struct {
	Status Status
	Text   string
	// The address answered that nobody listens there, which --retry-connrefused asks.
	IsRefused bool
	// It has been said already.
	isSaid bool
}

func (self *Failure) Error() string {
	if self.Text == "" {
		return statusTexts[self.Status]
	}
	return self.Text
}

func failed(status Status, format string, values ...any) *Failure {
	return &Failure{Status: status, Text: fmt.Sprintf(format, values...)}
}

// Any error as a transfer's end, with status where it says none itself.
func asFailure(err error, status Status) *Failure {
	if failure := (*Failure)(nil); errors.As(err, &failure) {
		return failure
	}
	return &Failure{Status: status, Text: err.Error()}
}

// Why a file can't be used, in the system's words.
func reasonText(err error) string {
	if named := (*FileError)(nil); errors.As(err, &named) {
		return named.Text
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "No such file or directory"
	case errors.Is(err, fs.ErrExist):
		return "File exists"
	}
	if inner := (*fs.PathError)(nil); errors.As(err, &inner) {
		err = inner.Err
	}
	if err == fs.ErrPermission {
		return "Permission denied"
	}
	return err.Error()
}

// What is added where curl itself gives no reason, "" for the usual ones.
func addedReason(err error) string {
	if named := (*FileError)(nil); errors.As(err, &named) {
		return ": " + named.Text
	}
	return ""
}
