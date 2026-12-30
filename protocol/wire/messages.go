package wire

// What each call asks and what it answers, as the head's args and result (message.go). The host reads a request
// strictly, so a call or a field that it doesn't know is CodeNewerApp and never left out in silence. The file passes over
// what it doesn't know in an answer.

// The import modules, one for each area, each with the one function open(stream). A file imports those it can use, which
// the app shows before the first run.
const (
	// the process's own device
	AreaDevice = "ur.device"
	// the sidecar's part of the process
	AreaNet  = "ur.net"
	AreaTls  = "ur.tls"
	AreaEvs  = "ur.evs"
	AreaMail = "ur.mail"
)

// ur.device
const (
	// asks for no permission; no args
	CallInfo = "info"
	// Dial to a public address, over the process's own device. After the answer the stream is the connection
	CallDial = "dial"
)

type InfoResult struct {
	// the person's name for the Go app, which is its source folder's
	Name string `json:"name"`
	// the SHA-256 of its file in hex, which its permissions belong to
	Sha256 string `json:"sha256"`
	// this device's name in the person's network
	Device string `json:"device"`
	// false in a browser, where CallListen answers CodeCannotListen
	CanListen bool `json:"canListen"`
}

type DialRequest struct {
	// of ur.device, "tcp", or "tcp4" or "tcp6" for that kind of address alone; of ur.net empty, since the address names it
	Network string `json:"network,omitempty"`
	// of ur.device a host and a port, as "example.com:443"; of ur.net a name of the network, as "tcp/5000/notes"
	Address string `json:"address"`
}

type DialResult struct {
	LocalAddress  string `json:"localAddress,omitempty"`
	RemoteAddress string `json:"remoteAddress,omitempty"`
}

// ur.net, and ur.tls has CallListen alone. A listener is the stream that asked for it, which stays open: a visitor's
// stream is opened under it, and closing it takes the name back. A visitor's stream begins with a VisitorHead, and then
// is the connection.
const (
	CallListen = "listen"
)

type ListenRequest struct {
	// "tls/443/notes" of ur.tls, "tcp/5000/notes" of ur.net
	Address string `json:"address"`
	// of ur.tls: who may open it and for how long, as the file proposes it to the person
	Audience       string `json:"audience,omitempty"`
	DurationMillis int64  `json:"durationMillis,omitempty"`
}

type ListenResult struct {
	// of ur.tls: where visitors open it, and what the person chose
	Url      string `json:"url,omitempty"`
	Audience string `json:"audience,omitempty"`
	// 0 for a name that stays
	ExpiresMillis int64 `json:"expiresMillis,omitempty"`
}

type VisitorHead struct {
	// who it is, where the app may say so
	RemoteAddress string `json:"remoteAddress,omitempty"`
}

// ur.evs
const (
	// the answer's content is the file
	CallRead = "read"
	// the request's content is the file
	CallWrite  = "write"
	CallRemove = "remove"
	CallList   = "list"
	// follows a folder; see WatchRequest
	CallWatch = "watch"
)

type EvsRequest struct {
	// the folder that is asked for, named as Path can be; empty for the first folder of the path
	Folder string `json:"folder,omitempty"`
	// as the program wrote it, since the host alone reads it: a path in the Go app's own source folder, or an evs path in any
	// of its forms, as /evs/family/visits.md or ur://family/visits.md. Below a Folder, a path in it
	Path string `json:"path"`
	// what a write or a removal is made on, empty for a file that isn't there
	Version string `json:"version,omitempty"`
	// of CallRead: the file is opened to be written. The person is asked for writing now, and not once it is done, and a file
	// that isn't there is an empty version and no error
	ToWrite bool `json:"toWrite,omitempty"`
	// of CallRead: its version alone, since all that it holds is written over
	NoContent bool `json:"noContent,omitempty"`
}

// Of CallRead and CallWrite.
type EvsVersionResult struct {
	Version string `json:"version"`
	// the file as every tool writes it, /evs/<repository>/<path>; one that was named by its path in the Go app's own source
	// folder is written so
	Path string `json:"path,omitempty"`
}

type EvsListResult struct {
	Entries []*EvsEntry `json:"entries"`
}

type EvsEntry struct {
	Name     string `json:"name"`
	IsFolder bool   `json:"folder,omitempty"`
}

// The answer says that the person allowed it. From then on the file writes a WatchNext when it has handled what it got, and
// the host answers each with one WatchEvents, once something has changed. Between two of them the host merges what
// changes. A permission that is withdrawn closes the stream with CodeRefused.
type WatchRequest struct {
	// named as EvsRequest.Path is
	Folder string `json:"folder"`
	// the version of the last event that the file handled, empty for from now on
	Since string `json:"since,omitempty"`
	// leaves out what this process writes itself. What somebody else changed is told even where an own change of the same
	// path came after it
	SkipOwn bool `json:"skipOwn,omitempty"`
}

type WatchResult struct {
	// the folder as EvsVersionResult.Path writes a file, empty for the Go app's whole source folder
	Folder string `json:"folder,omitempty"`
}

type WatchNext struct{}

type WatchEvents struct {
	// the oldest version first, one for each path, WatchEventCount at most
	Events []*WatchEvent `json:"events"`
}

// The most events in one WatchEvents. Past it one WatchRescan takes their place.
const WatchEventCount = 1024

type WatchEvent struct {
	Op string `json:"op"`
	// below the followed folder; empty for WatchRescan
	Path string `json:"path,omitempty"`
	// what since takes to go on after this one
	Version string `json:"version"`
	// this process wrote it, not another copy of the app. Of several changes of one path the
	// newest is told, with its own mark. Never of WatchRescan
	Own bool `json:"own,omitempty"`
}

const (
	WatchCreated = "created"
	WatchWritten = "written"
	WatchRemoved = "removed"
	// too much changed to name it: list the folder again
	WatchRescan = "rescan"
)

// ur.mail
const (
	CallSend = "send"
)

type MailRequest struct {
	// empty for the person's own address in the network
	From    string   `json:"from,omitempty"`
	To      []string `json:"to"`
	Cc      []string `json:"cc,omitempty"`
	Subject string   `json:"subject"`
	Text    string   `json:"text"`
	// send it though it was sent before: that send's time (MailResult)
	AgainMillis int64 `json:"again_ms,omitempty"`
}

type MailResult struct {
	Recipients []*MailRecipient `json:"recipients"`
	// nothing was sent now: this same mail was sent at this time, ms since the
	// epoch
	SentBeforeMillis int64 `json:"sent_before_ms,omitempty"`
}

type MailRecipient struct {
	Address string `json:"address"`
	// "delivered" or "queued"
	Outcome string `json:"outcome"`
}
