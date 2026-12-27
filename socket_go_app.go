//go:build !sidecar_http && !ios_extension

// Which Go app dials an application name (DESIGN-COMPUTE.md §58.6; lead decision 1395): its name and its file's hash, in
// StreamOpen.metadata, so that the other side's record and log don't show the device alone. An application name's open
// had no metadata before, and a listener that doesn't know this passes it over.
//
//	{"go_app":{"name":"notes-api","sha256":"<64 hex digits>"}}
//
// It is what the dialing device says of itself. The Hello proves that device; nothing proves the Go app, and nothing is
// allowed or refused by it. Text that isn't of this form is no Go app, and its name shows no character that a line
// can't.
//
// The listening device writes an entry into its record, the first in a minute for each device, file and name. It names
// no run of this device's, so it is kept as others' text is.

package sidecar

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The longest name that is told, short enough for the metadata's 1,024 bytes however it is escaped, and the most visits
// that are kept apart in one minute.
const (
	socketGoAppNameByteCount = 120
	socketGoAppVisitMaxCount = 1024
)

// A Go app that dials.
type SocketGoApp struct {
	Name string `json:"name"`
	// of its file, in hex
	Sha256 string `json:"sha256"`
}

// What StreamOpen.metadata holds.
type socketGoAppMetadata struct {
	GoApp *SocketGoApp `json:"go_app"`
}

// The name and the beginning of the hash, for a line.
func (self *SocketGoApp) String() string {
	return self.Name + " (" + self.Sha256[:min(12, len(self.Sha256))] + ")"
}

// The metadata that tells of it, nil for none.
func (self *SocketGoApp) metadata() ([]byte, error) {
	if self == nil {
		return nil, nil
	}
	return json.Marshal(&socketGoAppMetadata{GoApp: &SocketGoApp{Name: socketGoAppName(self.Name), Sha256: self.Sha256}})
}

// A name as it is told and shown: one line of what can be seen, of a bounded length.
func socketGoAppName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, name)
	for socketGoAppNameByteCount < len(name) {
		_, byteCount := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-byteCount]
	}
	return name
}

// The Go app that metadata tells of, nil for none.
func socketGoAppOf(metadata []byte) *SocketGoApp {
	told := &socketGoAppMetadata{}
	if len(metadata) == 0 || json.Unmarshal(metadata, told) != nil || told.GoApp == nil {
		return nil
	}
	if sum, err := hex.DecodeString(told.GoApp.Sha256); err != nil || len(sum) != 32 {
		return nil
	}
	return &SocketGoApp{Name: socketGoAppName(told.GoApp.Name), Sha256: strings.ToLower(told.GoApp.Sha256)}
}

// The Go app that the dialer of an accepted connection says it is, nil for none.
func (self *SocketConn) GoApp() *SocketGoApp {
	return socketGoAppOf(self.openMetadata)
}

// The Go apps that came to this device's names, for its record. The zero value is ready. Safe for concurrent use.
type socketGoAppVisits struct {
	stateLock sync.Mutex
	minute    int64
	seen      map[string]bool
	// where an entry goes, which a test sets; nil for the host's record
	record func(draft *RecordDraft) error
}

// Notes a Go app that came to a listener, by dialerSidecarId's device. An entry that the record doesn't take now is lost,
// since the visitor is there either way; the dialing device has its own.
func (self *SocketComponent) noteGoApp(listener *SocketListener, conn *SocketConn, dialerSidecarId Id) {
	if listener.namespace != SocketNamespaceApplication {
		return
	}
	app := conn.GoApp()
	if app == nil {
		return
	}
	visits := &self.goAppVisits
	now := self.clock.Now()
	record, first := func() (func(draft *RecordDraft) error, bool) {
		visits.stateLock.Lock()
		defer visits.stateLock.Unlock()
		if minute := now.Unix() / 60; visits.minute != minute || visits.seen == nil {
			visits.minute, visits.seen = minute, map[string]bool{}
		}
		key := dialerSidecarId.String() + " " + app.Sha256 + " " + listener.name
		if visits.seen[key] || socketGoAppVisitMaxCount <= len(visits.seen) {
			return nil, false
		}
		visits.seen[key] = true
		return visits.record, true
	}()
	if !first {
		return
	}
	if record == nil {
		if self.host == nil {
			return
		}
		record = self.host.recordRedacted
	}
	input, err := json.Marshal(&struct {
		App     string `json:"app"`
		Sha256  string `json:"sha256"`
		Thing   string `json:"thing"`
		Outcome string `json:"outcome"`
		From    string `json:"from"`
		Note    string `json:"note"`
	}{App: app.Name, Sha256: app.Sha256, Thing: listener.name, Outcome: GoAppActDone, From: dialerSidecarId.String(),
		Note: "a Go app of another device connected here, as that device names it"})
	if err != nil {
		return
	}
	draft := &RecordDraft{Kind: RecordKindToolCall, Source: RecordSourceObserved, Body: &protocol.ToolCallBody{
		ToolName: GoAppRunHarnessName + "/net.visit", ToolClass: 5, Input: input, StartedMillis: now.UnixMilli(), EndedMillis: now.UnixMilli(),
	}}
	go func() {
		if err := record(draft); err != nil {
			self.log.Infof("[socket]the record didn't take a visitor: %s", err)
		}
	}()
}

// Writes a tool call's entry into the record, with every secret in its input taken out first.
func (self *Sidecar) recordRedacted(draft *RecordDraft) error {
	record, redactor, _, err := self.fileRecorder()
	if err != nil {
		return err
	}
	if body, ok := draft.Body.(*protocol.ToolCallBody); ok {
		body.Input, _ = redactor.Redact(body.Input)
	}
	_, err = record.Writer().Append(draft)
	return err
}
