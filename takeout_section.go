//go:build !sidecar_http && !ios_extension

// The parts of a takeout as the copy takes them (takeout_run.go): each part has sections, and a section names its things
// one after another without reading what is in them.
//
//	order    ascending by key, byte by byte, and the same at every walk, so that two walks and a journal are compared as
//	         they go by, with nothing of them kept
//	stamp    another one says that a thing has to be read again: its version. erased does too, with how many erasures its
//	         source has had, so that a copy keeps nothing that was erased while it was made
//	restart  a walk that lost the network is begun again, and what was seen is passed over. So a section counts what it
//	         leaves out anew at each walk (takeoutWalk)

package sidecar

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// One thing of a copy: a file of it.
type takeoutItem struct {
	key string
	// where it goes in the copy, a portable path (takeout_names.go), its part's folder first
	name string
	// what Sidecar calls it, "" where name says it
	original string
	stamp    string
	// how many erasures its source has had, as a text that changes with each. Another one than the copy's says that what
	// was copied may hold what was erased since
	erased string
	// about, 0 where nobody can say
	byteCount int64
	// zero for none
	time time.Time
	// it doesn't get smaller in an archive
	packed bool
	// it explains or lists other things, so a count of what the person has leaves it out
	aside bool
	// how many things of the person's it holds, 0 for the one that it is
	holds int64
	// Writes the whole of it. It may be called again after a failure.
	write func(ctx context.Context, out io.Writer) error
}

// What a walk finds.
type takeoutWalk interface {
	// The next thing. An error ends the walk and is its answer.
	visit(item *takeoutItem) error
	// More of what the copy leaves out.
	leave(kind TakeoutLeftKind, count int64)
	// One more of it, by the name the person knows, which the index has.
	leaveNamed(kind TakeoutLeftKind, name string)
	// Something that can't be read, by the name the person knows, and why. It doesn't end the walk.
	unread(name string, err error)
}

// Things of one part, in order.
type takeoutSection interface {
	partKind() TakeoutPartKind
	walk(ctx context.Context, walk takeoutWalk) error
}

// The parts' order, and the folder each has in a copy.
var takeoutParts = []struct {
	kind   TakeoutPartKind
	folder string
}{
	{TakeoutPartFiles, "Files"},
	{TakeoutPartRepositories, "Repositories"},
	{TakeoutPartMail, "Mail"},
	{TakeoutPartLogins, "Logins"},
	{TakeoutPartSessions, "Sessions"},
	{TakeoutPartPrograms, "Programs"},
	{TakeoutPartSettings, "Notes and settings"},
}

// The folder of a part's things.
func takeoutPartFolder(kind TakeoutPartKind) string {
	for _, part := range takeoutParts {
		if part.kind == kind {
			return part.folder
		}
	}
	return ""
}

// What a section answers while this device isn't connected, or hasn't read the network's state.
var errTakeoutAway = errors.New("takeout: this device isn't connected")

// Whether err says that something can't be reached now, and so that the same call may answer later: no connection, a holder
// that is away, a server that is busy or broken. Everything else is an answer.
func takeoutAway(err error) bool {
	// what was judged already, the place's errors among it, is no matter of waiting
	if refused := (*TakeoutError)(nil); err == nil || errors.As(err, &refused) {
		return false
	}
	if errors.Is(err, errTakeoutAway) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrStorageHolderOffline) {
		return true
	}
	busy := func(status int) bool {
		return status == http.StatusTooManyRequests || http.StatusInternalServerError <= status
	}
	var api *SidecarApiError
	var evs *EvsError
	switch {
	case errors.As(err, &api):
		return busy(api.Status)
	case errors.As(err, &evs):
		return busy(evs.Status)
	}
	var offline *EvsHolderOfflineError
	var request *url.Error
	var connection *net.OpError
	var name *net.DNSError
	return errors.As(err, &offline) || errors.As(err, &request) || errors.As(err, &connection) || errors.As(err, &name)
}
