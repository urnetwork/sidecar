//go:build !ios_extension && !sidecar_http

// Which of a store's answers leave a save waiting, and which end it.
package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"
)

// A store nothing reaches keeps the save as a waiting draft, whether a person's own device or the hosted store holds
// the file. What the store itself refused is told, never tried again.
func TestFileSaveWaitsOnlyForAStoreThatIsAway(t *testing.T) {
	unplugged := storeTransportFailure{error: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}
	refused := &EvsError{Status: http.StatusForbidden}
	for _, c := range []struct {
		err  error
		want error
	}{
		{err: fmt.Errorf("evs read: %w", unplugged), want: ErrFileHostAway},
		{err: &EvsHolderOfflineError{Holder: "desk", Err: errors.New("no answer")}, want: ErrFileHostAway},
		{err: &EvsError{Status: http.StatusServiceUnavailable}, want: ErrFileHostAway},
		{err: &EvsError{Status: http.StatusBadGateway}, want: ErrFileHostAway},
		{err: ErrEvsPathMoved, want: ErrFileVersionChanged},
		{err: &EvsPathConflictError{}, want: ErrFileVersionChanged},
		{err: refused, want: refused},
	} {
		if got := fileEvsEditError(c.err); got != c.want {
			t.Errorf("%v became %v, want %v", c.err, got, c.want)
		}
	}
}

// A repo's address with no branch is of main, and the store takes no empty branch name.
func TestFileTargetBranch(t *testing.T) {
	for branch, want := range map[string][]byte{"": EvsMainRefName, "drafts": []byte("drafts")} {
		target := &fileEvsTarget{ref: branch}
		if got := newIndexEvsStore(nil, target.refName(), false).refName; !bytes.Equal(got, want) {
			t.Errorf("the file editor reads the branch %q as %q, want %q", branch, got, want)
		}
	}
}
