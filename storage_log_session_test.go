//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A store that ends the stream of each request with the next of ends, and answers once they run out.
type testLogSessionStore struct {
	ends  []error
	posts [][]byte
	// run as each request arrives, nil for nothing
	arrived func()
}

func (self *testLogSessionStore) RoundTrip(request *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(request.Body)
	request.Body.Close()
	if err != nil {
		return nil, err
	}
	self.posts = append(self.posts, body)
	if self.arrived != nil {
		self.arrived()
	}
	if 0 < len(self.ends) {
		end := self.ends[0]
		self.ends = self.ends[1:]
		return nil, end
	}
	chain := sha256.Sum256([]byte("entry 7"))
	reply, err := json.Marshal(&sidecarConfigPinReply{N: 7, Chain: chain[:]})
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(reply)), Request: request}, nil
}

// HOME-3's phone made a repo while its direct path to the NAS came up: the session moved under the statement's stream, and
// its person was told that it waits. The same bytes go again at once, one time. Any other end of a stream, and a caller that
// has stopped, are the caller's to judge.
func TestAStatementGoesAgainWhereTheSessionMoved(t *testing.T) {
	ended := func(code protocol.StreamResetCode) error {
		return &net.OpError{Op: "read", Net: "ur", Err: &SocketCodeError{Err: ErrSocketReset, ResetCode: code}}
	}
	moved := ended(protocol.StreamResetCode_RST_IDENTITY)
	for _, c := range []struct {
		name  string
		ends  []error
		stops bool
		posts int
		lands bool
	}{
		{name: "no end", posts: 1, lands: true},
		{name: "the session moved", ends: []error{moved}, posts: 2, lands: true},
		{name: "the session moved twice", ends: []error{moved, moved}, posts: 2},
		{name: "the peer went silent", ends: []error{ended(protocol.StreamResetCode_RST_PEER_TIMEOUT)}, posts: 1},
		{name: "the holder is away", ends: []error{&EvsHolderOfflineError{Err: ErrStorageHolderOffline}}, posts: 1},
		{name: "the caller stopped", ends: []error{moved}, stops: true, posts: 1},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		store := &testLogSessionStore{ends: c.ends}
		if c.stops {
			store.arrived = cancel
		}
		signed := []byte("a signed statement")
		pin, err := NewStorageLogClient(StorageServiceUrl, store, nil).PostConfigDelta(ctx, signed)
		cancel()
		if c.lands && (err != nil || pin.GetVersion() != 7) || !c.lands && err == nil {
			t.Errorf("%s: %v, %v", c.name, pin, err)
		}
		if c.stops && !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", c.name, err)
		}
		if len(store.posts) != c.posts {
			t.Errorf("%s: %d posts, want %d", c.name, len(store.posts), c.posts)
		}
		for _, post := range store.posts {
			if !bytes.Equal(post, store.posts[0]) {
				t.Errorf("%s: another statement went the second time", c.name)
			}
		}
	}
}
