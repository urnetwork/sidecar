//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A log's client that answers for one key.
type testHostedLogKeys struct {
	ConfigLogClient
	publicKey []byte
	err       error
}

func (self *testHostedLogKeys) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	if self.err != nil {
		return nil, self.err
	}
	if bridge.SigningKeyHash(self.publicKey) != keyHash {
		return nil, ErrSigningKeyUnknown
	}
	return self.publicKey, nil
}

// While the hosted store has the log and the store at home is still in use, a key is asked for where the log is.
func TestTheHostedLogIsAskedForAKeyDuringAMove(t *testing.T) {
	repos := newTestHostedRepos(t, newEvsTestStore(t), newEvsTestClock(), &testHostedStand{})
	repos.setLog(true)
	hosted := &testHostedLogKeys{publicKey: []byte("a key of the network")}
	handle := &StorageStoreHandle{logClient: &testHostedLogKeys{}, hosted: repos, hostedLog: hosted}
	ask := func(publicKey []byte) ([]byte, error) {
		client, err := handle.LogClient()
		if err != nil {
			t.Fatal(err)
		}
		fetcher, ok := client.(SigningKeyFetcher)
		if !ok {
			t.Fatalf("%T answers for no key", client)
		}
		return fetcher.GetSigningKey(t.Context(), bridge.SigningKeyHash(publicKey))
	}
	if publicKey, err := ask(hosted.publicKey); err != nil || !bytes.Equal(publicKey, hosted.publicKey) {
		t.Fatalf("%q, %v", publicKey, err)
	}
	if _, err := ask([]byte("another key")); !errors.Is(err, ErrSigningKeyUnknown) {
		t.Fatalf("a key of nobody's: %v", err)
	}
	// api says that the log is at home, so the next question goes there
	hosted.err = &SidecarApiError{Status: http.StatusConflict, Code: storageLogLocalCode}
	if _, err := ask(hosted.publicKey); !errors.Is(err, hosted.err) || repos.hasLog() {
		t.Fatalf("%v, the log is held to be with the hosted store: %t", err, repos.hasLog())
	}
}
