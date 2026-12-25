//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"errors"
	"io"
	"testing"
)

// The same queue, size refusal and endpoint replacement cases as the private
// observer, through the method a compatible MCP reader actually uses.
func TestStorageReadInvocationQueue(t *testing.T) {
	testStorageReadQueueContent(t, (*EvsRepo).ReadWithStorageObservation)
}

// The head branch retains the lookup error, and the following ordinary
// invocation cannot inherit the sealed observation.
func TestStorageReadInvocationHead(t *testing.T) {
	wire := testStorageAttemptTransport(t, []string{testStorageFixed, testStorageChunked})
	lookup := &testStorageReadLookup{transport: &storageRemoteTransport{store: newTestStorageReadStore(t), transport: wire}, err: errors.New("lookup stopped")}
	repo := newEvsTestWriter(t).repo
	repo.client.args.Gkm = lookup
	args := &EvsReadArgs{Version: 1, Path: "p", NoWait: true}
	info, count, err := repo.ReadWithStorageObservation(t.Context(), args, io.Discard, false)
	if info != nil || err != lookup.err || count != nil || !lookup.seen || !lookup.wrapped || !args.NoWait {
		t.Fatalf("head invocation info %+v, count %v, error %v", info, count, err)
	}
	if _, err := repo.ReadHead(t.Context(), args, io.Discard); err != lookup.err || lookup.seen || lookup.wrapped {
		t.Fatal("ordinary lookup inherited the observation")
	}
}
