//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package sidecar

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// Regression test for a crash: a device that signs out or closes just as evs answers its index push has no identity any
// more when the push's result is written down. The push stands, signed by the device that sent it, and what the device
// begins after it stops with ErrSidecarNoIdentity and sends nothing.
func TestAnIndexPushAnsweredAfterTheIdentityEnded(t *testing.T) {
	writer := newEvsSmallReadsWriter(t)
	client := writer.test.client
	sender := client.args.Identity()
	active := sender
	client.args.Identity = func() *SidecarIdentity { return active }
	inner := client.http.transport
	requests, pushes := 0, 0
	client.http.transport = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		response, err := inner.RoundTrip(request)
		if err == nil && response.StatusCode == http.StatusOK && strings.HasSuffix(request.URL.Path, "/push") {
			pushes++
			active = nil
		}
		return response, err
	})
	store := newIndexEvsStore(writer.repo, nil, false)
	path := indexNewPaths(false, indexRootNumber).settings()
	writer.server.know(path)
	push := func() *indexPush {
		return &indexPush{signedTimeMs: writer.test.clock.Now().UnixMilli(), files: []*indexPushFile{{path: path, plaintext: []byte("synthetic settings")}}}
	}
	committed, err := store.Commit(t.Context(), push())
	if err != nil || pushes != 1 || active != nil {
		t.Fatalf("the push that was answered: %v, %d pushes", err, pushes)
	}
	if committed.version == 0 || len(committed.files) != 1 || committed.files[0].signerSidecarId != sender.SidecarId {
		t.Fatalf("it committed %+v, want one file signed by its sender", committed)
	}

	requests = 0
	for name, call := range map[string]func() error{
		"an index push": func() error {
			_, err := store.Commit(t.Context(), push())
			return err
		},
		"an index closure": func() error {
			_, err := store.Closure(t.Context(), &indexClosurePush{})
			return err
		},
		"an erasure of older versions": func() error {
			_, err := writer.repo.EraseOlderVersions(t.Context(), &EvsEraseOlderArgs{ErasureId: NewId(), Paths: []string{path}})
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrSidecarNoIdentity) || requests != 0 {
			t.Errorf("%s with no identity: %v after %d requests, want ErrSidecarNoIdentity and none", name, err, requests)
		}
	}
	receiver := &EvsGitReceiver{client: client, mounts: &EvsMounts{}}
	if receiver.ownClient()(sender.ClientId) {
		t.Error("a device with no identity takes a commit as its own")
	}
}
