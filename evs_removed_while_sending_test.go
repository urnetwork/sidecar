//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// What a device answers for what it was sending as it was removed from the network: its connection goes in the middle, the
// removal comes, and the connection is back for a device that is out. Nothing of it can ever be delivered, so git and a
// writer's caller hear a refusal and never that it is done or waits (§11.11's queue row; owner decision 816).

import (
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Bytes no compression makes small, so that they go up in a segment of their own.
func evsTestRemovedContent(byteCount int) []byte {
	content := make([]byte, byteCount)
	rand.NewChaCha8([32]byte{5}).Read(content)
	return content
}

// Whether request sends a segment's bytes.
func evsTestSendsSegment(request *http.Request) bool {
	return request.Method == http.MethodPut && strings.Contains(request.URL.Path, "/segments/")
}

// STORE-5's removed agent: half of a push is sent when the machine loses its network, the device is revoked while the
// push waits, and the network comes back for a device that is out. The push ends on the dial of a client that is gone, or
// on the lost stream itself. git was told ok, "main -> main", for a push that no store took and none ever would.
func TestEvsLocalServePushOfADeviceRemovedAsItSends(t *testing.T) {
	holderId := evsTestId("git store holder")
	for _, c := range []struct {
		name string
		lost error
	}{
		{name: "a dial", lost: &EvsHolderOfflineError{HolderId: holderId, Holder: "desk", Err: ErrStorageHolderOffline}},
		{name: "the stream", lost: errors.New("the stream ended with its connection")},
	} {
		publisher := newEvsTestPublisher(t)
		first := publisher.commit(map[string]string{"README": "hello\n"})
		if _, err := publisher.publish("main", &first); err != nil {
			t.Fatal(err)
		}
		client := publisher.writer.test.client
		holder := &evsQueuedGitTestHolder{holderId: holderId, genesis: [32]byte{1}}
		var cuts, removed atomic.Bool
		client.args.Out = removed.Load
		half, back := make(chan struct{}), make(chan struct{})
		halfSent := sync.OnceFunc(func() { close(half) })
		networkBack := sync.OnceFunc(func() { close(back) })
		defer networkBack()
		holder.RoundTripper = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			sends := cuts.Load() && evsTestSendsSegment(request)
			if !removed.Load() && !sends {
				return client.args.Transport.RoundTrip(request)
			}
			if request.Body != nil {
				defer request.Body.Close()
			}
			if sends {
				if _, err := io.CopyN(io.Discard, request.Body, request.ContentLength/2); err != nil {
					return nil, err
				}
				halfSent()
				<-back
			}
			return nil, c.lost
		})
		if err := client.SetStoreEndpoint(StorageEndpoint{Url: client.args.EvsUrl, Transport: holder, PeerAuthenticated: true}); err != nil {
			t.Fatal(err)
		}
		mounts, env := newEvsTestRemote(t, publisher)
		repoId := publisher.writer.world.repoId
		url, dir := "ur://team.test/id:"+repoId.String(), filepath.Join(t.TempDir(), "clone")
		if out, ok := evsTestGitWith(t, env, "clone", "-q", url, dir); !ok {
			t.Fatalf("the clone: %s", out)
		}
		mount, ok := mounts.Get(repoId)
		if !ok {
			t.Fatal("the clone left no mount")
		}
		evsTestGit(t, dir, "config", "user.name", "agent one")
		evsTestGit(t, dir, "config", "user.email", publisher.email)
		if err := os.WriteFile(filepath.Join(dir, "half.bin"), evsTestRemovedContent(1<<20), 0o644); err != nil {
			t.Fatal(err)
		}
		publisher.writer.server.know("half.bin")
		evsTestGit(t, dir, "add", "half.bin")
		evsTestGit(t, dir, "commit", "-q", "-m", "half sent")
		tip := strings.TrimSpace(evsTestGit(t, dir, "rev-parse", "HEAD"))

		type answer struct {
			out string
			ok  bool
		}
		pushed := make(chan answer, 1)
		cuts.Store(true)
		go func() {
			out, ok := evsTestGitWith(t, env, "-C", dir, "push", "origin", "HEAD:refs/heads/main")
			pushed <- answer{out: out, ok: ok}
		}()
		select {
		case <-half:
		case early := <-pushed:
			t.Fatalf("%s: the push ended before half of it was sent: %s", c.name, early.out)
		}
		removed.Store(true)
		networkBack()
		last := <-pushed
		if last.ok || !strings.Contains(last.out, evsGitOutRefusal) {
			t.Errorf("%s: git's answer to a removed device's push: %t %s", c.name, last.ok, last.out)
		}
		if out, ok := evsTestGitWith(t, env, "-C", dir, "push", "origin", "HEAD:refs/heads/main"); ok || !strings.Contains(out, evsGitOutRefusal) {
			t.Errorf("%s: git's answer to its next push: %t %s", c.name, ok, out)
		}
		if local, err := mount.localRef(t.Context(), "refs/heads/main"); err != nil || local == nil || local.String() != first.String() {
			t.Errorf("%s: the refused push left the mount's main at %v, %v", c.name, local, err)
		}
		if statuses, err := mount.receiver.JournalStatus(); err != nil || len(statuses) != 0 || client.QueueCount() != 0 {
			t.Errorf("%s: the refused push left the journal %+v, %v and %d changes waiting", c.name, statuses, err, client.QueueCount())
		}
		if publisher.posted() != 1 {
			t.Errorf("%s: %d pushes reached the store, not the first alone", c.name, publisher.posted())
		}

		// nothing of it stands in the way of the same push from a device that is in the network
		cuts.Store(false)
		removed.Store(false)
		if out, ok := evsTestGitWith(t, env, "-C", dir, "push", "origin", "HEAD:refs/heads/main"); !ok {
			t.Errorf("%s: the same push in the network: %s", c.name, out)
		} else if ref, err := mount.sync.GitRef(t.Context(), publisher.ref("main").refId); err != nil || ref.Tip == nil || ref.Tip.String() != tip {
			t.Errorf("%s: the store's main after it: %+v, %v", c.name, ref, err)
		}
	}
}

// A session that began before the removal, whose update would be accepted into a queue: a branch of the device's own, on
// Community and on the hosted store, and a shared branch behind a push already waiting. Each is refused and moves nothing,
// what waited before stays, and the store a device holds itself takes its push as ever.
func TestEvsLocalReceiveRefusesWhatARemovedDeviceWouldQueue(t *testing.T) {
	for _, c := range []struct {
		name string
		// the store's holder, this device itself where own; nil is the hosted store
		holderId *Id
		own      bool
	}{
		{name: "another device's store", holderId: new(evsTestId("git store holder"))},
		{name: "the hosted store"},
		{name: "the device's own store", own: true},
	} {
		publisher := newEvsTestPublisher(t)
		client := publisher.writer.test.client
		var away, removed atomic.Bool
		client.args.Out = removed.Load
		if c.own {
			c.holderId = new(client.args.Identity().SidecarId)
		}
		if c.holderId != nil {
			holder := &evsQueuedGitTestHolder{holderId: *c.holderId, genesis: [32]byte{1}}
			holder.RoundTripper = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				if away.Load() {
					if request.Body != nil {
						request.Body.Close()
					}
					return nil, &EvsHolderOfflineError{HolderId: holder.holderId, Holder: "desk", Err: ErrStorageHolderOffline}
				}
				return client.args.Transport.RoundTrip(request)
			})
			if err := client.SetStoreEndpoint(StorageEndpoint{Url: client.args.EvsUrl, Transport: holder, PeerAuthenticated: true}); err != nil {
				t.Fatal(err)
			}
		}
		receiver := newEvsTestReceiver(t, publisher)
		dir := receiver.clone()
		own := "refs/heads/" + string(EvsOwnedRefName(client.args.Identity().SidecarId, "work"))
		refs := []string{own}
		waiting := 0
		var before *EvsGitOid
		if c.holderId != nil && !c.own {
			away.Store(true)
			accepted := receiver.commit(dir, map[string]string{"a.txt": "made away\n"})
			if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
				t.Fatalf("%s: a push made away in the network: %s", c.name, out)
			}
			refs, waiting, before = append(refs, "refs/heads/main"), 1, &accepted
		}
		removed.Store(true)
		tip := receiver.commit(dir, map[string]string{"b.txt": "made after the removal\n"})
		for _, ref := range refs {
			out, ok := receiver.push(dir, "origin", "HEAD:"+ref)
			if c.own {
				if !ok || !evsOidEqual(receiver.local(ref), &tip) {
					t.Errorf("%s: a push to %s: %s", c.name, ref, out)
				}
				continue
			}
			if ok || !strings.Contains(out, evsGitOutRefusal) {
				t.Errorf("%s: a removed device's push to %s: %t %s", c.name, ref, ok, out)
			}
			want := before
			if ref == own {
				want = nil
			}
			if local := receiver.local(ref); !evsOidEqual(local, want) {
				t.Errorf("%s: the refused push moved %s to %v", c.name, ref, local)
			}
		}
		if count := client.QueueCount(); count != waiting {
			t.Errorf("%s: %d changes wait, want %d", c.name, count, waiting)
		}
	}
}

// A device that the store's holder refuses while it has read nothing of its removal: its log ends before that, and api, which
// takes no device out at the word of one that an auth key let in, still answers it. The holder is there and denies its
// streams, so a push that git was told ok for would wait for ever. It is refused as the session begins, and where the
// refusal comes only as the push is published; nothing is kept, and the same push lands once the holder lets the device in.
func TestEvsLocalPushThatTheHolderRefuses(t *testing.T) {
	for _, c := range []struct {
		name string
		// over ur://, where the session's own first read of the store meets the refusal
		remote bool
	}{
		{name: "as the session begins", remote: true},
		{name: "as the push is published"},
	} {
		publisher := newEvsTestPublisher(t)
		first := publisher.commit(map[string]string{"README": "hello\n"})
		if _, err := publisher.publish("main", &first); err != nil {
			t.Fatal(err)
		}
		client := publisher.writer.test.client
		holder := &evsQueuedGitTestHolder{holderId: evsTestId("git store holder"), genesis: [32]byte{1}}
		var refuses atomic.Bool
		holder.RoundTripper = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			if !refuses.Load() {
				return client.args.Transport.RoundTrip(request)
			}
			if request.Body != nil {
				request.Body.Close()
			}
			return nil, &EvsHolderOfflineError{HolderId: holder.holderId, Holder: "desk", Err: &SocketCodeError{Err: ErrSocketDenied}}
		})
		if err := client.SetStoreEndpoint(StorageEndpoint{Url: client.args.EvsUrl, Transport: holder, PeerAuthenticated: true}); err != nil {
			t.Fatal(err)
		}
		var push func() (string, bool)
		var local func() *EvsGitOid
		var tip EvsGitOid
		if c.remote {
			mounts, env := newEvsTestRemote(t, publisher)
			repoId := publisher.writer.world.repoId
			dir := filepath.Join(t.TempDir(), "clone")
			if out, ok := evsTestGitWith(t, env, "clone", "-q", "ur://team.test/id:"+repoId.String(), dir); !ok {
				t.Fatalf("the clone: %s", out)
			}
			mount, ok := mounts.Get(repoId)
			if !ok {
				t.Fatal("the clone left no mount")
			}
			evsTestGit(t, dir, "config", "user.name", "agent one")
			evsTestGit(t, dir, "config", "user.email", publisher.email)
			if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("made after the removal\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			publisher.writer.server.know("b.txt")
			evsTestGit(t, dir, "add", "b.txt")
			evsTestGit(t, dir, "commit", "-q", "-m", "made after the removal")
			var err error
			if tip, err = evsGitOidDecodeHex([]byte(strings.TrimSpace(evsTestGit(t, dir, "rev-parse", "HEAD")))); err != nil {
				t.Fatal(err)
			}
			push = func() (string, bool) {
				return evsTestGitWith(t, env, "-C", dir, "push", "origin", "HEAD:refs/heads/main")
			}
			local = func() *EvsGitOid {
				oid, err := mount.localRef(t.Context(), "refs/heads/main")
				if err != nil {
					t.Fatal(err)
				}
				return oid
			}
		} else {
			receiver := newEvsTestReceiver(t, publisher)
			// the mirror holds main before the clone, or the commit would be a new root beside it, which no push may land
			if err := receiver.mount.sync.Replay(t.Context(), publisher.ref("main").refId); err != nil {
				t.Fatal(err)
			}
			dir := receiver.clone()
			tip = receiver.commit(dir, map[string]string{"b.txt": "made after the removal\n"})
			push = func() (string, bool) {
				return receiver.push(dir, "origin", "HEAD:refs/heads/main")
			}
			local = func() *EvsGitOid {
				return receiver.local("refs/heads/main")
			}
		}
		before, posted := local(), publisher.posted()
		refuses.Store(true)
		if out, ok := push(); ok || !strings.Contains(out, evsGitHolderRefusal) {
			t.Errorf("%s: git's answer to a push that the holder refuses: %t %s", c.name, ok, out)
		}
		if after := local(); !evsOidEqual(after, before) {
			t.Errorf("%s: the refused push moved the mount's main from %v to %v", c.name, before, after)
		}
		if count := client.QueueCount(); count != 0 || publisher.posted() != posted {
			t.Errorf("%s: %d changes wait after the refusal, and %d pushes reached the store", c.name, count, publisher.posted()-posted)
		}
		refuses.Store(false)
		if out, ok := push(); !ok || !evsOidEqual(local(), &tip) {
			t.Errorf("%s: the same push once the holder lets the device in: %t %s", c.name, ok, out)
		}
	}
}
