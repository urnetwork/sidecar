//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// A push git was told ok for while the store's device was away, and the store that takes it no more once it is back.

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Pushes accepted while the store's device was away meet a full or a busy store as it comes back. Each try says so, with
// no attempt left that the history would be asked of for its statement's whole bound, so that the write queue lets what
// makes room past it; the mount's own queue asks no sooner than that queue does, a ref behind the first asks for no try,
// and at the first try with room all of them land.
func TestEvsLocalReceivePushMadeAwayWaitsForRoom(t *testing.T) {
	ctx := t.Context()
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	writer := &evsQueueTestWriter{evsTestWriter: publisher.writer, holder: &evsQueueTestHolder{
		next: &evsTestTransport{handler: publisher.writer.server}, holderId: evsTestId("full holder"), genesis: [32]byte{1},
	}}
	writer.hold(t)
	client, git := writer.test.client, receiver.mount.receiver
	client.settings.PushRetryCount = 0
	names := []string{"main", string(EvsOwnedRefName(client.args.Identity().SidecarId, "behind"))}
	refIds := []Id{publisher.ref(names[0]).refId, publisher.ref(names[1]).refId}
	writer.holder.goAway()
	dir := receiver.clone()
	for _, name := range names {
		receiver.commit(dir, map[string]string{"a.txt": name + "\n"})
		if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+name); !ok {
			t.Fatalf("the push of %s away from the holder: %s", name, out)
		}
	}
	writer.holder.comeBack()
	refuse := func(refusal *evsTestRefusal) {
		writer.server.stateLock.Lock()
		defer writer.server.stateLock.Unlock()
		writer.server.pushRefusals = []*evsTestRefusal{refusal}
	}
	full := func(limitKey string) *evsTestRefusal {
		return &evsTestRefusal{status: http.StatusForbidden, reply: &protocol.EvsRefusalReply{
			Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, Quota: &protocol.EvsQuotaRefusal{LimitKey: limitKey, Limit: 73, Used: 80},
		}}
	}
	for _, refusal := range []*evsTestRefusal{
		{status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE}},
		full(QuotaLimitKeyStoreDisk), full(QuotaLimitKeyStoreCap),
	} {
		refuse(refusal)
		if err := client.DeliverQueue(ctx); !IsEvsRefusal(err, refusal.reply.GetCode()) {
			t.Fatalf("a round refused with %s: %v", refusal.reply.GetCode(), err)
		}
		if journal, err := git.engine.state.journal(refIds[0]); err != nil || len(journal.Attempts) != 0 {
			t.Fatalf("after %s the journal holds %+v, %v", refusal.reply.GetCode(), journal, err)
		}
	}

	queue := client.writeQueue()
	select {
	case <-queue.wake:
	default:
	}
	refuse(full(QuotaLimitKeyStoreDisk))
	posted := publisher.posted()
	for _, refId := range refIds {
		git.queue(refId, 0)
	}
	git.queueRound(ctx)
	if sent := publisher.posted() - posted; sent != 1 {
		t.Errorf("a round of the mount's queue sent %d pushes", sent)
	}
	if due, next := git.dueQueue(); len(due) != 0 || next.Before(writer.test.clock.Now().Add(client.settings.QueueRetryInterval)) {
		t.Errorf("%d refs are due now, and the next in %s", len(due), next.Sub(writer.test.clock.Now()))
	}
	select {
	case <-queue.wake:
		t.Error("a ref behind the push that waits for room asks for another try of it")
	default:
	}

	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatalf("a round with room: %v", err)
	}
	for _, name := range names {
		if version := receiver.headVersion(name); version != 1 {
			t.Errorf("%s is at version %d once there is room", name, version)
		}
	}
	if statuses, err := git.JournalStatus(); err != nil || len(statuses) != 0 {
		t.Errorf("the journal %+v, %v", statuses, err)
	}
}

// A git push that meets the network's store on its way to another device is taken: git hears ok, never evs's own word for
// it, and the queue holds the commit for whoever holds the store next (DESIGN 11.13's moving repo). A round that meets
// the move again leaves no attempt that the history would be asked of, and asks no sooner than the queue's interval; the
// store at its next holder, the commit lands there once.
func TestEvsLocalReceivePushWaitsWhileTheStoreMoves(t *testing.T) {
	ctx := t.Context()
	for _, code := range []protocol.EvsRefusalCode{protocol.EvsRefusalCode_EVS_REFUSAL_MOVING, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED} {
		publisher := newEvsTestPublisher(t)
		receiver := newEvsTestReceiver(t, publisher)
		writer := &evsQueueTestWriter{evsTestWriter: publisher.writer, holder: &evsQueueTestHolder{
			next: &evsTestTransport{handler: publisher.writer.server}, holderId: evsTestId("the store's holder"), genesis: [32]byte{1},
		}}
		writer.hold(t)
		client, git := writer.test.client, receiver.mount.receiver
		client.settings.PushRetryCount = 0
		refuse := func() {
			writer.server.stateLock.Lock()
			defer writer.server.stateLock.Unlock()
			writer.server.pushRefusals = []*evsTestRefusal{{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: code}}}
		}
		refId := publisher.ref("main").refId
		waits := func(when string) {
			t.Helper()
			journal, err := git.engine.state.journal(refId)
			if err != nil || len(journal.Attempts) != 0 || len(journal.Updates) != 1 || journal.Updates[0].State != EvsJournalLocal {
				t.Errorf("%s, %s: the journal holds %+v, %v", code, when, journal, err)
			}
			if due, next := git.dueQueue(); len(due) != 0 || next.Before(writer.test.clock.Now().Add(client.settings.QueueRetryInterval)) {
				t.Errorf("%s, %s: %d refs are due now, and the next in %s", code, when, len(due), next.Sub(writer.test.clock.Now()))
			}
		}
		dir := receiver.clone()
		tip := receiver.commit(dir, map[string]string{"a.txt": "while the store moves\n"})
		refuse()
		if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("%s: the push while the store moves: %s", code, out)
		}
		if !evsOidEqual(receiver.local("refs/heads/main"), &tip) || receiver.headVersion("main") != 0 {
			t.Errorf("%s: the commit is not held here alone", code)
		}
		waits("the push taken")

		refuse()
		writer.test.clock.advance(client.settings.QueueRetryInterval)
		git.queueRound(ctx)
		waits("a round that met the move again")

		writer.holder.holderId = evsTestId("the store's next holder")
		writer.hold(t)
		writer.test.clock.advance(client.settings.QueueRetryInterval)
		if err := client.DeliverQueue(ctx); err != nil {
			t.Fatalf("%s: the round at the next holder: %v", code, err)
		}
		if version := receiver.headVersion("main"); version != 1 {
			t.Errorf("%s: main is at version %d at the next holder", code, version)
		}
		if statuses, err := git.JournalStatus(); err != nil || len(statuses) != 0 {
			t.Errorf("%s: the journal after delivery: %+v, %v", code, statuses, err)
		}
	}
}

// The device that holds the store keeps no queue, so its own git push is refused while the store goes to another device:
// git tells the person what goes on and when to push again, never evs's own word for it. Nothing of the push stays here,
// and pushed again it lands.
func TestEvsLocalReceiveSaysTheStoreMoves(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	receiver := newEvsTestReceiver(t, publisher)
	writer := &evsQueueTestWriter{evsTestWriter: publisher.writer, holder: &evsQueueTestHolder{
		next: &evsTestTransport{handler: publisher.writer.server}, genesis: [32]byte{1},
	}}
	writer.takeOver(t, writer.holder.genesis)
	writer.test.client.settings.PushRetryCount = 0
	func() {
		writer.server.stateLock.Lock()
		defer writer.server.stateLock.Unlock()
		writer.server.pushRefusals = []*evsTestRefusal{{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING}}}
	}()
	dir := receiver.clone()
	receiver.commit(dir, map[string]string{"a.txt": "at the holder\n"})
	out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main")
	if ok || !strings.Contains(out, "("+evsGitStorageMovingRefusal+")") || strings.Contains(out, "MOVING") {
		t.Fatalf("the holder's push while its store moves: %t, %s", ok, out)
	}
	if statuses, err := receiver.mount.receiver.JournalStatus(); err != nil || len(statuses) != 0 || receiver.local("refs/heads/main") != nil {
		t.Fatalf("the refused push left %+v, %v", statuses, err)
	}
	if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok || receiver.headVersion("main") != 1 {
		t.Fatalf("the push once the store stands: %s", out)
	}
}

// A git push that is on its way as the device goes over to another store, nothing of it sent: git hears ok, never that the
// store changed, and the commit goes to the store now in use, once, at once or as its device answers again. So it does
// from the store that this device held itself, whose last refusals the push met, and from another device's.
func TestEvsLocalReceiveGoesOnAtTheNextStore(t *testing.T) {
	for _, own := range []bool{true, false} {
		for _, away := range []bool{false, true} {
			for _, one := range []struct {
				name  string
				owned bool
				point string
			}{
				{name: "main, before it is planned", point: "receive.bound"},
				{name: "main, before it is sent", point: "publish.sent"},
				{name: "the device's own branch", owned: true, point: "receive.bound"},
			} {
				t.Log(fmt.Sprintf("%s, own store %t, the next away %t", one.name, own, away))
				ctx := t.Context()
				publisher := newEvsTestPublisher(t)
				receiver := newEvsTestReceiver(t, publisher)
				writer := &evsQueueTestWriter{evsTestWriter: publisher.writer, holder: &evsQueueTestHolder{
					next: &evsTestTransport{handler: publisher.writer.server}, holderId: evsTestId("the store's holder"), genesis: [32]byte{1},
				}}
				writer.hold(t)
				if own {
					writer.takeOver(t, writer.holder.genesis)
				}
				client := writer.test.client
				name := "main"
				if one.owned {
					name = string(EvsOwnedRefName(client.args.Identity().SidecarId, "work"))
				}
				publisher.ref(name)
				passed, moved := atomic.Int32{}, make(chan struct{})
				evsLocalReceiveKillHook = func(point string) error {
					if point != one.point {
						return nil
					}
					if passed.Add(1) == 1 {
						writer.holder = &evsQueueTestHolder{next: writer.holder.next, holderId: evsTestId("the store's next holder"), genesis: writer.holder.genesis}
						if away {
							writer.holder.goAway()
						}
						writer.hold(t)
						close(moved)
					}
					return nil
				}
				t.Cleanup(func() { evsLocalReceiveKillHook = nil })
				dir := receiver.clone()
				tip := receiver.commit(dir, map[string]string{"a.txt": "as the store goes over\n"})
				out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+name)
				// the next case starts without it
				evsLocalReceiveKillHook = nil
				select {
				case <-moved:
				default:
					t.Fatalf("the push never came to %s: %s", one.point, out)
				}
				if !ok {
					t.Fatalf("the push as the store goes over: %s", out)
				}
				if local := receiver.local("refs/heads/" + name); !evsOidEqual(local, &tip) {
					t.Errorf("the ref is at %v here", local)
				}
				if !one.owned && !away && receiver.headVersion(name) != 1 {
					t.Errorf("the push was taken, and the next holder has version %d", receiver.headVersion(name))
				}
				writer.holder.comeBack()
				writer.test.clock.advance(client.settings.QueueRetryInterval)
				if err := client.DeliverQueue(ctx); err != nil {
					t.Fatalf("the round at the next holder: %v", err)
				}
				if version := receiver.headVersion(name); version != 1 {
					t.Errorf("the next holder has version %d", version)
				}
				if statuses, err := receiver.mount.receiver.JournalStatus(); err != nil || len(statuses) != 0 {
					t.Errorf("the journal after delivery: %+v, %v", statuses, err)
				}
			}
		}
	}
}

// The network's config as evsTestConfig has it, of the log with genesis.
type evsTestLogConfig struct {
	*evsTestConfig
	genesis [32]byte
}

func (self *evsTestLogConfig) GenesisSha256() []byte {
	return self.genesis[:]
}

// A mount whose device goes from one store to the next, each of the one log with a Genesis of its own.
type evsGoesOverTest struct {
	publisher *evsTestPublisher
	receiver  *evsTestReceiver
	writer    *evsQueueTestWriter
	client    *EvsClient
}

func newEvsGoesOverTest(t *testing.T) *evsGoesOverTest {
	t.Helper()
	publisher := newEvsTestPublisher(t)
	test := &evsGoesOverTest{publisher: publisher, receiver: newEvsTestReceiver(t, publisher), client: publisher.writer.test.client}
	test.writer = &evsQueueTestWriter{evsTestWriter: publisher.writer, holder: &evsQueueTestHolder{
		next: &evsTestTransport{handler: publisher.writer.server}, holderId: evsTestId("the store's holder"), genesis: [32]byte{1},
	}}
	config := &evsTestLogConfig{evsTestConfig: test.writer.world.config, genesis: test.writer.holder.genesis}
	test.client.args.Config = func() GkmAuthView { return config }
	test.client.settings.PushRetryCount = 0
	return test
}

// Has the device use the store at "own", which it holds itself, at "servers", ours, or at the other device of that name.
// The holder answers for it, nil for our servers.
func (self *evsGoesOverTest) use(t *testing.T, at string) *evsQueueTestHolder {
	t.Helper()
	client := self.client
	switch at {
	case "own":
		return self.writer.takeOver(t, self.writer.holder.genesis)
	case "servers":
		if err := client.SetStoreEndpoint(StorageEndpoint{
			Url: client.args.EvsUrl, Transport: client.args.Transport, Token: client.args.ServiceToken, ForgetToken: client.args.ForgetServiceToken,
		}); err != nil {
			t.Fatal(err)
		}
		return nil
	}
	self.writer.holder = &evsQueueTestHolder{next: self.writer.holder.next, holderId: evsTestId(at), genesis: self.writer.holder.genesis}
	self.writer.hold(t)
	return self.writer.holder
}

// That name is at version and at tip in the store, at tip here, and that nothing of it waits.
func (self *evsGoesOverTest) stands(t *testing.T, when string, name string, tip EvsGitOid, version uint64) {
	t.Helper()
	if head := self.receiver.headVersion(name); head != version || !evsOidEqual(self.receiver.local("refs/heads/"+name), &tip) {
		t.Errorf("%s: %s is at version %d in the store, not %d, and at %v here", when, name, head, version, self.receiver.local("refs/heads/"+name))
	}
	if statuses, err := self.receiver.mount.receiver.JournalStatus(); err != nil || len(statuses) != 0 || self.client.QueueCount() != 0 {
		t.Errorf("%s: the journal holds %+v, %v, and %d changes wait", when, statuses, err, self.client.QueueCount())
	}
}

// A git push that the store took just as it went over to another device, or to this one, is read back there: git hears ok,
// not that the push waits here, and the repo is served as before.
func TestEvsLocalReceiveReadsATakenPushAtTheNextStore(t *testing.T) {
	for _, way := range []struct {
		from string
		to   string
	}{
		{from: "own", to: "the next holder"}, {from: "servers", to: "the next holder"}, {from: "the last holder", to: "the next holder"},
		{from: "the last holder", to: "own"},
	} {
		func() {
			when := fmt.Sprintf("from %s to %s", way.from, way.to)
			test := newEvsGoesOverTest(t)
			test.publisher.ref("main")
			test.use(t, way.from)
			took := atomic.Int32{}
			evsLocalReceiveKillHook = func(point string) error {
				if point == "publish.answer" && took.Add(1) == 1 {
					test.use(t, way.to)
					// what the push then finds at its first look back is what git hears
					test.client.settings.ReceiveWaitTimeout = 0
				}
				return nil
			}
			defer func() { evsLocalReceiveKillHook = nil }()
			dir := test.receiver.clone()
			tip := test.receiver.commit(dir, map[string]string{"a.txt": "as the store goes over\n"})
			out, ok := test.receiver.push(dir, "origin", "HEAD:refs/heads/main")
			if took.Load() == 0 {
				t.Fatalf("%s: the store never took the push: %s", when, out)
			}
			if !ok {
				t.Errorf("%s: a push that the store took: %s", when, out)
			}
			if err := test.receiver.mount.sync.replayForGit(t.Context()); err != nil {
				t.Errorf("%s: git is served nothing afterwards: %v", when, err)
			}
			if err := test.client.DeliverQueue(t.Context()); err != nil {
				t.Errorf("%s: a round at the next holder: %v", when, err)
			}
			test.stands(t, when, "main", tip, 1)
		}()
	}
}

// A git push whose answer was lost stands open in the journal as the store goes over to another device. What became of it is
// read there: git is served, and the next push lands, behind the one that the store had taken or alone.
func TestEvsLocalGitIsServedWhereAnOpenPushsStoreWentOver(t *testing.T) {
	for _, from := range []string{"own", "servers"} {
		for _, landed := range []bool{true, false} {
			when := fmt.Sprintf("from %s, landed %t", from, landed)
			test := newEvsGoesOverTest(t)
			client, engine := test.client, test.receiver.mount.sync
			refId := test.publisher.ref("main").refId
			lost := atomic.Int32{}
			loses := evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/push") || lost.Add(1) != 1 {
					return client.args.Transport.RoundTrip(request)
				}
				if landed {
					if response, err := client.args.Transport.RoundTrip(request); err != nil || response.StatusCode != http.StatusOK {
						t.Errorf("%s: the store did not take the push: %v", when, err)
					}
				} else if request.Body != nil {
					request.Body.Close()
				}
				return nil, errEvsQueueTestLost
			})
			endpoint := StorageEndpoint{Url: client.args.EvsUrl, Transport: loses, Token: client.args.ServiceToken, ForgetToken: client.args.ForgetServiceToken}
			if from == "own" {
				endpoint = StorageEndpoint{Url: client.args.EvsUrl, PeerAuthenticated: true, Transport: &evsQueueTestHolder{
					next: loses, holderId: client.args.Identity().SidecarId, genesis: test.writer.holder.genesis,
				}}
			}
			if err := client.SetStoreEndpoint(endpoint); err != nil {
				t.Fatal(err)
			}
			dir := test.receiver.clone()
			tip := test.receiver.commit(dir, map[string]string{"a.txt": "its answer is lost\n"})
			if out, ok := test.receiver.push(dir, "origin", "HEAD:refs/heads/main"); ok || lost.Load() == 0 {
				t.Fatalf("%s: a push whose answer is lost: %s", when, out)
			}
			if journal, err := engine.state.journal(refId); err != nil || journal.Source != nil || len(journal.Attempts) != 1 {
				t.Fatalf("%s: the open push is %+v, %v", when, journal, err)
			}

			test.use(t, "the next holder")
			if err := engine.replayForGit(t.Context()); err != nil {
				t.Errorf("%s: git is served nothing at the next holder: %v", when, err)
			}
			if !landed {
				// its statement can land until its time is over, there as before
				test.writer.test.clock.advance(evsStatementPostBound + client.settings.JournalResolveMargin + time.Second)
				if out, ok := test.receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
					t.Errorf("%s: the push made again: %s", when, out)
				}
			}
			test.stands(t, when, "main", tip, 1)
			tip = test.receiver.commit(dir, map[string]string{"a.txt": "at the next holder\n"})
			if out, ok := test.receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
				t.Errorf("%s: the next push: %s", when, out)
			}
			test.stands(t, when+", after the next push", "main", tip, 2)
		}
	}
}

// What a branch of the device's own queued while the device held the store, or our servers did, goes to the store's next
// holder: git was told ok for it.
func TestEvsLocalQueueGoesOnWhereItsStoreWentOver(t *testing.T) {
	for _, from := range []string{"own", "servers"} {
		test := newEvsGoesOverTest(t)
		client, git := test.client, test.receiver.mount.receiver
		name := string(EvsOwnedRefName(client.args.Identity().SidecarId, "work"))
		refId := test.publisher.ref(name).refId
		test.use(t, from)
		dir := test.receiver.clone()
		tip := test.receiver.commit(dir, map[string]string{"a.txt": "queued before the store went over\n"})
		if out, ok := test.receiver.push(dir, "origin", "HEAD:refs/heads/"+name); !ok || test.receiver.headVersion(name) != 0 {
			t.Fatalf("from %s: a push that the device queues: %s", from, out)
		}
		test.use(t, "the next holder")
		if err := git.publishQueued(t.Context(), refId); err != nil {
			t.Errorf("from %s: the branch's own round at the next holder: %v", from, err)
		}
		if err := client.DeliverQueue(t.Context()); err != nil {
			t.Errorf("from %s: a round at the next holder: %v", from, err)
		}
		test.stands(t, "from "+from, name, tip, 1)
	}
}

// A read of refId, POST .../read. The body is left to read.
func evsTestReadsRef(request *http.Request, refId Id) bool {
	if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/read") {
		return false
	}
	body, err := io.ReadAll(request.Body)
	request.Body = io.NopCloser(bytes.NewReader(body))
	read := &protocol.EvsReadRequest{}
	return err == nil && proto.Unmarshal(body, read) == nil && bytes.Equal(read.GetRefId(), refId.Bytes())
}

// A git push whose store answers no more as the device goes over to the next one, in the middle of the check of its git-lfs
// objects or of its bytes, nothing of it sent. The store now in use takes it as any other push, our servers too, which keep
// no queue to hold it in: git hears ok, the commit is there once, and nothing of it stays in the journal.
func TestEvsLocalReceiveGoesOnWhereTheStoreItLeftAnswersNoMore(t *testing.T) {
	for _, one := range []struct {
		name     string
		fromOurs bool
		toOurs   bool
	}{
		{name: "from another device to our servers", toOurs: true},
		{name: "from our servers to another device", fromOurs: true},
		{name: "from one device to another"},
	} {
		for _, checked := range []bool{true, false} {
			t.Log(fmt.Sprintf("%s, in the check %t", one.name, checked))
			publisher := newEvsTestPublisher(t)
			lfs := publisher.writer.world.otherRef(EvsLfsRefName)
			lfs.mode = protocol.EvsRefMode_EVS_REF_FILE
			receiver := newEvsTestReceiver(t, publisher)
			client := publisher.writer.test.client
			content := []byte("a large object")
			pointer, oid := evsTestLfsPointerOf(content)
			publisher.writer.server.know(EvsLfsPath(oid))
			if _, err := NewEvsLfsStore(publisher.writer.repo).Put(t.Context(), oid, int64(len(content)), bytes.NewReader(content)); err != nil {
				t.Fatal(err)
			}
			cuts := evsTestSendsSegment
			if checked {
				cuts = func(request *http.Request) bool { return evsTestReadsRef(request, lfs.refId) }
			}
			use := func(ours bool, holder string, transport http.RoundTripper) {
				endpoint := StorageEndpoint{
					Url: client.args.EvsUrl, Transport: transport,
					Token: client.args.ServiceToken, ForgetToken: client.args.ForgetServiceToken,
				}
				if !ours {
					endpoint = StorageEndpoint{Url: client.args.EvsUrl, PeerAuthenticated: true, Transport: &evsQueueTestHolder{
						next: transport, holderId: evsTestId(holder), genesis: [32]byte{1},
					}}
				}
				if err := client.SetStoreEndpoint(endpoint); err != nil {
					t.Error(err)
				}
			}
			left := atomic.Bool{}
			use(one.fromOurs, "the store's holder", evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				if !left.Load() && !cuts(request) {
					return client.args.Transport.RoundTrip(request)
				}
				if request.Body != nil {
					request.Body.Close()
				}
				if left.CompareAndSwap(false, true) {
					use(one.toOurs, "the store's next holder", client.args.Transport)
				}
				return nil, &EvsHolderOfflineError{HolderId: evsTestId("the store's holder"), Holder: "desk", Err: ErrStorageHolderOffline}
			}))
			dir := receiver.clone()
			tip := receiver.commit(dir, map[string]string{
				".gitattributes": "*.psd filter=lfs\n", "big.psd": pointer, "half.bin": string(evsTestRemovedContent(1 << 20)),
			})
			if left.Load() {
				t.Fatal("the store went before the push")
			}
			out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/main")
			if !left.Load() {
				t.Fatalf("the push never came to where the store goes: %s", out)
			}
			if !ok {
				t.Errorf("the push as the store goes over: %s", out)
			}
			if err := client.DeliverQueue(t.Context()); err != nil {
				t.Errorf("a round at the store now in use: %v", err)
			}
			if version := receiver.headVersion("main"); version != 1 || !evsOidEqual(receiver.local("refs/heads/main"), &tip) {
				t.Errorf("main is at version %d there, and at %v here", version, receiver.local("refs/heads/main"))
			}
			if statuses, err := receiver.mount.receiver.JournalStatus(); err != nil || len(statuses) != 0 {
				t.Errorf("the journal after it: %+v, %v", statuses, err)
			}
		}
	}
}

// What git reads before it is served goes on at the store in use where the device goes over to another one in the middle of
// it, at whichever of its requests that is, and git is told nothing of it (§11.13).
func TestEvsLocalGitIsServedAsTheStoreGoesOver(t *testing.T) {
	turned := 0
	for _, own := range []bool{true, false} {
		for turnAt := int32(1); turnAt <= 6; turnAt += 1 {
			publisher := newEvsTestPublisher(t)
			receiver := newEvsTestReceiver(t, publisher)
			tip := publisher.commit(map[string]string{"a.txt": "before the store went over\n"})
			if _, err := publisher.publish("main", &tip); err != nil {
				t.Fatal(err)
			}
			asked, armed := atomic.Int32{}, atomic.Bool{}
			writer := &evsQueueTestWriter{evsTestWriter: publisher.writer}
			next := &evsTestTransport{handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if armed.Load() && asked.Add(1) == turnAt {
					writer.holder = &evsQueueTestHolder{next: writer.holder.next, holderId: evsTestId("the store's next holder"), genesis: writer.holder.genesis}
					writer.hold(t)
				}
				publisher.writer.server.ServeHTTP(w, r)
			})}
			writer.holder = &evsQueueTestHolder{next: next, holderId: evsTestId("the store's holder"), genesis: [32]byte{1}}
			writer.hold(t)
			if own {
				writer.takeOver(t, writer.holder.genesis)
			}
			armed.Store(true)
			if err := receiver.mount.sync.replayForGit(t.Context()); err != nil {
				t.Errorf("own store %t, over to another at request %d: %v", own, turnAt, err)
			}
			if local := receiver.local("refs/heads/main"); !evsOidEqual(local, &tip) {
				t.Errorf("own store %t, over to another at request %d: main is at %v here", own, turnAt, local)
			}
			if turnAt < asked.Load() {
				turned += 1
			}
		}
	}
	if turned < 4 {
		t.Errorf("the store went over in the middle of %d reads", turned)
	}
}
