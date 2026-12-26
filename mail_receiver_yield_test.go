//go:build !sidecar_http && !js && !ios_extension

// Owner decision 1440's order of a network's receivers, on MAIL-M7-13's receiver world and T58's shared listeners list: a
// page receives while its network has no other receiver, goes on until a computer's key is live, stops then with the
// messages it has in hand finished, and starts again once the computer is gone; of two pages one receives.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// A page of a hosted network over the list its devices share, each of its listens a listener of its own. drain, where it
// is set, is the listeners' Drain.
func newMailYieldTestPage(t *testing.T, list *mailCommunityTestList, sidecarId Id, drain func(), browsers ...Id) *mailCommunityTestDevice {
	t.Helper()
	page := newMailCommunityTestDevice(t, list, sidecarId, nil, "genesis:unused")
	page.setStorage(func(storage *SidecarStorageState, store *MailCommunityStore) {
		*storage = SidecarStorageState{Mode: string(StorageModeHosted)}
	})
	args := page.world.receiver.args
	args.YieldsToReceivers = true
	args.Community.InBrowser = func(sidecarId Id) bool { return slices.Contains(browsers, sidecarId) }
	listen := args.Listen
	args.Listen = func(ctx context.Context, address string, settings *SocketListenSettings) (MailReceiverListener, error) {
		page.world.listener = newMailReceiverTestListener(page.world.edgeNetworkId)
		listener, err := listen(ctx, address, settings)
		if err != nil || drain == nil {
			return listener, err
		}
		return &mailYieldTestDrainer{mailCommunityTestListener: listener.(*mailCommunityTestListener), drain: drain}, nil
	}
	return page
}

type mailYieldTestDrainer struct {
	*mailCommunityTestListener
	drain func()
}

func (self *mailYieldTestDrainer) Drain(ctx context.Context) error {
	self.drain()
	return self.Close()
}

// Moves page's clock to its next look at the list.
func (self *mailCommunityTestDevice) lookAgain() {
	settle := DefaultMailCommunitySettings().SettleInterval
	self.world.clock.awaitWaitAt(self.world.clock.Now().Add(settle))
	self.world.clock.Advance(settle)
}

// Moves page's clock to a look that changes nothing.
func (self *mailCommunityTestDevice) lookAndStay() {
	self.lookAgain()
	self.world.clock.awaitWaitAt(self.world.clock.Now().Add(DefaultMailCommunitySettings().SettleInterval))
}

func TestAPagesReceiverStopsForAComputerAndStartsAgain(t *testing.T) {
	list := newMailCommunityTestList()
	page := newMailYieldTestPage(t, list, testMailCommunityId(0x10), nil)
	page.world.startServing()
	first := page.world.listener

	// a computer that registered, its key not live yet, takes no mail
	computer := testMailCommunityId(0x30)
	list.add(computer, false)
	page.lookAndStay()
	if listed, serving := list.listed(page.sidecarId); !listed || !serving {
		t.Fatalf("before the computer serves: listed %t, serving %t", listed, serving)
	}

	list.setServing(computer, true)
	page.lookAgain()
	list.awaitListed(page.sidecarId, false)
	page.awaitProblem(t, ErrMailReceiverGivesWay.Error())
	if status := page.world.receiver.Status(); status.Serving {
		t.Fatalf("the page still serves: %+v", status)
	}
	if first.serving.Value() {
		t.Fatal("the page's listener still takes streams")
	}
	if _, err := page.world.store.Open(mailReceiverCommunityFileName); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("giving way was written down: %v", err)
	}

	// asked again it stays away for as long as the computer receives
	retry := page.world.receiver.settings.ListenRetryInterval
	page.world.clock.awaitWaitAt(page.world.clock.Now().Add(retry))
	page.world.clock.Advance(retry)
	page.lookAndStay()
	if listed, _ := list.listed(page.sidecarId); listed {
		t.Fatal("the page listens beside a computer that receives")
	}

	// the computer was turned off, or killed: its lease ends, and the page takes the mail again
	list.remove(computer)
	page.lookAgain()
	list.awaitListed(page.sidecarId, true)
	page.world.listener.awaitServing(true)
	if status := page.world.receiver.Status(); !status.Serving || status.Problem != "" {
		t.Fatalf("after the computer was gone: %+v", status)
	}
}

// A message in hand is finished before the page's registration ends, while new streams go elsewhere.
func TestAPagesReceiverFinishesAMessageBeforeItGivesWay(t *testing.T) {
	list := newMailCommunityTestList()
	draining, release := make(chan struct{}), make(chan struct{})
	page := newMailYieldTestPage(t, list, testMailCommunityId(0x10), func() {
		close(draining)
		<-release
	})
	sessions := make(chan context.Context, 1)
	page.world.receiver.args.Serve = func(ctx context.Context, stream *MailReceiverStream) {
		page.world.streams <- stream // the handshake below waits for it
		sessions <- ctx
		<-release
		stream.Tls.Close()
	}
	page.world.startServing()
	if _, err := page.world.handshake(page.world.edgeNetworkId); err != nil {
		t.Fatal(err)
	}
	session := <-sessions
	list.add(testMailCommunityId(0x30), true)
	page.lookAgain()
	<-draining
	if listed, serving := list.listed(page.sidecarId); !listed || serving {
		t.Errorf("while a message is in hand: listed %t, serving %t", listed, serving)
	}
	if session.Err() != nil {
		t.Error("the session ended with its message in hand")
	}
	close(release)
	list.awaitListed(page.sidecarId, false)
}

// Who goes first, for each other device the list can show.
func TestAPagesReceiverKnowsWhoGoesFirst(t *testing.T) {
	low, page, high := testMailCommunityId(0x05), testMailCommunityId(0x10), testMailCommunityId(0x30)
	for _, c := range []struct {
		name    string
		serving bool
		other   SocketListenerInfo
		browser bool
		yields  bool
	}{
		{name: "a computer that serves", serving: true, other: SocketListenerInfo{SidecarId: high, Serving: true}, yields: true},
		{name: "a computer with no key", serving: true, other: SocketListenerInfo{SidecarId: low}},
		{name: "a computer with no key, before the page has one", other: SocketListenerInfo{SidecarId: low}},
		{name: "a computer that is ending", other: SocketListenerInfo{SidecarId: low, Serving: true, Draining: true}},
		{name: "a page that serves", other: SocketListenerInfo{SidecarId: high, Serving: true}, browser: true, yields: true},
		{name: "a page that serves too, lower", serving: true, other: SocketListenerInfo{SidecarId: low, Serving: true}, browser: true, yields: true},
		{name: "a page that serves too, higher", serving: true, other: SocketListenerInfo{SidecarId: high, Serving: true}, browser: true},
		{name: "a page with no key, lower", other: SocketListenerInfo{SidecarId: low}, browser: true, yields: true},
		{name: "a page with no key, higher", other: SocketListenerInfo{SidecarId: high}, browser: true},
		{name: "a page with no key beside one that serves", serving: true, other: SocketListenerInfo{SidecarId: low}, browser: true},
		{name: "itself", other: SocketListenerInfo{SidecarId: page, Serving: true}},
	} {
		receiver := &MailReceiver{args: &MailReceiverArgs{Host: "mx", Community: &MailReceiverCommunity{
			SidecarId: page,
			ListListeners: func(ctx context.Context, address string) (*SocketListeners, error) {
				return &SocketListeners{Listeners: []*SocketListenerInfo{&c.other}, Complete: true}, nil
			},
			InBrowser: func(sidecarId Id) bool { return c.browser },
		}}}
		if yields, err := receiver.yields(t.Context(), c.serving); err != nil || yields != c.yields {
			t.Errorf("%s: %t, %v", c.name, yields, err)
		}
	}
}

// A list that can't be read lets no listen begin, and ends none that serves.
func TestAPagesReceiverAsksNothingOverAListItCantRead(t *testing.T) {
	list := newMailCommunityTestList()
	page := newMailYieldTestPage(t, list, testMailCommunityId(0x10), nil)
	list.setIncomplete(true)
	if err := page.world.start(); err == nil {
		t.Fatal("the page listened over a list it could not read")
	}
	if calls, _ := page.world.listenCalls.Get(); calls != 0 {
		t.Fatalf("%d listens", calls)
	}
	list.setIncomplete(false)
	retry := page.world.receiver.settings.ListenRetryInterval
	page.world.clock.awaitWaitAt(page.world.clock.Now().Add(retry))
	page.world.clock.Advance(retry)
	list.awaitListed(page.sidecarId, true)
	page.world.clock.awaitWaitAt(page.world.clock.Now().Add(600 * time.Second))
	page.world.clock.Advance(600 * time.Second)
	page.world.listener.awaitServing(true)
	list.setIncomplete(true)
	page.lookAndStay()
	if listed, serving := list.listed(page.sidecarId); !listed || !serving {
		t.Errorf("listed %t, serving %t", listed, serving)
	}
}

// A page that nobody let receive yet asks at once, though a computer receives: the person is looking at it. Once it is
// let, it stays away until the computer is gone.
func TestAPagesReceiverAsksBeforeItWaitsItsTurn(t *testing.T) {
	list := newMailCommunityTestList()
	computer := testMailCommunityId(0x30)
	list.add(computer, true)
	page := newMailYieldTestPage(t, list, testMailCommunityId(0x10), nil)
	var granted atomic.Bool
	page.world.receiver.args.Community.Granted = granted.Load
	serve := page.world.listenAnswers[0]
	approvalId := NewId()
	page.world.listenAnswers = []func() (MailReceiverListener, error){
		func() (MailReceiverListener, error) { return nil, &ApprovalPendingError{ApprovalId: approvalId} }, serve,
	}
	var pending *ApprovalPendingError
	if err := page.world.start(); !errors.As(err, &pending) {
		t.Fatalf("the page's first listen: %v", err)
	}
	if status := page.world.receiver.Status(); status.ApprovalId == nil || *status.ApprovalId != approvalId {
		t.Fatalf("%+v", status)
	}
	granted.Store(true)
	retry := page.world.receiver.settings.ApprovalRetryInterval
	page.world.clock.awaitWaitAt(page.world.clock.Now().Add(retry))
	page.world.clock.Advance(retry)
	page.lookAndStay()
	if status := page.world.receiver.Status(); status.ApprovalId != nil || status.Problem != ErrMailReceiverGivesWay.Error() {
		t.Fatalf("%+v", status)
	}
	list.remove(computer)
	page.lookAgain()
	list.awaitListed(page.sidecarId, true)
}
