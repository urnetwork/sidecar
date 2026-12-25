//go:build !js && !sidecar_http && !ios_extension

// A receiver under the policy of a network that saved none (§8.5's implicit document), at §16.6's real gate: turning
// mail on asks a person, an admin's yes lets a sender's stream in, and what was asked is kept over a restart, a no and
// a revoked grant included, until the person chooses the device again.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A listen gate world whose network holds no document: its rules and requests are the implicit document's and
// mail_rules', and its owner, an admin, decides.
func newTestDefaultPolicyGateWorld(t *testing.T) *testListenGateWorld {
	t.Helper()
	world := newTestListenGateWorld(t)
	world.useDefaultPolicy()
	world.member, world.laptop = world.net.ownerMemberId, world.net.owner
	return world
}

// The rows of a network that saved no policy and has mail's rules, installed.
func (self *testListenGateWorld) useDefaultPolicy() {
	self.t.Helper()
	policy := newAclCompileWorld("default policy")
	policy.authFeatures = AuthFeatureMailRules
	implicit := policy.compile(self.t)
	self.net.withAclRows(func(rows *protocol.AclRows) {
		rows.Rules, rows.Requests, rows.EvidenceDefault = implicit.GetRules(), implicit.GetRequests(), implicit.GetEvidenceDefault()
	})
	self.install()
}

// The owner's no to request, read by the requester's inbox.
func (self *testListenGateWorld) deny(request *StoredApprovalRequest) {
	self.t.Helper()
	requestSha256, payloadSha256 := request.Sha256(), request.Action.PayloadSha256()
	stored, err := proto.Marshal(testSpendSignedBy(self.t, self.laptop.sidecarId, self.laptop.key, &protocol.ApprovalDecision{
		ApprovalId:         request.Request.GetApprovalId(),
		RequestSha256:      requestSha256[:],
		PayloadSha256:      payloadSha256[:],
		Decision:           uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY),
		NotAfterMillis:     request.Request.GetNotAfterMillis(),
		ApproverMemberId:   self.member.Bytes(),
		Channel:            uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE),
		RequesterSidecarId: request.Request.GetRequesterSidecarId(),
		AuthPin:            self.net.log.State().Pin(),
		Version:            1,
	}))
	if err != nil {
		self.t.Fatal(err)
	}
	self.approvals.putDecision(request.ApprovalId(), stored)
	if err := self.inbox.Poll(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
}

// The world's gate and a receiver's own clock at one time, whichever is behind moved on.
func (self *testListenGateWorld) alignTo(clock *mailReceiverTestClock) {
	if behind := clock.Now().Sub(self.clock.Now()); 0 < behind {
		self.advance(behind)
	} else {
		clock.Advance(-behind)
	}
}

// The gate's listen on the receiver's name; its own registration ends with the app's run (endRun) or the test.
func (self *testListenGateWorld) receiverListen(listener MailReceiverListener) func(ctx context.Context, address string, settings *SocketListenSettings) (MailReceiverListener, error) {
	return func(ctx context.Context, address string, settings *SocketListenSettings) (MailReceiverListener, error) {
		registered, err := self.listen(address, settings)
		if err != nil {
			return nil, err
		}
		self.t.Cleanup(func() { registered.Close() })
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.registered = append(self.registered, registered)
		return listener, nil
	}
}

// The app's run ends: what it registered goes with it, and the next run asks its actions anew.
func (self *testListenGateWorld) endRun() {
	registered := func() []*SocketListener {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		taken := self.registered
		self.registered = nil
		return taken
	}()
	for _, listener := range registered {
		listener.Close()
	}
	self.component.listenActions = NewGrantActionKeeper[socketListenActionKey]()
}

// A person whose one computer receives their mail says yes there, by its unlock, and once: the log takes the grant and
// it has no end (owner decisions 1151 and 1152).
func TestMailReceiverListenIsApprovedByItsOwnUnlock(t *testing.T) {
	fileWorld := newTestBridgeFileWorld(t, true)
	fileWorld.net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	world := newTestListenGateWorldOf(t, fileWorld, DefaultSidecarSocketSettings())
	world.useDefaultPolicy()
	settings := &SocketListenSettings{
		Protocol: socketListenSmtpProtocol, MaxStreams: DefaultMailReceiverSettings().MaxStreams, ExpiresAt: AclGrantNoEnd(world.clock.Now()),
	}
	_, err := world.listen(aclMailReceiverName, settings)
	request := world.pendingRequest(err)
	requestSha256, payloadSha256 := request.Sha256(), request.Action.PayloadSha256()
	body, err := proto.Marshal(&protocol.ApprovalDecision{
		ApprovalId:         request.Request.GetApprovalId(),
		RequestSha256:      requestSha256[:],
		PayloadSha256:      payloadSha256[:],
		Decision:           uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE),
		Uses:               1,
		NotAfterMillis:     request.Request.GetNotAfterMillis(),
		ApproverMemberId:   world.net.ownerMemberId.Bytes(),
		Channel:            uint32(ApprovalChannelUnlock),
		RequesterSidecarId: request.Request.GetRequesterSidecarId(),
		AuthPin:            world.net.log.State().Pin(),
		Version:            approvalDecisionVersionUnlock,
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := world.sidecar.Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := proto.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	world.approvals.putDecision(request.ApprovalId(), stored)
	if err := world.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	listener, err := world.listen(aclMailReceiverName, settings)
	if err != nil {
		t.Fatalf("the listen after the unlock's yes: %v", err)
	}
	defer listener.Close()
	if !world.mayListen(aclMailReceiverName, world.clock.Now().Add(10*365*24*time.Hour)) {
		t.Error("the permission ends by itself")
	}
}

// A device mail is turned on from, under the policy of a network that saved none, its component run by hand.
type testMailReceivingWorld struct {
	gate      *testListenGateWorld
	receivers *mailReceiverTestWorld
	mail      *mailClientTestWorld
	run       *mailComponentRun
	// what the component works on, over the gate's policy, and what the mail world bound
	binding *MailBinding
	own     *MailBinding
	// what takes a sender's stream, nil for the receivers' own, which closes it
	serve func(ctx context.Context, stream *MailReceiverStream)
}

func newTestMailReceivingWorld(t *testing.T) *testMailReceivingWorld {
	t.Helper()
	world := &testMailReceivingWorld{gate: newTestDefaultPolicyGateWorld(t), receivers: newMailReceiverTestWorld(t, nil), mail: newMailClientTestWorld(t)}
	gate, receivers, client := world.gate, world.receivers, world.mail.client
	gate.alignTo(receivers.clock)
	client.componentSeams = &mailComponentSeams{
		factory: func(args *mailReceiverFactoryArgs) (*MailReceiver, func(), error) {
			return receivers.newReceiver(func(receiverArgs *MailReceiverArgs) {
				receiverArgs.Listen = gate.receiverListen(receivers.listener)
				receiverArgs.Asks, receiverArgs.Settings = args.Asks, args.Settings.Receiver
				if world.serve != nil {
					receiverArgs.Serve = world.serve
				}
			}), nil, nil
		},
	}
	client.grantsOverride = gate.component.grants
	var err error
	if world.own, _, err = client.bound(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	world.run = &mailComponentRun{ctx: ctx, cancel: cancel}
	client.stateLock.Lock()
	client.componentRun = world.run
	client.stateLock.Unlock()
	client.clock = gate.clock
	copied := *world.own
	copied.Engine = gate.engine
	world.binding = &copied
	world.enable()
	return world
}

// `ur mail enable`, in the mail world, then the component's device is the gate's again.
func (self *testMailReceivingWorld) enable() {
	client := self.mail.client
	client.Bind(self.own)
	client.sidecarId = self.mail.device
	self.mail.enable()
	client.sidecarId = self.gate.hostId
	client.Bind(self.binding)
}

// One pass over the receiver, and what the device then says of it.
func (self *testMailReceivingWorld) pass() MailClientReceiverStatus {
	self.mail.client.passReceive(self.run, self.binding)
	return self.mail.client.receiverStatus
}

// An admin's yes to what the device asks, and the receiver up on it with its key live.
func (self *testMailReceivingWorld) approve(t *testing.T) {
	t.Helper()
	receivers := self.receivers
	status := self.pass()
	if status.ApprovalId == nil {
		t.Fatalf("mail on and nobody asked: %+v", status)
	}
	self.gate.approve(self.gate.pendingRequest(&ApprovalPendingError{ApprovalId: *status.ApprovalId}))
	asked := receivers.clock.Now().Add(DefaultMailReceiverSettings().ApprovalRetryInterval)
	receivers.clock.awaitWaitAt(asked)
	receivers.clock.Advance(asked.Sub(receivers.clock.Now()))
	receivers.publisher.awaitCount(1)
	live := asked.Add(600 * time.Second)
	receivers.clock.awaitWaitAt(live)
	receivers.clock.Advance(live.Sub(asked))
	receivers.listener.awaitServing(true)
}

func TestMailReachesAReceiverUnderTheDefaultPolicy(t *testing.T) {
	world := newTestMailReceivingWorld(t)
	if status := world.pass(); !status.Running || status.ApprovalId == nil || status.Listening {
		t.Fatalf("mail on under the default policy: %+v", status)
	}
	world.pass()
	if filed := world.gate.approvals.filedCount(); filed != 1 {
		t.Fatalf("%d requests for one receiver", filed)
	}
	world.approve(t)
	if _, err := world.receivers.handshake(world.receivers.edgeNetworkId); err != nil {
		t.Fatalf("a sender's TLS: %v", err)
	}
	if status := world.pass(); !status.Listening || !status.Serving || status.ApprovalId != nil || status.Refused || !status.GrantEndTime.IsZero() {
		t.Fatalf("the approved receiver: %+v", status)
	}
	if !world.gate.mayListen(aclMailReceiverName, world.gate.clock.Now().Add(10*365*24*time.Hour)) {
		t.Error("the permission ends by itself")
	}
}

// The permission has no end, so off is what ends it: the listening at once, the grant in the log, over a restart and
// whatever the network's status says, and mail turned on again asks a person again.
func TestMailTurnedOffEndsTheListeningAndGivesThePermissionBack(t *testing.T) {
	world := newTestMailReceivingWorld(t)
	client, gate := world.mail.client, world.gate
	world.approve(t)
	if !gate.mayListen(aclMailReceiverName, gate.clock.Now()) {
		t.Fatal("the approved device holds no grant")
	}

	if err := client.Disable(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-world.receivers.listener.closed:
	default:
		t.Error("the listen stands once Disable has answered")
	}
	gate.install()
	if gate.mayListen(aclMailReceiverName, gate.clock.Now()) {
		t.Error("the grant stands in the log")
	}
	if status := world.pass(); client.Enabled() || status.Running || status.ApprovalId != nil {
		t.Errorf("off: %+v", status)
	}

	restarted := world.mail.newClient()
	setTestMailNetworkEnabled(restarted, true)
	if restarted.Enabled() || !restarted.DisabledHere() {
		t.Error("the network's status turned mail on again over a restart")
	}

	world.enable()
	status := world.pass()
	if !client.Enabled() || client.DisabledHere() || status.ApprovalId == nil || status.Refused {
		t.Errorf("on again: %+v", status)
	}
	if filed := gate.approvals.filedCount(); filed != 2 {
		t.Errorf("%d requests, not one a time mail was turned on", filed)
	}
}

// Before and after mail is turned off on one device, a person hears whether another still receives, and never that
// nobody does where the list did not read whole or another is only starting.
func TestMailOtherReceiversSaysWhoStillReceives(t *testing.T) {
	world := newTestMailReceivingWorld(t)
	client := world.mail.client
	mine, other := &SocketListenerInfo{SidecarId: client.sidecarId, Serving: true}, NewId()
	serving, starting := &SocketListenerInfo{SidecarId: other, Serving: true}, &SocketListenerInfo{SidecarId: other}
	refused := errors.New("no list")
	for _, c := range []struct {
		name    string
		listing *SocketListeners
		err     error
		want    MailOtherReceivers
	}{
		{name: "this device alone", listing: &SocketListeners{Listeners: []*SocketListenerInfo{mine}, Complete: true}, want: MailOtherReceiversNone},
		{name: "no listener", listing: &SocketListeners{Complete: true}, want: MailOtherReceiversNone},
		{name: "another that serves", listing: &SocketListeners{Listeners: []*SocketListenerInfo{mine, serving}, Complete: true}, want: MailOtherReceiversSome},
		{name: "another that starts", listing: &SocketListeners{Listeners: []*SocketListenerInfo{mine, starting}, Complete: true}},
		{name: "a list cut short", listing: &SocketListeners{Listeners: []*SocketListenerInfo{mine}}},
		{name: "a list refused", err: refused},
	} {
		client.communityParts().list = func(ctx context.Context, address string) (*SocketListeners, error) {
			if address != aclMailReceiverName {
				t.Errorf("listed %s", address)
			}
			return c.listing, c.err
		}
		if others, err := client.OtherReceivers(t.Context()); others != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: %q, %v", c.name, others, err)
		}
	}
}

// Mail turned off for the whole network ends what this device does over its own enable: the listening with the pass that
// reads it, and the permission. The device stays the one chosen, over a restart too, so mail on again asks once more and
// receives again.
func TestMailTurnedOffForTheNetworkEndsItHereUntilItIsOnAgain(t *testing.T) {
	world := newTestMailReceivingWorld(t)
	client, gate, api := world.mail.client, world.gate, world.mail.api
	world.approve(t)
	read := func(client *MailClient, enabled bool) {
		t.Helper()
		api.stateLock.Lock()
		api.status = &MailNetworkStatus{Enabled: enabled}
		api.stateLock.Unlock()
		if status, err := client.networkStatus(t.Context(), api); err != nil || status.Enabled != enabled {
			t.Fatalf("the status read %+v, %v", status, err)
		}
	}

	read(client, false)
	if status := world.pass(); client.Enabled() || client.networkHasMail() || client.smtpEnabledLocally() || status.Running || !status.NotReceiver {
		t.Errorf("off for the network: %+v", status)
	}
	select {
	case <-world.receivers.listener.closed:
	default:
		t.Error("the listen stands after the pass that read off")
	}
	if client.DisabledHere() {
		t.Error("off for the network reads as turned off on this device")
	}
	if err := client.giveBackReceiving(t.Context()); err != nil {
		t.Fatal(err)
	}
	gate.install()
	if gate.mayListen(aclMailReceiverName, gate.clock.Now()) {
		t.Error("the grant stands in the log")
	}

	restarted := world.mail.newClient()
	read(restarted, true)
	if !restarted.Enabled() || !restarted.smtpEnabledLocally() {
		t.Error("on again, a restarted device forgot that a person chose it")
	}
	read(client, true)
	status := world.pass()
	if !client.Enabled() || !status.Running || status.ApprovalId == nil || status.Refused {
		t.Errorf("on again: %+v", status)
	}
	if err := client.giveBackReceiving(t.Context()); err != nil {
		t.Fatal(err)
	}
	if filed := gate.approvals.filedCount(); filed != 2 {
		t.Errorf("%d requests, not one a time mail was on", filed)
	}
}

// A listen that policy itself grants is nobody's yes to this device, so off for the network gives nothing back.
func TestMailTurnedOffForTheNetworkLeavesAGrantItNeverAskedFor(t *testing.T) {
	world := newTestMailReceivingWorld(t)
	client := world.mail.client
	setTestMailNetworkEnabled(client, false)
	away, _, _ := newIdentityTestSidecar(t)
	client.grantsOverride = NewAclGrantFiler(away, world.gate.engine)
	if err := client.giveBackReceiving(t.Context()); err != nil {
		t.Errorf("a device nobody approved went to the log: %v", err)
	}
}

type testMailStatusDuring struct {
	MailApi
	during func()
}

func (self *testMailStatusDuring) MailStatus(ctx context.Context) (*MailNetworkStatus, error) {
	status, err := self.MailApi.MailStatus(ctx)
	self.during()
	return status, err
}

// A read that began while mail was off and answers once it was turned on here does not turn it off again.
func TestMailTurnedOnOutlastsAStatusReadBeforeIt(t *testing.T) {
	world := newMailClientTestWorld(t)
	client := world.client
	setTestMailNetworkEnabled(client, false)
	status, err := client.networkStatus(t.Context(), &testMailStatusDuring{MailApi: world.api, during: func() { world.enable() }})
	if err != nil || status.Enabled {
		t.Fatalf("the read before mail was on: %+v, %v", status, err)
	}
	if !client.Enabled() || !client.smtpEnabledLocally() {
		t.Error("an old answer turned mail off again")
	}
	if status, err := client.networkStatus(t.Context(), world.api); err != nil || !status.Enabled || !client.Enabled() {
		t.Errorf("the next read: %+v, %v", status, err)
	}
}

// ur.io's page asks once (owner decision 1150): a request nobody answered in time is over, over a restart too, and only a
// person's press asks again, where every other host asks anew by itself.
func TestMailInAPageAsksOnceUntilAPersonPressesAgain(t *testing.T) {
	for _, profile := range []MailHostProfile{MailHostProfilePage, MailHostProfileDaemon} {
		t.Run(string(profile), func(t *testing.T) {
			world := newTestMailReceivingWorld(t)
			client, gate := world.mail.client, world.gate
			client.settings.Profile = profile
			if status := world.pass(); status.ApprovalId == nil || status.Lapsed {
				t.Fatalf("mail on and nobody asked: %+v", status)
			}
			client.stopReceiver(world.run)
			gate.advance(DefaultMailReceiverSettings().UnansweredAskTimeout + time.Second)
			_, _, err := client.receiverAsks.end(mailReceiverHost, gate.clock.Now(), AclMaxExpiryNone, DefaultMailReceiverSettings().UnansweredAskTimeout)
			if (profile == MailHostProfilePage) != errors.Is(err, errMailReceiverAskLapsed) {
				// the receiver's own retry, which may come before the component's next pass
				t.Errorf("asked by the receiver itself: %v", err)
			}
			gate.alignTo(world.receivers.clock)
			status := world.pass()
			if profile != MailHostProfilePage {
				if status.ApprovalId == nil || status.Lapsed || gate.approvals.filedCount() != 2 {
					t.Fatalf("a day on: %+v, %d requests", status, gate.approvals.filedCount())
				}
				return
			}
			if status.Running || !status.Lapsed || !status.NotReceiver || gate.approvals.filedCount() != 1 {
				t.Fatalf("a day on: %+v, %d requests", status, gate.approvals.filedCount())
			}
			world.enable()
			if status := world.pass(); status.ApprovalId == nil || status.Lapsed || gate.approvals.filedCount() != 2 {
				t.Fatalf("pressed again: %+v, %d requests", status, gate.approvals.filedCount())
			}
		})
	}
}

// Away from the network, off holds all the same, and the permission is given back once the log can be reached.
func TestMailTurnedOffAwayFromTheNetwork(t *testing.T) {
	world := newTestMailReceivingWorld(t)
	client, gate := world.mail.client, world.gate
	world.approve(t)
	away, _, _ := newIdentityTestSidecar(t)
	client.grantsOverride = NewAclGrantFiler(away, gate.engine)
	if err := client.Disable(t.Context()); err == nil || !client.DisabledHere() {
		t.Fatalf("off with no log to tell: %v", err)
	}
	if status := world.pass(); status.Running {
		t.Errorf("off with no log to tell: %+v", status)
	}
	client.grantsOverride = gate.component.grants
	if err := client.revokeReceiverGrants(t.Context()); err != nil {
		t.Fatal(err)
	}
	gate.install()
	if gate.mayListen(aclMailReceiverName, gate.clock.Now()) || len(mailReceiverGrantIds(gate.engine, gate.hostId, gate.clock.Now())) != 0 {
		t.Error("the grant stands")
	}
}

// Only the device a person chose asks: mail on for the network makes no other device ask.
func TestMailOnForTheNetworkMakesNoOtherDeviceAsk(t *testing.T) {
	gate := newTestDefaultPolicyGateWorld(t)
	mail := newMailClientTestWorld(t)
	mail.client.sidecarId, mail.client.clock = gate.hostId, gate.clock
	setTestMailNetworkEnabled(mail.client, true)
	binding := &MailBinding{Engine: gate.engine}
	if !mail.client.Enabled() || mail.client.mayAskToReceive(binding) {
		t.Fatal("a device nobody chose may ask to receive")
	}
	if err := mail.client.setEnabledLocally(gate.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if !mail.client.mayAskToReceive(binding) {
		t.Fatal("the device mail was turned on from may not ask to receive")
	}
	// a Community device asks for the store it holds alone
	for _, holder := range []bool{false, true} {
		mail.client.storageStateOverride = func() *SidecarStorageState {
			return &SidecarStorageState{Mode: string(StorageModeIsland), HolderThis: holder}
		}
		if asks := mail.client.mayAskToReceive(binding); asks != holder {
			t.Errorf("an island's receiver with holder %t asks: %t", holder, asks)
		}
	}
}

func TestMailReceiverKeepsWhatItAskedOverARestart(t *testing.T) {
	gate := newTestDefaultPolicyGateWorld(t)
	world := newMailReceiverTestWorld(t, nil)
	gate.alignTo(world.clock)
	// a listen by a receiver just made over the same store, as an app makes one each time it opens, after passed
	listen := func(passed time.Duration) (*MailReceiver, error) {
		t.Helper()
		gate.advance(passed)
		world.clock.Advance(passed)
		gate.endRun()
		receiver := world.newReceiver(func(args *MailReceiverArgs) { args.Listen = gate.receiverListen(world.listener) })
		_, err := receiver.listen(world.ctx)
		return receiver, err
	}
	filed := func(want int, what string) {
		t.Helper()
		if count := gate.approvals.filedCount(); count != want {
			t.Fatalf("%s: %d requests filed, not %d", what, count, want)
		}
	}
	refused := func(receiver *MailReceiver, err error, what string) {
		t.Helper()
		if err == nil || !receiver.Status().Refused {
			t.Fatalf("%s: %v, %+v", what, err, receiver.Status())
		}
	}

	_, err := listen(0)
	first := gate.pendingRequest(err)
	_, err = listen(2 * time.Hour)
	if again := gate.pendingRequest(err); again.ApprovalId() != first.ApprovalId() {
		t.Fatal("a receiver started again asked another request")
	}
	filed(1, "two starts")

	// nobody answers: once the request lapsed, it is asked anew
	_, err = listen(23 * time.Hour)
	second := gate.pendingRequest(err)
	if second.ApprovalId() == first.ApprovalId() || second.Action.Action.GetExpiresMillis() != AclGrantNoEnd(world.clock.Now()).UnixMilli() {
		t.Fatalf("a day unanswered: %+v", second.Action.Action)
	}
	filed(2, "a day unanswered")

	// a no is kept, over a restart and for good
	gate.deny(second)
	receiver, err := listen(time.Minute)
	refused(receiver, err, "after a no")
	receiver, err = listen(7 * 24 * time.Hour)
	refused(receiver, err, "a week after a no")
	filed(2, "after a no")

	// chosen again, it asks again; a yes holds over a restart without another
	if err := newMailReceiverAsks(world.store).askAgain(gate.clock.Now(), DefaultMailReceiverSettings().UnansweredAskTimeout); err != nil {
		t.Fatal(err)
	}
	_, err = listen(time.Minute)
	third := gate.pendingRequest(err)
	filed(3, "chosen again")
	gate.approve(third)
	if receiver, err = listen(time.Minute); err != nil || receiver.Status().Refused {
		t.Fatalf("after a yes: %v, %+v", err, receiver.Status())
	}
	if receiver, err = listen(time.Hour); err != nil {
		t.Fatalf("started again under the grant: %v", err)
	}
	filed(3, "under the grant")

	// taken back before its end, it is not asked again
	grantId := AclGrantId(third.ApprovalId(), third.Action.PayloadSha256())
	gate.net.mustPost(gate.net.owner, bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{Header: gate.net.header(), GrantId: grantId[:]})
	gate.install()
	receiver, err = listen(time.Hour)
	refused(receiver, err, "after the grant was revoked")
	if !errors.Is(err, ErrAclGrantEnded) || !errors.Is(err, ErrSocketDenied) {
		t.Errorf("after the grant was revoked: %v", err)
	}
	filed(3, "after the grant was revoked")
}

// A grant that ran its length is asked again, and a store that does not say what was refused asks nothing.
func TestMailReceiverAsksAfterAGrantsEndAndNeverOnAnUnreadableStore(t *testing.T) {
	store := newTestMemoryStore()
	asks := newMailReceiverAsks(store)
	now := time.UnixMilli(1_790_000_000_000)
	end := func(now time.Time) (time.Time, bool) {
		t.Helper()
		end, refused, err := asks.end("mx", now, 7*24*time.Hour, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return end, refused
	}
	first, _ := end(now)
	if err := asks.decided("mx", first, true); err != nil {
		t.Fatal(err)
	}
	if held, _ := end(now.Add(6 * 24 * time.Hour)); !held.Equal(first) {
		t.Errorf("a granted receiver asks to %v before its end %v", held, first)
	}
	later := now.Add(7 * 24 * time.Hour)
	if next, refused := end(later); refused || !next.Equal(later.Add(7*24*time.Hour)) {
		t.Errorf("after its grant's end it asks to %v, refused %t", next, refused)
	}
	// the word on an ask replaced meanwhile says nothing of the newer one
	if err := asks.decided("mx", first, false); err != nil {
		t.Fatal(err)
	}
	if _, refused := end(later); refused {
		t.Error("a replaced ask's no refused the newer ask")
	}

	writeStoreFile(t, store, mailReceiverAskFileName, []byte("{}"))
	unreadable := newMailReceiverAsks(store)
	if _, _, err := unreadable.end("mx", now, time.Hour, time.Hour); !errors.Is(err, errMailReceiverAskFormat) {
		t.Errorf("an unreadable store: %v", err)
	}
	if err := unreadable.askAgain(now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, refused, err := newMailReceiverAsks(store).end("mx", now, time.Hour, time.Hour); err != nil || refused {
		t.Errorf("chosen again over an unreadable store: %t, %v", refused, err)
	}
}
