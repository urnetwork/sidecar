//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// Remote mail (§15.4's paired mail; D-MAIL-19, D-MAIL-22; STORAGE-814.md T60) between two MailClients on the
// in-memory stand-ins of mail_client_test.go: a receiver R with the mail repos, a message and an alias, and a device E
// whose own store holds none, its calls reaching R's route in process as a paired peer's stream would carry them. E
// reads R's mail through it; an unpaired E answers MAIL_ON_RECEIVER naming R and reserves nothing; and an unpairing
// ends remote mail at once, E's cache purged and R refusing E. The offline cache and the poll are
// mail_remote_client_test.go's, R's refusals mail_remote_server_test.go's. FS-148's mail case on T2's paired islands
// is sidecartest/fault's.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The link between E and R: whether R is reachable, and what E called.
type mailRemoteTestLink struct {
	stateLock sync.Mutex
	online    bool
	paired    bool
	calls     []string
	forgotten []Id
}

func (self *mailRemoteTestLink) set(online bool, paired bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.online, self.paired = online, paired
}

func (self *mailRemoteTestLink) state() (bool, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.online, self.paired
}

// E's remote binding: R listed while the link is online, paired while the link says so.
type mailRemoteTestBinding struct {
	link     *mailRemoteTestLink
	receiver MailPlaceReceiver
	caller   *mailRemoteTestCaller
}

func (self *mailRemoteTestBinding) Place(ctx context.Context, holdsMail bool) (*MailPlace, error) {
	if holdsMail {
		return &MailPlace{Kind: MailPlaceLocal, Online: true}, nil
	}
	online, paired := self.link.state()
	receiver := self.receiver
	if !paired {
		return &MailPlace{Kind: MailPlaceOnReceiver, Receiver: &receiver}, nil
	}
	return &MailPlace{Kind: MailPlaceRemote, Receiver: &receiver, Online: online}, nil
}

func (self *mailRemoteTestBinding) Caller(place *MailPlace) (MailRemoteCaller, error) {
	return self.caller, nil
}

func (self *mailRemoteTestBinding) Forget(receiverId Id) {
	self.link.stateLock.Lock()
	defer self.link.stateLock.Unlock()
	self.link.forgotten = append(self.link.forgotten, receiverId)
}

// E's calls into R's route in process, as a stream's peer: R away answers the dial's offline error.
type mailRemoteTestCaller struct {
	link       *mailRemoteTestLink
	handler    http.Handler
	peer       *StoragePeer
	receiverId Id
}

func (self *mailRemoteTestCaller) Call(ctx context.Context, call string, request []byte) (*MailRemoteReply, error) {
	online, _ := self.link.state()
	self.link.stateLock.Lock()
	self.link.calls = append(self.link.calls, call)
	self.link.stateLock.Unlock()
	if !online {
		return nil, &EvsHolderOfflineError{HolderId: self.receiverId, Err: ErrStorageHolderOffline}
	}
	return mailRemoteTestPost(ctx, self.handler, self.peer, call, request)
}

// One POST of request to handler's call as peer, nil for none: its reply as a paired device reads it.
func mailRemoteTestPost(ctx context.Context, handler http.Handler, peer *StoragePeer, call string, request []byte) (*MailRemoteReply, error) {
	if peer != nil {
		ctx = WithStoragePeer(ctx, peer)
	}
	httpRequest := httptest.NewRequestWithContext(ctx, http.MethodPost, StorageServiceUrl+MailRemoteRoutePrefix+call, bytes.NewReader(request))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httpRequest)
	return mailRemoteReplyOf(recorder.Result(), DefaultMailRemoteSettings(), func() {})
}

// R and E: R's mail on, an alias and one outside message ingested; E bound to reach R as a paired peer.
type mailRemoteTestPair struct {
	t         *testing.T
	receiver  *mailClientTestWorld
	paired    *mailClientTestWorld
	link      *mailRemoteTestLink
	mailboxId Id
	peer      *StoragePeer
	handler   http.Handler
	message   *MailReadArgs
}

func newMailRemoteTestPair(t *testing.T) *mailRemoteTestPair {
	t.Helper()
	return newMailRemoteTestPairOf(t, testMailIngestMessage("Welcome", "Your code is 482913."))
}

// The pair, message the one R ingested.
func newMailRemoteTestPairOf(t *testing.T, message []byte) *mailRemoteTestPair {
	t.Helper()
	ctx := context.Background()
	pair := &mailRemoteTestPair{t: t, receiver: newMailClientTestWorld(t), paired: newMailClientTestWorld(t), link: &mailRemoteTestLink{online: true, paired: true}}
	pair.mailboxId = pair.receiver.enable()
	if _, err := pair.receiver.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	pair.receiver.ingest.depositMessage(message)
	pair.receiver.ingestAll(pair.mailboxId)
	page, err := pair.receiver.client.List(ctx, &MailListArgs{})
	if err != nil || len(page.Entries) != 1 {
		t.Fatalf("the receiver's page: %v", err)
	}
	entry := page.Entries[0].Entry
	pair.message = &MailReadArgs{Month: MailYearMonthOf(entry.GetTime()), Id: mailEntryId(entry)}
	pair.peer = &StoragePeer{
		NetworkId:         testNetworkId,
		ClientId:          NewId(),
		SidecarId:         pair.paired.device,
		IdentityPublicKey: []byte("the paired device's identity key"),
		Class:             StoragePeerPaired,
	}
	pair.handler = pair.receiver.client.remoteHandler(pair.judge, nil)
	binding, _, err := pair.paired.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	remote := *binding
	remote.Remote = &mailRemoteTestBinding{
		link:     pair.link,
		receiver: MailPlaceReceiver{SidecarId: pair.receiver.device, ClientId: NewId()},
		caller:   &mailRemoteTestCaller{link: pair.link, handler: pair.handler, peer: pair.peer, receiverId: pair.receiver.device},
	}
	pair.paired.client.Bind(&remote)
	return pair
}

// R's judge: E while the link says paired, no one else.
func (self *mailRemoteTestPair) judge(ctx context.Context, peer *StoragePeer, call string) error {
	_, paired := self.link.state()
	if paired && peer.SidecarId == self.paired.device {
		return nil
	}
	return ErrMailRemoteRefused
}

// The local parts of R's aliases.
func (self *mailRemoteTestPair) receiverAliases() []string {
	self.t.Helper()
	lookups, err := self.receiver.client.Aliases(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	parts := []string{}
	for _, lookup := range lookups {
		localPart, _, _ := strings.Cut(lookup.Address, "@")
		parts = append(parts, localPart)
	}
	slices.Sort(parts)
	return parts
}

// E reads R's mail through R: the page, the message with its text, trust and label, one address's messages, the
// aliases, R's status and the inbox calls; an alias made through R under E's own gate, R's gate asked nothing and a
// retry making nothing twice; a flag set at R; and an internet send neither end proves refused before anything leaves.
func TestMailRemoteReadsThroughThePairedReceiver(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	device := pair.paired.client
	if _, err := pair.paired.client.mailboxId(); !errors.Is(err, ErrMailNoMailbox) {
		t.Fatalf("E holds a mailbox of its own: %v", err)
	}
	place, err := device.Place(ctx)
	if err != nil || place.Kind != MailPlaceRemote || !place.Online || place.Receiver.SidecarId != pair.receiver.device {
		t.Fatalf("E's place %+v: %v", place, err)
	}
	page, err := device.List(ctx, &MailListArgs{})
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Entry.GetSubject() != "Welcome" || page.Entries[0].RepoId != pair.mailboxId {
		t.Fatalf("E's page %+v: %v", page, err)
	}
	read, err := device.Read(ctx, pair.message)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read.Text, "482913") || read.Trust != MailTrustUntrusted || read.RepoId != pair.mailboxId ||
		read.Label != "opportunistic" || read.LabelStatement == "" || len(read.Headers) == 0 {
		t.Fatalf("E's read %+v", read)
	}
	byAddress, err := device.ListAddress(ctx, strings.ToUpper(testMailIngestRecipient), &MailListArgs{})
	if err != nil || len(byAddress.Entries) != 1 {
		t.Fatalf("E's address page %+v: %v", byAddress, err)
	}
	aliases, err := device.Aliases(ctx)
	if err != nil || len(aliases) != 1 || aliases[0].Address != testMailIngestRecipient {
		t.Fatalf("E's aliases %+v: %v", aliases, err)
	}
	status, err := device.Status(ctx)
	if err != nil || !status.Enabled {
		t.Fatalf("E's status %+v: %v", status, err)
	}
	inboxRead, err := device.ReadMessage(ctx, MailMessageRef{Month: pair.message.Month, Id: pair.message.Id})
	if err != nil || !strings.Contains(inboxRead.Text, "482913") || inboxRead.Subject != "Welcome" {
		t.Fatalf("E's inbox read %+v: %v", inboxRead, err)
	}
	head, err := device.ReadMessageHead(ctx, MailMessageRef{Month: pair.message.Month, Id: pair.message.Id}, false)
	if err != nil || head.Subject != "Welcome" || head.Address != testMailIngestRecipient || head.RepoId != pair.mailboxId {
		t.Fatalf("E's head %+v: %v", head, err)
	}

	receiverActions := len(pair.receiver.gate.actions)
	created, err := device.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "cy"})
	if err != nil || created == nil || !strings.HasPrefix(created.Address, "cy@") {
		t.Fatalf("E's alias %+v: %v", created, err)
	}
	if !slices.Equal(pair.receiverAliases(), []string{"bo", "cy"}) {
		t.Fatalf("R's aliases %v", pair.receiverAliases())
	}
	if len(pair.receiver.gate.actions) != receiverActions || len(pair.paired.gate.actions) != 1 ||
		pair.paired.gate.actions[0].Kind != SidecarActionAliasCreate || pair.paired.gate.runCount != 1 {
		t.Fatalf("the act's approval: R's gate saw %d, E's %d", len(pair.receiver.gate.actions)-receiverActions, len(pair.paired.gate.actions))
	}
	if again, err := device.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "cy"}); err != nil || again == nil || again.Address != created.Address {
		t.Fatalf("a retry of the alias %+v: %v", again, err)
	}
	if !slices.Equal(pair.receiverAliases(), []string{"bo", "cy"}) || pair.paired.gate.runCount != 1 {
		t.Fatalf("a retry made the alias twice: %v, %d runs", pair.receiverAliases(), pair.paired.gate.runCount)
	}

	seen := true
	if _, err := device.SetMessageFlags(ctx, []MailMessageRef{{Month: pair.message.Month, Id: pair.message.Id}}, &MailInboxFlags{Seen: &seen}); err != nil {
		t.Fatal(err)
	}
	atReceiver, err := pair.receiver.client.Read(ctx, pair.message)
	if err != nil || atReceiver.Flags == nil || !atReceiver.Flags.Seen {
		t.Fatalf("the flag at R %+v: %v", atReceiver, err)
	}
	reread, err := device.Read(ctx, pair.message)
	if err != nil || reread.Flags == nil || !reread.Flags.Seen {
		t.Fatalf("E's read after the flag %+v: %v", reread, err)
	}

	// neither R nor E proves here: E asks R's send mode alone, and the send fails closed with no use reserved
	// (mail_remote_prover_test.go has the routes that go)
	calls, uses := len(pair.link.calls), len(pair.paired.gate.actions)
	_, err = device.Send(ctx, &MailSendArgs{From: testMailIngestRecipient, To: []string{"someone@example.com"}, Subject: "hi", Text: "hello"})
	if !errors.Is(err, ErrMailRemoteSendInternet) || !slices.Equal(pair.link.calls[calls:], []string{MailRemoteCallSendMode}) ||
		len(pair.paired.gate.actions) != uses {
		t.Fatalf("an internet send from E: %v, calls %v, %d uses", err, pair.link.calls[calls:], len(pair.paired.gate.actions)-uses)
	}
}

// Unpaired, E's every call answers MAIL_ON_RECEIVER naming R, nothing asked of R and no use of E's gate reserved.
func TestMailRemoteUnpairedAnswersMailOnReceiver(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	pair.link.set(true, false)
	device := pair.paired.client
	place, err := device.Place(ctx)
	if err != nil || place.Kind != MailPlaceOnReceiver || place.Receiver == nil || place.Receiver.SidecarId != pair.receiver.device {
		t.Fatalf("E's place %+v: %v", place, err)
	}
	check := func(name string, err error) {
		t.Helper()
		onReceiver, ok := MailOnReceiverOf(err)
		if !ok || !errors.Is(err, ErrMailOnReceiver) || onReceiver.Receiver == nil || onReceiver.Receiver.SidecarId != pair.receiver.device {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(err.Error(), pair.receiver.device.String()) {
			t.Fatalf("%s's text names the receiver", name)
		}
	}
	_, err = device.List(ctx, &MailListArgs{})
	check("list", err)
	_, err = device.Read(ctx, pair.message)
	check("read", err)
	_, err = device.Aliases(ctx)
	check("aliases", err)
	_, err = device.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "cy"})
	check("alias_create", err)
	check("alias_delete", device.DeleteAlias(ctx, "bo", MailConfigActionArgs{}))
	_, err = device.Send(ctx, &MailSendArgs{From: testMailIngestRecipient, To: []string{testMailIngestRecipient}, Subject: "hi", Text: "hello"})
	check("send", err)
	_, err = device.Unread(ctx)
	check("unread", err)
	_, err = device.ReceiverCoverage(ctx)
	check("coverage", err)
	if len(pair.link.calls) != 0 || len(pair.paired.gate.actions) != 0 {
		t.Fatalf("an unpaired device asked R %v or reserved %d uses", pair.link.calls, len(pair.paired.gate.actions))
	}
	if !slices.Equal(pair.receiverAliases(), []string{"bo"}) {
		t.Fatalf("R's aliases %v", pair.receiverAliases())
	}
}

// An unpairing ends remote mail at once: E's next call answers MAIL_ON_RECEIVER, its cache is purged and R forgotten,
// and R refuses E's stream from then on.
func TestMailRemoteUnpairEndsAtOnce(t *testing.T) {
	ctx := context.Background()
	pair := newMailRemoteTestPair(t)
	device := pair.paired.client
	if _, err := device.List(ctx, &MailListArgs{}); err != nil {
		t.Fatal(err)
	}
	if _, err := device.Read(ctx, pair.message); err != nil {
		t.Fatal(err)
	}
	cache := device.remoteCache()
	if count, byteCount := cache.Usage(); count != 2 || byteCount == 0 {
		t.Fatalf("E's cache holds %d entries, %d bytes", count, byteCount)
	}
	pair.link.set(true, false)
	if _, err := device.List(ctx, &MailListArgs{}); !errors.Is(err, ErrMailOnReceiver) {
		t.Fatalf("E's list after the unpairing: %v", err)
	}
	if count, _ := cache.Usage(); count != 0 {
		t.Fatalf("E's cache kept %d entries past the unpairing", count)
	}
	files, err := pair.paired.store.List(mailRemoteCacheDirectoryName + "/")
	if err != nil || len(files) != 0 {
		t.Fatalf("E's cache files past the unpairing %v: %v", files, err)
	}
	if !slices.Equal(pair.link.forgotten, []Id{pair.receiver.device}) {
		t.Fatalf("E forgot %v", pair.link.forgotten)
	}
	request, _ := mailRemoteJson(mailRemoteListRequestOf("", nil))
	if _, err := mailRemoteTestPost(ctx, pair.handler, pair.peer, MailRemoteCallList, request); !errors.Is(err, ErrMailRemoteRefused) {
		t.Fatalf("R answered E after the unpairing: %v", err)
	}
}

// The list of paired devices marks the one that receives the network's mail, also while it is away, and no other. A
// device that runs no mail marks none.
func TestIslandPairingReceiverIsTheMailsPlace(t *testing.T) {
	pair := newMailRemoteTestPair(t)
	phone := &Sidecar{settings: DefaultSidecarSettings(), log: NewNoopLogger(), clock: RealClock{}}
	if phone.islandPairingReceiver(t.Context(), pair.receiver.device) {
		t.Fatal("a device that runs no mail names a receiver")
	}
	phone.mail.Store(pair.paired.client)
	for _, online := range []bool{true, false} {
		pair.link.stateLock.Lock()
		pair.link.online = online
		pair.link.stateLock.Unlock()
		if !phone.islandPairingReceiver(t.Context(), pair.receiver.device) || phone.islandPairingReceiver(t.Context(), pair.paired.device) {
			t.Fatalf("the paired receiver is not marked as it alone (online: %t)", online)
		}
	}
	// the list of paired devices reads it there
	listed := &IslandPairing{PeerId: pair.receiver.device, State: IslandPairingPaired}
	if phone.islandPairings().describe(t.Context(), listed); !listed.Receiver {
		t.Fatal("the list of paired devices does not mark the mail's receiver")
	}
}
