package smtpedgeservice_test

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/smtpedgeservice"
)

// A store whose operator named addresses for messages of the test network, whose domain is domain.
type testAddressStore struct {
	smtpedgeservice.SmtpEdgeStore
	domain string

	stateLock sync.Mutex
	named     map[string]netip.Addr
	broken    bool
	asked     int
}

func (self *testAddressStore) TestSendingAddress(ctx context.Context, headerFromDomain string, messageIdHash []byte) (netip.Addr, bool, error) {
	if headerFromDomain != self.domain {
		return netip.Addr{}, false, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked += 1
	if self.broken {
		return netip.Addr{}, false, errors.New("store down")
	}
	address, ok := self.named[string(messageIdHash)]
	return address, !ok, nil
}

func (self *testAddressStore) name(messageId string, address netip.Addr) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.named[string(smtpedgeservice.SmtpMessageIdHash(messageId))] = address
}

// The world with two usable sending addresses, whose store takes the network of domain for the test network.
func newTestAddressWorld(t *testing.T, domain string) (*edgeWorld, *testAddressStore) {
	store := &testAddressStore{domain: domain, named: map[string]netip.Addr{}}
	w := newEdgeWorld(t, func(w *edgeWorld) {
		w.settings.SendingAddresses = append(w.settings.SendingAddresses,
			smtpedgeservice.SmtpSendingAddress{Address: testSecondSendingAddress, HeloName: testSecondHeloName})
		w.mustWorld(w.world.AddMx(testSecondHeloName, testSecondSendingAddress, nil))
		w.world.SetPtr(testSecondSendingAddress, testSecondHeloName)
		w.storeOver = func(under smtpedgeservice.SmtpEdgeStore) smtpedgeservice.SmtpEdgeStore {
			store.SmtpEdgeStore = under
			return store
		}
	})
	return w, store
}

// A message of the test network goes by the address the operator named for it, whichever has fewer connections, each
// time it is tried.
func TestTestNetworkMessageGoesByItsNamedAddress(t *testing.T) {
	w, store := newTestAddressWorld(t, "n1.root.example")
	store.name("aaaaaaaaaaaaaaaaaaaaaaaaaa@n1.root.example", testSecondSendingAddress)
	store.name("bbbbbbbbbbbbbbbbbbbbbbbbbb@n1.root.example", testSendingAddress)
	for _, expected := range []struct {
		messageId string
		address   netip.Addr
	}{
		{"aaaaaaaaaaaaaaaaaaaaaaaaaa@n1.root.example", testSecondSendingAddress},
		{"aaaaaaaaaaaaaaaaaaaaaaaaaa@n1.root.example", testSecondSendingAddress},
		{"bbbbbbbbbbbbbbbbbbbbbbbbbb@n1.root.example", testSendingAddress},
	} {
		preamble := w.preamble()
		preamble.MessageId = expected.messageId
		outcome := w.expect(preamble, protocol.SmtpPreambleCode_SMTP_PREAMBLE_OK)
		if outcome.SendingAddress != expected.address || outcome.Send.SendingAddress != expected.address {
			t.Fatalf("%s went by %v, want %v", expected.messageId, outcome.SendingAddress, expected.address)
		}
	}
}

// A message whose address nobody named yet waits, and so does one whose store fails or whose address can't send:
// nothing is dialed and nothing of the quota is spent.
func TestTestNetworkMessageWaitsForItsAddress(t *testing.T) {
	w, store := newTestAddressWorld(t, "n1.root.example")
	w.host.Redis.ResetOpCounts()
	expectWait := func(reason string) {
		t.Helper()
		outcome := w.expect(w.preamble(), protocol.SmtpPreambleCode_SMTP_PREAMBLE_TRY_LATER)
		if outcome.Reason != reason || outcome.Result.GetRetryAfterMs() == 0 {
			t.Fatalf("answered %s after %d ms, want %s", outcome.Reason, outcome.Result.GetRetryAfterMs(), reason)
		}
		if dials := w.world.Dials(); len(dials) != 0 {
			t.Fatalf("dialed %v", dials)
		}
	}
	expectWait("test_address")
	store.broken = true
	expectWait("test_address")
	store.broken = false
	if counts := w.host.Redis.OpCounts(); len(counts) != 0 {
		t.Fatalf("Redis calls %v for messages that wait", counts)
	}
	// an address of no host of ours is never dialed from, and no other takes its place
	store.name(w.preamble().GetMessageId(), netip.MustParseAddr("192.0.2.99"))
	expectWait("no_sending_address")
}

// Closed for everybody else: a message of any other network goes as before, whatever is named, and costs the store no
// question. The preamble has no part that asks for an address.
func TestOtherNetworksCannotNameAnAddress(t *testing.T) {
	w, store := newTestAddressWorld(t, "test.root.example")
	store.name(w.preamble().GetMessageId(), testSecondSendingAddress)
	outcome := w.expect(w.preamble(), protocol.SmtpPreambleCode_SMTP_PREAMBLE_OK)
	if outcome.SendingAddress != testSendingAddress || store.asked != 0 {
		t.Fatalf("another network's message went by %v after %d questions", outcome.SendingAddress, store.asked)
	}
	// one that claims the test network's domain is refused by the gate, before the store is asked
	preamble := w.preamble()
	preamble.HeaderFromDomain = "test.root.example"
	w.expect(preamble, protocol.SmtpPreambleCode_SMTP_PREAMBLE_DENIED)
	if store.asked != 0 {
		t.Fatal("the store was asked for a domain the gate refused")
	}
}
