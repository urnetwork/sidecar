//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/urnetwork/sidecar/protocol"
)

// The DNS a page asks over fetch, in memory: a query in the URL, and the zone's answer to it.
type testMailPageZone struct {
	t    *testing.T
	zone *mailSessionTestForwarder
}

func (self *testMailPageZone) RoundTrip(request *http.Request) (*http.Response, error) {
	wire, err := base64.RawURLEncoding.DecodeString(request.URL.Query().Get("dns"))
	query := &dnsmessage.Message{}
	if err != nil || query.Unpack(wire) != nil || len(query.Questions) != 1 {
		self.t.Errorf("asked %s", request.URL)
		return nil, io.ErrUnexpectedEOF
	}
	name := query.Questions[0].Name.String()
	answer, _ := self.zone.Forward(request.Context(), query.Questions[0].Type, name[:len(name)-1])
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {mailPageDohMediaType}},
		Body:       io.NopCloser(bytes.NewReader(answer)),
		Request:    request,
	}, nil
}

// The deposit's message, read into a mailbox by the person's device: one message, whole, under its subject.
func testMailIntoItsMailbox(t *testing.T, deposit *mailSessionTestDeposit, subject string, sent []byte) {
	t.Helper()
	mailbox := newMailIngestTestWorld(t)
	mailbox.receiverId = testMailSessionReceiverId
	mailbox.repo.deposit(mailbox.receiverId, mailbox.receiverId, testMailIngestPlaintext(t, deposit.message, deposit.trailer))
	mailbox.ingest(mailbox.ingestor(nil))
	if len(mailbox.messages) != 1 || len(mailbox.messagePaths()) != 1 {
		t.Fatalf("%d messages at %q", len(mailbox.messages), mailbox.messagePaths())
	}
	message := mailbox.messages[0]
	if message.ByteCount != uint64(len(sent)) || !message.ReceiverDeposit || !message.Untrusted || message.Entry.GetSubject() != subject {
		t.Errorf("the message in the mailbox: %+v", message)
	}
}

// ur.io's page as its receiver takes mail (owner decision 1150), in the page's own build where the tests run in one: a
// sender's TLS and SMTP end in the page, its SPF and DMARC are checked by the page's own resolver over fetch, and the
// mail reaches the person's mailbox. A second mail, twenty minutes on in the same open page, arrives as the first did.
// Fetch, the edge's stream and the stores are stand-ins.
func TestMailAPageReceivesFromSenderToMailbox(t *testing.T) {
	doh := DefaultMailPageDohSettings()
	doh.Client = &http.Client{Transport: &testMailPageZone{t: t, zone: &mailSessionTestForwarder{records: map[string]string{
		"sender.example":        "v=spf1 ip4:192.0.2.25 -all",
		"_dmarc.sender.example": "v=DMARC1; p=reject",
	}}}}
	settings := DefaultMailSettings()
	ApplyMobileMailSettings(settings, MailHostProfilePage)
	settings.Receive.ResolverFactory = func() (*MailReceiverResolver, error) {
		return &MailReceiverResolver{Doh: NewMailPageDoh(doh, nil)}, nil
	}
	world := newMailSessionTestWorld(t, func(args *MailSessionArgs) {
		lookups, err := newMailReceiverLookups(settings.Receive, args.Clock, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(lookups.close)
		args.Checker = lookups.checker
		args.Slots = NewMailAuthSlots(settings.Receive.Auth)
		args.Settings = settings.Receive.Session
	})
	for index, subject := range []string{"first", "twenty-minutes-on"} {
		if 0 < index {
			world.clock.Advance(20 * time.Minute)
		}
		sent := testMailSessionMessage(subject)
		sender := world.open(testMailSessionIngress(t))
		sender.envelope(testMailSessionAlice)
		codes, replies := sender.data(sent)
		if code := <-codes; code != 250 {
			t.Fatalf("%s: %d %s", subject, code, <-replies)
		}
		sender.expect("QUIT", 221)

		deposits := world.takenDeposits()
		if len(deposits) != index+1 || !bytes.Equal(deposits[index].message, sent) {
			t.Fatalf("%s: %d deposits", subject, len(deposits))
		}
		evidence := deposits[index].trailer.GetEvidence()
		if evidence.GetSpf().GetResult() != protocol.SpfVerdict_SPF_PASS || evidence.GetDmarc().GetResult() != protocol.DmarcVerdict_DMARC_PASS {
			t.Errorf("%s: spf %v, dmarc %v", subject, evidence.GetSpf().GetResult(), evidence.GetDmarc().GetResult())
		}
		testMailIntoItsMailbox(t, deposits[index], subject, sent)
	}
}
