//go:build !js && !sidecar_http && !ios_extension

// Synthetic mail observations, authoritative servers and a real local keychain.
// None of the tests resolves a name or sends a message.
package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/dns/dnsmessage"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The client JWT scopes all three routes. An API cannot mint a local approval.
func TestMailRecordsNetworkRequest(t *testing.T) {
	const answer = `{"domains":[{"domain":"acct.root.example","kind":"label","prompt":"hidden","checked":7,"records":[{"owner":"acct.root.example.","type":"MX","state":"ok"}]}],"fixes":[]}`
	for _, action := range []struct{ verb, path string }{
		{verb: "GET", path: "/mail/records"}, {verb: "GET", path: "/mail/records?check=1"},
		{verb: "POST", path: "/mail/records/check"}, {verb: "POST", path: "/mail/records/repair"},
	} {
		transport := answerWith(http.StatusOK, answer)
		api := newTestSidecarApi(t, transport)
		var got *MailRecords
		var err error
		switch action.path {
		case "/mail/records/check":
			got, err = api.CheckMailRecords(t.Context())
		case "/mail/records/repair":
			got, err = api.RepairMailRecords(t.Context())
		default:
			got, err = api.GetMailRecords(t.Context(), strings.Contains(action.path, "?"))
		}
		if err != nil || got.Domains[0].Records[0].Type != "MX" {
			t.Fatalf("read %+v %v", got, err)
		}
		req, body := transport.onlyRequest(t)
		if req.Method != action.verb || req.URL.String() != validSidecarSettings().ApiUrl+action.path || len(body) > 0 || req.Header.Get("Authorization") != "Bearer "+testByJwt {
			t.Fatalf("unexpected request %s %s", req.Method, req.URL.Path)
		}
	}
	for _, bad := range []string{`{}`, `{"domains":[],"fixes":[],"preview":"stolen"}`, strings.Replace(answer, `"state":"ok"`, `"state":"ok","replacement":"stolen"`, 1), strings.Replace(answer, "acct.root.example", "bad/host", 1), strings.Replace(answer, `"ok"`, `"unknown"`, 1)} {
		api := newTestSidecarApi(t, answerWith(http.StatusOK, bad))
		if _, err := api.GetMailRecords(t.Context(), false); !errors.Is(err, ErrSidecarApiReply) {
			t.Fatalf("malformed answer %v", err)
		}
	}
}

// The public resolver sees only DNS server names. A burner name is confined
// to authoritative, non-recursive requests, and uncertainty never permits a post.
func TestMailRecordsAuthorityAgreement(t *testing.T) {
	owner := SmtpDkimKeyName("selector", testDkimBurnerDomain)
	var names []string
	resolver := mailRecordsTestResolver(func(kind dnsmessage.Type, name string) ([]byte, bool) {
		names = append(names, name)
		if kind != dnsmessage.TypeA || (name != "ns1.root.example" && name != "ns2.root.example") {
			return nil, false
		}
		address := [4]byte{192, 0, 2, 1}
		if strings.HasPrefix(name, "ns2.") {
			address[3] = 2
		}
		reply := dnsmessage.Message{Header: dnsmessage.Header{Response: true, RecursionAvailable: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: kind, Class: dnsmessage.ClassINET}},
			Answers:   []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Type: kind, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: address}}},
		}
		wire, err := reply.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return wire, true
	})
	reader := newMailAuthority("root.example", resolver, nil, time.Minute)
	if _, err := reader.lookup(t.Context(), owner, dns.TypeTXT); err == nil {
		t.Fatal("test transport escaped")
	}
	for _, mode := range []string{"ok", "gone", "split", "refused", "recursive", "other", "truncated", "cname", "retry", "large", "wrong-id", "wrong-question", "bad-frame", "tlsa", "short-tlsa"} {
		rrtype := uint16(dns.TypeTXT)
		if mode == "tlsa" || mode == "short-tlsa" {
			rrtype = dns.TypeTLSA
		}
		var transports []string
		reader.exchange = func(ctx context.Context, network, endpoint string, query []byte) ([]byte, error) {
			transports = append(transports, network)
			question := &dns.Msg{}
			if question.Unpack(query) != nil || len(question.Question) != 1 || question.Question[0].Qtype != rrtype ||
				question.RecursionDesired || question.Question[0].Name != owner+"." {
				t.Fatal("wrong authority question")
			}
			reply := new(dns.Msg).SetReply(question)
			reply.Authoritative = true
			header := dns.RR_Header{Name: owner + ".", Rrtype: dns.TypeTXT, Class: dns.ClassINET}
			reply.Answer = []dns.RR{&dns.TXT{Hdr: header, Txt: []string{"one", "two"}}}
			switch mode {
			case "gone":
				reply.Answer = nil
				reply.Rcode = dns.RcodeNameError
			case "split":
				if endpoint == "192.0.2.2:53" {
					reply.Answer = nil
				}
			case "refused":
				reply.Rcode = dns.RcodeRefused
			case "recursive":
				reply.Authoritative = false
			case "other":
				reply.Answer[0].Header().Name = "another.example."
			case "truncated":
				reply.Truncated = true
			case "wrong-id":
				reply.Id++
			case "wrong-question":
				reply.Question[0].Name = "another.example."
			case "bad-frame":
				return []byte{1}, nil
			case "retry":
				reply.Truncated = network == "udp"
			case "large":
				if network == "udp" {
					wire, err := reply.Pack()
					return append(wire, make([]byte, dns.MinMsgSize)...), err
				}
			case "tlsa", "short-tlsa":
				header.Rrtype = dns.TypeTLSA
				cert := strings.Repeat("ab", 32)
				if mode == "short-tlsa" {
					cert = ""
				}
				reply.Answer = []dns.RR{&dns.TLSA{Hdr: header, Usage: 3, Selector: 1, MatchingType: 1, Certificate: cert}}
			case "cname":
				header.Rrtype = dns.TypeCNAME
				reply.Answer = []dns.RR{&dns.CNAME{Hdr: header, Target: "elsewhere.example."}}
			}
			return reply.Pack()
		}
		got, err := reader.lookup(t.Context(), owner, rrtype)
		switch mode {
		case "retry", "large":
			if !slices.Equal(transports, []string{"udp", "tcp", "udp", "tcp"}) {
				t.Fatalf("authority fallback used %v", transports)
			}
			fallthrough
		case "ok":
			if err != nil || !slices.Equal(got, []string{"onetwo"}) {
				t.Fatalf("%s returned %v, %v", mode, got, err)
			}
		case "tlsa":
			if err != nil || !slices.Equal(got, []string{"3 1 1 " + strings.Repeat("AB", 32)}) {
				t.Fatalf("TLSA returned %v, %v", got, err)
			}
		case "gone":
			if err != nil || len(got) != 0 {
				t.Fatal("a confirmed absence was not reported")
			}
		default:
			if err == nil {
				t.Fatalf("trusted the %s reply", mode)
			}
		}
	}
	if _, err := reader.lookup(t.Context(), "outside.example", dns.TypeTXT); err == nil {
		t.Fatal("external owner")
	}
	for _, name := range names {
		if name != "ns1.root.example" && name != "ns2.root.example" {
			t.Fatal("private label to public resolver")
		}
	}
}

// Test DNS answers supplied without a live resolver.
type mailRecordsTestResolver func(dnsmessage.Type, string) ([]byte, bool)

// Answer one DNS question from the supplied fixture.
func (self mailRecordsTestResolver) Forward(_ context.Context, kind dnsmessage.Type, name string) ([]byte, bool) {
	return self(kind, name)
}

// A missing key posts only the locally held key. A substitution blocks all
// signing and requires an unchanged preview, even on the restore path.
func TestMailRecordsSelectorRecovery(t *testing.T) {
	_, secrets := newSmtpDkimTestSecrets(t)
	publisher := &smtpDkimTestPublisher{}
	clock := newSmtpDkimTestClock()
	keys := newSmtpDkimTestKeys(secrets, publisher, clock)
	var values []string
	var events []SidecarEvent
	keys.SetDomainAnswers(&SmtpDkimDomainAnswers{Root: "root.example", authority: func(_ context.Context, name string, kind uint16) ([]string, error) {
		if kind != dns.TypeTXT || !strings.HasSuffix(name, "._domainkey."+testDkimBurnerDomain) {
			t.Fatal("wrong record")
		}
		return slices.Clone(values), nil
	}, event: func(event SidecarEvent) { events = append(events, event) }})
	current := func() {
		t.Helper()
		if _, err := keys.Current(t.Context(), testDkimBurnerDomain); !errors.Is(err, ErrSmtpDkimSelectorUnanswered) {
			t.Fatalf("signed without proof %v", err)
		}
	}
	current()
	key := publisher.lastCall().Publish[0]
	answer := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(key.PublicKey)
	if SmtpDkimKeyRecordHolds(answer+"; t=y", key.PublicKey) {
		t.Fatal("testing mode signed")
	}
	count := publisher.callCount()
	values = []string{"v=DKIM1; p=changed"}
	current()
	if publisher.callCount() != count || len(events) < 2 || events[len(events)-1].Kind != SidecarEventDnsAlarm {
		t.Fatal("unchecked replacement or absent alarm")
	}
	rows, err := keys.checkRecords(t.Context(), &mailRecordRepair{})
	if err != nil || len(rows) != 1 || rows[0].Replacement == "" || rows[0].Want != answer || publisher.callCount() != count {
		t.Fatalf("substitution %v %v", rows, err)
	}
	approval := rows[0].Replacement
	values = []string{"different"}
	if _, err := keys.checkRecords(t.Context(), &mailRecordRepair{approval: approval, allowed: func() bool { return true }}); err != nil || publisher.callCount() != count {
		t.Fatal("stale preview applied")
	}
	values = []string{"v=DKIM1; p=changed"}
	if repaired, err := keys.checkRecords(t.Context(), &mailRecordRepair{approval: approval, allowed: func() bool { return true }}); err != nil || publisher.callCount() != count+1 || repaired[0].State != "propagating" || !slices.Equal(publisher.lastCall().Publish[0].PublicKey, key.PublicKey) {
		t.Fatalf("repair %v %v", repaired, err)
	}
	// served, and then lost to a restore: the next send posts it at once
	values = []string{answer}
	served, err := keys.Current(t.Context(), testDkimBurnerDomain)
	if err != nil {
		t.Fatal(err)
	}
	served.Release()
	values = nil
	current()
	if publisher.callCount() != count+2 {
		t.Fatal("restore did not post missing selector")
	}
	// posted and not served yet: more sends post nothing, until the name servers have had their time
	current()
	if publisher.callCount() != count+2 {
		t.Fatal("a second send posted the selector again")
	}
	clock.advance(DefaultSmtpSenderSettings().DkimServeHoldTimeout)
	// the zone's wildcard answers for a selector it does not hold: missing, never another device's key
	values = []string{"v=spf1 -all"}
	alarmed := len(events)
	current()
	if publisher.callCount() != count+3 {
		t.Fatal("the wildcard's answer was taken for a key")
	}
	for _, event := range events[alarmed:] {
		if event.Kind == SidecarEventDnsAlarm {
			t.Fatal("the wildcard's answer raised the zone's alarm")
		}
	}
	values = []string{answer}
	held, err := keys.Current(t.Context(), testDkimBurnerDomain)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	checkSmtpDkimSigns(t, held)
}

// A restored server publishes again what this device retired after the dump. The post that puts the lost selector back
// retires those again, whatever their domain, for as long as the device keeps them.
func TestMailRecordsRepostRetiresAgain(t *testing.T) {
	_, secrets := newSmtpDkimTestSecrets(t)
	publisher := &smtpDkimTestPublisher{}
	clock := newSmtpDkimTestClock()
	keys := newSmtpDkimTestKeys(secrets, publisher, clock)
	served := map[string]string{}
	keys.SetDomainAnswers(&SmtpDkimDomainAnswers{Root: "root.example", authority: func(_ context.Context, name string, _ uint16) ([]string, error) {
		if value := served[name]; value != "" {
			return []string{value}, nil
		}
		return nil, nil
	}})
	// the name servers load what the last call published
	serve := func() string {
		published := publisher.lastCall().Publish[0]
		served[SmtpDkimKeyName(published.Selector, published.Domain)] = "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(published.PublicKey)
		return published.Selector
	}
	unserved := func(domain string) {
		t.Helper()
		if _, err := keys.Current(t.Context(), domain); !errors.Is(err, ErrSmtpDkimSelectorUnanswered) && !errors.Is(err, ErrSmtpDkimSelectorUnserved) {
			t.Fatalf("signed under a selector no name server has: %v", err)
		}
	}
	signs := func() {
		t.Helper()
		held, err := keys.Current(t.Context(), testDkimBurnerDomain)
		if err != nil {
			t.Fatal(err)
		}
		held.Release()
	}
	const burnt = "burnt-1234.n1.root.example"
	unserved(burnt)
	gone := serve()
	if err := keys.Retire(t.Context(), burnt); err != nil {
		t.Fatal(err)
	}
	unserved(testDkimBurnerDomain)
	old := serve()
	signs()
	clock.advance(time.Second)
	if err := keys.Rotate(t.Context(), testDkimBurnerDomain); err != nil {
		t.Fatal(err)
	}
	current := serve()
	signs()

	// the restore: the rotated selector is gone, and the two retired after the dump are back
	delete(served, SmtpDkimKeyName(current, testDkimBurnerDomain))
	unserved(testDkimBurnerDomain)
	call := publisher.lastCall()
	if len(call.Publish) != 1 || call.Publish[0].Selector != current || len(call.Retire) != 2 ||
		call.Retire[0].Selector != old || call.Retire[0].Domain != testDkimBurnerDomain ||
		call.Retire[1].Selector != gone || call.Retire[1].Domain != burnt {
		t.Fatalf("the post after the restore: %+v", call)
	}
	serve()
	signs()

	// once the device has dropped them, a post names its own selector alone
	clock.advance(DefaultSmtpSenderSettings().DkimRetiredKeepTimeout)
	delete(served, SmtpDkimKeyName(current, testDkimBurnerDomain))
	unserved(testDkimBurnerDomain)
	if call := publisher.lastCall(); len(call.Publish) != 1 || call.Publish[0].Selector != current || len(call.Retire) != 0 {
		t.Fatalf("a post past the retired selectors' week: %+v", call)
	}
}

// A device that burned seventy burners within the week retires all of them again after a restore, each once, though one
// call takes 32 selectors: what the lost selector's own call has no room for goes before it, and where that fails
// nothing is published, since the selector once served no later post would name them.
func TestMailRecordsRepostRetiresMoreThanOneCallTakes(t *testing.T) {
	_, secrets := newSmtpDkimTestSecrets(t)
	publisher := &smtpDkimBoundedTestPublisher{}
	clock := newSmtpDkimTestClock()
	keys := newSmtpDkimTestKeys(secrets, publisher, clock)
	network, err := keys.Current(t.Context(), testDkimNetworkDomain)
	if err != nil {
		t.Fatal(err)
	}
	network.Release()
	const burnedCount = 70
	burned := map[string]bool{}
	for range burnedCount {
		selector, err := newSmtpDkimSelector()
		if err != nil {
			t.Fatal(err)
		}
		burned[selector] = true
		if err := keys.putWithPublishLock(&smtpDkimRecord{
			Version: smtpDkimRecordVersion, Selector: selector, Domain: testDkimBurnerDomain, State: smtpDkimStateRetired,
			PublicKey: network.PublicKey, RetireTimeMs: clock.Now().UnixMilli(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// the restored server has the burned ones published again and the network's own lost
	keys.SetDomainAnswers(&SmtpDkimDomainAnswers{Root: "root.example", authority: func(context.Context, string, uint16) ([]string, error) {
		return nil, nil
	}})
	clock.advance(DefaultSmtpSenderSettings().DkimServeHoldTimeout)
	posted := len(publisher.calls)
	publisher.err = errors.New("synthetic transport failure")
	if _, err := keys.Current(t.Context(), testDkimNetworkDomain); err == nil {
		t.Fatal("signed under a selector no name server has")
	}
	for _, call := range publisher.calls[posted:] {
		if 0 < len(call.Publish) {
			t.Error("published with burned selectors still to retire")
		}
	}
	posted, publisher.err = len(publisher.calls), nil
	if _, err := keys.Current(t.Context(), testDkimNetworkDomain); !errors.Is(err, ErrSmtpDkimSelectorUnserved) {
		t.Fatalf("the post after the restore: %v", err)
	}
	retired := map[string]int{}
	for _, call := range publisher.calls[posted:] {
		for _, retire := range call.Retire {
			retired[retire.Selector] += 1
		}
	}
	for selector := range burned {
		if retired[selector] != 1 {
			t.Fatalf("%d of %d retired again, one of them %d times", len(retired), burnedCount, retired[selector])
		}
	}
	if last := publisher.lastCall(); len(retired) != burnedCount || len(last.Publish) != 1 || last.Publish[0].Selector != network.Selector {
		t.Errorf("%d selectors retired, the last call: %+v", len(retired), last)
	}
}

// A records hint and a lost sequence both trigger a new inspection.
func TestMailRecordsWake(t *testing.T) {
	hint, err := proto.Marshal(&protocol.MailHint{Kind: protocol.MailHintKind_MAIL_HINT_RECORDS})
	if err != nil {
		t.Fatal(err)
	}
	notice := PushNotice{Topic: PushTopicMail, Kind: uint32(protocol.MessageType_MAIL_HINT), Hint: hint}
	if !mailRecordsWake(notice) || !mailRecordsWake(PushNotice{Topic: PushTopicMail, Resync: true}) || !mailRecordsWake(PushNotice{Topic: PushTopicDns}) {
		t.Fatal("missed wake")
	}
	notice.Hint = []byte{255}
	if mailRecordsWake(notice) || mailRecordsWake(PushNotice{Topic: PushTopicTeam, Resync: true}) {
		t.Fatal("spurious wake")
	}
}

// A stored server observation that can advance between preview and apply.
type mailRecordsTestApi struct {
	*mailClientTestApi
	repairs int
	want    string
	// called as api takes a repair
	onRepair func()
}

// The snapshot deliberately knows nothing of a lost burner selector.
func (self *mailRecordsTestApi) GetMailRecords(ctx context.Context, stale bool) (*MailRecords, error) {
	domain := &MailDomain{Kind: "custom", Domain: "team.example", Prompt: "fix", Records: []*MailRecord{{Owner: "team.example.", Type: "MX", State: "wrong", Have: "unrelated", Want: self.want}}}
	return &MailRecords{Domains: []*MailDomain{domain}, Fixes: []string{"team.example. MX  unrelated → " + self.want}}, nil
}

// An explicit recheck returns the most recent observations.
func (self *mailRecordsTestApi) CheckMailRecords(ctx context.Context) (*MailRecords, error) {
	return self.GetMailRecords(ctx, true)
}

// Count requests to repair server state.
func (self *mailRecordsTestApi) RepairMailRecords(ctx context.Context) (*MailRecords, error) {
	self.repairs++
	if self.onRepair != nil {
		self.onRepair()
	}
	return self.GetMailRecords(ctx, false)
}

// Read, preview and apply against the bound client, including a selector
// the server lost to a restore. A phone never consults the keychain.
func TestMailRecordsDeviceApproval(t *testing.T) {
	world := newMailClientTestWorld(t)
	client := world.client
	client.setNetworkRow(NetworkLabelRow{Label: "n1", Root: "root.example", NetworkId: testNetworkId})
	api := &mailRecordsTestApi{mailClientTestApi: world.api, want: "proposed"}
	binding := *client.binding
	binding.Api = api
	client.Bind(&binding)
	_, secrets := newSmtpDkimTestSecrets(t)
	publisher := &smtpDkimTestPublisher{}
	keys := newSmtpDkimTestKeys(secrets, publisher, newSmtpDkimTestClock())
	held, err := keys.Current(t.Context(), testDkimBurnerDomain)
	if err != nil {
		t.Fatal(err)
	}
	held.Release()
	value := "substitution"
	reads := 0
	keys.SetDomainAnswers(&SmtpDkimDomainAnswers{Root: "root.example", authority: func(context.Context, string, uint16) ([]string, error) { reads++; return []string{value}, nil }})
	client.componentRun = &mailComponentRun{smtp: &mailComponentSmtp{dkim: keys}}
	defer func() { client.componentRun = nil }()
	call := func(action, approval string) (*MailRecords, error) {
		return client.MailRecords(t.Context(), &MailRecordsRequest{Action: action, Preview: approval})
	}
	preview, err := call("preview", "")
	if err != nil || len(preview.Domains) != 2 || len(preview.Fixes) != 1 || preview.Preview == "" || preview.Domains[1].Prompt != "fix" {
		t.Fatalf("preview %+v %v", preview, err)
	}
	replacement := preview.Domains[1].Records[0].Replacement
	if replacement == "" || replacement == preview.Preview {
		t.Fatal("missing distinct approval")
	}
	api.want = "changed"
	if _, err := call("apply", preview.Preview); !errors.Is(err, ErrMailRecordsApproval) || api.repairs != 0 {
		t.Fatal("stale copy proposal")
	}
	api.want = "proposed"
	if _, err := call("apply", preview.Preview); err != nil || api.repairs != 1 || publisher.callCount() != 1 {
		t.Fatalf("ordinary apply changed a key %v", err)
	}
	value = "changed"
	if _, err := call("replace", replacement); !errors.Is(err, ErrMailRecordsApproval) || publisher.callCount() != 1 {
		t.Fatal("stale key replacement")
	}
	value = "substitution"
	if _, err := call("replace", replacement); err != nil || api.repairs != 1 || publisher.callCount() != 2 {
		t.Fatalf("separate approval %v", err)
	}
	before := reads
	client.settings.Profile = MailHostProfileAndroid
	if _, err := call("replace", replacement); !errors.Is(err, ErrMailRecordsApproval) || reads != before || publisher.callCount() != 2 {
		t.Fatal("phone performed a DNS check or key write")
	}
	answer := &MailRecords{Domains: []*MailDomain{{Prompt: "fix", Kind: "label", Domain: testDkimNetworkDomain, Records: []*MailRecord{{State: "wrong", Owner: "_25._tcp.mx." + testDkimNetworkDomain + ".", Type: "TLSA"}}}}}
	client.withMailRecordKeys(answer, nil, client.mailRecordAuthority(client.binding)())
	if answer.Domains[0].Prompt != "another_device" || answer.Preview != "" {
		t.Fatal("missing hosted-key ownership gate")
	}
}

// Api tells a device of the repair it approved, which wakes a pass that binds the client again: the approved repair still
// posts the device's lost key. A pass that binds other routes, or an admin who is one no more, ends it, and a key that
// replaces another ends with any new binding before its post, however often it is taken up.
func TestMailRecordsApprovedRepairSurvivesItsWake(t *testing.T) {
	world := newMailClientTestWorld(t)
	client := world.client
	client.setNetworkRow(NetworkLabelRow{Label: "n1", Root: "root.example", NetworkId: testNetworkId})
	api := &mailRecordsTestApi{mailClientTestApi: world.api, want: "proposed"}
	binding := *client.binding
	binding.Api = api
	client.Bind(&binding)
	testMailRecordRole(t, world, bridge.MemberRole_MEMBER_ROLE_ADMIN)
	_, secrets := newSmtpDkimTestSecrets(t)
	publisher := &smtpDkimTestPublisher{}
	keys := newSmtpDkimTestKeys(secrets, publisher, newSmtpDkimTestClock())
	held, err := keys.Current(t.Context(), testDkimBurnerDomain)
	if err != nil {
		t.Fatal(err)
	}
	held.Release()
	var values []string
	var onLookup func()
	keys.SetDomainAnswers(&SmtpDkimDomainAnswers{Root: "root.example", authority: func(context.Context, string, uint16) ([]string, error) {
		if onLookup != nil {
			onLookup()
		}
		return values, nil
	}})
	client.componentRun = &mailComponentRun{smtp: &mailComponentSmtp{dkim: keys}}
	defer func() { client.componentRun = nil }()
	apply := func(during func()) (int, error) {
		t.Helper()
		api.onRepair = nil
		preview, err := client.MailRecords(t.Context(), &MailRecordsRequest{Action: "preview"})
		if err != nil || preview.Preview == "" {
			t.Fatalf("preview %+v %v", preview, err)
		}
		before := publisher.callCount()
		api.onRepair = during
		_, err = client.MailRecords(t.Context(), &MailRecordsRequest{Action: "apply", Preview: preview.Preview})
		return publisher.callCount() - before, err
	}
	if posts, err := apply(func() { client.Bind(&binding) }); err != nil || posts != 1 {
		t.Errorf("a repair whose own wake bound the client again posted %d keys: %v", posts, err)
	}
	if posts, err := apply(func() {
		other := binding
		other.Api = &mailRecordsTestApi{mailClientTestApi: world.api, want: "proposed"}
		client.Bind(&other)
	}); !errors.Is(err, ErrMailRecordsApproval) || posts != 0 {
		t.Errorf("a repair over other routes than the approved ones posted %d keys: %v", posts, err)
	}
	client.Bind(&binding)
	values = []string{"substitution"}
	preview, err := client.MailRecords(t.Context(), &MailRecordsRequest{Action: "preview"})
	if err != nil {
		t.Fatal(err)
	}
	replacement := ""
	for _, domain := range preview.Domains {
		for _, row := range domain.Records {
			if row.Replacement != "" {
				replacement = row.Replacement
			}
		}
	}
	if replacement == "" {
		t.Fatalf("no replacement to approve in %+v", preview)
	}
	before := publisher.callCount()
	onLookup = func() { client.Bind(&binding) }
	if _, err := client.MailRecords(t.Context(), &MailRecordsRequest{Action: "replace", Preview: replacement}); !errors.Is(err, ErrMailRecordsApproval) || publisher.callCount() != before {
		t.Errorf("a replacement posted %d keys across a new binding: %v", publisher.callCount()-before, err)
	}
	onLookup, values = nil, nil
	if posts, err := apply(func() {
		client.Bind(&binding)
		testMailRecordRole(t, world, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	}); !errors.Is(err, ErrMailRecordsApproval) || posts != 0 {
		t.Errorf("an admin no more posted %d keys: %v", posts, err)
	}
}

// Only public operator names enter the six-hour watch. Hosted and custom
// signers use it, while private burner labels only ask the authorities.
func TestMailRecordsWatchedSelectors(t *testing.T) {
	_, secrets := newSmtpDkimTestSecrets(t)
	publisher := &smtpDkimTestPublisher{}
	keys := newSmtpDkimTestKeys(secrets, publisher, newSmtpDkimTestClock())
	var watched []string
	keys.SetDomainAnswers(&SmtpDkimDomainAnswers{Root: "root.example", zone: testDkimNetworkDomain, watch: func(owner, value string) { watched = append(watched, owner) }})
	for _, domain := range []string{testDkimNetworkDomain, testDkimBurnerDomain, testDkimTeamDomain} {
		if err := keys.postWithPublishLock(t.Context(), &SmtpDkimKeysArgs{
			Publish: []*SmtpDkimKeyPublish{{Selector: "test", Domain: domain}},
			Retire:  []*SmtpDkimKeyRetire{{Selector: "old", Domain: domain}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if len(watched) != 4 {
		t.Fatal(watched)
	}
	for _, owner := range watched {
		if !strings.HasSuffix(owner, "._domainkey."+testDkimNetworkDomain) {
			t.Fatal("leaked private domain")
		}
	}
}

// New custom selectors sign with the scoped suffix. A legacy zone can still
// answer its raw selector, but never override a conflicting scoped answer.
func TestMailRecordsCustomSelector(t *testing.T) {
	for _, mode := range []string{"scoped", "legacy", "changed"} {
		_, secrets := newSmtpDkimTestSecrets(t)
		publisher := &smtpDkimTestPublisher{}
		keys := newSmtpDkimTestKeys(secrets, publisher, newSmtpDkimTestClock())
		answer := func() string {
			return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(publisher.lastCall().Publish[0].PublicKey)
		}
		resolver := mailRecordsTestResolver(func(kind dnsmessage.Type, name string) ([]byte, bool) {
			scoped := strings.Contains(name, ".ur._domainkey.")
			if kind != dnsmessage.TypeTXT || !strings.HasSuffix(name, "._domainkey."+testDkimTeamDomain) || !scoped && mode != "legacy" {
				t.Fatalf("unexpected public name %s", name)
			}
			reply := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: kind, Class: dnsmessage.ClassINET}}}
			if mode == "legacy" && scoped {
				reply.Header.RCode = dnsmessage.RCodeNameError
			} else {
				value := answer()
				if mode == "changed" {
					value += "; t=y"
				}
				reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Type: kind, Class: dnsmessage.ClassINET}, Body: &dnsmessage.TXTResource{TXT: []string{value[:220], value[220:]}}}}
			}
			wire, err := reply.Pack()
			if err != nil {
				t.Fatal(err)
			}
			return wire, true
		})
		keys.SetDomainAnswers(&SmtpDkimDomainAnswers{Root: "root.example", zone: testDkimNetworkDomain, Doh: resolver, authority: func(_ context.Context, name string, kind uint16) ([]string, error) {
			if !strings.HasSuffix(name, "._domainkey."+testDkimNetworkDomain) {
				t.Fatal(name)
			}
			return []string{answer()}, nil
		}})
		held, err := keys.Current(t.Context(), testDkimTeamDomain)
		if mode == "changed" {
			if !errors.Is(err, ErrSmtpDkimSelectorUnanswered) || publisher.callCount() != 1 {
				t.Fatalf("used a conflicting record %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		want := held.Selector
		if mode == "scoped" {
			want += ".ur"
		}
		if held.DkimSelector() != want {
			t.Fatal("wrong signing selector")
		}
		held.Release()
	}
}

// While a name server is down or behind the other, the device can say nothing of its own key: the page still opens
// with what the servers found, and nothing is posted. Once both answer, a record that is gone shows.
func TestMailRecordsReceiverNameServerDown(t *testing.T) {
	world := newMailReceiverTestWorld(t, nil)
	receiver := world.newReceiver(nil)
	var failure error
	receiver.recordLookup = func(context.Context, string, uint16) ([]string, error) { return nil, failure }
	world.startServing()
	client := newMailClientTestWorld(t).client
	client.setNetworkRow(NetworkLabelRow{Label: "acme", Root: "root.example", NetworkId: testNetworkId})
	client.componentRun = &mailComponentRun{receiver: receiver}
	defer func() { client.componentRun = nil }()
	initial := len(world.publisher.publishes())
	for _, failure = range []error{ErrMailUnbound, ErrMailRecordsApproval, ErrSidecarApiReply} {
		rows, err := client.mailRecordKeys(t.Context(), &mailRecordRepair{})
		if err != nil || len(rows) != 0 || len(world.publisher.publishes()) != initial {
			t.Errorf("a lookup that fails with %v reads as %d records and %v", failure, len(rows), err)
		}
	}
	failure = nil
	if rows, err := client.mailRecordKeys(t.Context(), nil); err != nil || len(rows) != 1 || rows[0].State != "missing" {
		t.Errorf("a record that both name servers lack reads as %d records and %v", len(rows), err)
	}
	ended, end := context.WithCancel(t.Context())
	end()
	if _, err := client.mailRecordKeys(ended, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("a caller that gave up is answered %v", err)
	}
}

// A receiver posts the served key alone. An untouched live key among other
// device keys needs no repair. A changed RRset or rotation spends no approval.
func TestMailRecordsReceiverRepair(t *testing.T) {
	world := newMailReceiverTestWorld(t, nil)
	receiver := world.newReceiver(nil)
	var values []string
	receiver.recordLookup = func(_ context.Context, owner string, kind uint16) ([]string, error) {
		if owner != "_25._tcp.mx.acme.root.example" || kind != DnsWatchTypeTlsa {
			t.Fatal("wrong TLSA owner")
		}
		return slices.Clone(values), nil
	}
	world.startServing()
	client := newMailClientTestWorld(t).client
	client.setNetworkRow(NetworkLabelRow{Label: "acme", Root: "root.example", NetworkId: testNetworkId})
	client.componentRun = &mailComponentRun{receiver: receiver}
	defer func() { client.componentRun = nil }()
	spki := receiver.Status().SpkiSha256
	values = []string{"another device", dnsWatchTlsaValue(spki)}
	initial := len(world.publisher.publishes())
	if rows, err := client.mailRecordKeys(t.Context(), &mailRecordRepair{}); err != nil || len(rows) != 0 || len(world.publisher.publishes()) != initial {
		t.Fatal("replaced live key")
	}
	values = []string{"different"}
	rows, err := client.mailRecordKeys(t.Context(), &mailRecordRepair{})
	if err != nil || len(rows) != 1 || rows[0].Replacement == "" || len(world.publisher.publishes()) != initial {
		t.Fatal("unapproved substitution")
	}
	approval := rows[0].Replacement
	values = []string{"changed"}
	if _, err := client.mailRecordKeys(t.Context(), &mailRecordRepair{approval: approval, allowed: func() bool { return true }}); err != nil || len(world.publisher.publishes()) != initial {
		t.Fatal("applied stale consent")
	}
	values = []string{"different"}
	if rows, err := client.mailRecordKeys(t.Context(), &mailRecordRepair{approval: approval, allowed: func() bool { return true }}); err != nil || len(world.publisher.publishes()) != initial+1 || rows[0].State != "propagating" {
		t.Fatalf("approved repair %v", err)
	}
	values = nil
	if _, err := client.mailRecordKeys(t.Context(), &mailRecordRepair{}); err != nil || len(world.publisher.publishes()) != initial+2 {
		t.Fatal("lost TLSA not restored")
	}
	spki[0] ^= 1
	if err := receiver.postServedMailKey(t.Context(), spki, &mailRecordRepair{}); !errors.Is(err, ErrMailRecordsApproval) || len(world.publisher.publishes()) != initial+2 {
		t.Fatal("posted a changed key")
	}
}

// Require a unique visible owner and record type for every history entry.
func TestMailRecordsHistoryDoesNotAcceptUnattributedData(t *testing.T) {
	event := &MailRecordChange{Owner: "_dmarc.shop.example.", Type: "CNAME", Action: "step.quarantine", Time: 10}
	row := &MailRecord{Owner: event.Owner, Type: event.Type}
	zone := &MailDomain{Domain: "shop.example", Kind: "custom", Management: "managed", Stage: "quarantine", Hold: "unsigned 7 192.0.2.0/24",
		History: []*MailRecordChange{event}, Records: []*MailRecord{row}}
	if !zone.validHistory() {
		t.Fatal("valid management details refused")
	}
	for _, bad := range []string{"private", "unsigned 10 192.0.2.3/32", "unsigned 7 ::1/48", "unsigned 1 192.0.2.7/24"} {
		zone.Hold = bad
		if zone.validHistory() {
			t.Fatal("invalid hold accepted")
		}
	}
	zone.Hold = ""
	event.Action = "step.custom"
	if zone.validHistory() {
		t.Fatal("unbounded stage accepted")
	}
	event.Action = "repair"
	zone.Records = []*MailRecord{
		{Owner: row.Owner, Type: "TXT"},
		{Owner: "_dmarc.other.example.", Type: row.Type},
	}
	if zone.validHistory() {
		t.Fatal("an owner and a record type from separate rows attributed a repair")
	}
	zone.Records = append(zone.Records, row)
	if !zone.validHistory() {
		t.Fatal("the unique owner and type pair was not attributed")
	}
	zone.Records = []*MailRecord{row, row}
	if zone.validHistory() {
		t.Fatal("ambiguous row accepted")
	}
	zone.Records = nil
	if zone.validHistory() {
		t.Fatal("absent row accepted")
	}
	zone.Records = []*MailRecord{row}
	zone.Departed = 100
	if zone.validHistory() {
		t.Fatal("departed domain accepted management")
	}
}

// Exercise the production framing with byte streams, without opening a network socket.
func TestMailRecordsAuthorityFrames(t *testing.T) {
	for _, test := range []struct {
		network string
		sent    []byte
		receive []byte
		bad     bool
	}{
		{network: "udp", sent: []byte{1, 2}, receive: []byte{3, 4}},
		{network: "tcp", sent: []byte{0, 2, 1, 2}, receive: []byte{0, 2, 3, 4}},
		{network: "tcp", sent: []byte{0, 2, 1, 2}, receive: []byte{0}, bad: true},
		{network: "tcp", sent: []byte{0, 2, 1, 2}, receive: []byte{0, 2, 3}, bad: true},
	} {
		var sent bytes.Buffer
		stream := struct {
			io.Reader
			io.Writer
		}{Reader: bytes.NewReader(test.receive), Writer: &sent}
		got, err := mailAuthorityFrame(stream, test.network, []byte{1, 2})
		if !bytes.Equal(sent.Bytes(), test.sent) || (err != nil) != test.bad || !test.bad && !bytes.Equal(got, []byte{3, 4}) {
			t.Fatalf("%s frame %x returned %x, %v", test.network, test.receive, got, err)
		}
	}
}
