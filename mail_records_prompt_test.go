//go:build !js && !sidecar_http && !ios_extension

// Exercise mail record prompts with a local keychain, a signed membership
// view and synthetic authority answers. No public resolver participates.
package sidecar

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A hosted observation may direct a person to the device holding a key.
// A name must never appear in an ordinary member's or custom-domain prompt.
func TestMailRecordsDeviceLabelReply(t *testing.T) {
	const answer = `{"domains":[{"domain":"acct.root.example","kind":"label","prompt":"fix","device":"sam-laptop","checked":7,"records":[{"owner":"_25._tcp.mx.acct.root.example.","type":"TLSA","state":"wrong"}]}],"fixes":[]}`
	api := newTestSidecarApi(t, answerWith(http.StatusOK, answer))
	result, err := api.GetMailRecords(t.Context(), false)
	if err != nil || result.Domains[0].Device != "sam-laptop" {
		t.Fatal("missing current device", err)
	}
	for _, invalid := range []string{
		strings.Replace(answer, `"fix"`, `"ask_admin"`, 1),
		strings.Replace(answer, `"label"`, `"custom"`, 1),
		strings.Replace(answer, "sam-laptop", `sam\nother`, 1),
		strings.Replace(answer, "sam-laptop", `sam\u202eother`, 1),
	} {
		api := newTestSidecarApi(t, answerWith(http.StatusOK, invalid))
		if _, err := api.GetMailRecords(t.Context(), false); !errors.Is(err, ErrSidecarApiReply) {
			t.Fatal("accepted an unrelated or unsafe device label")
		}
	}
}

// Install a fresh signed view without editing any already installed member row.
func testMailRecordRole(t *testing.T, world *mailClientTestWorld, role bridge.MemberRole) {
	t.Helper()
	view := world.repos.fixture.view
	view.members[world.member] = &bridge.MemberRow{MemberId: world.member.Bytes(), Role: role}
	world.repos.rebuild()
	if err := world.client.binding.Engine.Install(world.repos.state(), nil); err != nil {
		t.Fatal(err)
	}
}

// The server lost a selector. A different key blocks signing and requires a
// separate local decision. Lose the admin role during the final DNS read.
func TestMailRecordsReplacementRechecksMembership(t *testing.T) {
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
	reads, changed := 0, 0
	keys.SetDomainAnswers(&SmtpDkimDomainAnswers{
		Root: "root.example",
		authority: func(context.Context, string, uint16) ([]string, error) {
			reads++
			if reads == 3 {
				testMailRecordRole(t, world, bridge.MemberRole_MEMBER_ROLE_MEMBER)
			}
			return []string{"another key"}, nil
		},
		event: func(event SidecarEvent) {
			if event.Kind == SidecarEventMailRecords {
				changed++
			}
		},
	})
	client.componentRun = &mailComponentRun{smtp: &mailComponentSmtp{dkim: keys}}
	defer func() { client.componentRun = nil }()
	call := func(action, approval string) (*MailRecords, error) {
		return client.MailRecords(t.Context(), &MailRecordsRequest{Action: action, Preview: approval})
	}
	preview, err := call("preview", "")
	if err != nil || len(preview.Domains) != 2 || preview.Preview == "" || preview.Domains[1].Prompt != "fix" {
		t.Fatal("missing owner preview", err)
	}
	approval := preview.Domains[1].Records[0].Replacement
	if approval == "" || changed != 1 {
		t.Fatal("expected separate key approval and change event")
	}
	if _, err := call("replace", approval); !errors.Is(err, ErrMailRecordsApproval) || reads != 3 {
		t.Fatal("role lost during authority read", err)
	}
	refused, err := call("preview", "")
	if err != nil || len(refused.Domains) != 2 || len(refused.Fixes) != 0 || refused.Preview != "" {
		t.Fatal("member received a manual fix", err)
	}
	for _, domain := range refused.Domains {
		if domain.Prompt != "ask_admin" || domain.Device != "" || domain.Records[0].Replacement != "" {
			t.Fatalf("member prompt %q", domain.Prompt)
		}
	}
	if _, err := call("apply", preview.Preview); !errors.Is(err, ErrMailRecordsApproval) {
		t.Fatal("member used prior owner preview", err)
	}
	if _, err := call("replace", approval); !errors.Is(err, ErrMailRecordsApproval) || api.repairs != 0 || publisher.callCount() != 1 {
		t.Fatal("an old approval or server prompt changed a key", err)
	}
	testMailRecordRole(t, world, bridge.MemberRole_MEMBER_ROLE_ADMIN)
	binding.Api = &mailRecordDeniedApi{mailRecordsTestApi: api}
	client.Bind(&binding)
	if _, err := call("replace", approval); !errors.Is(err, ErrMailRecordsApproval) || publisher.callCount() != 1 {
		t.Fatal("an unlisted selector bypassed a server refusal", err)
	}
}

// The server has already withdrawn the role for this network. Even the
// first local read after a restore must respect that denial.
type mailRecordDeniedApi struct {
	*mailRecordsTestApi
}

// Simulate a server that permits only an administrator to act.
func (self *mailRecordDeniedApi) GetMailRecords(ctx context.Context, check bool) (*MailRecords, error) {
	result, err := self.mailRecordsTestApi.GetMailRecords(ctx, check)
	result.Domains[0].Prompt = "ask_admin"
	result.Fixes = nil
	return result, err
}

// Return a persistent hosting-device finding alongside a public copy action.
type mailRecordPhoneApi struct {
	*mailRecordsTestApi
}

// Add a host-specific TLSA fault alongside the public record.
func (self *mailRecordPhoneApi) GetMailRecords(ctx context.Context, check bool) (*MailRecords, error) {
	result, err := self.mailRecordsTestApi.GetMailRecords(ctx, check)
	result.Domains = append(result.Domains, &MailDomain{
		Domain: testDkimNetworkDomain, Kind: "label", Device: "sam-laptop", Prompt: "fix",
		Records: []*MailRecord{{Owner: "_25._tcp.mx." + testDkimNetworkDomain + ".", State: "wrong", Type: "TLSA", Want: "key"}},
	})
	return result, err
}

// Both phone profiles preserve an authorized server action. Neither can
// resolve, replace, or count a key on the named device as a local action.
func TestMailRecordsPhonePrompts(t *testing.T) {
	for _, profile := range []MailHostProfile{MailHostProfileAndroid, MailHostProfileIos} {
		world := newMailClientTestWorld(t)
		client := world.client
		client.settings.Profile = profile
		api := &mailRecordPhoneApi{mailRecordsTestApi: &mailRecordsTestApi{mailClientTestApi: world.api, want: "proposed"}}
		binding := *client.binding
		binding.Api = api
		client.Bind(&binding)
		preview, err := client.MailRecords(t.Context(), &MailRecordsRequest{Action: "preview"})
		if err != nil || len(preview.Fixes) != 1 || preview.Preview == "" || len(preview.Domains) != 2 ||
			preview.Domains[1].Prompt != "another_device" || preview.Domains[1].Device != "sam-laptop" {
			t.Fatal("wrong phone preview", profile, err)
		}
		if _, err := client.MailRecords(t.Context(), &MailRecordsRequest{Action: "replace", Preview: preview.Preview}); !errors.Is(err, ErrMailRecordsApproval) {
			t.Fatal("phone used a server preview to replace a key")
		}
		if _, err := client.MailRecords(t.Context(), &MailRecordsRequest{Action: "apply", Preview: preview.Preview}); err != nil || api.repairs != 1 {
			t.Fatal("phone lost authorized copy action", err)
		}
		testMailRecordRole(t, world, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		result, err := client.GetMailRecords(t.Context(), false)
		if err != nil || result.Domains[1].Prompt != "ask_admin" || result.Domains[1].Device != "" || result.Preview != "" || len(result.Fixes) != 0 {
			t.Fatal("member phone kept a device label or permission")
		}
	}
}

// A receiver that was present before a profile change cannot be used to
// bypass the foreground-only check through the restore callback.
func TestMailRecordsPhoneRestoreNeverPublishes(t *testing.T) {
	world := newMailReceiverTestWorld(t, nil)
	receiver := world.newReceiver(nil)
	receiver.recordLookup = func(context.Context, string, uint16) ([]string, error) {
		t.Fatal("phone consulted a DNS authority")
		return nil, nil
	}
	world.startServing()
	client := newMailClientTestWorld(t).client
	client.componentRun = &mailComponentRun{receiver: receiver}
	defer func() { client.componentRun = nil }()
	before := len(world.publisher.publishes())
	for _, profile := range []MailHostProfile{MailHostProfileAndroid, MailHostProfileIos} {
		client.settings.Profile = profile
		if err := client.Reregister(t.Context()); err != nil || len(world.publisher.publishes()) != before {
			t.Fatal("phone republished a receiver key", err)
		}
	}
}

// A writable Admin can review a proposed copy. A read-only device of the
// same member cannot, regardless of the action returned by the server.
func TestMailRecordsAdminRequiresWritableDevice(t *testing.T) {
	world := newMailClientTestWorld(t)
	client := world.client
	api := &mailRecordsTestApi{mailClientTestApi: world.api, want: "proposed"}
	binding := *client.binding
	binding.Api = api
	client.Bind(&binding)
	testMailRecordRole(t, world, bridge.MemberRole_MEMBER_ROLE_ADMIN)
	preview, err := client.MailRecords(t.Context(), &MailRecordsRequest{Action: "preview"})
	if err != nil || preview.Preview == "" || len(preview.Fixes) != 1 {
		t.Fatal("admin lost authorized copy", err)
	}
	world.repos.fixture.admission(world.device).Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	testMailRecordRole(t, world, bridge.MemberRole_MEMBER_ROLE_ADMIN)
	if _, err := client.MailRecords(t.Context(), &MailRecordsRequest{Action: "apply", Preview: preview.Preview}); !errors.Is(err, ErrMailRecordsApproval) || api.repairs != 0 {
		t.Fatal("read-only device repaired a domain", err)
	}
}

// A restore lost both a network selector and a replying burner's selector.
// The restore callback puts both public keys back. Signing must still wait
// until the authority actually answers, and no public watch sees the burner.
func TestMailRecordsRestoreBeforeSigning(t *testing.T) {
	client := newMailClientTestWorld(t).client
	_, secrets := newSmtpDkimTestSecrets(t)
	publisher := &smtpDkimTestPublisher{}
	keys := newSmtpDkimTestKeys(secrets, publisher, newSmtpDkimTestClock())
	domains := []string{testDkimNetworkDomain, testDkimBurnerDomain}
	answers := map[string]string{}
	for _, domain := range domains {
		held, err := keys.Current(t.Context(), domain)
		if err != nil {
			t.Fatal(err)
		}
		held.Release()
		post := publisher.lastCall().Publish[0]
		owner := SmtpDkimKeyName(post.Selector, post.Domain)
		answers[owner] = "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(post.PublicKey)
	}
	served := false
	seen := map[string]bool{}
	keys.SetDomainAnswers(&SmtpDkimDomainAnswers{
		Root: "root.example", zone: testDkimNetworkDomain,
		authority: func(_ context.Context, owner string, kind uint16) ([]string, error) {
			answer, known := answers[owner]
			if !known {
				t.Fatal("unexpected authority question")
			}
			seen[owner] = true
			if served {
				return []string{answer}, nil
			}
			return nil, nil
		},
		watch: func(owner string, value string) {
			if !strings.HasSuffix(owner, "._domainkey."+testDkimNetworkDomain) || answers[owner] != value {
				t.Fatal("public watch received a private selector or the wrong key")
			}
		},
	})
	client.componentRun = &mailComponentRun{smtp: &mailComponentSmtp{dkim: keys}}
	defer func() { client.componentRun = nil }()
	before := publisher.callCount()
	if err := client.Reregister(t.Context()); err != nil || publisher.callCount() != before+len(domains) || len(seen) != len(domains) {
		t.Fatal("restore did not post both missing keys", err)
	}
	for _, domain := range domains {
		if _, err := keys.Current(t.Context(), domain); !errors.Is(err, ErrSmtpDkimSelectorUnanswered) {
			t.Fatal("signed before DNS served the key", err)
		}
	}
	served = true
	for _, domain := range domains {
		held, err := keys.Current(t.Context(), domain)
		if err != nil {
			t.Fatal(err)
		}
		checkSmtpDkimSigns(t, held)
		held.Release()
	}
}

// A receiver must check the approved generation again after the final authority lookup. A pass that binds the same network
// again there has the approval taken up anew, with every look repeated under the new binding (MAILDNS-9). Other routes, or
// a different current membership, cannot inherit the post.
func TestMailRecordsReceiverRechecksBinding(t *testing.T) {
	world := newMailReceiverTestWorld(t, nil)
	receiver := world.newReceiver(nil)
	member := newMailClientTestWorld(t)
	client := member.client
	client.setNetworkRow(NetworkLabelRow{Label: "acme", Root: "root.example", NetworkId: testNetworkId})
	binding := *client.binding
	binding.Api = &mailRecordsTestApi{mailClientTestApi: member.api, want: "proposed"}
	client.Bind(&binding)
	reads := 0
	rebind := &binding
	receiver.recordLookup = func(context.Context, string, uint16) ([]string, error) {
		reads++
		if reads == 3 {
			client.Bind(rebind)
		}
		return []string{"other key"}, nil
	}
	world.startServing()
	client.componentRun = &mailComponentRun{receiver: receiver}
	defer func() { client.componentRun = nil }()
	before := len(world.publisher.publishes())
	result, err := client.MailRecords(t.Context(), &MailRecordsRequest{Action: "preview"})
	if err != nil || len(result.Domains) != 2 || result.Domains[1].Records[0].Replacement == "" {
		t.Fatal("missing receiver approval", err)
	}
	request := &MailRecordsRequest{Action: "replace", Preview: result.Domains[1].Records[0].Replacement}
	other := binding
	other.Api = &mailRecordsTestApi{mailClientTestApi: member.api, want: "proposed"}
	rebind = &other
	if _, err := client.MailRecords(t.Context(), request); !errors.Is(err, ErrMailRecordsApproval) || reads != 3 || len(world.publisher.publishes()) != before {
		t.Fatal("receiver published over other routes than the approved ones", err)
	}
	client.Bind(&binding)
	rebind, reads = &binding, 1
	if _, err := client.MailRecords(t.Context(), request); err != nil || reads != 5 || len(world.publisher.publishes()) != before+1 {
		t.Fatalf("a pass during the approved replacement: %d publishes after %d reads: %v", len(world.publisher.publishes())-before, reads, err)
	}
	client.settings.RecordReplaceAttemptCount = 1
	reads = 1
	if _, err := client.MailRecords(t.Context(), request); !errors.Is(err, ErrMailRecordsApproval) || reads != 3 || len(world.publisher.publishes()) != before+1 {
		t.Fatal("receiver published across a binding change", err)
	}
	// a later attempt holds to whom the first was begun for, and over what, whatever is bound as it begins
	approver := client.mailRecordsApproverOf(client.binding)
	reads = 3
	if _, _, err := client.mailRecordsUnderBinding(t.Context(), request, approver); err != nil || len(world.publisher.publishes()) != before+2 {
		t.Fatal("the same person's attempt under the same routes was refused", err)
	}
	stranger := *approver
	stranger.memberId = evsTestId("another member")
	if _, takenUnder, err := client.mailRecordsUnderBinding(t.Context(), request, &stranger); !errors.Is(err, ErrMailRecordsApproval) || takenUnder != nil {
		t.Fatal("an approval passed to another member", err)
	}
	if stranger.boundAgain(client, approver) || approver.boundAgain(client, approver) {
		t.Fatal("an approval is taken up for another member, or under the binding that refused it")
	}
	client.Bind(&other)
	if _, takenUnder, err := client.mailRecordsUnderBinding(t.Context(), request, approver); !errors.Is(err, ErrMailRecordsApproval) || takenUnder != nil {
		t.Fatal("an approval passed to other routes, bound as its next attempt began", err)
	}
	if len(world.publisher.publishes()) != before+2 {
		t.Fatalf("%d publishes, want 2", len(world.publisher.publishes())-before)
	}
}

// Return a fresh server reply on every call to expose role changes independently.
type mailObservationApi struct {
	*mailRecordsTestApi
	onRead func()
}

// Serve the same reviewed public record through the phone's bound API.
func (self *mailObservationApi) GetMailRecords(ctx context.Context, check bool) (*MailRecords, error) {
	if self.onRead != nil {
		self.onRead()
	}
	const name = "_dmarc.site.example."
	return &MailRecords{Domains: []*MailDomain{{
		Domain: "site.example", Kind: "custom", Prompt: "hidden", Checked: testApiClock().UnixMilli(),
		VerifiedSince: testApiClock().AddDate(0, 0, -31).UnixMilli(),
		Records:       []*MailRecord{{Owner: name, Type: "TXT", State: "wrong", Reason: "dmarc_weakened"}},
		History: []*MailRecordChange{
			{Owner: name, Type: "TXT", Action: "check.ok", Time: testApiClock().UnixMilli()},
			{Owner: name, Type: "TXT", Action: "check.wrong", Time: testApiClock().Add(-time.Minute).UnixMilli()},
			{Owner: name, Type: "TXT", Action: "repair", Time: testApiClock().Add(-2 * time.Minute).UnixMilli()},
			{Owner: name, Type: "TXT", Action: "check.dmarc_weakened", Time: testApiClock().Add(-3 * time.Minute).UnixMilli()},
			{Owner: name, Type: "TXT", Action: "check.wrong", Time: testApiClock().Add(-time.Hour).UnixMilli()},
		},
	}}}, nil
}

// A current member can still see a recovery, without inheriting a prior grant.
func TestMailRecordsObservationAuthority(t *testing.T) {
	world := newMailClientTestWorld(t)
	client := world.client
	client.settings.Profile = MailHostProfileAndroid
	binding := *client.binding
	api := &mailObservationApi{mailRecordsTestApi: &mailRecordsTestApi{mailClientTestApi: world.api}}
	binding.Api = api
	client.Bind(&binding)
	testMailRecordRole(t, world, bridge.MemberRole_MEMBER_ROLE_ADMIN)
	admin, err := client.GetMailRecords(t.Context(), false)
	if err != nil || admin.Domains[0].VerifiedSince != testApiClock().AddDate(0, 0, -31).UnixMilli() ||
		len(admin.Domains[0].History) != 5 || admin.Domains[0].Records[0].Reason != "dmarc_weakened" {
		t.Fatal("admin lost policy change", err)
	}
	api.onRead = func() { testMailRecordRole(t, world, bridge.MemberRole_MEMBER_ROLE_MEMBER) }
	member, err := client.GetMailRecords(t.Context(), false)
	if err != nil || member.Domains[0].VerifiedSince != 0 ||
		len(member.Domains[0].History) != 3 || member.Domains[0].History[0].Action != "check.ok" ||
		member.Domains[0].History[1].Action != "repair" || member.Domains[0].History[2].Action != "check.wrong" ||
		member.Domains[0].History[2].Time != testApiClock().Add(-time.Hour).UnixMilli() || member.Domains[0].Records[0].Reason != "" {
		t.Fatal("member inherited admin detail or lost public recovery", err)
	}
}

// A pass of the mail component that binds the same repos, state and routes again while an admin reads takes nothing from
// what they are shown. Other routes, and a role lost meanwhile, do.
func TestMailRecordsReadSurvivesAPass(t *testing.T) {
	world := newMailClientTestWorld(t)
	client := world.client
	client.settings.Profile = MailHostProfileAndroid
	binding := *client.binding
	api := &mailObservationApi{mailRecordsTestApi: &mailRecordsTestApi{mailClientTestApi: world.api}}
	binding.Api = api
	client.Bind(&binding)
	testMailRecordRole(t, world, bridge.MemberRole_MEMBER_ROLE_ADMIN)
	reads := func(during func()) bool {
		t.Helper()
		api.onRead = during
		result, err := client.GetMailRecords(t.Context(), false)
		if err != nil {
			t.Fatal(err)
		}
		return result.Domains[0].VerifiedSince != 0 && len(result.Domains[0].History) == 5
	}
	if !reads(func() { client.Bind(&binding) }) {
		t.Error("a pass during the read showed an admin a member's view")
	}
	if reads(func() {
		other := binding
		other.Api = &mailObservationApi{mailRecordsTestApi: api.mailRecordsTestApi}
		client.Bind(&other)
	}) {
		t.Error("a read over other routes than the client's own kept an admin's view")
	}
	client.Bind(&binding)
	if reads(func() {
		client.Bind(&binding)
		testMailRecordRole(t, world, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	}) {
		t.Error("a member kept an admin's view past a pass")
	}
}
