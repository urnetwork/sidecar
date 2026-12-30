//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

// FS-148's send case (§22.8's FS-148 row, its M9-out send case; §15.4's paired mail, §14.5; D-MAIL-22's phone
// clause, adopted by QD-1683; owner decision 816's answer 25; STORAGE-814 T77), over mailworld.MailPairedSendWorld: a
// Community network with no store indexer, D its mail receiver, whose island holds the mail repos and whose mail sends
// as a desktop ur daemon's does, and devices whose islands hold none, each paired with D by `ur pair add`'s acts.
//
//	Fs148SendDesktopReceiverQueuesTheSend       D proves (a desktop receiver): E's internet send passes E's gate
//	                                            alone, D's asked nothing, and D queues it in its own outbox under the
//	                                            key E's gate reserved, signed by D, keeping the sent copy and
//	                                            delivering the member part; a retry runs nothing again; D's runner
//	                                            sends it through SMTP's stub edge to the recipient's MX, Bcc gone; E
//	                                            reads its outcome at D by send_result and checks a draft at D by
//	                                            check_send; and with D away E's send answers EVS_HOLDER_OFFLINE,
//	                                            reserving nothing
//	Fs148SendPhoneReceiverHasTheDesktopProve    D is a phone: E, a paired desktop, proves its own send while D
//	                                            files the sent copy, or/ queued and the member part; E's SmtpSender
//	                                            over D's filing sends it to the MX under E's own DKIM keys, Bcc gone,
//	                                            and files sent at one domain and refused at another by file_outcomes
//	                                            and the DSN by file_dsn, so D and E read the same outcomes; D's outbox
//	                                            holds nothing; a retry files and proves nothing again; and F, a phone
//	                                            paired with D, is refused before anything leaves, since neither end
//	                                            proves (the queued wait for a prover host is not built, QD-1683)
//
// Each takes the Net its world stands on: T2's (fs148_send_test.go), or server's sidecart3's, whose tier judges and
// appends the mail network's authorization log on server's sequencer, and on whose Redis the router and the world's
// services run, under a label of the run's own; the mail repos stay on D's disk on either. They call the world directly, as FS-148's mail
// case does (QD-995's way): no fault.Builder is registered for the send case, so a gate's registry reads it missing.
// The world's readings and gaps are its file header's (sidecartest/mailworld/paired_send.go). Not here: a proved send's
// retry after a deferral (the prover's retry wait, mail_remote_prover_test.go's unit), a restart of the proving
// device mid-send (not taken up again: the track's report), a paired phone's queued wait for a prover host (QD-1683:
// not built), and a burner's reply through D (mail_remote_prover_test.go). Nothing sleeps: every wait is an attempt's
// end, an outbox pass's end or a call's answer.

package fault

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/mailworld"
)

// The outside domains' MX addresses, RFC 5737's.
var (
	fs148SendOutsideMxAddress = netip.MustParseAddr("203.0.113.48")
	fs148SendRefuseMxAddress  = netip.MustParseAddr("203.0.113.49")
)

// The internet recipients every send names: one in To, one in Bcc, at the same domain, and one at a refusing domain
// where a case adds it.
const (
	fs148SendCarol = "carol@outside.example"
	fs148SendDave  = "dave@outside.example"
	fs148SendBob   = "bob@refuse.example"
)

// The world each run stands on: D with the aliases bo, which sends, and cy, a member recipient; D proving where
// receiverProves.
func newFs148SendWorld(t testing.TB, net *sidecartest.Net, receiverProves bool) (*mailworld.MailPairedSendWorld, string, string) {
	t.Helper()
	settings := &mailworld.MailPairedSendWorldSettings{ReceiverProves: receiverProves}
	if net.Postgres() != nil {
		// server's stores, T3's: a label no other run's {mxr_<label>} meets on the one private Redis
		id := strings.ReplaceAll(sidecar.NewId().String(), "-", "")
		settings.Label, settings.Redis = "mi"+id[len(id)-12:], net.Host().Redis
	}
	world := mailworld.NewMailPairedSendWorld(t, net, settings)
	addresses := []string{}
	for _, localPart := range []string{"bo", "cy"} {
		alias, err := world.Receiver.Mail.CreateAlias(world.Context(), &sidecar.MailAliasCreateArgs{LocalPart: localPart})
		if err != nil || alias == nil || !strings.HasPrefix(alias.Address, localPart+"@") {
			t.Fatalf("D's alias %s %+v: %v", localPart, alias, err)
		}
		addresses = append(addresses, alias.Address)
	}
	return world, addresses[0], addresses[1]
}

// The outcome of each recipient of result, by address.
func fs148SendOutcomes(result *sidecar.MailSendResult) map[string]sidecar.MailSendOutcome {
	outcomes := map[string]sidecar.MailSendOutcome{}
	for _, recipient := range result.Recipients {
		outcomes[recipient.Address] = recipient.Outcome
	}
	return outcomes
}

// The outcomes of a send result, by domain.
func fs148SendDomains(result *sidecar.SmtpSendResult) map[string]*sidecar.SmtpDomainOutcome {
	byDomain := map[string]*sidecar.SmtpDomainOutcome{}
	for _, outcome := range result.Domains {
		byDomain[outcome.Domain] = outcome
	}
	return byDomain
}

// The calls D's route served device, in order, and fails the test if any answered other than 200.
func fs148SendCalls(t testing.TB, world *mailworld.MailPairedSendWorld, device *mailworld.MailPairedDevice) []string {
	t.Helper()
	calls := []string{}
	for _, served := range world.RouteCalls(device) {
		if served.Status != 200 {
			t.Fatalf("D's route answered %s's %s %d", device.Name, served.Call, served.Status)
		}
		calls = append(calls, served.Call)
	}
	return calls
}

// The header block of message, each field unfolded on one line.
func fs148SendHeader(message []byte) string {
	header, _, _ := strings.Cut(string(message), "\r\n\r\n")
	return strings.NewReplacer("\r\n ", " ", "\r\n\t", " ").Replace(header) + "\r\n"
}

// The one transaction mx took: its recipients are carol's and dave's, its message names subject and carries a
// DKIM-Signature but no Bcc. The signature's s= selector.
func fs148SendTransaction(t testing.TB, mx *sidecartest.ScriptedMx, subject string) string {
	t.Helper()
	transactions := mx.Transactions()
	if len(transactions) != 1 {
		t.Fatalf("the MX took %d transactions", len(transactions))
	}
	transaction := transactions[0]
	recipients := slices.Clone(transaction.Recipients)
	slices.Sort(recipients)
	if !slices.Equal(recipients, []string{"<" + fs148SendCarol + ">", "<" + fs148SendDave + ">"}) || !transaction.Secure {
		t.Fatalf("the MX's transaction: recipients %v, secure %t", transaction.Recipients, transaction.Secure)
	}
	header := fs148SendHeader(transaction.Message)
	if !strings.Contains(header, "Subject: "+subject+"\r\n") || strings.Contains(strings.ToLower(header), "\r\nbcc:") ||
		strings.Contains(header, fs148SendDave) {
		t.Fatalf("the message as the MX took it:\n%s", header)
	}
	for _, field := range strings.Split(header, "\r\n") {
		name, value, found := strings.Cut(field, ":")
		if !found || !strings.EqualFold(strings.TrimSpace(name), "DKIM-Signature") {
			continue
		}
		for _, tag := range strings.Split(value, ";") {
			if selector, ok := strings.CutPrefix(strings.TrimSpace(tag), "s="); ok {
				return selector
			}
		}
	}
	t.Fatalf("the message carries no DKIM-Signature:\n%s", header)
	return ""
}

// The desktop receiver's route: see the file header.
func Fs148SendDesktopReceiverQueuesTheSend(t testing.TB, net *sidecartest.Net) {
	t.Helper()
	world, from, member := newFs148SendWorld(t, net, true)
	ctx := world.Context()
	d := world.Receiver
	outside := world.AddDomain("outside.example", fs148SendOutsideMxAddress, nil)
	e := world.Device("E")
	world.Pair(d, e)
	receiverActions := world.M8.Gate.ActionCount()

	// E's send: the member part delivered, the internet part queued in D's outbox, its use E's gate's
	args := &sidecar.MailSendArgs{From: from, To: []string{member, fs148SendCarol}, Bcc: []string{fs148SendDave}, Subject: "Plans", Text: "Lunch at noon."}
	result, err := e.Mail.Send(ctx, args)
	if err != nil {
		t.Fatalf("E's internet send: %v", err)
	}
	outcomes := fs148SendOutcomes(result)
	if outcomes[member] != sidecar.MailSendDelivered || outcomes[fs148SendCarol] != sidecar.MailSendQueued ||
		outcomes[fs148SendDave] != sidecar.MailSendQueued || !result.SentCopy || result.SendId == (sidecar.Id{}) {
		t.Fatalf("E's result %+v: %v", result, outcomes)
	}
	if e.Gate.ActionCount() != 1 || world.M8.Gate.ActionCount() != receiverActions {
		t.Fatalf("the send's approval: E's gate saw %d, D's %d", e.Gate.ActionCount(), world.M8.Gate.ActionCount()-receiverActions)
	}
	if calls := fs148SendCalls(t, world, e); !slices.Equal(calls, []string{sidecar.MailRemoteCallSendMode, sidecar.MailRemoteCallSend}) {
		t.Fatalf("D's route served E %v", calls)
	}
	queued := world.M9.Outbox()
	if len(queued) != 1 {
		t.Fatalf("D's outbox holds %d entries", len(queued))
	}

	// a retry: the same use, its answer recorded, nothing run again
	again, err := e.Mail.Send(ctx, args)
	if err != nil || again.SendId != result.SendId || world.RouteCallCount(e, sidecar.MailRemoteCallSend) != 1 || len(world.M9.Outbox()) != 1 {
		t.Fatalf("a retry of E's send %+v: %v, %d sends at D, %d entries", again, err, world.RouteCallCount(e, sidecar.MailRemoteCallSend), len(world.M9.Outbox()))
	}
	// which asked D whether the first one stands (owner decision 1461)
	asked := world.RouteCallCount(e, sidecar.MailRemoteCallSendResult)
	if asked == 0 {
		t.Fatalf("E's retry didn't ask D whether the send stands")
	}

	// D's runner sends it: one connection, Bcc gone, signed under D's keys
	if pass := world.M9.RunOutbox(); pass.Sent != 1 {
		t.Fatalf("D's outbox pass %+v", pass)
	}
	fs148SendTransaction(t, outside, "Plans")
	// a later pass sends nothing more
	if pass := world.M9.RunOutbox(); pass.Sent != 0 || len(outside.Transactions()) != 1 {
		t.Fatalf("a later pass %+v, %d transactions", pass, len(outside.Transactions()))
	}
	// or/ under the key E's gate reserved, as the entry named it
	if outcome := world.M9.Outcomes(queued[0])["outside.example"]; outcome == nil || outcome.Outcome != sidecar.SmtpOutcomeSent {
		t.Fatalf("D's or/ under the entry's key %+v", outcome)
	}

	// the outcome as D reads it and as E reads it at D by send_result
	atD, _ := world.M9.SendResult(result.SendId)
	if outcome := atD["outside.example"]; outcome == nil || outcome.Outcome != sidecar.SmtpOutcomeSent {
		t.Fatalf("the outcome at D %+v", outcome)
	}
	atE, err := e.Mail.SendResult(ctx, result.SendId)
	if err != nil {
		t.Fatalf("E's send_result: %v", err)
	}
	if outcome := fs148SendDomains(atE)["outside.example"]; outcome == nil || outcome.Outcome != sidecar.SmtpOutcomeSent ||
		world.RouteCallCount(e, sidecar.MailRemoteCallSendResult) != asked+1 {
		t.Fatalf("the outcome E read at D %+v, %d reads of it", outcome, world.RouteCallCount(e, sidecar.MailRemoteCallSendResult)-asked)
	}
	// a draft checked at D, as D would send it
	check, err := e.Mail.CheckSend(ctx, args)
	if err != nil || check == nil || len(check.Domains) != 1 || check.Domains[0].Domain != "outside.example" ||
		world.RouteCallCount(e, sidecar.MailRemoteCallCheckSend) != 1 {
		t.Fatalf("E's check_send %+v: %v", check, err)
	}

	// D away: EVS_HOLDER_OFFLINE, no use reserved, nothing queued
	world.SetOffline(d, true)
	served, actions, entries := len(world.RouteCalls(e)), e.Gate.ActionCount(), len(world.M9.Outbox())
	_, err = e.Mail.Send(ctx, &sidecar.MailSendArgs{From: from, To: []string{"erin@outside.example"}, Subject: "Away", Text: "Not queued."})
	offline, ok := sidecar.EvsHolderOfflineOf(err)
	if !ok || offline.HolderId != d.SidecarId() {
		t.Fatalf("E's internet send with D away: %v", err)
	}
	if e.Gate.ActionCount() != actions || len(world.RouteCalls(e)) != served {
		t.Fatalf("E's send with D away reserved %d uses, reached D %d times", e.Gate.ActionCount()-actions, len(world.RouteCalls(e))-served)
	}
	world.SetOffline(d, false)
	if remaining := world.M9.Outbox(); len(remaining) != entries || len(outside.Transactions()) != 1 {
		t.Fatalf("a send made with D away reached D: %d entries, %d transactions", len(remaining), len(outside.Transactions()))
	}
	if e.EvsRequests() != 0 {
		t.Fatalf("E sent %d evs requests", e.EvsRequests())
	}
}

// The phone receiver's route: see the file header.
func Fs148SendPhoneReceiverHasTheDesktopProve(t testing.TB, net *sidecartest.Net) {
	t.Helper()
	world, from, member := newFs148SendWorld(t, net, false)
	ctx := world.Context()
	d := world.Receiver
	outside := world.AddDomain("outside.example", fs148SendOutsideMxAddress, nil)
	refusing := sidecartest.DefaultMxScript()
	refusing.Replies["MAIL"] = "550 5.7.1 Sender refused"
	refuse := world.AddDomain("refuse.example", fs148SendRefuseMxAddress, refusing)
	e := world.ProvingDevice("E")
	f := world.Device("F")
	world.Pair(d, e.MailPairedDevice)
	world.Pair(d, f)
	receiverActions := world.M8.Gate.ActionCount()
	args := &sidecar.MailSendArgs{From: from, To: []string{member, fs148SendCarol, fs148SendBob}, Bcc: []string{fs148SendDave}, Subject: "Plans", Text: "Lunch at noon."}

	// F, a phone like D: neither proves, so the send fails closed before anything leaves, no use reserved
	if _, err := f.Mail.Send(ctx, args); !errors.Is(err, sidecar.ErrMailRemoteSendInternet) {
		t.Fatalf("F's internet send: %v", err)
	}
	// D answers F's send_mode with the refusal, and F asks nothing more
	if calls := world.RouteCalls(f); f.Gate.ActionCount() != 0 || len(calls) != 1 || calls[0].Call != sidecar.MailRemoteCallSendMode || calls[0].Status == 200 {
		t.Fatalf("F's refused send reserved %d uses, D's route served %+v", f.Gate.ActionCount(), calls)
	}
	deposits := len(world.ReceiverDeposits())

	// E's send: D files the sent copy, or/ queued and the member part, and answers the message; E's gate alone asked
	result, err := e.Mail.Send(ctx, args)
	if err != nil {
		t.Fatalf("E's internet send: %v", err)
	}
	outcomes := fs148SendOutcomes(result)
	if outcomes[member] != sidecar.MailSendDelivered || outcomes[fs148SendCarol] != sidecar.MailSendQueued || outcomes[fs148SendBob] != sidecar.MailSendQueued ||
		outcomes[fs148SendDave] != sidecar.MailSendQueued || !result.SentCopy || result.SendId == (sidecar.Id{}) {
		t.Fatalf("E's result %+v: %v", result, outcomes)
	}
	if e.Gate.ActionCount() != 1 || world.M8.Gate.ActionCount() != receiverActions || e.Composed() != 1 {
		t.Fatalf("the send's approval: E's gate saw %d, D's %d; E composed %d senders", e.Gate.ActionCount(),
			world.M8.Gate.ActionCount()-receiverActions, e.Composed())
	}
	if queued := world.M9.Outbox(); len(queued) != 0 {
		t.Fatalf("D's outbox holds %d entries of a send E proves", len(queued))
	}

	// E proves it: one attempt, sent at outside.example under E's own DKIM keys, refused at refuse.example
	attempt := e.AwaitAttempt()
	if attempt.Err != nil {
		t.Fatalf("E's attempt: %v", attempt.Err)
	}
	proved := fs148SendDomains(attempt.Result)
	if outcome := proved["outside.example"]; outcome == nil || outcome.Outcome != sidecar.SmtpOutcomeSent {
		t.Fatalf("E's attempt at outside.example %+v", outcome)
	}
	if outcome := proved["refuse.example"]; outcome == nil || outcome.Outcome != sidecar.SmtpOutcomeRefused || outcome.ReplyCode != 550 {
		t.Fatalf("E's attempt at refuse.example %+v", outcome)
	}
	if attempt.Message.SendId != result.SendId || !slices.Contains(attempt.Message.Recipients, fs148SendDave) {
		t.Fatalf("the message E proved: send %s, recipients %v", attempt.Message.SendId, attempt.Message.Recipients)
	}
	selector := fs148SendTransaction(t, outside, "Plans")
	published := false
	for _, publish := range e.Dkim.Published(world.M8.Zone()) {
		published = published || publish.Selector == selector
	}
	if !published {
		t.Fatalf("the message is signed under %q, which E never published", selector)
	}
	if len(refuse.Transactions()) != 0 {
		t.Fatalf("the refusing MX took %d transactions", len(refuse.Transactions()))
	}
	calls := fs148SendCalls(t, world, e.MailPairedDevice)
	if world.RouteCallCount(e.MailPairedDevice, sidecar.MailRemoteCallFileSent) != 1 || world.RouteCallCount(e.MailPairedDevice, sidecar.MailRemoteCallSend) != 0 ||
		world.RouteCallCount(e.MailPairedDevice, sidecar.MailRemoteCallFileOutcomes) == 0 || world.RouteCallCount(e.MailPairedDevice, sidecar.MailRemoteCallFileDsn) != 1 {
		t.Fatalf("D's route served E %v", calls)
	}

	// D's or/ holds what E filed, which D and E read alike
	atD, _ := world.M9.SendResult(result.SendId)
	if atD["outside.example"] == nil || atD["outside.example"].Outcome != sidecar.SmtpOutcomeSent ||
		atD["refuse.example"] == nil || atD["refuse.example"].Outcome != sidecar.SmtpOutcomeRefused {
		t.Fatalf("the outcomes at D %+v", atD)
	}
	atE, err := e.Mail.SendResult(ctx, result.SendId)
	if err != nil {
		t.Fatalf("E's send_result: %v", err)
	}
	if byDomain := fs148SendDomains(atE); byDomain["outside.example"] == nil || byDomain["outside.example"].Outcome != sidecar.SmtpOutcomeSent ||
		byDomain["refuse.example"] == nil || byDomain["refuse.example"].Outcome != sidecar.SmtpOutcomeRefused {
		t.Fatalf("the outcomes E read at D %+v", atE)
	}
	// the refusal's DSN in D's mailbox beside the member part, filed by D
	dsns := 0
	standing := world.ReceiverDeposits()
	for _, message := range standing[deposits:] {
		if strings.Contains(fs148SendHeader(message), "Subject: Undelivered mail to refuse.example\r\n") {
			dsns += 1
		}
	}
	if dsns != 1 {
		t.Fatalf("D's mailbox holds %d DSNs for refuse.example among %d new deposits", dsns, len(standing)-deposits)
	}
	if events := e.MailSendEvents(); len(events) == 0 || slices.ContainsFunc(events, func(event sidecar.SidecarEvent) bool {
		return event.SendId == nil || *event.SendId != result.SendId
	}) {
		t.Fatalf("E's sender raised %+v", events)
	}

	// a retry: the same use, nothing filed or proved again
	again, err := e.Mail.Send(ctx, args)
	if err != nil || again.SendId != result.SendId || world.RouteCallCount(e.MailPairedDevice, sidecar.MailRemoteCallFileSent) != 1 || e.Composed() != 1 ||
		len(outside.Transactions()) != 1 {
		t.Fatalf("a retry of E's send %+v: %v", again, err)
	}
	if e.EvsRequests() != 0 || f.EvsRequests() != 0 {
		t.Fatalf("E sent %d evs requests and F %d", e.EvsRequests(), f.EvsRequests())
	}
}
