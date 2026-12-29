//go:build !ios_extension && !sidecar_http

// A Go app's mail (DESIGN-COMPUTE.md §58.6, §58.7; WASM-4, WASM-7): plain text from the person's own address, outward,
// so each one is a person's to let go. A mail that the network's rules would let go by themselves, to a member or to a
// recipient that the person approved for their own mail, asks for this Go app's own permission for that recipient
// first; every other one waits for the approval of that very mail. In a tainted run each one waits for that.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// ur.mail send.
func goAppMailSendCall(ctx context.Context, run *goAppRun, request *goAppRequest) (any, []byte, error) {
	args := &wire.MailRequest{}
	if err := request.read(args); err != nil {
		return nil, nil, err
	}
	recipients := slices.Concat(args.To, args.Cc)
	if len(args.To) == 0 || slices.Contains(recipients, "") || strings.IndexFunc(args.Subject, unicode.IsControl) >= 0 ||
		!utf8.ValidString(args.Subject) || !utf8.ValidString(args.Text) {
		return nil, nil, newGoAppError(GoAppCodeInvalid, "a mail has a recipient, and a subject of one line", nil)
	}
	matches, err := run.network.design().SecretMatcher()
	if err != nil || matches([]byte(args.Subject)) || matches([]byte(args.Text)) ||
		slices.ContainsFunc(append(slices.Clone(recipients), args.From), func(address string) bool { return matches([]byte(address)) }) {
		return nil, nil, newGoAppError(GoAppCodeRefused, "the mail holds one of the network's own keys, or that can't be checked now", err)
	}
	runId, agentId := run.harness.Id(), run.harness.AgentId()
	draft := &MailSendArgs{From: args.From, To: args.To, Cc: args.Cc, Subject: args.Subject, Text: args.Text, AgainMillis: args.AgainMillis,
		Action: MailConfigActionArgs{RunId: &runId, AgentId: &agentId, Summary: "Sent by the Go app " + run.name + "."}}
	marked := &goAppActKind{kind: request.name(), digest: goAppDigest(args)}
	// before the gate is asked whether it asks: the person decides once, on this mail, and gives no permission beside it
	if _, err := run.doubts(ctx, marked); err != nil {
		return nil, nil, err
	}
	asks, err := run.network.mailAsks(ctx, draft)
	if err != nil {
		return nil, nil, goAppMailError(err)
	}
	need := &goAppNeed{area: goAppAreaMail, thing: strings.Join(recipients, ", "), name: strings.Join(recipients, ", ")}
	if run.agent != nil || !asks {
		for _, recipient := range recipients {
			each := &goAppNeed{area: goAppAreaMail, thing: recipient, name: recipient}
			if _, err := run.need(ctx, request, each); err != nil {
				run.recordAct(request.name(), recipient, goAppOutcomeOf(err), "")
				return nil, nil, err
			}
		}
	}
	var result *MailSendResult
	err = run.outward(ctx, request, need, marked, func(earlier *ApprovalEarlierAct) error {
		var err error
		draft.Action.earlier = earlier
		result, err = run.network.sendMail(ctx, draft)
		return err
	})
	if err != nil {
		return nil, nil, goAppMailError(err)
	}
	answer := &wire.MailResult{Recipients: []*wire.MailRecipient{}, SentBeforeMillis: mailSentBeforeMillis(result)}
	for _, recipient := range result.Recipients {
		answer.Recipients = append(answer.Recipients, &wire.MailRecipient{Address: recipient.Address, Outcome: string(recipient.Outcome)})
	}
	return answer, nil, nil
}

// What the mail's refusals are to the file.
func goAppMailError(err error) error {
	failed := &GoAppError{}
	switch {
	case errors.As(err, &failed):
		return err
	case errors.Is(err, ErrMailSendInvalid):
		return newGoAppError(GoAppCodeInvalid, "this mail can't be sent so", err)
	case errors.Is(err, ErrMailSendFromRefused):
		return newGoAppError(GoAppCodeRefused, "this device may not send from that address", err)
	case errors.Is(err, ErrApprovalDenied), errors.Is(err, ErrApprovalRefused), errors.Is(err, ErrSidecarGateDenied):
		return errGoAppRefused
	}
	return newGoAppError(GoAppCodeFailed, "the mail couldn't be sent", err)
}
