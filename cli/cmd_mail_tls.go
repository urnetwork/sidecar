// ur mail tls (§14.4; owner decisions 38 and 436): the domains that this device's person lets mail go to although the
// domain's mail server can't be authenticated, which is refused for every other.
//
//	ur mail tls [--network=<net>]      the domains allowed on this device, each with the time it ends
//	ur mail tls allow <domain> --until=<date> [--network=<net>]
//	                                   allows one domain until then: asked on /dev/tty, and then an approval of its own
//	ur mail tls end <domain> [--network=<net>]
//	                                   ends one before its time, asked on /dev/tty. It needs no approval, since it takes
//	                                   a right away
//
// The choice is the person's alone. All three methods are Confirm methods for a known caller outside the hosted networks'
// Harness runs, as mail.unsubscribe is, so no MCP session or hook reaches them, and the core refuses every origin but a
// person's (MailClient.AllowUnauthenticated). --until has to be named, so no choice made here lasts for good; a second
// one for the domain replaces the first. The approval is bound to the domain and the time, so the same command finds it
// again. This computer's own password approves it here too, since the person starts it (owner decision 1558), unless their
// Team turned that off. Until its end ur approvals lasting lists it, and ur approvals take-back ends it as ur mail tls end
// does. The domains go to the person's own terminal, and nothing logs one (I-13).

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/timezone"
)

// The control methods ur mail tls calls.
const (
	urMethodMailTlsAllow   = "mail.tls.allow"
	urMethodMailTlsAllowed = "mail.tls.allowed"
	urMethodMailTlsEnd     = "mail.tls.end"
)

const urMailTlsUsage = "  ur mail tls [--network=<net>]\n  ur mail tls allow <domain> --until=<date> [--network=<net>]\n  ur mail tls end <domain> [--network=<net>]"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailTlsMethods)
}

// The daemon's MailClient as the methods use it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailTlsClient interface {
	AllowUnauthenticated(ctx context.Context, recipientDomain string, expireTime time.Time, origin sidecar.SidecarActOrigin) error
	EndUnauthenticated(ctx context.Context, recipientDomain string, origin sidecar.SidecarActOrigin) error
	UnauthenticatedAllowances() ([]*sidecar.SmtpTlsAllowance, error)
}

var _ urMailTlsClient = (*sidecar.MailClient)(nil)

var (
	// The caller can't be told from a hosted Harness run's.
	errUrMailTlsPersonOnly = errors.New("only a person allows a domain whose mail server can't be authenticated, never a program under a harness")
	errUrMailTlsUntil      = errors.New("--until takes a future date or time in the network zone, or a time with an offset")
	errUrMailTlsDomain     = errors.New("not a domain that mail goes to")
	// with the core's own text, which an app reads
	errUrMailTlsUsed = fmt.Errorf("%w: the approval for this domain and this time was used already, and the choice was ended since: name another --until", sidecar.ErrSmtpTlsAllowanceNotKept)
)

// mail.tls.allow's params, mail.tls.end's, which names no time, and mail.tls.allowed's, which names the network alone.
type urMailTlsParams struct {
	Network string `json:"network,omitempty"`
	Domain  string `json:"domain,omitempty"`
	// When it ends, in Unix milliseconds.
	UntilMillis int64 `json:"until_ms,omitempty"`
}

// mail.tls.allow's reply: the approval a person decides, or none once the domain is allowed.
type urMailTlsAllowReply struct {
	ApprovalId *sidecar.Id `json:"approval_id,omitempty"`
}

// mail.tls.allowed's reply, by domain.
type urMailTlsAllowedReply struct {
	Domains []*urMailTlsDomain `json:"domains"`
}

// One allowed domain. UntilMillis is 0 for one that does not end, as an app may allow it.
type urMailTlsDomain struct {
	Domain      string `json:"domain"`
	UntilMillis int64  `json:"until_ms,omitempty"`
}

// The methods over target, when its networks run mail: the caller is checked as mail.flags' is, against every hosted
// network's runs (urMailFlagsTarget), before the network's mail is opened.
func urMailTlsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	personTarget, ok := target.(urMailFlagsTarget)
	if !ok {
		return nil
	}
	client := func(ctx context.Context, call *sidecar.DaemonCall) (urMailTlsClient, *urMailTlsParams, error) {
		pid := urCallPid(call)
		if !call.Confirmed || pid <= 0 {
			return nil, nil, errUrMailTlsPersonOnly
		}
		params := &urMailTlsParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, nil, err
		}
		inbox, err := personTarget.mailFlagsClient(ctx, params.Network, pid)
		if errors.Is(err, errUrMailFlagsPersonOnly) {
			return nil, nil, errUrMailTlsPersonOnly
		}
		if err != nil {
			return nil, nil, err
		}
		allows, ok := inbox.(urMailTlsClient)
		if !ok {
			return nil, nil, errors.New("this daemon's mail allows no domain")
		}
		return allows, params, nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodMailTlsAllow,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				allows, params, err := client(ctx, call)
				if err != nil {
					return nil, err
				}
				if params.UntilMillis <= 0 {
					return nil, errUrMailTlsUntil
				}
				err = allows.AllowUnauthenticated(ctx, params.Domain, time.UnixMilli(params.UntilMillis), sidecar.SidecarActConfirmed)
				var pending *sidecar.ApprovalPendingError
				switch {
				case errors.As(err, &pending):
					approvalId := pending.ApprovalId
					return &urMailTlsAllowReply{ApprovalId: &approvalId}, nil
				case errors.Is(err, sidecar.ErrSmtpTlsAllowanceEnded):
					return nil, errUrMailTlsUntil
				case errors.Is(err, sidecar.ErrSmtpTlsRequest):
					return nil, errUrMailTlsDomain
				case errors.Is(err, sidecar.ErrSmtpTlsAllowanceNotKept):
					return nil, errUrMailTlsUsed
				case err != nil:
					return nil, err
				}
				return &urMailTlsAllowReply{}, nil
			},
		},
		{
			Name:    urMethodMailTlsEnd,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				allows, params, err := client(ctx, call)
				if err != nil {
					return nil, err
				}
				err = allows.EndUnauthenticated(ctx, params.Domain, sidecar.SidecarActConfirmed)
				if errors.Is(err, sidecar.ErrSmtpTlsRequest) {
					return nil, errUrMailTlsDomain
				}
				if err != nil {
					return nil, err
				}
				return struct{}{}, nil
			},
		},
		{
			// whom the person mails, so it is told to them alone
			Name:    urMethodMailTlsAllowed,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				allows, _, err := client(ctx, call)
				if err != nil {
					return nil, err
				}
				allowances, err := allows.UnauthenticatedAllowances()
				if err != nil {
					return nil, err
				}
				reply := &urMailTlsAllowedReply{Domains: []*urMailTlsDomain{}}
				for _, allowance := range allowances {
					domain := &urMailTlsDomain{Domain: allowance.RecipientDomain}
					if !allowance.ExpireTime.IsZero() {
						domain.UntilMillis = allowance.ExpireTime.UnixMilli()
					}
					reply.Domains = append(reply.Domains, domain)
				}
				return reply, nil
			},
		},
	}
}

// A date ends the allowance at the start of that network day. A
// supplied offset fixes the instant even across a clock change.
func urMailTlsUntil(text string, zone *time.Location) (time.Time, error) {
	text = strings.TrimSpace(text)
	if len(text) < len(time.DateOnly) || text[4] != '-' || text[7] != '-' {
		return time.Time{}, errUrMailTlsUntil
	}
	at, err := timezone.Parse(text, false, zone)
	if errors.Is(err, timezone.ErrTimeOffset) {
		return time.Time{}, err
	}
	if err != nil || at.IsZero() {
		return time.Time{}, errUrMailTlsUntil
	}
	return at, nil
}

func runUrMailTls(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urMailTlsParams{Network: urOptionString(options, "--network")}
	if options["end"] == true {
		params.Domain = urOptionString(options, "<domain>")
		return endUrMailTls(ctx, cli, params)
	}
	clock := cli.mailClock(ctx, params.Network)
	if options["allow"] != true {
		reply := &urMailTlsAllowedReply{}
		if err := cli.callDaemon(ctx, urMethodMailTlsAllowed, params, true, reply); err != nil {
			return err
		}
		if len(reply.Domains) == 0 {
			cli.printf("no domain: mail goes only to mail servers that this computer can authenticate\n")
			return nil
		}
		for _, domain := range reply.Domains {
			end := "with no end"
			if domain.UntilMillis != 0 {
				end = "until " + clock.text(domain.UntilMillis)
			}
			cli.printf("%s  %s\n", domain.Domain, end)
		}
		return nil
	}
	until, err := urMailTlsUntil(urOptionString(options, "--until"), clock().Location)
	if err != nil {
		return err
	}
	params.Domain, params.UntilMillis = urOptionString(options, "<domain>"), until.UnixMilli()
	end := clock.text(params.UntilMillis)
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Send mail to %s through a mail server that can't be authenticated, until %s? An active URnetwork edge could read it.", params.Domain, end))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	where, err := callUrApproved(ctx, cli, func() (*sidecar.Id, error) {
		reply := &urMailTlsAllowReply{}
		err := cli.callDaemon(ctx, urMethodMailTlsAllow, params, true, reply)
		return reply.ApprovalId, err
	})
	if err != nil {
		return err
	}
	if where != "" {
		cli.printf("approval pending: run %s, then run this command again\n", where)
		return &urExitError{code: urExitFailed, err: errors.New("the domain waits on that approval")}
	}
	cli.printf("allowed until %s: mail to %s goes out from this computer even where its mail server can't be authenticated\n", end, params.Domain)
	return nil
}

// Asks on the terminal, then has the daemon end the domain's allowance.
func endUrMailTls(ctx context.Context, cli *urCli, params *urMailTlsParams) error {
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Send mail to %s only through a mail server that this computer can authenticate?", params.Domain))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := cli.callDaemon(ctx, urMethodMailTlsEnd, params, true, &struct{}{}); err != nil {
		return err
	}
	cli.printf("mail to %s now goes out only through a mail server that this computer can authenticate\n", params.Domain)
	cli.printf("a message that already waits to go out keeps the domains it was written with, for 5 days at most: ur mail waiting lists it, and ur mail cancel takes it back\n")
	return nil
}
