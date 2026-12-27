// ur tls account's daemon methods and commands (TLS-M6-05; below), on the ordering desktop of the package tlsacme, which
// holds the CA's client and is linked by no phone and no page.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/tlsacme"
)

// ur tls account (DESIGN-DETAILS 17.2.13): a Team custom domain's ACME account, made, its key changed and shown from a
// network admin's ordering desktop. Each runs in the daemon, on the network's own Sidecar, its evs and its keychain,
// through the control methods below; create and roll are a person's, confirmed on /dev/tty, and never MCP's.
//
//	ur tls account status [<domain>]   the domain's account, or each of the network's, as the work list gives it
//	ur tls account create <domain>     17.2.13's creation, with --agree-tos for the CA's terms it prints
//	ur tls account roll <domain>       17.2.13's key change R1 to R7 when it is due, or its resume when one is owed

// The control methods ur tls account calls.
const (
	urMethodTlsAccountStatus = "tls.account.status"
	urMethodTlsAccountCreate = "tls.account.create"
	urMethodTlsAccountRoll   = "tls.account.roll"
)

// A command line ur tls cannot take.
var errUrTlsUsage = errors.New("ur tls: see ur tls --help")

func init() {
	registerUrCommand(&urCommand{
		name: "tls",
		usage: strings.Join([]string{
			"  ur tls account status [<domain>] [--network=<name>]",
			"  ur tls account create <domain> [--agree-tos] [--network=<name>]",
			"  ur tls account roll <domain> [--network=<name>]",
			"  ur tls key rotate [--suspected] [--network=<name>]",
		}, "\n"),
		summary: "a Team custom domain's ACME account, and a new TLS key for this device",
		run:     runUrTls,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urTlsAccountMethods)
}

// The account methods' params.
type urTlsAccountParams struct {
	Network  string `json:"network,omitempty"`
	Domain   string `json:"domain,omitempty"`
	AgreeTos bool   `json:"agree_tos,omitempty"`
}

// One account as the methods answer it: public values only, never a key (17.2.5).
type urTlsAccountView struct {
	Domain     string `json:"domain"`
	Ca         string `json:"ca"`
	AccountUri string `json:"account_uri"`
	KeySeq     uint64 `json:"key_seq"`
	KeyRepoId  string `json:"key_repo_id"`
	// A key change is in flight: the row records its next key, or this desktop's key file alone holds it.
	NextInFlight bool `json:"next_in_flight,omitempty"`
	// The key sequence this desktop's key file gives for the row, 0 for none.
	HeldKeySeq  uint64 `json:"held_key_seq,omitempty"`
	RolloverDue bool   `json:"rollover_due,omitempty"`
	MayRoll     bool   `json:"may_roll,omitempty"`
	// The lock is held, and the CA's holds' remainders.
	Locked    bool   `json:"locked,omitempty"`
	HoldNewMs uint32 `json:"hold_new_ms,omitempty"`
	HoldAllMs uint32 `json:"hold_all_ms,omitempty"`
	WorkCount int    `json:"work_count"`
	AcmeName  string `json:"acme_name,omitempty"`
}

// The view of a status.
func newUrTlsAccountView(status *sidecar.TlsCustomAccountStatus) *urTlsAccountView {
	account := status.Account
	return &urTlsAccountView{
		Domain:       account.Domain,
		Ca:           account.Ca,
		AccountUri:   account.AccountUri,
		KeySeq:       account.KeySeq,
		KeyRepoId:    account.KeyRepoId.String(),
		NextInFlight: status.InFlight,
		HeldKeySeq:   status.KeySeq,
		RolloverDue:  status.RolloverDue,
		MayRoll:      status.MayRoll,
		Locked:       account.LockSidecarId != (sidecar.Id{}),
		HoldNewMs:    account.HoldNewMs,
		HoldAllMs:    account.HoldAllMs,
		WorkCount:    status.WorkCount,
		AcmeName:     account.AcmeName,
	}
}

// tls.account.status's reply.
type urTlsAccountStatusReply struct {
	Accounts []*urTlsAccountView `json:"accounts"`
	// The CA's terms of service, from its directory, which create needs agreed.
	TermsOfService string `json:"terms_of_service,omitempty"`
}

// tls.account.create's reply.
type urTlsAccountCreateReply struct {
	Account *urTlsAccountView `json:"account"`
	// The secret repo the key file went to, and whether this call made it.
	RepoId      string `json:"repo_id"`
	RepoCreated bool   `json:"repo_created,omitempty"`
}

// tls.account.roll's reply.
type urTlsAccountRollReply struct {
	Due     bool              `json:"due,omitempty"`
	MayRoll bool              `json:"may_roll,omitempty"`
	Rolled  bool              `json:"rolled,omitempty"`
	Account *urTlsAccountView `json:"account,omitempty"`
}

// The desktop of running on this daemon's evs, for one call.
func newUrTlsDesktop(ctx context.Context, running *sidecar.Sidecar, settings *sidecar.TlsCustomSettings) (*tlsacme.Desktop, error) {
	if settings == nil || settings.DirectoryUrl == "" {
		return nil, tlsacme.ErrNoDirectory
	}
	evs, err := urTlsEvsClient(running)
	if err != nil {
		return nil, err
	}
	return tlsacme.NewDesktop(ctx, running, evs, settings, nil)
}

func urTlsEvsClient(running *sidecar.Sidecar) (*sidecar.EvsClient, error) {
	if urDaemonEvsClient == nil {
		return nil, errUrNoEvsClient
	}
	return urDaemonEvsClient(running)
}

// The account methods, on a target that hosts Sidecars.
func urTlsAccountMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodTlsAccountStatus,
			Network: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urTlsAccountParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				host, err := newUrTlsDesktop(ctx, call.Sidecar, network.tlsSettings)
				if err != nil {
					return nil, err
				}
				statuses, err := host.Orderer.AccountStatus(ctx, params.Domain, host.Repos)
				if err != nil {
					return nil, err
				}
				reply := &urTlsAccountStatusReply{Accounts: []*urTlsAccountView{}}
				for _, status := range statuses {
					reply.Accounts = append(reply.Accounts, newUrTlsAccountView(status))
				}
				// the terms are shown, never agreed, here
				if terms, err := host.Acme.TermsOfService(ctx); err == nil {
					reply.TermsOfService = terms
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodTlsAccountCreate,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urTlsAccountParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if !params.AgreeTos {
					return nil, errUrTlsTermsNotAgreed
				}
				host, err := newUrTlsDesktop(ctx, call.Sidecar, network.tlsSettings)
				if err != nil {
					return nil, err
				}
				if existing, err := host.Orderer.Account(ctx, params.Domain); err != nil {
					return nil, err
				} else if existing != nil {
					return nil, sidecar.ErrTlsCustomAccountExists
				}
				// 17.2.13 step 1: the admin's secret repo of account key files, made when the member has none
				secret, created, err := host.SecretRepo(ctx, call.Confirmed)
				if err != nil {
					return nil, err
				}
				reply := &urTlsAccountCreateReply{RepoCreated: created}
				account, err := host.Orderer.CreateAccount(ctx, params.Domain, secret.RepoId, secret.ShrunkAt)
				if err != nil {
					return nil, err
				}
				reply.RepoId = secret.RepoId.String()
				reply.Account = newUrTlsAccountView(&sidecar.TlsCustomAccountStatus{Account: account, KeySeq: account.KeySeq})
				return reply, nil
			},
		},
		{
			Name:    urMethodTlsAccountRoll,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urTlsAccountParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				host, err := newUrTlsDesktop(ctx, call.Sidecar, network.tlsSettings)
				if err != nil {
					return nil, err
				}
				statuses, err := host.Orderer.AccountStatus(ctx, params.Domain, host.Repos)
				if err != nil {
					return nil, err
				}
				if len(statuses) != 1 {
					return nil, errUrTlsNoAccount
				}
				status := statuses[0]
				if status.KeySeq == 0 {
					return nil, sidecar.ErrTlsCustomKeyUnavailable
				}
				// a change in flight is resumed whether or not a new one is due
				reply := &urTlsAccountRollReply{Due: status.RolloverDue || status.InFlight, MayRoll: status.MayRoll}
				if !reply.Due || !reply.MayRoll {
					return reply, nil
				}
				// where the key's owner left the network, the person's yes makes this desktop's member the next owner
				// of the key and files the shares its other holders read it by (R2)
				repos, err := host.ConfirmedRepos()
				if err != nil {
					return nil, err
				}
				if err := host.Orderer.RollAccount(ctx, status.Account, repos); err != nil {
					return nil, err
				}
				reply.Rolled = true
				if account, err := host.Orderer.Account(ctx, params.Domain); err == nil && account != nil {
					reply.Account = newUrTlsAccountView(&sidecar.TlsCustomAccountStatus{Account: account})
				}
				return reply, nil
			},
		},
	}
}

// create without --agree-tos.
var errUrTlsTermsNotAgreed = errors.New("the CA's terms are not agreed: pass --agree-tos")

// The domain has no account on the work list.
var errUrTlsNoAccount = errors.New("the domain has no account")

func runUrTls(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	if urOptionBool(options, "key") && urOptionBool(options, "rotate") {
		return runUrTlsKeyRotate(ctx, cli, network, urOptionBool(options, "--suspected"))
	}
	if !urOptionBool(options, "account") {
		return errUrTlsUsage
	}
	domain := strings.ToLower(strings.TrimSuffix(urOptionString(options, "<domain>"), "."))
	switch {
	case urOptionBool(options, "status"):
		return runUrTlsAccountStatus(ctx, cli, network, domain)
	case urOptionBool(options, "create"):
		return runUrTlsAccountCreate(ctx, cli, network, domain, urOptionBool(options, "--agree-tos"))
	case urOptionBool(options, "roll"):
		return runUrTlsAccountRoll(ctx, cli, network, domain)
	}
	return errUrTlsUsage
}

// A duration in whole minutes, rounded up, for a hold's remainder.
func urTlsMinutes(ms uint32) string {
	return strconv.FormatUint((uint64(ms)+59999)/60000, 10) + " min"
}

// One account's lines.
func printUrTlsAccount(cli *urCli, account *urTlsAccountView) {
	cli.printf("%s\n", account.Domain)
	cli.printf("  account   %s at %s, key %d", account.AccountUri, account.Ca, account.KeySeq)
	if account.NextInFlight {
		cli.printf(", a key change in flight")
	}
	cli.printf("\n  key file  tls/acme/%s.json in secret repo %s\n", account.Domain, account.KeyRepoId)
	switch {
	case account.HeldKeySeq == 0:
		cli.printf("  this desktop holds no key file for it\n")
	case account.RolloverDue && account.MayRoll:
		cli.printf("  a key change is due: ur tls account roll %s\n", account.Domain)
	case account.RolloverDue:
		cli.printf("  a key change is due, which this desktop may not make\n")
	default:
		cli.printf("  this desktop holds key %d\n", account.HeldKeySeq)
	}
	if 0 < account.HoldAllMs {
		cli.printf("  held by the CA: no order for %s\n", urTlsMinutes(account.HoldAllMs))
	} else if 0 < account.HoldNewMs {
		cli.printf("  held by the CA: renewals only for %s\n", urTlsMinutes(account.HoldNewMs))
	}
	cli.printf("  work      %d rows", account.WorkCount)
	if account.Locked {
		cli.printf(", one desktop holds the lock")
	}
	cli.printf("\n")
	if account.AcmeName != "" {
		cli.printf("  dns-01    _acme-challenge.<host> CNAME %s\n", account.AcmeName)
	}
}

// The CAA records 17.2.13's creation prints: the account pinned, and no wildcard, since no custom certificate is one.
func printUrTlsCaa(cli *urCli, account *urTlsAccountView) {
	cli.printf("publish at %s:\n", account.Domain)
	cli.printf("  %s. CAA 0 issue \"letsencrypt.org; accounturi=%s\"\n", account.Domain, account.AccountUri)
	cli.printf("  %s. CAA 0 issuewild \";\"\n", account.Domain)
}

func runUrTlsAccountStatus(ctx context.Context, cli *urCli, network string, domain string) error {
	reply := &urTlsAccountStatusReply{}
	if err := cli.callDaemon(ctx, urMethodTlsAccountStatus, &urTlsAccountParams{Network: network, Domain: domain}, false, reply); err != nil {
		return err
	}
	if len(reply.Accounts) == 0 {
		if domain != "" {
			cli.printf("%s has no account: ur tls account create %s\n", domain, domain)
		} else {
			cli.printf("no custom-domain account\n")
		}
		return nil
	}
	for _, account := range reply.Accounts {
		printUrTlsAccount(cli, account)
	}
	return nil
}

func runUrTlsAccountCreate(ctx context.Context, cli *urCli, network string, domain string, agreeTos bool) error {
	if domain == "" {
		return errUrTlsUsage
	}
	status := &urTlsAccountStatusReply{}
	if err := cli.callDaemon(ctx, urMethodTlsAccountStatus, &urTlsAccountParams{Network: network, Domain: domain}, false, status); err != nil {
		return err
	}
	if 0 < len(status.Accounts) {
		printUrTlsAccount(cli, status.Accounts[0])
		// a run whose answer was lost printed no records, and the domain's first host waits for them
		printUrTlsCaa(cli, status.Accounts[0])
		return sidecar.ErrTlsCustomAccountExists
	}
	if status.TermsOfService != "" {
		cli.printf("the CA's terms of service: %s\n", status.TermsOfService)
	}
	if !agreeTos {
		return errUrTlsTermsNotAgreed
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("make the ACME account for %s, agreeing to the CA's terms, its key in your secret repo?", domain))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urTlsAccountCreateReply{}
	if err := cli.callDaemon(ctx, urMethodTlsAccountCreate, &urTlsAccountParams{Network: network, Domain: domain, AgreeTos: true}, true, reply); err != nil {
		return err
	}
	if reply.RepoCreated {
		cli.printf("made your secret repo %s for the key file\n", reply.RepoId)
	}
	printUrTlsAccount(cli, reply.Account)
	printUrTlsCaa(cli, reply.Account)
	// 17.2.13's step 5 waits on EvsShare filing from here
	cli.printf("share secret repo %s with the ordering desktops' users, so they read the key file\n", reply.RepoId)
	return nil
}

func runUrTlsAccountRoll(ctx context.Context, cli *urCli, network string, domain string) error {
	if domain == "" {
		return errUrTlsUsage
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("change the ACME account key of %s, if a change is due? "+
		"Where the member who held it left, it goes to your secret repo, shared with those who read it now.", domain))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urTlsAccountRollReply{}
	if err := cli.callDaemon(ctx, urMethodTlsAccountRoll, &urTlsAccountParams{Network: network, Domain: domain}, true, reply); err != nil {
		return err
	}
	switch {
	case !reply.Due:
		cli.printf("no key change is due for %s\n", domain)
	case !reply.MayRoll:
		cli.printf("a key change is due for %s, which this desktop may not make\n", domain)
		return errUrTlsMayNotRoll
	default:
		if reply.Account != nil {
			cli.printf("the account key of %s changed: key %d\n", domain, reply.Account.KeySeq)
		} else {
			cli.printf("the account key of %s changed\n", domain)
		}
	}
	return nil
}

// A key change due that this desktop may not make.
var errUrTlsMayNotRoll = errors.New("this desktop may not make the key change")
