// ur admin domain-mail (DESIGN.md §15.9.1, §12.8; owner decision 1430): an own domain takes the network's mail, set up in
// ur alone.
//
//	sign in   an Owner or Admin, or the owner of a personal network, on the terminal for this command alone
//	          (person_sign_in.go): the server takes the change of a zone from a signed-in person
//	host      GET /network/dns: the one host of the domain, mta-sts.<domain>, that would point into URnetwork's zone. The
//	          person reads what that allows and says yes, and POST /network/dns/custom-host-add allows that pair of names
//	          and no other. One that stands already is asked about no more
//	records   POST /network/dns/connect: the DNS host's own page of consent where it has one, which ur opens, else the
//	          records to copy, a line for each value
//
// ur changes nothing at the DNS host, and proves nothing of what it serves: ur mail records --check does.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The host under a domain whose name serves its mail policy.
const urDomainMailLabel = "mta-sts"

var _ = registerUrAdminPart(&urAdminPart{
	word:  "domain-mail",
	usage: []string{"  ur admin domain-mail <domain>"},
	run:   runUrAdminDomainMail,
})

// What the person is asked to allow: host becomes a name of URnetwork's zone, owner.
type urDomainMailHost struct {
	host  string
	owner string
	// it stands, by the person's yes or by a strict mail host of the domain's own
	allowed bool
}

// The domain's mail host as the network's zone has it.
func urDomainMailHostOf(zone *sidecar.NetworkDns, networkId sidecar.Id, domain string) (*urDomainMailHost, error) {
	verified := false
	for _, custom := range zone.CustomDomains {
		verified = verified || strings.EqualFold(strings.TrimSuffix(custom.Domain, "."), domain)
	}
	if !verified {
		return nil, fmt.Errorf("%s isn't verified as yours yet: ur admin domains add %s, then ur admin domains verify %s", domain, domain, domain)
	}
	if zone.NetworkId != networkId || zone.Label == "" || strings.Contains(zone.Label, ".") || !strings.HasSuffix(zone.Root, ".") {
		return nil, errors.New("the server didn't say which names are the network's")
	}
	apex := zone.Label + "." + zone.Root
	mail := &urDomainMailHost{host: urDomainMailLabel + "." + domain, owner: urDomainMailLabel + "." + apex}
	for _, custom := range zone.CustomHosts {
		active := custom.State == sidecar.DnsCustomHostStateActive
		if strings.EqualFold(strings.TrimSuffix(custom.Host, "."), mail.host) {
			if !active || custom.Owner != mail.owner {
				return nil, fmt.Errorf("%s points elsewhere in the network's zone. Take that away first", mail.host)
			}
			mail.allowed = true
		}
		if active && custom.Owner == "mx."+apex && custom.CaaMode == sidecar.DnsCustomHostModeStrong &&
			(custom.Host == domain || strings.HasSuffix(custom.Host, "."+domain)) {
			mail.allowed = true
		}
	}
	return mail, nil
}

func runUrAdminDomainMail(ctx context.Context, cli *urCli, options docopt.Opts) error {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(urOptionString(options, "<domain>"))), ".")
	if domain == "" || strings.ContainsAny(domain, " /\t") || !strings.Contains(domain, ".") {
		return errors.New("ur admin domain-mail takes a domain that is yours, such as example.com")
	}
	person, err := signInUrPerson(ctx, cli, "Sign in as an Owner or Admin to have the mail of "+domain+" arrive here.")
	if err != nil {
		return err
	}
	defer person.close(ctx, cli)
	zone := &sidecar.NetworkDns{}
	if err := person.send(ctx, http.MethodGet, sidecar.NetworkDnsPath, nil, zone); err != nil {
		return err
	}
	mail, err := urDomainMailHostOf(zone, person.networkId, domain)
	if err != nil {
		return err
	}
	if !mail.allowed {
		if allowed, err := allowUrDomainMailHost(ctx, cli, person, mail); err != nil || !allowed {
			return err
		}
	}
	change := &struct {
		Domain   string                `json:"domain"`
		ApplyUrl string                `json:"apply_url"`
		Provider string                `json:"provider"`
		Records  []*sidecar.MailRecord `json:"records"`
	}{}
	groups := []string{"delegate", "mx"}
	if err := askUrDomainMail(ctx, cli, person, map[string]any{"domain": domain, "groups": groups}, change); err != nil {
		return err
	}
	if change.Domain != domain || change.ApplyUrl == "" && len(change.Records) == 0 {
		return errors.New("the server didn't say which records the domain needs. Run this again in a moment")
	}
	if change.ApplyUrl != "" {
		if !urDomainMailPageOf(change.ApplyUrl, domain) {
			return errors.New("the server named a page that isn't the DNS host's for this domain, so ur doesn't open it")
		}
		cli.printf("%s sets the records itself once you agree on its page: %s\n", sidecar.HarnessSanitizeLine(change.Provider), sidecar.HarnessSanitizeLine(change.ApplyUrl))
		// a terminal with no browser has the link
		_ = urComputeOpenBrowser(change.ApplyUrl)
	} else {
		cli.printf("Set these records at your DNS host, and take away other MX records of %s:\n", domain)
		for _, record := range change.Records {
			if record == nil || record.Want == "" || !strings.HasSuffix("."+record.Owner, "."+domain+".") {
				return errors.New("the server named a record outside this domain, so ur shows none of them")
			}
		}
		for _, record := range change.Records {
			printUrMailRecord(cli, record)
		}
	}
	cli.printf("Then, to look whether they arrived: ur mail records --check\n")
	return nil
}

// How long ur waits until URnetwork has looked who takes the domain's mail now, which it does first for a new domain.
const (
	urDomainMailWait     = 3 * time.Minute
	urDomainMailInterval = 5 * time.Second
)

// Asks for the records of request into change, and again while the server still looks at the domain.
func askUrDomainMail(ctx context.Context, cli *urCli, person *urPersonSignIn, request map[string]any, change any) error {
	for end, told := time.Now().Add(urDomainMailWait), false; ; {
		err := person.send(ctx, http.MethodPost, "/network/dns/connect", request, change)
		refusal := &urPersonApiError{}
		if !errors.As(err, &refusal) || refusal.status != http.StatusConflict {
			return err
		}
		if !time.Now().Before(end) {
			return errors.New("URnetwork hasn't looked at the domain's records yet. Run this again in a few minutes")
		}
		if !told {
			told = true
			cli.printf("Looking who takes the mail of %s now. This can take a minute or two.\n", request["domain"])
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(urDomainMailInterval):
		}
	}
}

// Asks for the person's yes to the mail host, and allows it. False where they said no.
func allowUrDomainMailHost(ctx context.Context, cli *urCli, person *urPersonSignIn, mail *urDomainMailHost) (bool, error) {
	tty, err := cli.openTty()
	if err != nil {
		return false, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprintf(tty, "%s will be a name of URnetwork's zone: %s\n%s\n", mail.host, mail.owner, sidecar.DnsCustomHostWeakDisclosure)
	tty.Close()
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Allow %s?", mail.host))
	if err != nil {
		return false, err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return false, nil
	}
	answer := &sidecar.DnsCustomHostAnswer{}
	add := &sidecar.DnsCustomHostAddRequest{Host: mail.host, Owner: mail.owner, Mode: sidecar.DnsCustomHostModeWeak, WeakDisclosureAccepted: true}
	if err := person.send(ctx, http.MethodPost, sidecar.NetworkDnsCustomHostAddPath, add, answer); err != nil {
		return false, err
	}
	custom := answer.CustomHost
	if answer.Removed || answer.Disclosure != sidecar.DnsCustomHostWeakDisclosure || custom == nil || custom.Host != mail.host || custom.Owner != mail.owner {
		return false, errors.New("the server didn't say that it allowed what you agreed to. Run this again to see how it stands")
	}
	cli.printf("%s is allowed\n", mail.host)
	return true, nil
}

// Whether link is a DNS host's page of consent for this domain's records of ours.
func urDomainMailPageOf(link string, domain string) bool {
	page, err := url.Parse(link)
	if err != nil || page.Scheme != "https" || page.Hostname() == "" || page.User != nil {
		return false
	}
	query := page.Query()
	return strings.HasSuffix(page.Path, "/v2/domainTemplates/providers/bringyour.com/services/mail/apply") && len(query["domain"]) == 1 && query.Get("domain") == domain
}
