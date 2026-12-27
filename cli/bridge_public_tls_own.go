// ur bridge public-tls at an address on a domain of the network's own (§13.10, BR6): what an app's page of public names
// does, in the terminal.
//
//	ur bridge public-tls www.example.com:3000 --domain=example.com
//	                                          publishes port 3000 of this computer at www.example.com, a host at or
//	                                          under a domain that the network has proved. It prints the DNS records to
//	                                          set, waits for them, and has the person add the host once it can be.
//	                                          Started again it goes on where it stands
//	    --cname                               one CNAME record in place of addresses and a CAA record, with which
//	                                          URnetwork could get certificates for the host too
//	ur bridge public-tls --stop www.example.com
//	                                          ends it. The host stays in the network's zone, where it opens nothing
//	ur bridge public-tls --remove www.example.com
//	                                          takes the host out of the zone
//
// The daemon does all of it but the change of the zone, which the server takes from a signed-in person alone
// (person_sign_in.go), an Owner or Admin. The publish waits for its approval as any other does.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// How long a page is up where --expires doesn't say, as far as the rules allow it.
const urBridgeOwnExpires = 24 * time.Hour

// One page at an own address, as a command has it published, followed or taken out.
type urBridgeOwnPage struct {
	cli     *urCli
	network string
	host    string
	// the proved domain, empty where the command names a host alone
	domain    string
	mode      string
	port      int
	audience  string
	expiresMs int64

	person *urPersonSignIn
	zone   *sidecar.NetworkDns
	// what was printed last of what repeats, so that each is printed once
	printed map[string]string
}

// A host or domain as DNS compares them, without its final dot.
func urBridgeOwnName(text string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(text)), ".")
}

func parseUrBridgeOwnPage(cli *urCli, publish string, domain string, cname bool, audience string, expires string, network string) (*urBridgeOwnPage, error) {
	host, target, _ := strings.Cut(publish, ":")
	page := &urBridgeOwnPage{cli: cli, network: network, host: urBridgeOwnName(host), domain: urBridgeOwnName(domain), mode: sidecar.DnsCustomHostModeStrong, audience: audience, printed: map[string]string{}}
	port, err := strconv.ParseUint(target, 10, 16)
	if err != nil || port == 0 {
		return nil, urBridgePublicTlsRefusal("--domain takes <host>:<local port>, a port of this computer without an address")
	}
	page.port = int(port)
	if !strings.Contains(page.domain, ".") || page.host != page.domain && !strings.HasSuffix(page.host, "."+page.domain) {
		return nil, urBridgePublicTlsRefusal("the host has to be the domain of --domain, or under it")
	}
	if cname {
		if page.host == page.domain {
			return nil, urBridgePublicTlsRefusal("a domain itself takes no CNAME record. Leave --cname out, or publish at a host under it")
		}
		page.mode = sidecar.DnsCustomHostModeWeak
	}
	if expires != "" {
		duration, err := time.ParseDuration(expires)
		if err != nil || duration <= 0 {
			return nil, urBridgePublicTlsRefusal("--expires takes a duration such as 24h")
		}
		page.expiresMs = duration.Milliseconds()
	}
	return page, nil
}

func runUrBridgePublicTlsOwn(ctx context.Context, cli *urCli, options docopt.Opts, network string, domain string) error {
	publish, _ := options.String("<publish>")
	cname, _ := options.Bool("--cname")
	audience, _ := options.String("--audience")
	expires, _ := options.String("--expires")
	page, err := parseUrBridgeOwnPage(cli, publish, domain, cname, audience, expires, network)
	if err != nil {
		return err
	}
	defer page.close(ctx)
	name, err := page.live(ctx)
	if err != nil {
		return err
	}
	switch {
	case name == nil:
		if name, err = page.publish(ctx); err != nil || name == nil {
			return err
		}
	case name.Port != page.port:
		return &urExitError{code: urExitFailed, err: fmt.Errorf("%s is up for port %d of this computer. To end that: ur bridge public-tls --stop %s", page.host, name.Port, page.host)}
	default:
		page.mode = name.Own.Mode
	}
	return page.await(ctx, name.Key)
}

func (self *urBridgeOwnPage) close(ctx context.Context) {
	if self.person != nil {
		self.person.close(ctx, self.cli)
	}
}

func (self *urBridgeOwnPage) names(ctx context.Context) ([]*sidecar.TlsName, error) {
	return urBridgeOwnNames(ctx, self.cli, self.network)
}

// This computer's names that have an own address, the newest first. None where the daemon is from before them or serves no
// names yet, and for an agent's program, which isn't told of them.
func urBridgeOwnNames(ctx context.Context, cli *urCli, network string) ([]*sidecar.TlsName, error) {
	reply := &sidecar.TlsNames{}
	if err := cli.callDaemon(ctx, sidecar.TlsMethodNames, &sidecar.TlsNamesParams{Network: network}, false, reply); urDaemonLacksMethod(err) || isUrPersonOnly(err) || isUrWithoutTls(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(reply.Names, func(name *sidecar.TlsName) bool { return name == nil || name.Own == nil }), nil
}

// Whether err says that the daemon's network serves no public names, as at its start.
func isUrWithoutTls(err error) bool {
	rpcErr := (*sidecar.DaemonRpcError)(nil)
	return errors.As(err, &rpcErr) && rpcErr.Message == sidecar.ErrTlsComponentAbsent.Error()
}

// The name at host that waits or is up, nil for none.
func urBridgeOwnLive(ctx context.Context, cli *urCli, network string, host string) (*sidecar.TlsName, error) {
	names, err := urBridgeOwnNames(ctx, cli, network)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if name.Own.Host == urBridgeOwnName(host) && name.State != sidecar.TlsNameEnded {
			return name, nil
		}
	}
	return nil, nil
}

func (self *urBridgeOwnPage) live(ctx context.Context) (*sidecar.TlsName, error) {
	return urBridgeOwnLive(ctx, self.cli, self.network, self.host)
}

// Signs the person in, once for the command, and reads their network's zone.
func (self *urBridgeOwnPage) signIn(ctx context.Context) error {
	if self.person != nil {
		return nil
	}
	person, err := signInUrPerson(ctx, self.cli, "Sign in as an Owner or Admin to change where "+self.host+" leads.")
	if err != nil {
		return err
	}
	self.person = person
	if err := person.goTo(ctx, self.cli, self.network); err != nil {
		return err
	}
	zone := &sidecar.NetworkDns{}
	if err := person.send(ctx, http.MethodGet, sidecar.NetworkDnsPath, nil, zone); err != nil {
		return err
	}
	if zone.NetworkId != person.networkId || zone.Apex() == "" {
		return errors.New("the server didn't say which names are the network's")
	}
	self.zone = zone
	return nil
}

// Asks for the page, once the person has read all that it means and said yes. nil where they said no.
func (self *urBridgeOwnPage) publish(ctx context.Context) (*sidecar.TlsName, error) {
	if err := self.signIn(ctx); err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(self.zone.CustomDomains, func(custom sidecar.DnsCustomDomain) bool { return urBridgeOwnName(custom.Domain) == self.domain }) {
		return nil, fmt.Errorf("%s isn't verified as yours yet: ur admin domains add %s, then ur admin domains verify %s", self.domain, self.domain, self.domain)
	}
	choices := &sidecar.TlsNameChoices{}
	if err := self.cli.callDaemon(ctx, sidecar.TlsMethodNameChoices, &sidecar.TlsNameChoicesParams{Network: self.network, Port: self.port, OwnHost: self.host, OwnDomain: self.domain}, false, choices); err != nil {
		return nil, err
	}
	if err := urBridgeOwnRefusal(choices.Problem); err != nil {
		return nil, err
	}
	if choices.OwnHost != self.host || choices.Name == "" || choices.Host != choices.Name+choices.HostSuffix || choices.HostSuffix != "."+strings.TrimSuffix(self.zone.Apex(), ".") {
		return nil, errors.New("this computer is in another network than you signed in to, or its ur is older than this one")
	}
	audience := self.audience
	if audience == "" && 0 < len(choices.Audiences) {
		audience = choices.Audiences[0]
	}
	if !slices.Contains(choices.Audiences, audience) {
		return nil, urBridgeOwnRefusal(sidecar.TlsNameProblemRules)
	}
	longest := time.Duration(choices.LongestMs) * time.Millisecond
	expires := time.Duration(self.expiresMs) * time.Millisecond
	if expires == 0 {
		expires = min(urBridgeOwnExpires, longest)
	}
	if longest < expires {
		return nil, fmt.Errorf("the network's rules let this page be up for %s at the longest", longest)
	}
	lines := []string{
		fmt.Sprintf("https://%s will open port %d of this computer (%s), for %s, for %s at the longest.", self.host, self.port, urBridgeOwnService(choices.Service), audience, expires),
		fmt.Sprintf("It opens at https://%s too.", choices.Host),
		fmt.Sprintf("%s will stay in the public lists of certificates for good.", self.host),
	}
	if choices.ShowsNetwork {
		lines = append(lines, fmt.Sprintf("So will %s, as this is this computer's first public name.", sidecar.HarnessSanitizeLine(choices.NetworkHost)))
	}
	if self.mode == sidecar.DnsCustomHostModeWeak {
		lines = append(lines, sidecar.DnsCustomHostWeakDisclosure)
	}
	if choices.Terms != "" {
		lines = append(lines, "Its certificate comes from Let's Encrypt. By publishing, you agree to Let's Encrypt's terms: "+sidecar.HarnessSanitizeLine(choices.Terms))
	}
	if yes, err := self.person.confirm(self.cli, "Publish it?", lines...); err != nil || !yes {
		return nil, err
	}
	published := &sidecar.TlsNamePublished{}
	if err := self.cli.callDaemon(ctx, sidecar.TlsMethodNamePublish, &sidecar.TlsNamePublishParams{
		Network: self.network, Port: self.port, Service: choices.Service, Name: choices.Name, Audience: audience, ExpiresMs: expires.Milliseconds(),
		OwnHost: self.host, OwnDomain: self.domain, OwnMode: self.mode, Terms: choices.Terms,
	}, false, published); err != nil {
		return nil, err
	}
	if err := urBridgeOwnRefusal(published.Problem); err != nil {
		return nil, err
	}
	if published.Name == nil || published.Name.Own == nil || published.Name.Own.Host != self.host {
		return nil, errors.New("the daemon answered no page")
	}
	return published.Name, nil
}

func urBridgeOwnService(service string) string {
	if service = sidecar.HarnessSanitizeLine(service); service != "" {
		return service
	}
	return "a program that this computer can't name"
}

// Follows the page to its own address: the approval, the records to set and the host to add, each said once. It ends
// where the page is open or has ended, and the daemon goes on without it.
func (self *urBridgeOwnPage) await(ctx context.Context, key string) error {
	settings := urBridgeCommandSettings
	for waited := time.Duration(0); ; waited += max(settings.ApprovalPollInterval, time.Millisecond) {
		names, err := self.names(ctx)
		if err != nil {
			return err
		}
		index := slices.IndexFunc(names, func(name *sidecar.TlsName) bool { return name.Key == key })
		if index < 0 {
			return fmt.Errorf("this computer has no page at %s any more", self.host)
		}
		if done, err := self.step(ctx, names[index]); done || err != nil {
			return err
		}
		if settings.OwnWaitTimeout <= waited {
			return &urExitError{code: urExitFailed, err: fmt.Errorf("%s isn't open yet. This computer goes on by itself. To see how it stands, run the same command again", self.host)}
		}
		if err := urBridgeWait(ctx, settings.ApprovalPollInterval); err != nil {
			return err
		}
	}
}

// What the page needs where it stands. True once there is nothing more to wait for.
func (self *urBridgeOwnPage) step(ctx context.Context, name *sidecar.TlsName) (bool, error) {
	own := name.Own
	switch name.State {
	case sidecar.TlsNameEnded:
		return true, &urExitError{code: urExitFailed, err: fmt.Errorf("%s has ended: %s", self.host, urBridgeOwnEnd(name.Ended))}
	case sidecar.TlsNameAsking:
		if name.ApprovalId != nil && self.first("approval", name.ApprovalId.String()) {
			return false, askUrApproval(ctx, self.cli, *name.ApprovalId)
		}
		return false, nil
	case sidecar.TlsNameWaiting:
		self.say("state", urBridgePublicTlsWaits(name.Waits, name.Port))
		return false, nil
	case sidecar.TlsNameOpen:
	default:
		self.say("state", "approved; its name of the network's is opening")
		return false, nil
	}
	if problem := urBridgeOwnProblem(own.Problem); problem != "" {
		self.say("problem", problem)
	} else {
		self.printed["problem"] = ""
	}
	self.printRecords(own)
	switch own.State {
	case sidecar.TlsNameOwnOpen:
		self.cli.printf("published  %s\n", sidecar.HarnessSanitizeLine(own.Url))
		if own.Link != "" {
			printUrBridgePublicTlsLink(self.cli, own.Link)
		}
		self.cli.printf("also at    %s\n", sidecar.HarnessSanitizeLine(name.Url))
		if 0 < name.UntilMs {
			self.cli.printf("expires    %s\n", time.UnixMilli(name.UntilMs).UTC().Format(time.RFC3339))
		} else {
			self.cli.printf("expires    when you end it with --stop\n")
		}
		self.cli.printf("audience   %s\n", sidecar.HarnessSanitizeLine(name.Audience))
		self.cli.printf("ur bridge public-tls --stop %s ends it\n", self.host)
		return true, nil
	case sidecar.TlsNameOwnChecking:
		self.say("state", "URnetwork checks who can get certificates for it, which takes about ten minutes")
	case sidecar.TlsNameOwnCertificate:
		self.say("state", "its certificate is on the way")
	case sidecar.TlsNameOwnUnallowed, sidecar.TlsNameOwnRefused:
		if urBridgeOwnCanAllow(own) && self.first("allow", own.State) {
			return self.allow(ctx, name)
		}
	default:
		self.printed["allow"] = ""
	}
	return false, nil
}

// Whether text is new for what.
func (self *urBridgeOwnPage) first(what string, text string) bool {
	if self.printed[what] == text {
		return false
	}
	self.printed[what] = text
	return true
}

func (self *urBridgeOwnPage) say(what string, text string) {
	if self.first(what, text) {
		self.cli.printf("%s\n", text)
	}
}

// The records that are still to be set, each time another one is seen.
func (self *urBridgeOwnPage) printRecords(own *sidecar.TlsNameOwn) {
	lines := []string{}
	for _, record := range own.Records {
		if record == nil || record.Found {
			continue
		}
		lines = append(lines, fmt.Sprintf("  %s  %s  %s", sidecar.HarnessSanitizeLine(record.Name), sidecar.HarnessSanitizeLine(record.Type), sidecar.HarnessSanitizeLine(record.Value)))
	}
	if len(lines) != 0 && self.first("records", strings.Join(lines, "\n")) {
		self.cli.printf("Set these records where you manage %s, and take away others that lead %s elsewhere:\n%s\nwaiting until they are seen, which can take a while\n", own.Domain, own.Host, strings.Join(lines, "\n"))
	}
}

// Whether the host can be added to the zone: once nothing else is missing, and after it was taken out where what keeps
// others from its certificates stands, or needn't.
func urBridgeOwnCanAllow(own *sidecar.TlsNameOwn) bool {
	switch own.State {
	case sidecar.TlsNameOwnUnallowed:
		return true
	case sidecar.TlsNameOwnRefused:
		return own.Mode == sidecar.DnsCustomHostModeWeak || slices.ContainsFunc(own.Records, func(record *sidecar.TlsNameRecord) bool {
			return record != nil && record.Found && (record.Use == sidecar.TlsNameRecordCaa || record.Use == sidecar.TlsNameRecordCaaDomain)
		})
	}
	return false
}

// Adds the host to the network's zone on the person's yes. True where they said no, which leaves the page at the name of
// the network's alone.
func (self *urBridgeOwnPage) allow(ctx context.Context, name *sidecar.TlsName) (bool, error) {
	if err := self.signIn(ctx); err != nil {
		return true, err
	}
	owner := sidecar.CanonicalDnsRecordName(name.Host)
	if label, ok := strings.CutSuffix(owner, "."+self.zone.Apex()); !ok || strings.Contains(label, ".") {
		return true, errors.New("this computer is in another network than you signed in to")
	}
	lines := []string{"Everything is ready to add " + self.host + " to your network."}
	if name.Own.State == sidecar.TlsNameOwnRefused {
		lines = []string{self.host + " is no longer in your network. The domain or its CAA record may have changed. Check both before you add it again."}
	}
	weak := name.Own.Mode == sidecar.DnsCustomHostModeWeak
	if weak {
		lines = append(lines, sidecar.DnsCustomHostWeakDisclosure)
	}
	if yes, err := self.person.confirm(self.cli, fmt.Sprintf("Add %s?", self.host), lines...); err != nil || !yes {
		if err == nil {
			self.cli.printf("the page stays up at %s alone. To add the address later, run the same command again\n", sidecar.HarnessSanitizeLine(name.Url))
		}
		return true, err
	}
	add := &sidecar.DnsCustomHostAddRequest{Host: self.host, Owner: owner, Mode: name.Own.Mode, WeakDisclosureAccepted: weak}
	answer := &sidecar.DnsCustomHostAnswer{}
	if err := self.person.send(ctx, http.MethodPost, sidecar.NetworkDnsCustomHostAddPath, add, answer); err != nil {
		return true, err
	}
	if custom := answer.CustomHost; answer.Removed || custom == nil || custom.Host != add.Host || custom.Owner != add.Owner || custom.CaaMode != add.Mode {
		return true, errors.New("the server didn't say that it added what you agreed to. Run this again to see how it stands")
	}
	self.cli.printf("%s is added\n", self.host)
	// the computer looks again by itself: this only saves the wait
	_ = self.cli.callDaemon(ctx, sidecar.TlsMethodNameCheck, &sidecar.TlsNameKeyParams{Network: self.network, Key: name.Key}, false, &sidecar.TlsNamePublished{})
	return false, nil
}

// --stop for a host on an own domain. False where this computer has no such page.
func stopUrBridgeOwnPage(ctx context.Context, cli *urCli, network string, host string) (bool, error) {
	if !strings.Contains(host, ".") {
		return false, nil
	}
	name, err := urBridgeOwnLive(ctx, cli, network, host)
	if err != nil || name == nil {
		return false, err
	}
	reply := &sidecar.TlsNamePublished{}
	if err := cli.callDaemon(ctx, sidecar.TlsMethodNameStop, &sidecar.TlsNameKeyParams{Network: network, Key: name.Key}, false, reply); err != nil {
		return true, err
	}
	if reply.Name == nil || reply.Name.State != sidecar.TlsNameEnded {
		return true, errors.New("the daemon didn't say that the page ended")
	}
	cli.printf("unpublished  %s and %s; its grant is revoked\n", name.Own.Host, sidecar.HarnessSanitizeLine(name.Host))
	cli.printf("%s stays in your network's DNS, where it opens nothing. ur bridge public-tls --remove %s takes it out\n", name.Own.Host, name.Own.Host)
	return true, nil
}

// --remove: takes the host out of the network's zone, and the pages at it that ended off this computer's list.
func runUrBridgePublicTlsRemove(ctx context.Context, cli *urCli, network string, host string) error {
	page := &urBridgeOwnPage{cli: cli, network: network, host: urBridgeOwnName(host), printed: map[string]string{}}
	if !strings.Contains(page.host, ".") {
		return urBridgePublicTlsRefusal("--remove takes a host on a domain of your own")
	}
	if name, err := page.live(ctx); err != nil {
		return err
	} else if name != nil {
		return &urExitError{code: urExitFailed, err: fmt.Errorf("a page is up at %s. To end it first: ur bridge public-tls --stop %s", page.host, page.host)}
	}
	defer page.close(ctx)
	if err := page.signIn(ctx); err != nil {
		return err
	}
	if index := slices.IndexFunc(page.zone.CustomHosts, func(custom sidecar.DnsCustomHost) bool { return custom.Host == page.host }); 0 <= index {
		// a page of another computer's may be there by now
		line := fmt.Sprintf("%s leads to %s. A page of another computer at it closes too.", page.host, sidecar.HarnessSanitizeLine(strings.TrimSuffix(page.zone.CustomHosts[index].Owner, ".")))
		if yes, err := page.person.confirm(cli, fmt.Sprintf("Take %s out?", page.host), line); err != nil || !yes {
			return err
		}
		answer := &sidecar.DnsCustomHostAnswer{}
		if err := page.person.send(ctx, http.MethodPost, sidecar.NetworkDnsCustomHostRemovePath, &sidecar.DnsCustomHostRemoveRequest{Host: page.host}, answer); err != nil {
			return err
		}
		if !answer.Removed {
			return errors.New("the server didn't say that it took the host out. Run this again to see how it stands")
		}
		cli.printf("%s is out of your network's DNS. Take its records away where you manage the domain\n", page.host)
	} else {
		cli.printf("%s isn't in your network's DNS\n", page.host)
	}
	names, err := page.names(ctx)
	if err != nil {
		return err
	}
	for _, name := range names {
		if name.Own.Host == page.host && name.State == sidecar.TlsNameEnded {
			if err := cli.callDaemon(ctx, sidecar.TlsMethodNameForget, &sidecar.TlsNameKeyParams{Network: network, Key: name.Key}, false, &sidecar.TlsNames{}); err != nil {
				return err
			}
		}
	}
	return nil
}

// --status's lines for the pages at own addresses.
func printUrBridgeOwnPages(ctx context.Context, cli *urCli, network string) error {
	names, err := urBridgeOwnNames(ctx, cli, network)
	if err != nil {
		return err
	}
	for _, name := range names {
		if name.State != sidecar.TlsNameEnded {
			state := name.State
			if state == sidecar.TlsNameOpen {
				state = name.Own.State
			}
			cli.printf("own address  %s  port %d  %s\n", name.Own.Host, name.Port, urBridgeOwnState(state))
			if problem := urBridgeOwnProblem(name.Own.Problem); problem != "" {
				cli.printf("  %s\n", problem)
			}
		}
	}
	return nil
}

func urBridgeOwnState(state string) string {
	switch state {
	case sidecar.TlsNameAsking:
		return "waits for its approval"
	case sidecar.TlsNameWaiting:
		return "waits to open again"
	case sidecar.TlsNameOwnOpen:
		return "open"
	case sidecar.TlsNameOwnUnallowed:
		return "can be added to your network now"
	case sidecar.TlsNameOwnChecking:
		return "is checked"
	case sidecar.TlsNameOwnRecords:
		return "waits for its DNS records"
	case sidecar.TlsNameOwnCertificate:
		return "waits for its certificate"
	case sidecar.TlsNameOwnRefused:
		return "is no longer in your network"
	}
	return "opens"
}

func urBridgeOwnProblem(problem string) string {
	switch problem {
	case sidecar.TlsNameOwnProblemTerms:
		return "Let's Encrypt changed its terms. Stop the page, then publish it again to agree to them"
	case sidecar.TlsNameOwnProblemAccount:
		return "the key for this domain's certificates is on somebody else's computer. They can share it, or publish the page from there"
	case sidecar.TlsNameOwnProblemAdmin:
		return "the first page on a domain has to be published from a computer of an Owner or Admin"
	case sidecar.TlsNameOwnProblemCaa:
		return "the domain's CAA records don't let Let's Encrypt give this address a certificate. Add the record below to them"
	}
	return ""
}

// The refusal of a name that can't be asked for, nil for no problem.
func urBridgeOwnRefusal(problem string) error {
	text := "this page can't be published"
	switch problem {
	case "":
		return nil
	case sidecar.TlsNameProblemPort, sidecar.TlsNameProblemPortClosed:
		text = "no program answers on this port"
	case sidecar.TlsNameProblemPortOwn:
		text = "URnetwork or an agent's page uses this port. It can't be published"
	case sidecar.TlsNameProblemTaken, sidecar.TlsNameProblemOwnTaken:
		text = "another page has this address already"
	case sidecar.TlsNameProblemName, sidecar.TlsNameProblemOwnHost:
		text = "this address can't be a page's"
	case sidecar.TlsNameProblemRules:
		text = "the network's rules don't let you publish this page"
	case sidecar.TlsNameProblemLimit:
		text = "too many names are open or waiting on this computer. Stop one first"
	case sidecar.TlsNameProblemOwnNone:
		text = "this computer can't get certificates for your own domains"
	case sidecar.TlsNameProblemChanged, sidecar.TlsNameProblemTerms:
		text = "something changed in the meantime. Run the command again and look over what it says"
	}
	return &urExitError{code: urExitFailed, err: errors.New(text)}
}

func urBridgeOwnEnd(ended string) string {
	switch ended {
	case sidecar.TlsNameEndRestarted:
		return "ur restarted"
	case sidecar.TlsNameEndTime:
		return "its time is over"
	case sidecar.TlsNameEndStopped:
		return "you stopped it"
	case sidecar.TlsNameEndRefused:
		return "it wasn't approved"
	case sidecar.TlsNameEndUnanswered:
		return "nobody approved it in time"
	case sidecar.TlsNameEndChanged:
		return "something had changed by the time it was approved"
	case sidecar.TlsNameEndPortClosed:
		return "no program answered on the port any more"
	case sidecar.TlsNameEndRules:
		return "the network's rules don't allow it"
	case sidecar.TlsNameEndTaken:
		return "another device has the name"
	case sidecar.TlsNameEndCertificate:
		return "no certificate came"
	case sidecar.TlsNameEndLimit:
		return "your network can't have one more public address now"
	}
	return "it couldn't be opened"
}
