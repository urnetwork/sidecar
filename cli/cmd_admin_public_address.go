// ur admin public-address (DESIGN §12.5, D-DNS-10; DNS-M6-01): the network's own name as its public address,
// <name>.<root>, taken, changed and given back. An address that is given back, or that another took the place of, keeps
// answering for 90 days and is nobody's ever again, this network's included, so giving it back names it on /dev/tty. The
// person signs in in the terminal, since the server takes both from an Owner or Admin alone:
//
//	ur admin public-address [list]      GET /network/dns: the address, and those that end, each with when
//	ur admin public-address claim       POST /network/dns/alias-claim: the network's name as it stands
//	ur admin public-address give-back   POST /network/dns/alias-release

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var _ = registerUrAdminPart(&urAdminPart{
	word: "public-address",
	usage: []string{
		"  ur admin public-address [list]",
		"  ur admin public-address claim",
		"  ur admin public-address give-back",
	},
	run: runUrAdminPublicAddress,
})

var errUrPublicAddressAnswer = errors.New("the server didn't say that it was done. Look at ur admin public-address before you run this again")

// A name under the network's root, with no final dot.
func urPublicAddressOf(zone *sidecar.NetworkDns, name string) string {
	return strings.ToLower(name) + "." + strings.TrimSuffix(zone.Root, ".")
}

func runUrAdminPublicAddress(ctx context.Context, cli *urCli, options docopt.Opts) error {
	claims, givesBack := urOptionBool(options, "claim"), urOptionBool(options, "give-back")
	why := "Sign in to see your network's public address."
	if claims || givesBack {
		why = "Sign in as an Owner or Admin to change your network's public address."
	}
	person, err := signInUrPerson(ctx, cli, why)
	if err != nil {
		return err
	}
	defer person.close(ctx, cli)
	zone := &sidecar.NetworkDns{}
	if err := person.send(ctx, http.MethodGet, sidecar.NetworkDnsPath, nil, zone); err != nil {
		return err
	}
	if zone.NetworkId != person.networkId || strings.Trim(zone.Root, ".") == "" {
		return errors.New("the server didn't say which names are the network's")
	}
	switch {
	case claims:
		return claimUrPublicAddress(ctx, cli, person, zone)
	case givesBack:
		return giveBackUrPublicAddress(ctx, cli, person, zone)
	}
	switch {
	case zone.Alias == "":
		cli.printf("no public address. ur admin public-address claim takes your network's name as one\n")
	case !zone.AliasCertified:
		cli.printf("%s  waits for its certificate\n", sidecar.HarnessSanitizeLine(urPublicAddressOf(zone, zone.Alias)))
	default:
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(urPublicAddressOf(zone, zone.Alias)))
	}
	for _, retiring := range zone.RetiringAliases {
		cli.printf("%s  ends %s, and is nobody's after that\n", sidecar.HarnessSanitizeLine(urPublicAddressOf(zone, retiring.Alias)), urPublicAddressDay(retiring.TombstoneTime))
	}
	return nil
}

func urPublicAddressDay(end time.Time) string {
	return end.Local().Format("2006-01-02")
}

// Shows lines on the terminal, then asks. False where the person said no, which is said.
func confirmUrPublicAddress(cli *urCli, question string, lines ...string) (bool, error) {
	tty, err := cli.openTty()
	if err != nil {
		return false, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	for _, line := range lines {
		fmt.Fprintf(tty, "%s\n", sidecar.HarnessSanitizeLine(line))
	}
	tty.Close()
	confirmed, err := confirmOnTty(cli, sidecar.HarnessSanitizeLine(question))
	if err == nil && !confirmed {
		cli.printf("nothing changed\n")
	}
	return confirmed, err
}

func claimUrPublicAddress(ctx context.Context, cli *urCli, person *urPersonSignIn, zone *sidecar.NetworkDns) error {
	if person.networkName == "" {
		return errors.New("the server didn't say what your network is called")
	}
	address := urPublicAddressOf(zone, person.networkName)
	if strings.EqualFold(zone.Alias, person.networkName) {
		cli.printf("%s is your network's public address already\n", sidecar.HarnessSanitizeLine(address))
		return nil
	}
	lines := []string{address + " becomes your network's public address.", sidecar.DnsAliasDisclosure}
	if zone.Alias != "" {
		lines = append(lines, "It takes the place of "+urPublicAddressOf(zone, zone.Alias)+", which answers for 90 more days and is nobody's after that.")
	}
	confirmed, err := confirmUrPublicAddress(cli, "Take "+address+"?", lines...)
	if err != nil || !confirmed {
		return err
	}
	answer := &sidecar.DnsAliasAnswer{}
	if err := person.send(ctx, http.MethodPost, sidecar.NetworkDnsAliasClaimPath, &sidecar.DnsAliasClaimRequest{Name: person.networkName}, answer); err != nil {
		return err
	}
	if answer.Name != address || answer.State != sidecar.DnsAliasStateLive || answer.Disclosure != sidecar.DnsAliasDisclosure {
		return errUrPublicAddressAnswer
	}
	cli.printf("%s is your network's public address", sidecar.HarnessSanitizeLine(address))
	if !answer.Certified {
		cli.printf(", and answers once it has its certificate")
	}
	cli.printf("\n")
	return nil
}

func giveBackUrPublicAddress(ctx context.Context, cli *urCli, person *urPersonSignIn, zone *sidecar.NetworkDns) error {
	if zone.Alias == "" {
		return errors.New("your network has no public address to give back")
	}
	address := urPublicAddressOf(zone, zone.Alias)
	confirmed, err := confirmUrPublicAddress(cli, "Give "+address+" back for good?",
		address+" keeps answering for 90 days, so that nothing breaks at once.",
		"After that it is nobody's ever again. You can't have it back, and neither can anybody else.",
		"What uses it, mail addresses included, stops then.")
	if err != nil || !confirmed {
		return err
	}
	answer := &sidecar.DnsAliasAnswer{}
	if err := person.send(ctx, http.MethodPost, sidecar.NetworkDnsAliasReleasePath, &sidecar.DnsAliasReleaseRequest{Name: zone.Alias}, answer); err != nil {
		return err
	}
	if answer.Name != address || answer.State != sidecar.DnsAliasStateRetiring || answer.TombstoneTime == nil {
		return errUrPublicAddressAnswer
	}
	cli.printf("%s ends %s, and is nobody's after that\n", sidecar.HarnessSanitizeLine(address), urPublicAddressDay(*answer.TombstoneTime))
	return nil
}
