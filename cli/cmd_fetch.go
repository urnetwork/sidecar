// ur fetch (DESIGN-COMPUTE §15.1, §22.8; R-FETCH-3, D-FETCH-2, D-MCP-23, I-9; Q-FETCH-5; FETCH-M13-03): one web fetch
// from the terminal, as an agent's fetch leaves, through the daemon's fetch method (the root's fetch_daemon.go,
// registered here), on the call's network:
//
//	ur fetch <url> [--json] [--network=<network>]
//
//	path     the network's egress, auto or the policy's exit, never the device's own address; the fetcher's checks,
//	         robots.txt and caps, as any fetch (§22.4)
//	url      the person's own, so §22.5's listed-URL rule does not apply
//	taint    the daemon taints each run whose harness process is ur's ancestor before the page returns, so a
//	         harness's shell gains nothing past its own fetch tools (Q-FETCH-5); a terminal outside every harness
//	         taints none
//	output   the header and the text, or with --json the whole FetchedPage; the daemon makes the exact bytes, every
//	         line printable, and ur prints them as they are
//
// The daemon sends its fetches' Accept-Language from the host's locale, which it reads from its own environment as it
// starts each network's Sidecar (installUrFetch). A URL is never logged (I-13).

package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur fetch's form.
const urFetchUsage = "  ur fetch <url> [--json] [--network=<network>]"

// The locale variables the host's language is read from, in POSIX's order of precedence.
var urFetchLocaleVariables = []string{"LC_ALL", "LC_MESSAGES", "LANG"}

// Registers ur fetch and the daemon's fetch method.
func init() {
	registerUrCommand(&urCommand{
		name:    "fetch",
		usage:   urFetchUsage,
		summary: "fetch one web page through the network's egress, as an agent's fetch",
		run:     runUrFetch,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urFetchMethods)
}

// The daemon's fetch method, on a target that hosts Sidecars.
func urFetchMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return sidecar.DaemonFetchMethods(nil)
}

// ur fetch: the fetch, then the output as the daemon made it.
func runUrFetch(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonFetchParams{
		Network: urOptionString(options, "--network"),
		Url:     urOptionString(options, "<url>"),
	}
	if urOptionBool(options, "--json") {
		params.Format = sidecar.DaemonFetchFormatJson
	}
	reply := &sidecar.DaemonFetchReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodFetch, params, false, reply); err != nil {
		return err
	}
	fmt.Fprint(cli.stdout, reply.Output)
	return nil
}

// The host's locale as one BCP 47 tag, from getenv's locale variables: de_DE.UTF-8 reads de-DE; C, POSIX and none
// read empty, which leaves the fetcher's en.
func urFetchHostLanguage(getenv func(name string) string) string {
	for _, name := range urFetchLocaleVariables {
		value := strings.TrimSpace(getenv(name))
		if value == "" {
			continue
		}
		value, _, _ = strings.Cut(value, ".")
		value, _, _ = strings.Cut(value, "@")
		if value == "C" || value == "POSIX" {
			return ""
		}
		return strings.ReplaceAll(value, "_", "-")
	}
	return ""
}

// Sets running's fetches' Accept-Language to the host's locale, read from the daemon's environment; one that does not
// read as a language tag leaves en, said once.
func installUrFetch(running *sidecar.Sidecar, getenv func(name string) string, log sidecar.Logger) {
	tag := urFetchHostLanguage(getenv)
	if tag == "" {
		return
	}
	if err := running.SetFetchAcceptLanguage(tag); err != nil && log.V(1).Enabled() {
		log.Infof("[ur]a network's fetches send the default language: %s", err)
	}
}
