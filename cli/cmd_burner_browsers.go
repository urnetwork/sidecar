// ur burner browsers (§18.8; sidecar's mail_browser.go): the web browsers that may ask Burner for a login, on a computer
// where nobody opens the app. The browser shows a number, this list shows the same one, and allowing it takes this
// computer's unlock. What a browser gets then takes an unlock each time as well.

package cli

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urBurnerBrowsersUsage = "\n  ur burner browsers [--network=<net>]\n" +
	"  ur burner browsers (allow | refuse) <number> [--network=<net>]\n" +
	"  ur burner browsers remove <browser> [--network=<net>]"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailBrowserMethods)
}

// The root's methods, over a target that hosts Sidecars.
func urMailBrowserMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	running, ok := target.(*urDaemonNetwork)
	if !ok || running.daemon == nil {
		return nil
	}
	return running.daemon.MailBrowserMethods()
}

func runUrBurnerBrowsers(ctx context.Context, cli *urCli, options docopt.Opts) error {
	scope, err := urOwnScope(ctx, cli, urOptionString(options, "--network"))
	if err != nil {
		return err
	}
	params := &sidecar.DaemonMailBrowsersParams{MemberReviewScope: *scope}
	reply := &sidecar.DaemonMailBrowsersReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodMailBrowsers, params, true, reply); err != nil {
		return err
	}
	wanted := urOptionString(options, "<number>")
	method, listed := "", reply.Waiting
	switch {
	case urOptionBool(options, "allow"):
		method = sidecar.DaemonMethodMailBrowsersAllow
	case urOptionBool(options, "refuse"):
		method = sidecar.DaemonMethodMailBrowsersRefuse
	case urOptionBool(options, "remove"):
		method, listed = sidecar.DaemonMethodMailBrowsersRemove, reply.Browsers
		wanted = urOptionString(options, "<browser>")
	}
	if method == "" {
		return printUrBrowsers(cli, reply)
	}
	browser, err := urBrowserNamed(listed, wanted)
	if err != nil {
		return err
	}
	params.Id = browser.Id
	answer := &sidecar.DaemonMailBrowsersReply{}
	call := func() error { return cli.callDaemon(ctx, method, params, true, answer) }
	if method == sidecar.DaemonMethodMailBrowsersAllow {
		call = func() error { return cli.callDaemonUnlocking(ctx, method, params, answer) }
	}
	if err := call(); err != nil {
		return err
	}
	if answer.Refused != "" {
		words := urUnlockReasonWords[answer.Refused]
		if words == "" {
			words = "the browser doesn't ask any more"
		}
		return errors.New(words)
	}
	switch method {
	case sidecar.DaemonMethodMailBrowsersAllow:
		cli.printf("%s can ask Burner for logins now. Each one still takes your unlock.\n", browser.Name)
	case sidecar.DaemonMethodMailBrowsersRefuse:
		cli.printf("%s was turned down.\n", browser.Name)
	default:
		cli.printf("%s can't ask Burner for logins any more.\n", browser.Name)
	}
	return nil
}

// The browser that wanted names: by the number it shows, with or without its space, by its id as the list prints it, or by
// its name where one alone has it.
func urBrowserNamed(browsers []*sidecar.DaemonMailBrowser, wanted string) (*sidecar.DaemonMailBrowser, error) {
	named := []*sidecar.DaemonMailBrowser{}
	for _, browser := range browsers {
		if browser.Code != "" && strings.ReplaceAll(browser.Code, " ", "") == strings.ReplaceAll(wanted, " ", "") || urBrowserShortId(browser) == wanted {
			return browser, nil
		}
		if browser.Code == "" && strings.EqualFold(browser.Name, wanted) {
			named = append(named, browser)
		}
	}
	switch len(named) {
	case 0:
		return nil, errors.New("no such browser: ur burner browsers lists them")
	case 1:
		return named[0], nil
	}
	return nil, errors.New("more than one browser has that name: take the id that ur burner browsers lists")
}

// A paired browser's id as the list prints it.
func urBrowserShortId(browser *sidecar.DaemonMailBrowser) string {
	return browser.Id[:min(8, len(browser.Id))]
}

func printUrBrowsers(cli *urCli, reply *sidecar.DaemonMailBrowsersReply) error {
	if reply.Refused != "" {
		return errors.New(urUnlockReasonWords[reply.Refused])
	}
	if len(reply.Waiting) == 0 && len(reply.Browsers) == 0 {
		cli.printf("No browser can ask Burner for logins. In URnetwork's browser extension, press Connect Burner.\n")
		return nil
	}
	for _, browser := range reply.Waiting {
		cli.printf("%s asks and shows the number %s. If yours shows the same: ur burner browsers allow %s\n", sidecar.HarnessSanitizeLine(browser.Name), browser.Code,
			strings.ReplaceAll(browser.Code, " ", ""))
	}
	for _, browser := range reply.Browsers {
		used := "not used"
		if browser.UsedMs != 0 {
			used = "last used " + time.UnixMilli(browser.UsedMs).Format(time.DateOnly)
		}
		cli.printf("%s  %s, connected %s, %s\n", urBrowserShortId(browser), sidecar.HarnessSanitizeLine(browser.Name), time.UnixMilli(browser.PairedMs).Format(time.DateOnly), used)
	}
	return nil
}
