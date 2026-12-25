package cli

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The service hears of a payment some time after ur opened its page. Bought again meanwhile, the same opens the same
// page, and anything else asks first and names the page that still takes money. Once the payment is in it is told, and
// nothing is bought in its place.
func TestUrComputeOpensNoSecondPageInSilence(t *testing.T) {
	pro := []string{"ur", "compute", "plan", "pro"}
	credits := []string{"ur", "compute", "buy", "25"}
	for _, test := range []struct {
		name string
		// what is bought first, and then in its place
		first  []string
		second []string
		// the terminal's answers to the second, none where it has no terminal
		answers []string
		// the first payment came in between
		paid bool
		// how many checkouts were asked for in all, and whether the second ended well
		checkouts int
		ok        bool
		says      string
	}{
		{name: "the same plan again", first: pro, second: pro, answers: []string{"yes"}, checkouts: 1, ok: true, says: "waiting    for the payment of Compute Pro"},
		{name: "the same credits again", first: credits, second: credits, checkouts: 1, ok: true, says: "waiting    for the payment of 25 compute credits"},
		{name: "another plan", first: pro, second: []string{"ur", "compute", "plan", "ultra"}, answers: []string{"yes", "yes"}, checkouts: 2, ok: true, says: "Buy Compute Ultra instead?"},
		{name: "another plan, declined", first: pro, second: []string{"ur", "compute", "plan", "ultra"}, answers: []string{"no"}, checkouts: 1, says: "paying there still counts"},
		{name: "credits for a plan", first: pro, second: credits, answers: []string{"yes"}, checkouts: 2, ok: true, says: "Buy 25 compute credits instead?"},
		{name: "other credits, no terminal", first: credits, second: []string{"ur", "compute", "buy", "50"}, checkouts: 1, says: "waiting    for the payment of 25 compute credits"},
		{name: "a coin, declined", first: credits, second: []string{"ur", "compute", "buy", "10", "--crypto", "btc"}, answers: []string{"no"}, checkouts: 1, says: "paying there still counts"},
		{name: "the plan is in", first: pro, second: []string{"ur", "compute", "plan", "ultra"}, answers: []string{"yes", "yes"}, paid: true, checkouts: 1, says: "paid       Compute Pro"},
		{name: "the plan is in before credits", first: pro, second: credits, answers: []string{"yes"}, paid: true, checkouts: 1, says: "paid       Compute Pro"},
		{name: "the credits are in", first: credits, second: credits, paid: true, checkouts: 1, says: "paid       25 compute credits"},
		{name: "the credits are in before a plan", first: credits, second: pro, answers: []string{"yes"}, paid: true, checkouts: 1, says: "paid       25 compute credits"},
	} {
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeCheckout] = []any{&sidecar.ComputeCheckout{Url: "https://checkout.example/c/first", ExpireTime: time.Now().Add(time.Hour)}}
		cli, out := testUrComputeCli(t, stand)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		if code := cli.main(t.Context(), test.first); code != urExitOk {
			t.Fatalf("%s: the first ended with %d, %s", test.name, code, out.stderr)
		}
		// the answers of the stand hold their values, so they are changed in place
		tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
		balance := stand.replies[sidecar.DaemonMethodComputeBalance][0].(*sidecar.ComputeBalance)
		if test.paid && slices.Equal(test.first, pro) {
			tiers.Period = &sidecar.ComputePeriod{Tier: "pro", State: "active", Market: "stripe"}
		} else if test.paid {
			balance.BalanceNanoUsd += 25 * urComputeNanoUsdPerUsd
		}
		tty := &testTty{lines: test.answers}
		cli.openTty = func() (urTty, error) {
			if len(test.answers) == 0 {
				return nil, errUrNoTty
			}
			return tty, nil
		}
		printed := len(out.stdout.String())
		code := cli.main(t.Context(), test.second)
		if test.ok != (code == urExitOk) {
			t.Fatalf("%s: the second ended with %d, %s", test.name, code, out.stderr)
		}
		calls, _, _ := stand.recorded()
		asked := 0
		for _, call := range calls {
			if call == sidecar.DaemonMethodComputeCheckout {
				asked += 1
			}
		}
		if asked != test.checkouts || slices.Contains(calls, sidecar.DaemonMethodComputeInvoice) {
			t.Fatalf("%s: %d checkouts, want %d, in %v", test.name, asked, test.checkouts, calls)
		}
		if said := out.stdout.String()[printed:] + tty.written.String(); !strings.Contains(said, test.says) {
			t.Fatalf("%s: missing %q in %s", test.name, test.says, said)
		}
		// a page opens for what is bought, and for the same again
		opens := 1
		if test.ok {
			opens = 2
		}
		if len(out.opened) != opens {
			t.Fatalf("%s: opened %v, want %d", test.name, out.opened, opens)
		}
	}
}

// An invoice in a coin is kept as a card's page is: the same again shows its address and asks for no second one, and
// anything else asks first and names the address, until the credits are in or the invoice expired.
func TestUrComputeOpensNoSecondInvoiceInSilence(t *testing.T) {
	coin := []string{"ur", "compute", "buy", "10", "--crypto", "btc"}
	for _, test := range []struct {
		name    string
		second  []string
		answers []string
		// the payment came, or the invoice expired, in between
		paid, expired bool
		// how many invoices and checkouts were asked for in all, and whether the second ended well
		invoices, checkouts int
		ok                  bool
		says                string
	}{
		{name: "the same again", second: coin, invoices: 1, ok: true, says: "to example"},
		{name: "a card, declined", second: []string{"ur", "compute", "buy", "10"}, answers: []string{"no"}, invoices: 1, says: "Send nothing more to that address"},
		{name: "a card", second: []string{"ur", "compute", "buy", "10"}, answers: []string{"yes"}, invoices: 1, checkouts: 1, ok: true, says: "address    example"},
		{name: "more in the same coin, no terminal", second: []string{"ur", "compute", "buy", "20", "--crypto", "btc"}, invoices: 1, says: "waiting    for the payment of 10 compute credits in btc"},
		{name: "the credits are in", second: coin, paid: true, invoices: 1, says: "paid       10 compute credits in btc"},
		{name: "the invoice expired", second: coin, expired: true, invoices: 2, ok: true, says: "to example"},
	} {
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeInvoice][0].(*sidecar.ComputeInvoice).ExpiresAt = time.Now().Add(time.Hour)
		stand.replies[sidecar.DaemonMethodComputeCheckout] = []any{&sidecar.ComputeCheckout{Url: "https://checkout.example/c/first", ExpireTime: time.Now().Add(time.Hour)}}
		cli, out := testUrComputeCli(t, stand)
		if code := cli.main(t.Context(), coin); code != urExitOk {
			t.Fatalf("%s: the first ended with %d, %s", test.name, code, out.stderr)
		}
		if test.paid {
			stand.replies[sidecar.DaemonMethodComputeBalance][0].(*sidecar.ComputeBalance).BalanceNanoUsd += 10 * urComputeNanoUsdPerUsd
		}
		now := urComputeNow
		if test.expired {
			urComputeNow = func() time.Time { return time.Now().Add(2 * time.Hour) }
		}
		tty := &testTty{lines: test.answers}
		cli.openTty = func() (urTty, error) {
			if len(test.answers) == 0 {
				return nil, errUrNoTty
			}
			return tty, nil
		}
		printed := len(out.stdout.String())
		code := cli.main(t.Context(), test.second)
		urComputeNow = now
		if test.ok != (code == urExitOk) {
			t.Fatalf("%s: the second ended with %d, %s", test.name, code, out.stderr)
		}
		invoices, checkouts := 0, 0
		calls, _, _ := stand.recorded()
		for _, call := range calls {
			switch call {
			case sidecar.DaemonMethodComputeInvoice:
				invoices += 1
			case sidecar.DaemonMethodComputeCheckout:
				checkouts += 1
			}
		}
		if invoices != test.invoices || checkouts != test.checkouts {
			t.Fatalf("%s: %d invoices and %d checkouts, want %d and %d", test.name, invoices, checkouts, test.invoices, test.checkouts)
		}
		if said := out.stdout.String()[printed:] + tty.written.String(); !strings.Contains(said, test.says) {
			t.Fatalf("%s: missing %q in %s", test.name, test.says, said)
		}
	}
}

// A page is kept over a restart of ur, for its own network, until it takes no more money, and only its person reads it.
func TestUrComputeKeepsAPageUntilItExpires(t *testing.T) {
	stand := newTestUrComputeStand()
	stand.replies[sidecar.DaemonMethodComputeCheckout] = []any{&sidecar.ComputeCheckout{Url: "https://checkout.example/c/first", ExpireTime: time.Now().Add(time.Hour)}}
	cli, out := testUrComputeCli(t, stand)
	buy := []string{"ur", "compute", "buy", "25"}
	if code := cli.main(t.Context(), buy); code != urExitOk {
		t.Fatalf("%s", out.stderr)
	}
	path, err := urComputePagesPath(cli)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("others can read the page's link: %v, %v", info, err)
	}
	checkouts := func() int {
		calls, _, _ := stand.recorded()
		return len(slices.DeleteFunc(calls, func(call string) bool { return call != sidecar.DaemonMethodComputeCheckout }))
	}
	tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
	mine, other := tiers.NetworkId, sidecar.NewId()
	tiers.NetworkId = &other
	if code := cli.main(t.Context(), buy); code != urExitOk || checkouts() != 2 {
		t.Fatalf("another network's page held this one's purchase: %d checkouts, %s", checkouts(), out.stderr)
	}
	tiers.NetworkId = mine
	if code := cli.main(t.Context(), buy); code != urExitOk || checkouts() != 2 {
		t.Fatalf("the network's own page was forgotten: %d checkouts, %s", checkouts(), out.stderr)
	}
	now := urComputeNow
	t.Cleanup(func() { urComputeNow = now })
	urComputeNow = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if code := cli.main(t.Context(), buy); code != urExitOk || checkouts() != 3 {
		t.Fatalf("a page that takes no more money held a purchase: %d checkouts, %s", checkouts(), out.stderr)
	}
}

// What was kept and can't be read back, or can't be kept at all, stops no purchase and is said.
func TestUrComputePagesThatCannotBeKept(t *testing.T) {
	for _, broken := range []string{"content", "folder"} {
		stand := newTestUrComputeStand()
		cli, out := testUrComputeCli(t, stand)
		says := "ur can't read which payment pages it opened"
		if broken == "content" {
			path, err := urComputePagesPath(cli)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		} else {
			cli.stateDirectory = func(string) (string, error) { return "", errors.New("no folder") }
			says = "make sure you haven't paid on it"
		}
		if code := cli.main(t.Context(), []string{"ur", "compute", "buy", "25"}); code != urExitOk || len(out.opened) != 1 {
			t.Fatalf("%s: ended with %d, opened %v, %s", broken, code, out.opened, out.stderr)
		}
		if !strings.Contains(out.stdout.String(), says) {
			t.Fatalf("%s: missing %q in %s", broken, says, out.stdout)
		}
	}
}
