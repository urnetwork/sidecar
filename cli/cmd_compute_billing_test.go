// ur compute paygo on, off and ur compute billing against a fake api: no page, card or credit is real, and no browser opens.

package cli

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testUrPaygoRead  = "GET /compute/paygo"
	testUrPaygoSet   = "POST /compute/paygo"
	testUrBillingAsk = "POST /stripe/customer-portal"

	testUrPaygoRest = `"block_nano_usd":5000000000,"first_paid":false,"may_manage":true,"sales_open":true,"first_bill_at_max_nano_usd":50000000000,"threshold_max_nano_usd":500000000000}`
	testUrPaygoIs   = `"threshold_nano_usd":2000000000,"bill_at_nano_usd":25000000000,"cap_nano_usd":100000000000,"period_blocks_nano_usd":10000000000,`
	testUrPaygoOff  = `{"state":"off",` + testUrPaygoIs + testUrPaygoRest
	testUrPaygoOn   = `{"state":"on",` + testUrPaygoIs + testUrPaygoRest
	// what the server answers a sign-in that isn't ur.io's page
	testUrPaygoElsewhere = `403 {"code":"credential_refused","retry_after_ms":0}`

	testUrPaygoPage = `{"state":"off",` + testUrPaygoIs + `"block_nano_usd":5000000000,"checkout_url":"https://checkout.example/c/setup"}`
)

func testUrPaygoAnswers() map[string]string {
	return map[string]string{testUrPaygoRead: testUrPaygoOff, testUrPaygoSet: testUrPaygoPage}
}

// The limits are read before the yes, the card company's page sets them up, and ur says that it's on when the server does.
func TestUrComputePaygoOn(t *testing.T) {
	stand := newTestUrProStand(t)
	on := []string{"compute", "paygo", "on"}
	capped := strings.Replace(testUrPaygoOn, `"cap_nano_usd":100000000000`, `"cap_nano_usd":40000000000`, 1)
	refused := strings.Replace(testUrPaygoOff, `"first_paid"`, `"setup_refused":"changed","first_paid"`, 1)
	runTestUrAccess(t, []string{testUrPaygoSet}, testUrPaygoAnswers(), nil, []*testUrAccessCase{
		{name: "as it stands", args: on, yes: "y", route: testUrPaygoSet, answers: map[string]string{testUrPaygoRead: testUrPaygoOff + "\n" + testUrPaygoOff + "\n" + testUrPaygoOn},
			body: `{"bill_at_nano_usd":25000000000,"cap_nano_usd":100000000000,"on":true,"threshold_nano_usd":2000000000}`,
			says: []string{"When the balance falls below $2", "at most $100", "a month", "Open the card company's page to set this up?", "https://checkout.example/c/setup", "Automatic credit is on"}},
		{name: "another cap", args: append(slices.Clone(on), "--cap=40"), yes: "y", route: testUrPaygoSet, answers: map[string]string{testUrPaygoRead: testUrPaygoOn + "\n" + testUrPaygoOn + "\n" + capped},
			body: `{"bill_at_nano_usd":25000000000,"cap_nano_usd":40000000000,"on":true,"threshold_nano_usd":2000000000}`, says: []string{"at most $40", "Automatic credit is on"}},
		{name: "never finished", args: on, yes: "y", route: testUrPaygoSet, exit: urExitFailed, says: []string{"it isn't set up yet", "it counts without ur"}, never: []string{"Automatic credit is on"}},
		{name: "another setup counts", args: on, yes: "y", route: testUrPaygoSet, exit: urExitFailed, answers: map[string]string{testUrPaygoRead: testUrPaygoOff + "\n" + testUrPaygoOff + "\n" + refused},
			says: []string{"isn't used", "changed after that page was opened"}, never: []string{"Automatic credit is on", "it isn't set up yet"}},
		{name: "on with other limits than these", args: append(slices.Clone(on), "--cap=40"), yes: "y", route: testUrPaygoSet, exit: urExitFailed, answers: map[string]string{testUrPaygoRead: testUrPaygoOn}, says: []string{"it isn't set up yet"}, never: []string{"Automatic credit is on"}},
		{name: "no page", args: on, yes: "y", route: testUrPaygoSet, exit: urExitFailed, answers: map[string]string{testUrPaygoSet: testUrPaygoOn}, says: []string{"no page to set it up on, and nothing changed"}},
		{name: "a page that isn't one", args: on, yes: "y", route: testUrPaygoSet, exit: urExitFailed, answers: map[string]string{testUrPaygoSet: `{"state":"off","checkout_url":"http://checkout.example/c"}`}, says: []string{"nothing changed"}},
		{name: "a server that takes it from ur.io's page alone", args: on, yes: "y", route: testUrPaygoSet, exit: urExitFailed, answers: map[string]string{testUrPaygoSet: testUrPaygoElsewhere},
			says: []string{"nothing changed", "on ur.io's page", "https://ur.io/app/account/compute"}, never: []string{"403", "credential_refused"}},
		{name: "another refusal", args: on, yes: "y", route: testUrPaygoSet, exit: urExitFailed, answers: map[string]string{testUrPaygoSet: `403 {"code":"role_required"}`}, says: []string{"nothing changed"}, never: []string{"on ur.io's page"}},
	})
	if want := slices.Repeat([]string{"https://checkout.example/c/setup"}, 5); !slices.Equal(stand.opened, want) {
		t.Errorf("opened %q", stand.opened)
	}
	stand.opened = nil
	runTestUrAccess(t, []string{testUrPaygoSet}, testUrPaygoAnswers(), nil, []*testUrAccessCase{
		{name: "no", args: on, says: []string{"nothing changed"}},
		{name: "on already", args: on, yes: "y", answers: map[string]string{testUrPaygoRead: testUrPaygoOn}, says: []string{"Automatic credit is on"}},
		{name: "a cap that is no block", args: append(slices.Clone(on), "--cap=12"), yes: "y", exit: urExitFailed, says: []string{"--cap is a multiple of $5"}},
		{name: "a cap below what was added", args: append(slices.Clone(on), "--cap=5"), yes: "y", exit: urExitFailed, says: []string{"must cover the $10"}},
		{name: "a first bill too late", args: append(slices.Clone(on), "--bill-at=60"), yes: "y", exit: urExitFailed, says: []string{"until the first invoice is paid"}},
		{name: "below nothing", args: append(slices.Clone(on), "--below=0"), yes: "y", exit: urExitFailed, says: []string{"--below is more than $0"}},
		{name: "a member", args: on, yes: "y", exit: urExitFailed, answers: map[string]string{testUrPaygoRead: strings.Replace(testUrPaygoOff, `"may_manage":true`, `"may_manage":false`, 1)}, says: []string{"only the Owner or a Billing admin"}},
		{name: "not for sale", args: on, yes: "y", exit: urExitFailed, answers: map[string]string{testUrPaygoRead: strings.Replace(testUrPaygoOff, `"sales_open":true`, `"sales_open":false`, 1)}, says: []string{"new automatic credits are unavailable"}},
		{name: "an unpaid invoice", args: on, yes: "y", exit: urExitFailed, answers: map[string]string{testUrPaygoRead: strings.Replace(testUrPaygoOn, `"on"`, `"suspended"`, 1)}, says: []string{"unpaid invoice", "ur compute billing"}},
	})
	if len(stand.opened) != 0 {
		t.Errorf("opened %q", stand.opened)
	}
}

// Automatic credit ends with a yes, at once, and only the server's word says that it did.
func TestUrComputePaygoOff(t *testing.T) {
	newTestUrProStand(t)
	off := []string{"compute", "paygo", "off"}
	answers := map[string]string{testUrPaygoRead: testUrPaygoOn, testUrPaygoSet: testUrPaygoOff}
	runTestUrAccess(t, []string{testUrPaygoSet}, answers, nil, []*testUrAccessCase{
		{name: "off", args: off, yes: "y", route: testUrPaygoSet, body: `{"on":false}`, says: []string{"You still pay for credits already added.", "Automatic credit is off."}},
		{name: "no", args: off, says: []string{"nothing changed"}, never: []string{"Automatic credit is off"}},
		{name: "off already", args: off, yes: "y", answers: map[string]string{testUrPaygoRead: testUrPaygoOff}, says: []string{"off already"}},
		{name: "an unpaid invoice", args: off, yes: "y", route: testUrPaygoSet, answers: map[string]string{testUrPaygoRead: strings.Replace(testUrPaygoOn, `"on"`, `"suspended"`, 1)}, says: []string{"Automatic credit is off."}},
		{name: "a server that takes it from ur.io's page alone", args: off, yes: "y", route: testUrPaygoSet, exit: urExitFailed, answers: map[string]string{testUrPaygoSet: testUrPaygoElsewhere},
			says: []string{"on ur.io's page", "https://ur.io/app/account/compute"}, never: []string{"403", "credential_refused", "Automatic credit is off"}},
		{name: "still on", args: off, yes: "y", route: testUrPaygoSet, exit: urExitFailed, answers: map[string]string{testUrPaygoSet: testUrPaygoOn}, says: []string{"didn't say that automatic credit is off"}, never: []string{"Nothing more is added"}},
		{name: "a member", args: off, yes: "y", exit: urExitFailed, answers: map[string]string{testUrPaygoRead: strings.Replace(testUrPaygoOn, `"may_manage":true`, `"may_manage":false`, 1)}, says: []string{"only the Owner or a Billing admin"}},
	})
}

// The page of the invoices, the card and the plans is the card company's, and one that isn't a page never opens.
func TestUrComputeBilling(t *testing.T) {
	stand := newTestUrProStand(t)
	args := []string{"compute", "billing"}
	runTestUrAccess(t, []string{testUrBillingAsk}, map[string]string{testUrBillingAsk: `{"url":"https://billing.example/p/synthetic"}`}, nil, []*testUrAccessCase{
		{name: "the page", args: args, route: testUrBillingAsk, body: `{}`, says: []string{"your invoices, your card and the plans it pays", "https://billing.example/p/synthetic"}},
		{name: "no card yet", args: args, route: testUrBillingAsk, exit: urExitFailed, answers: map[string]string{testUrBillingAsk: `{"error":{"code":"no_customer","message":"Synthetic."}}`}, says: []string{"no card has paid for anything in dana-net"}},
		{name: "not now", args: args, route: testUrBillingAsk, exit: urExitFailed, answers: map[string]string{testUrBillingAsk: `{"error":{"code":"store_unavailable","message":"Synthetic."}}`}, says: []string{"that page didn't open. Try again"}},
		{name: "a page that isn't one", args: args, route: testUrBillingAsk, exit: urExitFailed, answers: map[string]string{testUrBillingAsk: `{"url":"http://billing.example/p"}`}, says: []string{"that page didn't open"}},
		{name: "without the role", args: args, route: testUrBillingAsk, exit: urExitFailed, answers: map[string]string{testUrBillingAsk: `403 {"error":"Your role in this network does not permit this route."}`}, says: []string{"only an Owner or a Billing admin of this network"}},
	})
	if want := []string{"https://billing.example/p/synthetic"}; !slices.Equal(stand.opened, want) {
		t.Errorf("opened %q", stand.opened)
	}
	if len(stand.waited) != 0 {
		t.Errorf("waited %s for a page that nothing waits for", stand.waited[0].Round(time.Second))
	}
}
