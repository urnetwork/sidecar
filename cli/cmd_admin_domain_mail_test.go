// ur admin domain-mail against a fake api: synthetic names, no DNS host and no zone is real.

package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

const (
	testUrDomainDns     = "GET /network/dns"
	testUrDomainHostAdd = "POST /network/dns/custom-host-add"
	testUrDomainConnect = "POST /network/dns/connect"
)

// The zone of dana's network with its verified domain, and hosts as its custom hosts.
func testUrDomainZone(hosts string) string {
	return `{"network_id":"` + testUrPersonNetworkId.String() + `","label":"abcdefghij","root":"root.example.","version":3,"custom_domains":[{"domain":"dana.example"}],"custom_hosts":[` + hosts + `]}`
}

// The person reads the disclosure and allows one pair of names, then gets the records with their values, or their DNS
// host's own page. What stands already is not asked about again; a no, a domain that isn't theirs and a server that names
// something else change nothing.
func TestAdminDomainMail(t *testing.T) {
	const (
		owner  = "mta-sts.abcdefghij.root.example."
		stands = `{"host":"mta-sts.dana.example","owner":"` + owner + `","state":"active","caa_mode":"weak"}`
		page   = "https://dns.example/v2/domainTemplates/providers/bringyour.com/services/mail/apply?domain=dana.example&groupId=delegate,mx&sig=synthetic"
	)
	added := fmt.Sprintf(`{"custom_host":%s,"disclosure":%q}`, stands, sidecar.DnsCustomHostWeakDisclosure)
	records := `{"domain":"dana.example","records":[` +
		`{"owner":"dana.example.","type":"MX","state":"missing","want":"10 mx1.root.example.\n20 mx2.root.example.","have":"5 old.example."},` +
		`{"owner":"mta-sts.dana.example.","type":"CNAME","state":"missing","want":"` + owner + `"}]}`
	for _, test := range []struct {
		name       string
		domain     string
		yes        string
		answers    map[string]string
		adds, asks int
		opened     int
		exit       int
		says       []string
		never      []string
	}{
		{name: "allowed, with the records to set", domain: "Dana.example.", yes: "y", adds: 1, asks: 1, says: []string{
			"mta-sts.dana.example is allowed\n",
			"  dana.example. MX  missing  10 mx1.root.example.\n  dana.example. MX  missing  20 mx2.root.example.\n    found now: 5 old.example.\n",
			"  mta-sts.dana.example. CNAME  missing  " + owner + "\n", "ur mail records --check"}},
		{name: "allowed before", domain: "dana.example", asks: 1, answers: map[string]string{testUrDomainDns: testUrDomainZone(stands)}, says: []string{"10 mx1.root.example."}, never: []string{"is allowed"}},
		{name: "a strict mail host of its own", domain: "dana.example", asks: 1,
			answers: map[string]string{testUrDomainDns: testUrDomainZone(`{"host":"mail.dana.example","owner":"mx.abcdefghij.root.example.","state":"active","caa_mode":"strong"}`)}, says: []string{"10 mx1.root.example."}, never: []string{"is allowed"}},
		{name: "the DNS host's page", domain: "dana.example", yes: "y", adds: 1, asks: 1, opened: 1,
			answers: map[string]string{testUrDomainConnect: `{"domain":"dana.example","apply_url":"` + page + `","provider":"Synthetic DNS","records":[]}`}, says: []string{"Synthetic DNS sets the records itself", page}},
		{name: "another page", domain: "dana.example", yes: "y", adds: 1, asks: 1, exit: urExitFailed,
			answers: map[string]string{testUrDomainConnect: `{"domain":"dana.example","apply_url":"https://dns.example/other?domain=dana.example","records":[]}`}, says: []string{"isn't the DNS host's"}, never: []string{"https://"}},
		{name: "no", domain: "dana.example", yes: "n", says: []string{"nothing changed"}, never: []string{"mx1"}},
		{name: "not verified", domain: "other.example", exit: urExitFailed, says: []string{"ur admin domains add other.example"}},
		{name: "a host that points elsewhere", domain: "dana.example", exit: urExitFailed,
			answers: map[string]string{testUrDomainDns: testUrDomainZone(`{"host":"mta-sts.dana.example","owner":"other.abcdefghij.root.example.","state":"active","caa_mode":"weak"}`)}, says: []string{"points elsewhere"}},
		{name: "another network's zone", domain: "dana.example", exit: urExitFailed,
			answers: map[string]string{testUrDomainDns: strings.Replace(testUrDomainZone(""), testUrPersonNetworkId.String(), sidecar.Id{9}.String(), 1)}, says: []string{"didn't say which names"}},
		{name: "another approval than the person's", domain: "dana.example", yes: "y", adds: 1, exit: urExitFailed,
			answers: map[string]string{testUrDomainHostAdd: `{"custom_host":` + stands + `,"disclosure":"other words"}`}, says: []string{"didn't say that it allowed"}, never: []string{"mx1"}},
		{name: "a record outside the domain", domain: "dana.example", yes: "y", adds: 1, asks: 1, exit: urExitFailed,
			answers: map[string]string{testUrDomainConnect: `{"domain":"dana.example","records":[{"owner":"dana.example.","type":"MX","state":"missing","want":"10 mx1.root.example."},{"owner":"other.example.","type":"MX","state":"missing","want":"x"}]}`},
			says:    []string{"outside this domain"}, never: []string{"mx1"}},
	} {
		pages := installTestUrAdminTeamBrowser(t)
		answers := map[string]string{testUrDomainDns: testUrDomainZone(""), testUrDomainHostAdd: added, testUrDomainConnect: records}
		for route, answer := range test.answers {
			answers[route] = answer
		}
		api := newTestUrPersonApi(answers)
		cli, stdout, stderr := newTestUrCli("")
		tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, test.yes)
		exit := testUrRun(cli, "admin", "domain-mail", test.domain)
		adds, asks := api.sent(testUrDomainHostAdd), api.sent(testUrDomainConnect)
		if exit != test.exit || len(adds) != test.adds || len(asks) != test.asks || len(*pages) != test.opened {
			t.Errorf("%s: exit %d, %d approvals, %d reads, %d pages: %q %q", test.name, exit, len(adds), len(asks), len(*pages), stdout, stderr)
		}
		checkTestUrAdminTeamText(t, test.name, stdout.String()+stderr.String(), test.says, test.never)
		shown := tty.written.String()
		if asked := strings.Contains(shown, "Allow mta-sts.dana.example?"); asked != strings.Contains(shown, sidecar.DnsCustomHostWeakDisclosure) || 0 < test.adds && !asked {
			t.Errorf("%s: the person read %q", test.name, shown)
		}
		if test.adds == 1 && adds[0].body != `{"host":"mta-sts.dana.example","owner":"`+owner+`","mode":"weak","weak_disclosure_accepted":true}` {
			t.Errorf("%s: allowed %s", test.name, adds[0].body)
		}
		if test.asks == 1 && asks[0].body != `{"domain":"dana.example","groups":["delegate","mx"]}` {
			t.Errorf("%s: asked for %s", test.name, asks[0].body)
		}
	}
}
