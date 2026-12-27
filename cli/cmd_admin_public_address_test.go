// ur admin public-address against a fake api: synthetic names alone.

package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

const (
	testUrAliasClaim   = "POST /network/dns/alias-claim"
	testUrAliasRelease = "POST /network/dns/alias-release"
)

func testUrAliasZone(rest string) string {
	return `{"network_id":"` + testUrPersonNetworkId.String() + `","label":"abcdefghij","root":"root.example.","version":3` + rest + `}`
}

// What is taken and given back is the address that the person read, after their yes. A no, an address that is there already, one that isn't
// and an answer about another change nothing or say so.
func TestAdminPublicAddress(t *testing.T) {
	const retiring = `,"retiring_aliases":[{"alias":"older","tombstone_time":"2030-05-06T12:00:00Z"}]`
	live := testUrAliasZone(`,"alias":"dana-net","alias_certified":true` + retiring)
	claimed := fmt.Sprintf(`{"name":"dana-net.root.example","state":"live","certified":false,"disclosure":%q}`, sidecar.DnsAliasDisclosure)
	const released = `{"name":"dana-net.root.example","state":"retiring","tombstone_time":"2030-05-06T12:00:00Z"}`
	for _, test := range []struct {
		name    string
		args    string
		yes     string
		zone    string
		answers map[string]string
		claims  int
		ends    int
		exit    int
		says    []string
		asks    []string
	}{
		{name: "none", zone: testUrAliasZone(""), says: []string{"no public address"}},
		{name: "one, and one that ends", args: "list", zone: live, says: []string{"dana-net.root.example\n", "older.root.example  ends 2030-05-0"}},
		{name: "taken", args: "claim", yes: "y", zone: testUrAliasZone(""), claims: 1, says: []string{"dana-net.root.example is your network's public address, and answers once"},
			asks: []string{sidecar.DnsAliasDisclosure, "Take dana-net.root.example?"}},
		{name: "changed", args: "claim", yes: "y", zone: testUrAliasZone(`,"alias":"before"`), claims: 1, asks: []string{"takes the place of before.root.example"}},
		{name: "not taken", args: "claim", yes: "n", zone: testUrAliasZone(""), says: []string{"nothing changed"}},
		{name: "there already", args: "claim", zone: live, says: []string{"public address already"}},
		{name: "given back", args: "give-back", yes: "y", zone: live, ends: 1, says: []string{"dana-net.root.example ends 2030-05-0"},
			asks: []string{"for 90 days", "nobody's ever again", "Give dana-net.root.example back for good?"}},
		{name: "kept", args: "give-back", yes: "", zone: live, says: []string{"nothing changed"}},
		{name: "none to give back", args: "give-back", zone: testUrAliasZone(""), exit: urExitFailed, says: []string{"no public address to give back"}},
		{name: "another name's answer", args: "give-back", yes: "y", zone: live, ends: 1, exit: urExitFailed,
			answers: map[string]string{testUrAliasRelease: strings.Replace(released, "dana-net", "other", 1)}, says: []string{"didn't say that it was done"}},
		{name: "another network's zone", args: "give-back", zone: strings.Replace(live, testUrPersonNetworkId.String(), sidecar.Id{9}.String(), 1), exit: urExitFailed,
			says: []string{"didn't say which names"}},
	} {
		answers := map[string]string{testUrDomainDns: test.zone, testUrAliasClaim: claimed, testUrAliasRelease: released}
		for route, answer := range test.answers {
			answers[route] = answer
		}
		api := newTestUrPersonApi(answers)
		cli, stdout, stderr := newTestUrCli("")
		tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, test.yes)
		exit := testUrRun(cli, append([]string{"admin", "public-address"}, strings.Fields(test.args)...)...)
		claims, ends := api.sent(testUrAliasClaim), api.sent(testUrAliasRelease)
		if exit != test.exit || len(claims) != test.claims || len(ends) != test.ends {
			t.Errorf("%s: exit %d, %d taken, %d given back: %q %q", test.name, exit, len(claims), len(ends), stdout, stderr)
			continue
		}
		checkTestUrAdminTeamText(t, test.name, stdout.String()+stderr.String(), test.says, nil)
		checkTestUrAdminTeamText(t, test.name, tty.written.String(), test.asks, nil)
		for _, sent := range append(claims, ends...) {
			if sent.body != `{"name":"dana-net"}` {
				t.Errorf("%s: sent %s", test.name, sent.body)
			}
		}
	}
}
