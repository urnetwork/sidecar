// ur name against a fake api and a stand-in for the browser: no account at X and no network is real.

package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

const (
	testUrNameRoute      = "GET /network/name"
	testUrNameStartRoute = "POST /network/name/x-start"
	testUrNameEndRoute   = "POST /network/name/x-finish"
	testUrNameClaimRoute = "POST /network/name/claim"
	testUrNameState      = "network-name.synthetic"
	testUrNameOwn        = `{"network_name":"dana-net","can_act":true,"label_host":"otter-1.example"}`
)

var testUrNameStart = `{"flow_id":"` + sidecar.Id{0x4e, 1}.String() + `","url":"https://x.example/authorize?state=` + testUrNameState + `","state":"` + testUrNameState + `","expire_ms":4102444800000}`

// The browser: goes to X, and comes back to the port that ur told the server, each query in order. It answers what the
// person reads there.
func testUrNameBrowser(t *testing.T, api *testUrPersonApi, queries ...url.Values) *[]int {
	t.Helper()
	statuses := &[]int{}
	previous := openUrNameBrowser
	openUrNameBrowser = func(string) error {
		started := &struct {
			ReturnPort int `json:"return_port"`
		}{}
		if err := json.Unmarshal([]byte(api.sent(testUrNameStartRoute)[0].body), started); err != nil {
			return err
		}
		for _, query := range queries {
			response, err := http.Get("http://127.0.0.1:" + strconv.Itoa(started.ReturnPort) + "/x-name?" + query.Encode())
			if err != nil {
				return err
			}
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			*statuses = append(*statuses, response.StatusCode)
		}
		return nil
	}
	t.Cleanup(func() { openUrNameBrowser = previous })
	return statuses
}

// The claim of a name that another network has: the return with another state changes nothing, X's code goes to the
// server beside the secret that only this process has, the person reads who is told and by when, and what they saw is
// what is claimed. An offer that changed meanwhile is asked again.
func TestUrNameClaim(t *testing.T) {
	offer := `{"proof_id":"p1","x_handle":"ravenwood","name":"ravenwood","outcome":"held","move_ms":1796342400000,"current_name":"dana-net"}`
	api := newTestUrPersonApi(map[string]string{
		testUrNameRoute: testUrNameOwn, testUrNameStartRoute: testUrNameStart, testUrNameEndRoute: offer,
		testUrNameClaimRoute: `{"error":{"code":"changed","message":"Something changed."},"offer":{"proof_id":"p1","x_handle":"ravenwood","name":"ravenwood","outcome":"free","current_name":"dana-net"}}` +
			"\n" + `{"claim":{"claim_id":"c1","name":"ravenwood","state":"moved"}}`,
	})
	statuses := testUrNameBrowser(t, api,
		url.Values{"state": {"network-name.another"}, "code": {"stolen"}},
		url.Values{"state": {testUrNameState}, "code": {"synthetic-code"}},
	)
	cli, stdout, stderr := newTestUrCli("")
	tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "y", "y", "y")
	if exit := testUrRun(cli, "name", "claim"); exit != 0 {
		t.Fatalf("exit %d: %q %q", exit, stdout, stderr)
	}
	if len(*statuses) != 2 || (*statuses)[0] != http.StatusBadRequest || (*statuses)[1] != http.StatusOK {
		t.Fatalf("the returns were answered %v", *statuses)
	}
	finished := api.sent(testUrNameEndRoute)
	if len(finished) != 1 || !strings.Contains(finished[0].body, `"code":"synthetic-code"`) || strings.Contains(finished[0].body, "stolen") {
		t.Fatalf("the proof ended with %+v", finished)
	}
	secret := &struct {
		Secret string `json:"secret"`
	}{}
	if err := json.Unmarshal([]byte(finished[0].body), secret); err != nil || len(secret.Secret) != 64 {
		t.Fatalf("no secret of this process: %v", err)
	}
	if started := api.sent(testUrNameStartRoute); strings.Contains(started[0].body, secret.Secret) {
		t.Fatal("the secret left with the start")
	}
	claims := api.sent(testUrNameClaimRoute)
	if len(claims) != 2 || !strings.Contains(claims[0].body, `"outcome":"held"`) || !strings.Contains(claims[1].body, `"outcome":"free"`) {
		t.Fatalf("claimed %+v", claims)
	}
	said := tty.written.String() + stdout.String()
	checkTestUrAdminTeamText(t, "the claim", said, []string{
		"What X learns: that you use URnetwork", "Another network has ravenwood. We tell it today. The name is yours on 2026-12-04 unless it objects.",
		"You give up dana-net.", "Something changed since you looked.", "ravenwood is free.", "ravenwood is your network's name.",
	}, []string{secret.Secret, "synthetic-code"})
}

// A no at X, a name that can't be had and a no to the offer claim nothing.
func TestUrNameClaimsNothingWithoutAYes(t *testing.T) {
	for name, test := range map[string]struct {
		query url.Values
		offer string
		lines []string
		exit  int
		says  string
	}{
		"cancelled at X": {query: url.Values{"state": {testUrNameState}, "error": {"access_denied"}}, lines: []string{"y"}, exit: urExitFailed, says: "was cancelled"},
		"X failed":       {query: url.Values{"state": {testUrNameState}, "error": {"x_failed"}}, lines: []string{"y"}, exit: urExitFailed, says: "X didn't answer"},
		"can't be had": {
			query: url.Values{"state": {testUrNameState}, "code": {"c"}}, lines: []string{"y"}, exit: urExitFailed,
			offer: `{"proof_id":"p1","x_handle":"ravenwood","name":"ravenwood","outcome":"no","reason":"x_new","current_name":"dana-net"}`,
			says:  "your X account is less than 90 days old",
		},
		"no": {
			query: url.Values{"state": {testUrNameState}, "code": {"c"}}, lines: []string{"y", "n"},
			offer: `{"proof_id":"p1","x_handle":"ravenwood","name":"ravenwood","outcome":"free","current_name":"dana-net"}`,
			says:  "nothing changed",
		},
	} {
		api := newTestUrPersonApi(map[string]string{testUrNameRoute: testUrNameOwn, testUrNameStartRoute: testUrNameStart, testUrNameEndRoute: test.offer})
		testUrNameBrowser(t, api, test.query)
		cli, stdout, stderr := newTestUrCli("")
		tty := startTestUrPerson(t, cli, api, append([]string{testUrPersonAddress, testUrPersonPassword}, test.lines...)...)
		if exit := testUrRun(cli, "name", "claim"); exit != test.exit {
			t.Errorf("%s: exit %d: %q %q", name, exit, stdout, stderr)
		}
		if claims := api.sent(testUrNameClaimRoute); len(claims) != 0 {
			t.Errorf("%s: claimed %+v", name, claims)
		}
		checkTestUrAdminTeamText(t, name, tty.written.String()+stdout.String()+stderr.String(), []string{test.says}, nil)
	}
}

// The network whose name is claimed reads what happens and until when, objects or picks another name after a yes; the
// claimant takes the claim back; and a case shows only what the server lets this side do.
func TestUrNameActs(t *testing.T) {
	const object, handOver, cancel, act, show = "POST /network/name/object", "POST /network/name/hand-over", "POST /network/name/claim-cancel", "POST /names/case-act", "POST /network/name/show-handle"
	claimId, caseId := sidecar.Id{0x4e, 2}.String(), sidecar.Id{0x4e, 3}.String()
	claimed := `{"network_name":"dana-net","can_act":true,"notice":{"claim_id":"` + claimId + `","name":"dana-net","state":"waiting","move_ms":1796342400000,"next_name":"dana-net-7k2m"},` +
		`"cases":[{"case_id":"` + caseId + `","name":"dana-net","state":"answering","answer_by_ms":1796342400000}]}`
	answers := map[string]string{
		testUrNameRoute: claimed,
		object:          `{"case_id":"` + caseId + `"}`,
		handOver:        `{"network_name":"ravens","mail_until_ms":1796342400000}`,
		show:            `{}`,
		act:             `{"case":{"case_id":"` + caseId + `","name":"dana-net","state":"deciding"}}`,
		"POST /names/case": `{"case":{"case_id":"` + caseId + `","name":"dana-net","state":"answering","can_answer":true,"answer_by_ms":1796342400000,"can_extend":true,` +
			`"entries":[{"time_ms":1796256000000,"by":"other_side","kind":"opened"}]}}`,
	}
	runTestUrAccess(t, []string{object, cancel, act, show}, answers, nil, []*testUrAccessCase{
		{name: "shown", args: []string{"name"}, says: []string{"Someone claimed dana-net. It goes to them on 2026-12-04 unless you object", "your new name is dana-net-7k2m", caseId + "  dana-net  answering  answer by 2026-12-04"}},
		{name: "objected", args: []string{"name", "object", "--text=We sell tea under it."}, yes: "y", route: object, body: `"claim_id":"` + claimId + `"`,
			says: []string{"isn't end-to-end encrypted", "Object to the claim on dana-net?", "dana-net stays yours until then"}},
		{name: "not objected", args: []string{"name", "object"}, yes: "n", says: []string{"nothing changed"}},
		{name: "another name", args: []string{"name", "hand-over", "ravens"}, yes: "y", says: []string{"dana-net goes to the claimant now. You can't take this back.", "your network is now called ravens"}},
		{name: "no claim to cancel", args: []string{"name", "cancel"}, exit: urExitFailed, says: []string{"you have no claim open"}},
		{name: "the handle shown", args: []string{"name", "handle", "show"}, route: show, body: `"show":true`, says: []string{"others see your X account"}},
		{name: "the case", args: []string{"name", "case", caseId}, says: []string{"waits for the answer", "the other side opened the case", "answer --text=<text>", "more-time"}, never: []string{"appeal --text", "withdraw"}},
		{name: "answered", args: []string{"name", "case", caseId, "answer", "--text=Ours since 2024."}, yes: "y", route: act, body: `"text":"Ours since 2024."`, says: []string{"a person decides"}},
	})
}

// A report and a claim by right need no sign-in, ask first, and refuse what no form takes.
func TestUrNameForms(t *testing.T) {
	const report, right = "POST /names/report", "POST /names/claim"
	for name, test := range map[string]struct {
		args  []string
		yes   string
		route string
		body  string
		exit  int
		says  string
	}{
		"reported":     {args: []string{"report", "a-bank", "--what=phishing"}, yes: "y", route: report, body: `"category":"phishing"`, says: "A person reviews every report."},
		"not reported": {args: []string{"report", "a-bank", "--what=phishing"}, yes: "n", says: "nothing changed"},
		"no such kind": {args: []string{"report", "a-bank", "--what=envy"}, exit: urExitFailed, says: "--what is"},
		"by right": {args: []string{"right", "ravens", "--ground=registered", "--claimant=Synthetic Ltd", "--email=legal@example.com", "--mark=RAVENS", "--office=EUIPO", "--number=1"},
			yes: "y", route: right, body: `"ground":"registered"`, says: "Keep it: the link opens the case."},
	} {
		api := newTestUrPersonApi(map[string]string{report: `{}`, right: `{}`})
		cli, stdout, stderr := newTestUrCli("")
		tty := startTestUrPerson(t, cli, api, test.yes)
		if exit := testUrRun(cli, append([]string{"name"}, test.args...)...); exit != test.exit {
			t.Errorf("%s: exit %d: %q %q", name, exit, stdout, stderr)
		}
		sent := append(api.sent(report), api.sent(right)...)
		if test.route == "" && len(sent) != 0 || test.route != "" && (len(sent) != 1 || sent[0].route != test.route || !strings.Contains(sent[0].body, test.body)) {
			t.Errorf("%s: sent %+v", name, sent)
		}
		checkTestUrAdminTeamText(t, name, tty.written.String()+stdout.String()+stderr.String(), []string{test.says}, nil)
	}
}
