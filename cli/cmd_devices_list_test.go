// ur devices list against a fake api: no device is real.

package cli

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The network's devices are listed a page at a time as the server orders them, with its counts; a text that a device
// was named can't write over the terminal.
func TestDevicesList(t *testing.T) {
	const route = "GET /network/clients"
	phone, laptop, tablet := sidecar.Id{0x4b, 1}.String(), sidecar.Id{0x4b, 2}.String(), sidecar.Id{0x4b, 3}.String()
	first := `{"clients":[{"client_id":"` + phone + `","device_name":"Phone\u001b[2J","device_spec":"16.1 Pixel 8","auth_time":"2026-12-01T10:00:00Z","connections":[{"client_id":"` + phone + `"}]},` +
		`{"client_id":"` + laptop + `","description":"Office laptop","auth_time":"2026-11-30T09:30:00Z","connections":[]}],` +
		`"next_cursor":"page-2","counts":{"total":3,"connected":1,"matching":3}}`
	empty := `{"clients":[],"next_cursor":"page-3"}`
	last := `{"clients":[{"client_id":"` + tablet + `","device_name":"Tablet","auth_time":"2026-11-29T09:30:00Z","connections":null}]}`
	for _, test := range []struct {
		name    string
		args    []string
		answer  string
		says    []string
		never   []string
		queries []string
		exit    int
	}{
		{name: "the first page", answer: first, queries: []string{"limit=100&order=recent"},
			says:  []string{"3 devices, 1 connected\n", phone + "  Phone", "16.1 Pixel 8  connected\n", laptop + "  Office laptop  last seen 2026-11-30 09:30 UTC\n", "--all"},
			never: []string{"\x1b", tablet, "listed here"}},
		{name: "all of them", args: []string{"--all"}, answer: first + "\n" + empty + "\n" + last,
			queries: []string{"limit=100&order=recent", "cursor=page-2&limit=100&order=recent", "cursor=page-3&limit=100&order=recent"},
			says:    []string{phone, laptop, tablet + "  Tablet  last seen"}, never: []string{"--all"}},
		{name: "a search of the connected ones", args: []string{"--search= 100% ", "--connected"},
			answer:  `{"clients":[],"counts":{"total":12000,"connected":40,"matching":0,"more":true}}`,
			queries: []string{"limit=100&order=recent&search=100%25&show=connected"},
			says:    []string{"at least 12000 devices, 40 connected\n", "at least 0 of them listed here\n", "no such devices"}},
		{name: "a list that doesn't end", args: []string{"--all"}, answer: `{"clients":[],"next_cursor":"same"}`, exit: urExitFailed,
			queries: []string{"limit=100&order=recent", "cursor=same&limit=100&order=recent"}, says: []string{"doesn't end"}},
		{name: "a role that may not", answer: `403 {"error":"Synthetic no."}`, exit: urExitFailed, queries: []string{"limit=100&order=recent"}, says: []string{"Synthetic no."}},
		{name: "a search that is too long", args: []string{"--search=" + strings.Repeat("ü", 101)}, answer: first, exit: urExitFailed, says: []string{"100 characters"}},
	} {
		api := newTestUrPersonApi(map[string]string{route: test.answer})
		cli, stdout, stderr := newTestUrCli("")
		startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword)
		exit := testUrRun(cli, append([]string{"devices", "list"}, test.args...)...)
		if exit != test.exit {
			t.Errorf("%s: exit %d: %q %q", test.name, exit, stdout, stderr)
		}
		checkTestUrAdminTeamText(t, test.name, stdout.String()+stderr.String(), test.says, test.never)
		queries := []string{}
		for _, call := range api.sent(route) {
			queries = append(queries, call.query.Encode())
		}
		if strings.Join(queries, "\n") != strings.Join(test.queries, "\n") {
			t.Errorf("%s: asked %q, want %q", test.name, queries, test.queries)
		}
	}
}
