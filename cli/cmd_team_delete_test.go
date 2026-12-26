// ur team delete against a fake api and a fake daemon: no Team is real.

package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The Owner reads what ends, types the Team's name, and one deletion goes out with the Team, its name and their own
// membership. Then this computer erases that Team, and nothing else. Anybody else, and anything but the name, deletes
// nothing.
func TestUrTeamDelete(t *testing.T) {
	const route = "POST /network/team-delete"
	teamId, memberId := sidecar.Id{0x4e, 6}, sidecar.Id{0x4d, 6}
	inTeam := testUrPersonByJwt("team", map[string]any{"network_id": teamId, "network_name": "acme", "session_id": sidecar.Id{0x53, 6}, "member_id": memberId})
	networks := func(role string) string {
		return `{"networks":[{"network_id":"` + testUrPersonNetworkId.String() + `","network_name":"dana-net","role":"owner"},{"network_id":"` + teamId.String() + `","network_name":"acme","role":"` + role + `","tier":"team"}]}`
	}
	for _, test := range []struct {
		name    string
		team    string
		typed   string
		answers map[string]string
		posts   int
		erased  bool
		exit    int
		says    string
	}{
		{name: "deleted and erased", team: "acme", typed: "acme", posts: 1, erased: true, says: "The Team acme is deleted.\n"},
		{name: "Enter", team: "acme", says: "nothing was deleted"},
		{name: "yes is not the name", team: "acme", typed: "y", says: "nothing was deleted"},
		{name: "an Admin", team: "acme", typed: "acme", answers: map[string]string{"GET /account/networks": networks("admin")}, exit: urExitFailed, says: "only an Owner can delete acme"},
		{name: "the person's own network", team: "dana-net", typed: "dana-net", exit: urExitFailed, says: "dana-net is no Team"},
		{name: "no such Team", team: "other", typed: "other", exit: urExitFailed, says: "no network called other"},
		{name: "a store that still renews", team: "acme", typed: "acme", posts: 1, exit: urExitFailed,
			answers: map[string]string{route: `{"error":{"message":"Cancel the Team's subscription in the App Store, then delete the Team."}}`}, says: "was not deleted: Cancel the Team's subscription"},
		{name: "refused", team: "acme", typed: "acme", posts: 1, exit: urExitFailed, answers: map[string]string{route: `403 {"error":"Synthetic no."}`}, says: "the Team was not deleted"},
		{name: "a server that says nothing", team: "acme", typed: "acme", posts: 1, exit: urExitFailed, answers: map[string]string{route: `503 {"error":"synthetic"}`}, says: "is not known"},
		{name: "an answer for another", team: "acme", typed: "acme", posts: 1, exit: urExitFailed,
			answers: map[string]string{route: `{"deleted_network_id":"` + testUrPersonNetworkId.String() + `"}`}, says: "didn't say that the Team was deleted"},
	} {
		// each case has a test network of its own, which ends with it
		t.Run(test.name, func(t *testing.T) {
			target := &testUrAccountDeleteTarget{
				testUrEraseTarget: testUrEraseTarget{testUrDaemonTarget: &testUrDaemonTarget{}, work: &sidecar.SidecarUnsavedWork{SessionCount: 1}},
				networkIds:        []sidecar.Id{testUrPersonNetworkId, teamId},
			}
			daemon := startTestControlDaemon(t, target, nil)
			hosted := newTestUrHosted(t)
			for _, networkId := range target.networkIds {
				if err := daemon.daemon.AddSidecar(networkId, hosted(networkId)); err != nil {
					t.Fatal(err)
				}
			}
			answers := map[string]string{
				"GET /account/networks":     networks("owner"),
				"POST /auth/network-switch": `{"by_jwt":"` + inTeam + `"}`,
				route:                       `{"deleted_network_id":"` + teamId.String() + `"}`,
			}
			for path, answer := range test.answers {
				answers[path] = answer
			}
			api := newTestUrPersonApi(answers)
			cli, stdout, stderr := newTestUrCli(daemon.socketPath)
			tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, test.typed)
			exit := testUrRun(cli, "team", "delete", test.team)
			posts := api.sent(route)
			if exit != test.exit || len(posts) != test.posts || !strings.Contains(stdout.String()+stderr.String(), test.says) {
				t.Errorf("%s: exit %d after %d deletions: %q %q", test.name, exit, len(posts), stdout, stderr)
			}
			if test.posts == 1 && (posts[0].bearer != inTeam || posts[0].body != `{"member_id":"`+memberId.String()+`","network_id":"`+teamId.String()+`","network_name":"acme"}`) {
				t.Errorf("%s: sent %s", test.name, posts[0].body)
			}
			want := [][2]sidecar.Id(nil)
			if test.erased {
				want = [][2]sidecar.Id{{teamId, teamId}}
			}
			if !slices.Equal(target.erased, want) {
				t.Errorf("%s: erased %v", test.name, target.erased)
			}
			if shown := tty.written.String(); (test.posts == 1 || test.typed != "acme" && test.team == "acme") &&
				(!strings.Contains(shown, "Deleting acme removes its data and ends access for every member. Everyone keeps their own account.") || !strings.Contains(shown, "1 session here has work that isn't saved")) {
				t.Errorf("%s: the person read %q", test.name, shown)
			}
		})
	}
}
