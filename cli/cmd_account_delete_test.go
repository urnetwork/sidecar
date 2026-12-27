// ur account delete against a fake api and a fake daemon.

package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon that hosts networks and can erase them.
type testUrAccountDeleteTarget struct {
	testUrEraseTarget
	networkIds []sidecar.Id
}

func (self *testUrAccountDeleteTarget) networkStatuses() []urNetworkStatus {
	statuses := []urNetworkStatus{}
	for _, networkId := range self.networkIds {
		statuses = append(statuses, urNetworkStatus{NetworkId: networkId})
	}
	return statuses
}

func (self *testUrAccountDeleteTarget) localListeners() []sidecar.DaemonLocalListenerStatus {
	return nil
}

const (
	testUrAccountDeletePost = "POST /auth/network-delete"
	testUrAccountDeleted    = `{"deleted_network_id":"`
)

// An api that says where the content is and what is billed.
func newTestUrAccountDeleteApi(answers map[string]string) *testUrPersonApi {
	all := map[string]string{
		"GET /sidecar/availability": `{"v":1,"available":true}`,
		"GET /network/usage":        `{"limits":{"tier":"pro","limits":{},"storage_hosted":true},"stored_byte_count":5}`,
		"GET /subscription/details": `{"subscriptions":[]}`,
		testUrAccountDeletePost:     testUrAccountDeleted + testUrPersonNetworkId.String() + `"}`,
	}
	for route, answer := range answers {
		all[route] = answer
	}
	return newTestUrPersonApi(all)
}

// The person reads what goes, types the account's name, and the account is deleted once. Then what this computer keeps
// of that network goes, and no other network's. Anything but the name deletes nothing.
func TestUrAccountDelete(t *testing.T) {
	other := sidecar.Id{0x4e, 2}
	for _, test := range []struct {
		name    string
		typed   string
		answers map[string]string
		hosted  []sidecar.Id
		erased  bool
		posts   int
		exit    int
		says    string
	}{
		{name: "deleted and erased", typed: "dana-net", hosted: []sidecar.Id{other, testUrPersonNetworkId}, erased: true, posts: 1, says: "Your account is deleted.\nWhat this computer kept of the network is erased.\n"},
		{name: "a computer of another network", typed: "dana-net", hosted: []sidecar.Id{other}, posts: 1, says: "Your account is deleted.\n"},
		{name: "Enter", hosted: []sidecar.Id{testUrPersonNetworkId}, says: "nothing was deleted"},
		{name: "yes is not the name", typed: "yes", hosted: []sidecar.Id{testUrPersonNetworkId}, says: "nothing was deleted"},
		{name: "another case", typed: "Dana-net", hosted: []sidecar.Id{testUrPersonNetworkId}, says: "nothing was deleted"},
		{name: "the last Owner of a Team", typed: "dana-net", hosted: []sidecar.Id{testUrPersonNetworkId}, posts: 1, exit: urExitFailed,
			answers: map[string]string{testUrAccountDeletePost: `{"error":{"code":"last_team_owner","message":"m","team_network_id":"` + other.String() + `","team_network_name":"acme"}}`},
			says:    "You are the last Owner of the Team acme (" + other.String() + "): make another member an Owner"},
		{name: "a store that still renews", typed: "dana-net", hosted: []sidecar.Id{testUrPersonNetworkId}, posts: 1, exit: urExitFailed,
			answers: map[string]string{testUrAccountDeletePost: `{"error":{"message":"Cancel your App Store subscription first."}}`}, says: "was not deleted: Cancel your App Store subscription first."},
		{name: "refused", typed: "dana-net", hosted: []sidecar.Id{testUrPersonNetworkId}, posts: 1, exit: urExitFailed,
			answers: map[string]string{testUrAccountDeletePost: `403 {"error":"Sign in again.","code":"sign_in_again"}`}, says: "make a new code there"},
		{name: "a name that can't be read", typed: "dana-net", hosted: []sidecar.Id{testUrPersonNetworkId}, exit: urExitFailed,
			answers: map[string]string{"GET /network/user": `{"error":{"message":"Try again."}}`}, says: "Try again."},
	} {
		// each case has a test network of its own, which ends with it
		func() {
			target := &testUrAccountDeleteTarget{
				testUrEraseTarget: testUrEraseTarget{testUrDaemonTarget: &testUrDaemonTarget{}, work: &sidecar.SidecarUnsavedWork{SessionCount: 1}},
				networkIds:        test.hosted,
			}
			daemon := startTestControlDaemon(t, target, nil)
			hosted, end := startTestUrHosted(t)
			defer end()
			for _, networkId := range test.hosted {
				if err := daemon.daemon.AddSidecar(networkId, hosted(networkId)); err != nil {
					t.Fatal(err)
				}
			}
			api := newTestUrAccountDeleteApi(test.answers)
			cli, stdout, stderr := newTestUrCli(daemon.socketPath)
			tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, test.typed)
			exit := testUrRun(cli, "account", "delete")
			if posts := api.sent(testUrAccountDeletePost); exit != test.exit || len(posts) != test.posts || !strings.Contains(stdout.String()+stderr.String(), test.says) {
				t.Errorf("%s: exit %d after %d deletions: %q %q", test.name, exit, len(posts), stdout, stderr)
			}
			want := [][2]sidecar.Id(nil)
			if test.erased {
				want = [][2]sidecar.Id{{testUrPersonNetworkId, testUrPersonNetworkId}}
			}
			if !slices.Equal(target.erased, want) || test.erased && !slices.Equal(target.byJwts, []string{testUrPersonByJwt("password", nil)}) {
				t.Errorf("%s: erased %v with %d sign-ins", test.name, target.erased, len(target.byJwts))
			}
			// a sign-in whose account is gone has no session left to end
			deleted := strings.Contains(stdout.String(), "Your account is deleted.")
			if ends := api.sent("POST /network/revoke-session"); deleted == (len(ends) == 1) {
				t.Errorf("%s: ended %d sessions", test.name, len(ends))
			}
			if strings.Contains(tty.written.String()+stdout.String()+stderr.String(), "unsigned") {
				t.Errorf("%s: shows the sign-in", test.name)
			}
			here := slices.Contains(test.hosted, testUrPersonNetworkId) && test.answers["GET /network/user"] == ""
			if shown := tty.written.String(); here != strings.Contains(shown, "1 session here has work that isn't saved") || here != strings.Contains(shown, "What this computer keeps of the network is erased too.") {
				t.Errorf("%s: the person read %q", test.name, shown)
			}
		}()
	}
}

// An answer that was lost is never called a deletion, and never sent again by itself.
func TestUrAccountDeleteLosesItsAnswer(t *testing.T) {
	api := newTestUrAccountDeleteApi(nil)
	api.drop = testUrAccountDeletePost
	cli, stdout, stderr := newTestUrCli("")
	startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "dana-net")
	if exit := testUrRun(cli, "account", "delete"); exit != urExitFailed || stdout.Len() != 0 || !strings.Contains(stderr.String(), "is not known") || len(api.sent(testUrAccountDeletePost)) != 1 {
		t.Errorf("exit %d, %d deletions: %q %q", exit, len(api.sent(testUrAccountDeletePost)), stdout, stderr)
	}
}

// What the person reads before they type: where their content is, by the plan, and what is billed after the deletion.
// What can't be read is said as that.
func TestUrAccountDeleteSaysWhatGoes(t *testing.T) {
	const failed = `503 {"error":"synthetic"}`
	hosted, own, either := urAccountStorageWords[urAccountStorageHosted], urAccountStorageWords[urAccountStorageOwnDevices], urAccountStorageWords[urAccountStorageEither]
	member := map[string]any{"member_id": sidecar.Id{0x4d, 1}}
	page := urAccountStores[0].page
	if !strings.HasPrefix(page, "https://") || !strings.HasSuffix(urAccountSubscriptionsUnread, "cancel it first: "+page) {
		t.Fatalf("the App Store's page is %q and %q", page, urAccountSubscriptionsUnread)
	}
	for _, test := range []struct {
		name    string
		answers map[string]string
		says    []string
		never   []string
	}{
		{name: "hosted", says: []string{hosted, "Save what you want to keep first."}, never: []string{own, either, "subscription"}},
		{name: "own devices", answers: map[string]string{"GET /network/usage": `{"limits":{"tier":"free"},"stored_byte_count":0}`}, says: []string{own}, never: []string{hosted, either}},
		{name: "a plan that ended", answers: map[string]string{"GET /network/usage": `{"limits":{"tier":"free"},"stored_byte_count":7}`}, says: []string{either}, never: []string{hosted, own}},
		{name: "no sidecar", answers: map[string]string{"GET /sidecar/availability": `{"available":false}`, "GET /network/usage": `{"limits":{"tier":"free"},"stored_byte_count":0}`},
			says: []string{"This permanently deletes your network"}, never: []string{hosted, own, either, "Save what you want"}},
		{name: "nothing can be read", answers: map[string]string{"GET /sidecar/availability": failed, "GET /network/usage": failed, "GET /subscription/details": failed},
			says: []string{either, "Couldn't check your subscriptions."}},
		{name: "a Team's sign-in", answers: map[string]string{"POST /auth/login-with-password": `{"network":{"by_jwt":"` + testUrPersonByJwt("team", member) + `"}}`},
			says: []string{either, "Couldn't check your subscriptions.", "The Teams will remain."}, never: []string{hosted}},
		{name: "stores", answers: map[string]string{"GET /subscription/details": `{"subscriptions":[` +
			`{"store":"stripe","end_time":"2027-02-03T00:00:00Z","auto_renew":true,"auto_renew_known":true},` +
			`{"store":"apple","end_time":"2027-03-04T00:00:00Z","auto_renew":null,"auto_renew_known":false},` +
			`{"store":"google","end_time":"2027-04-05T00:00:00Z","cancel_at_period_end":true},` +
			`{"store":"bitcoin","end_time":"2027-05-06T00:00:00Z"}]}`},
			says: []string{"Your UR Pro subscription renews on 2027-02-03. Deleting your account cancels this subscription",
				"Your App Store subscription renews on 2027-03-04. Deleting your account doesn't cancel this subscription. Cancel it first, or it keeps charging you: " + page},
			never: []string{"Google Play", "2027-05-06"}},
	} {
		api := newTestUrAccountDeleteApi(test.answers)
		cli, stdout, stderr := newTestUrCli("")
		tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "")
		if exit := testUrRun(cli, "account", "delete"); exit != urExitOk || len(api.sent(testUrAccountDeletePost)) != 0 {
			t.Errorf("%s: exit %d: %q %q", test.name, exit, stdout, stderr)
		}
		checkTestUrAdminTeamText(t, test.name, tty.written.String(), test.says, test.never)
	}
}
