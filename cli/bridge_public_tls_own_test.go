// ur bridge public-tls at an address on a domain of the network's own, against a fake daemon and a fake api: synthetic
// names, no certificate authority, no DNS host and no zone is real.

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	testUrOwnHost       = "www.dana.example"
	testUrOwnLabel      = "www-dana-example"
	testUrOwnSuffix     = ".abcdefghij.root.example"
	testUrOwnTerms      = "https://ca.example/documents/LE-SA-v1.6-August-18-2026.pdf"
	testUrOwnHostRemove = "POST /network/dns/custom-host-remove"
)

// A daemon's public names, which a test moves on while ur waits. Safe for concurrent use.
type testUrOwnDaemon struct {
	lock  sync.Mutex
	names []*sidecar.TlsName
	// what tls.name_choices says beside the address
	problem string
	suffix  string
	// what tls.names refuses with, nil for its answer
	refuses error
	calls   []string
	// what happens at each wait of ur's, in order
	waits []func(name *sidecar.TlsName)
}

func (self *testUrOwnDaemon) name(state string, own string) *sidecar.TlsName {
	host := testUrOwnLabel + testUrOwnSuffix
	return &sidecar.TlsName{Key: "name-1", Name: testUrOwnLabel, Host: host, Url: "https://" + host, Port: 3000, Service: "node", Audience: "members", State: state,
		Own: &sidecar.TlsNameOwn{Host: testUrOwnHost, Domain: "dana.example", Mode: sidecar.DnsCustomHostModeStrong, State: own}}
}

func (self *testUrOwnDaemon) answer(method string, content json.RawMessage) (any, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if method == sidecar.TlsMethodNames {
		if self.refuses != nil {
			return nil, self.refuses
		}
		return &sidecar.TlsNames{Names: self.copied()}, nil
	}
	self.calls = append(self.calls, method+" "+string(content))
	switch method {
	case sidecar.TlsMethodNameChoices:
		params := &sidecar.TlsNameChoicesParams{}
		if err := json.Unmarshal(content, params); err != nil {
			return nil, err
		}
		return &sidecar.TlsNameChoices{Problem: self.problem, Port: params.Port, Service: "node", Name: testUrOwnLabel, Host: testUrOwnLabel + self.suffix, HostSuffix: self.suffix,
			Audiences: []string{"members", "public"}, LongestMs: (48 * time.Hour).Milliseconds(), OwnHost: params.OwnHost, Terms: testUrOwnTerms}, nil
	case sidecar.TlsMethodNamePublish:
		params := &sidecar.TlsNamePublishParams{}
		if err := json.Unmarshal(content, params); err != nil {
			return nil, err
		}
		name := self.name(sidecar.TlsNameAsking, sidecar.TlsNameOwnWaiting)
		name.ApprovalId, name.Own.Mode = &sidecar.Id{0x41, 1}, params.OwnMode
		self.names = []*sidecar.TlsName{name}
	case sidecar.TlsMethodNameStop:
		self.names[0].State, self.names[0].Ended = sidecar.TlsNameEnded, sidecar.TlsNameEndStopped
	case sidecar.TlsMethodNameForget:
		self.names = nil
		return &sidecar.TlsNames{}, nil
	}
	return &sidecar.TlsNamePublished{Name: self.copied()[0]}, nil
}

// The names as they are now, for a caller that holds lock.
func (self *testUrOwnDaemon) copied() []*sidecar.TlsName {
	names := []*sidecar.TlsName{}
	for _, name := range self.names {
		copied, own := *name, *name.Own
		copied.Own = &own
		names = append(names, &copied)
	}
	return names
}

func (self *testUrOwnDaemon) taken() []string {
	self.lock.Lock()
	defer self.lock.Unlock()
	calls := self.calls
	self.calls = nil
	return calls
}

// A ur at the terminal of dana, who types lines, before this daemon and an api whose zone has hosts.
func (self *testUrOwnDaemon) start(t *testing.T, hosts string, answers map[string]string, lines ...string) (run func(args ...string) (int, string), api *testUrPersonApi, tty *testTty) {
	t.Helper()
	if self.suffix == "" {
		self.suffix = testUrOwnSuffix
	}
	setTestUrBridgeWait(t, &urBridgeSettings{ApprovalPollInterval: time.Second, OwnWaitTimeout: time.Minute})
	urBridgeWait = func(ctx context.Context, timeout time.Duration) error {
		self.lock.Lock()
		defer self.lock.Unlock()
		if 0 < len(self.waits) {
			self.waits[0](self.names[0])
			self.waits = self.waits[1:]
		}
		return nil
	}
	methods := []*sidecar.DaemonMethod{{Name: sidecar.DaemonMethodTlsStatus, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) { return &sidecar.DaemonTlsStatusReply{}, nil }}}
	for _, method := range []string{sidecar.TlsMethodNames, sidecar.TlsMethodNameChoices, sidecar.TlsMethodNamePublish, sidecar.TlsMethodNameStop, sidecar.TlsMethodNameForget, sidecar.TlsMethodNameCheck} {
		methods = append(methods, &sidecar.DaemonMethod{Name: method, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return self.answer(method, append(json.RawMessage{}, call.Params...))
		}})
	}
	cli, stdout, stderr := startTestUrSocketCli(t, methods...)
	all := map[string]string{testUrDomainDns: testUrDomainZone(hosts)}
	for route, answer := range answers {
		all[route] = answer
	}
	api = newTestUrPersonApi(all)
	tty = startTestUrPerson(t, cli, api, lines...)
	return func(args ...string) (int, string) {
		stdout.Reset()
		stderr.Reset()
		code := cli.main(t.Context(), append([]string{"ur", "bridge", "public-tls"}, args...))
		return code, stdout.String() + stderr.String()
	}, api, tty
}

func testUrOwnMapping(mode string, state string) string {
	return fmt.Sprintf(`{"host":%q,"owner":%q,"state":%q,"caa_mode":%q}`, testUrOwnHost, testUrOwnLabel+testUrOwnSuffix+".", state, mode)
}

func testUrOwnMissing(t *testing.T, name string, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("%s: no %q in %q", name, want, text)
		}
	}
}

// The person signs in, reads what the page and the authority's terms mean and says yes. The account's record comes first, the
// host is added on a yes of its own once the computer says that it can be, and never before.
func TestUrBridgePublicTlsAtAnOwnAddress(t *testing.T) {
	caa := &sidecar.TlsNameRecord{Use: sidecar.TlsNameRecordCaa, Type: "CAA", Name: testUrOwnHost, Value: `0 issue "letsencrypt.org; accounturi=https://ca.example/acct/1"`}
	address := &sidecar.TlsNameRecord{Use: sidecar.TlsNameRecordAddress, Type: "A", Name: testUrOwnHost, Value: "192.0.2.7"}
	daemon := &testUrOwnDaemon{}
	run, api, tty := daemon.start(t, "", map[string]string{testUrDomainHostAdd: `{"custom_host":` + testUrOwnMapping("strong", "pending") + `}`},
		testUrPersonAddress, testUrPersonPassword, "y", "y")
	becomes := func(state string, records ...*sidecar.TlsNameRecord) func(name *sidecar.TlsName) {
		return func(name *sidecar.TlsName) {
			if len(api.sent(testUrDomainHostAdd)) != 0 != (state == sidecar.TlsNameOwnChecking || state == sidecar.TlsNameOwnOpen) {
				t.Errorf("before %s the host was added %d times", state, len(api.sent(testUrDomainHostAdd)))
			}
			name.State, name.ApprovalId, name.Own.State, name.Own.Records = sidecar.TlsNameOpen, nil, state, records
			name.UntilMs = time.Date(2026, time.March, 5, 5, 6, 7, 0, time.UTC).UnixMilli()
			if state == sidecar.TlsNameOwnOpen {
				name.Own.Url = "https://" + testUrOwnHost
			}
		}
	}
	caaFound, addressFound := *caa, *address
	caaFound.Found, addressFound.Found = true, true
	daemon.waits = []func(name *sidecar.TlsName){
		func(name *sidecar.TlsName) {},
		becomes(sidecar.TlsNameOwnRecords, caa, address),
		becomes(sidecar.TlsNameOwnRecords, caa, address),
		becomes(sidecar.TlsNameOwnUnallowed, &caaFound, address),
		becomes(sidecar.TlsNameOwnChecking, &caaFound, address),
		becomes(sidecar.TlsNameOwnOpen, &caaFound, &addressFound),
	}
	code, printed := run("WWW.dana.example.:3000", "--domain=dana.example", "--audience=public")
	if code != urExitOk {
		t.Fatalf("exit %d: %s", code, printed)
	}
	testUrOwnMissing(t, "printed", printed, "ur approve "+(sidecar.Id{0x41, 1}).String(), "  www.dana.example  CAA  "+caa.Value+"\n  www.dana.example  A  192.0.2.7\n",
		"www.dana.example is added", "published  https://www.dana.example\n", "also at    https://www-dana-example.abcdefghij.root.example\n", "expires    2026-03-05T05:06:07Z", "audience   ")
	if count := strings.Count(printed, caa.Value); count != 1 {
		t.Errorf("the record is printed %d times", count)
	}
	shown := tty.written.String()
	testUrOwnMissing(t, "the person read", shown, "https://www.dana.example will open port 3000 of this computer (node), for public, for 24h0m0s", "public lists of certificates for good",
		"you agree to Let's Encrypt's terms: "+testUrOwnTerms, "Publish it?", "Add www.dana.example?")
	if strings.Contains(shown, sidecar.DnsCustomHostWeakDisclosure) {
		t.Errorf("the caution of the other way stands there: %q", shown)
	}
	calls := daemon.taken()
	want := []string{
		`tls.name_choices {"port":3000,"own_host":"www.dana.example","own_domain":"dana.example"}`,
		fmt.Sprintf(`tls.name_publish {"port":3000,"service":"node","name":"www-dana-example","audience":"public","expires_ms":%d,"own_host":"www.dana.example","own_domain":"dana.example","own_mode":"strong","terms":%q}`,
			(24 * time.Hour).Milliseconds(), testUrOwnTerms),
		`tls.name_check {"key":"name-1"}`,
	}
	if !slices.Equal(calls, want) {
		t.Errorf("the daemon was asked %q", calls)
	}
	adds, ends := api.sent(testUrDomainHostAdd), api.sent("POST /network/revoke-session")
	if len(adds) != 1 || adds[0].body != `{"host":"www.dana.example","owner":"www-dana-example.abcdefghij.root.example.","mode":"strong"}` || len(ends) != 1 {
		t.Errorf("added %+v, ended %d sign-ins", adds, len(ends))
	}

	// started again it says how the page stands, and asks for nothing
	tty.lines = nil
	if code, printed := run("www.dana.example:3000", "--domain=dana.example"); code != urExitOk || !strings.Contains(printed, "published  https://www.dana.example\n") || len(daemon.taken()) != 0 {
		t.Errorf("again: exit %d, %s", code, printed)
	}
	if code, printed := run("www.dana.example:4000", "--domain=dana.example"); code != urExitFailed || !strings.Contains(printed, "is up for port 3000") {
		t.Errorf("another port: exit %d, %s", code, printed)
	}
}

// By a CNAME the person reads what it lets URnetwork do before both of their answers, and only their yes to the second sends
// that they accept it. A no there leaves the page at its other address.
func TestUrBridgePublicTlsAtAnOwnAddressByAName(t *testing.T) {
	for _, yes := range []bool{true, false} {
		daemon := &testUrOwnDaemon{}
		answer := "n"
		if yes {
			answer = "y"
		}
		run, api, tty := daemon.start(t, "", map[string]string{testUrDomainHostAdd: `{"custom_host":` + testUrOwnMapping("weak", "active") + `}`},
			testUrPersonAddress, testUrPersonPassword, "y", answer)
		daemon.waits = []func(name *sidecar.TlsName){
			func(name *sidecar.TlsName) {
				name.State, name.Own.State = sidecar.TlsNameOpen, sidecar.TlsNameOwnUnallowed
			},
			func(name *sidecar.TlsName) {
				name.Own.State, name.Own.Url = sidecar.TlsNameOwnOpen, "https://"+testUrOwnHost
			},
		}
		code, printed := run("www.dana.example:3000", "--domain=dana.example", "--cname")
		adds := api.sent(testUrDomainHostAdd)
		if code != urExitOk || strings.Contains(printed, "published  ") != yes || strings.Contains(printed, "stays up at https://www-dana-example.abcdefghij.root.example alone") == yes {
			t.Errorf("yes %t: exit %d, %s", yes, code, printed)
		}
		if count := strings.Count(tty.written.String(), sidecar.DnsCustomHostWeakDisclosure); count != 2 {
			t.Errorf("yes %t: the person read the caution %d times", yes, count)
		}
		if yes && (len(adds) != 1 || adds[0].body != `{"host":"www.dana.example","owner":"www-dana-example.abcdefghij.root.example.","mode":"weak","weak_disclosure_accepted":true}`) || !yes && len(adds) != 0 {
			t.Errorf("yes %t: added %+v", yes, adds)
		}
	}
}

// Nothing is published on a no, for a domain that isn't proved, by a computer that can't, or for another network than the one
// signed in to, and an answer of the server's about something else is no yes.
func TestUrBridgePublicTlsAtAnOwnAddressRefused(t *testing.T) {
	for _, test := range []struct {
		name    string
		args    []string
		problem string
		suffix  string
		answers map[string]string
		lines   []string
		exit    int
		says    string
		// what the daemon was asked beside the choices
		publishes bool
	}{
		{name: "a no", lines: []string{"n"}, exit: urExitOk, says: "nothing changed"},
		{name: "a domain not proved", args: []string{"www.other.example:3000", "--domain=other.example"}, exit: urExitFailed, says: "ur admin domains add other.example"},
		{name: "no client", problem: sidecar.TlsNameProblemOwnNone, exit: urExitFailed, says: "can't get certificates for your own domains"},
		{name: "taken", problem: sidecar.TlsNameProblemOwnTaken, exit: urExitFailed, says: "another page has this address"},
		{name: "another network", suffix: ".zyxwvutsrq.root.example", exit: urExitFailed, says: "another network than you signed in to"},
		{name: "too long", args: []string{"www.dana.example:3000", "--domain=dana.example", "--expires=49h"}, exit: urExitFailed, says: "48h0m0s at the longest"},
		{name: "nobody of the rules'", args: []string{"www.dana.example:3000", "--domain=dana.example", "--audience=link"}, exit: urExitFailed, says: "rules don't let you"},
		{name: "a role that may not", lines: []string{"y", "y"}, answers: map[string]string{testUrDomainHostAdd: `403 {"code":"refused","error":"not for this role"}`}, exit: urExitFailed, says: "not for this role", publishes: true},
		{name: "another host added", lines: []string{"y", "y"}, answers: map[string]string{testUrDomainHostAdd: `{"custom_host":` + testUrOwnMapping("weak", "active") + `}`}, exit: urExitFailed,
			says: "didn't say that it added what you agreed to", publishes: true},
	} {
		daemon := &testUrOwnDaemon{problem: test.problem, suffix: test.suffix}
		run, api, _ := daemon.start(t, "", test.answers, append([]string{testUrPersonAddress, testUrPersonPassword}, test.lines...)...)
		daemon.waits = []func(name *sidecar.TlsName){func(name *sidecar.TlsName) {
			name.State, name.Own.State = sidecar.TlsNameOpen, sidecar.TlsNameOwnUnallowed
		}}
		args := test.args
		if len(args) == 0 {
			args = []string{"www.dana.example:3000", "--domain=dana.example"}
		}
		code, printed := run(args...)
		if code != test.exit || !strings.Contains(printed, test.says) {
			t.Errorf("%s: exit %d, %s", test.name, code, printed)
		}
		if published := slices.ContainsFunc(daemon.taken(), func(call string) bool { return strings.HasPrefix(call, sidecar.TlsMethodNamePublish) }); published != test.publishes {
			t.Errorf("%s: published %t", test.name, published)
		}
		if ends := api.sent("POST /network/revoke-session"); len(ends) != 1 {
			t.Errorf("%s: %d sign-ins ended", test.name, len(ends))
		}
	}

	// what can't be meant is refused before anybody signs in
	daemon := &testUrOwnDaemon{}
	run, api, _ := daemon.start(t, "", nil)
	for _, args := range [][]string{
		{"www.dana.example:3000", "--domain=other.example"}, {"xdana.example:3000", "--domain=dana.example"}, {"www.dana.example", "--domain=dana.example"},
		{"www.dana.example:192.0.2.7:3000", "--domain=dana.example"}, {"dana.example:3000", "--domain=dana.example", "--cname"}, {"www:3000", "--domain=example"},
		{"www.dana.example:3000", "--domain=dana.example", "--expires=soon"}, {"--remove", "www"},
	} {
		if code, printed := run(args...); code != urExitUsage {
			t.Errorf("%q: exit %d, %s", args, code, printed)
		}
	}
	if calls := append(daemon.taken(), fmt.Sprint(len(api.sent("POST /auth/login")))); !slices.Equal(calls, []string{"0"}) {
		t.Errorf("asked %q", calls)
	}
}

// --stop needs no sign-in and leaves the host, --remove takes it out on a yes once no page is up there, and --status says how
// the page stands. An agent's program and a ur from before own addresses get the status as before.
func TestUrBridgePublicTlsStopsAndRemovesAnOwnAddress(t *testing.T) {
	daemon := &testUrOwnDaemon{}
	daemon.names = []*sidecar.TlsName{daemon.name(sidecar.TlsNameOpen, sidecar.TlsNameOwnRecords)}
	run, api, tty := daemon.start(t, testUrOwnMapping("strong", "active"), map[string]string{testUrOwnHostRemove: `{"removed":true}`}, testUrPersonAddress, testUrPersonPassword, "y")
	if code, printed := run("--status"); code != urExitOk || !strings.Contains(printed, "own address  www.dana.example  port 3000  waits for its DNS records\n") {
		t.Errorf("exit %d, %s", code, printed)
	}
	for _, refuses := range []error{sidecar.ErrDaemonMethodPersonOnly, sidecar.ErrTlsComponentAbsent} {
		daemon.lock.Lock()
		daemon.refuses = refuses
		daemon.lock.Unlock()
		if code, printed := run("--status"); code != urExitOk || !strings.Contains(printed, "no publishes") || strings.Contains(printed, testUrOwnHost) {
			t.Errorf("%v: exit %d, %s", refuses, code, printed)
		}
	}
	daemon.lock.Lock()
	daemon.refuses = nil
	daemon.lock.Unlock()
	if code, printed := run("--remove", testUrOwnHost); code != urExitFailed || !strings.Contains(printed, "ur bridge public-tls --stop www.dana.example") {
		t.Errorf("a page that is up: exit %d, %s", code, printed)
	}
	if code, printed := run("--stop", testUrOwnHost); code != urExitOk || !strings.Contains(printed, "unpublished  www.dana.example") || !strings.Contains(printed, "--remove www.dana.example") {
		t.Errorf("exit %d, %s", code, printed)
	}
	if calls := daemon.taken(); !slices.Equal(calls, []string{`tls.name_stop {"key":"name-1"}`}) || tty.written.Len() != 0 || len(api.sent(testUrOwnHostRemove)) != 0 {
		t.Errorf("a stop asked %q and the person %q", calls, tty.written.String())
	}
	if code, printed := run("--remove", testUrOwnHost); code != urExitOk || !strings.Contains(printed, "is out of your network's DNS") {
		t.Errorf("exit %d, %s", code, printed)
	}
	removes := api.sent(testUrOwnHostRemove)
	if calls := daemon.taken(); !slices.Equal(calls, []string{`tls.name_forget {"key":"name-1"}`}) || len(removes) != 1 || removes[0].body != `{"host":"www.dana.example"}` {
		t.Errorf("a removal asked %q and sent %+v", calls, removes)
	}
	testUrOwnMissing(t, "the person read", tty.written.String(), "leads to www-dana-example.abcdefghij.root.example", "Take www.dana.example out?")
}
