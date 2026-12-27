// ur bridge public-tls's command lines, its approval wait and what it prints, on a daemon whose tls methods a test
// answers: and sign-in at the TLS edge's flags (owner decisions 811 to 813), their refusals, the routes and invites
// sent only after the person's yes on /dev/tty, a non-writer's publish going on, --rules and --status's sign-in lines.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// <host>:[<local ip>:]<local port> and each flag.
func TestUrBridgePublicTlsParsesItsArgumentAndFlags(t *testing.T) {
	plain, err := parseUrBridgePublicTls("blog:8080", "", "", "", "", false, false)
	if err != nil || !reflect.DeepEqual(plain, &sidecar.DaemonTlsPublishParams{Host: "blog", Target: "8080"}) {
		t.Fatalf("the short form: %+v, %v", plain, err)
	}
	local, err := parseUrBridgePublicTls("@:192.0.2.7:3000", "8443", "36h", "public", "h2,http/1.1", false, true)
	if err != nil || !reflect.DeepEqual(local, &sidecar.DaemonTlsPublishParams{
		Host: "@", Port: 8443, Target: "192.0.2.7:3000", Audience: "public", Alpn: []string{"h2", "http/1.1"},
		ProxyProtocol: true, ExpiresMs: (36 * time.Hour).Milliseconds(),
	}) {
		t.Fatalf("a local ip and flags: %+v, %v", local, err)
	}
	raw, err := parseUrBridgePublicTls("db:[2001:db8::7]:5432", "5671", "", "link", "postgresql", true, false)
	if err != nil || raw.Host != "db" || raw.Target != "[2001:db8::7]:5432" || !raw.Tcp || raw.Port != 5671 || raw.Audience != "link" {
		t.Fatalf("an ipv6 local ip with --tcp: %+v, %v", raw, err)
	}
	if endless, err := parseUrBridgePublicTls("blog:8080", "", "none", "", "", false, false); err != nil || endless.ExpiresMs != sidecar.TlsNameNoEndMs {
		t.Fatalf("--expires=none: %+v, %v", endless, err)
	}
	for name, attempt := range map[string][5]string{
		"no port":             {"blog", "", "", "", ""},
		"no host":             {":8080", "", "", "", ""},
		"no target":           {"blog:", "", "", "", ""},
		"a local port's name": {"blog:http", "", "", "", ""},
		"local port zero":     {"blog:0", "", "", "", ""},
		"a local port past":   {"blog:70000", "", "", "", ""},
		"--port a name":       {"blog:8080", "https", "", "", ""},
		"--port zero":         {"blog:8080", "0", "", "", ""},
		"--expires a word":    {"blog:8080", "", "soon", "", ""},
		"--expires negative":  {"blog:8080", "", "-1h", "", ""},
		"--alpn empty id":     {"blog:8080", "", "", "", "h2,,http/1.1"},
	} {
		_, err := parseUrBridgePublicTls(attempt[0], attempt[1], attempt[2], attempt[3], attempt[4], false, false)
		exit, ok := err.(*urExitError)
		if !ok || exit.code != urExitUsage {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// Without an active grant a publish prints the approval prompt once and waits, asking the daemon again, then prints
// §13.10 step 4's lines: the URL, the expiry, the audience and where the key is.
func TestUrBridgePublicTlsPrintsThePromptWaitsThenPublishes(t *testing.T) {
	waits := setTestUrBridgeWait(t, &urBridgeSettings{ApprovalPollInterval: time.Second, ApprovalWaitTimeout: time.Minute})
	daemon := &testUrBridgeDaemon{}
	approvalId := sidecar.NewId()
	expires := time.Date(2026, time.March, 5, 5, 6, 7, 0, time.UTC)
	cli, out, _ := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodTlsPublish, false, func(callCount int) (any, error) {
		if callCount < 3 {
			return &sidecar.DaemonTlsPublishReply{ApprovalId: &approvalId}, nil
		}
		return &sidecar.DaemonTlsPublishReply{Publish: &sidecar.DaemonTlsPublishStatus{
			Name: "tls/443/blog", Url: "https://blog.abcdefghij.sidecar.example", ServerNames: []string{"blog.abcdefghij.sidecar.example"},
			GrantId: "0a0b", ExpiresMs: expires.UnixMilli(), Audience: "members", AppMode: "http",
			Passthrough: sidecar.TlsPublishPassthrough, Serving: true,
		}}, nil
	}))
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "blog:8080", "--expires=24h", "--network=acme"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	printed := out.String()
	if strings.Count(printed, "approval pending: run ur approve "+approvalId.String()) != 1 {
		t.Fatalf("the prompt, once: %s", printed)
	}
	if *waits != 2 {
		t.Fatalf("%d waits", *waits)
	}
	for _, want := range []string{
		"published  https://blog.abcdefghij.sidecar.example", "expires    2026-03-05T05:06:07Z", "audience   members",
		"passthrough: key on this device", "ur bridge public-tls --stop blog",
	} {
		if !strings.Contains(printed, want) {
			t.Fatalf("no %q in: %s", want, printed)
		}
	}
	if strings.Contains(printed, "warning") || strings.Contains(printed, "client certificate") {
		t.Fatalf("a serving http publish printed: %s", printed)
	}
	calls, confirmed := daemon.calls()
	if len(calls) != 3 || confirmed[0] {
		t.Fatalf("%d calls, confirmed %v", len(calls), confirmed)
	}
	params := &sidecar.DaemonTlsPublishParams{}
	if err := json.Unmarshal(calls[2], params); err != nil || params.Network != "acme" || params.Host != "blog" || params.Target != "8080" || params.ExpiresMs != (24*time.Hour).Milliseconds() {
		t.Fatalf("the params: %+v, %v", params, err)
	}
}

// A raw link prints the client-certificate file's path; a target that does not answer yet prints the warning; an
// approval still pending when the wait runs out exits 1, naming it.
func TestUrBridgePublicTlsRawLinkAndTheWaitRunningOut(t *testing.T) {
	waits := setTestUrBridgeWait(t, &urBridgeSettings{ApprovalPollInterval: time.Second, ApprovalWaitTimeout: 3 * time.Second})
	daemon := &testUrBridgeDaemon{}
	approvalId := sidecar.NewId()
	pending := false
	cli, out, stderr := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodTlsPublish, false, func(callCount int) (any, error) {
		if pending {
			return &sidecar.DaemonTlsPublishReply{ApprovalId: &approvalId}, nil
		}
		return &sidecar.DaemonTlsPublishReply{Publish: &sidecar.DaemonTlsPublishStatus{
			Name: "tls/5671/db", Url: "db.abcdefghij.sidecar.example:5671", Audience: "link", AppMode: "raw",
			Passthrough: sidecar.TlsPublishPassthrough, ClientCertificateFile: "/synthetic/link-5671-db.pem",
		}}, nil
	}))
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "db:5432", "--port=5671", "--tcp", "--audience=link", "--alpn=postgresql", "--proxy-protocol"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	printed := out.String()
	for _, want := range []string{"client certificate and key  /synthetic/link-5671-db.pem", "audience   link", "expires    with its standing grant", "warning: nothing answers on the local port yet"} {
		if !strings.Contains(printed, want) {
			t.Fatalf("no %q in: %s", want, printed)
		}
	}
	calls, _ := daemon.calls()
	params := &sidecar.DaemonTlsPublishParams{}
	if err := json.Unmarshal(calls[0], params); err != nil || !params.Tcp || !params.ProxyProtocol || params.Port != 5671 || params.Audience != "link" || !reflect.DeepEqual(params.Alpn, []string{"postgresql"}) {
		t.Fatalf("the params: %+v, %v", params, err)
	}
	pending = true
	out.Reset()
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "db:5432"}); code != urExitFailed {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(stderr.String(), "approval "+approvalId.String()+" is still pending") || strings.Contains(out.String(), "published") {
		t.Fatalf("stdout %q, stderr %q", out.String(), stderr.String())
	}
	if *waits != 3 {
		t.Fatalf("%d waits", *waits)
	}
}

// A publish for whoever has the link prints it once and says what it is; the status, which any program may read, has
// none. --new-link asks for another by the publish's name, without a confirmation. One that couldn't be made says so.
func TestUrBridgePublicTlsPrintsTheLinkOnce(t *testing.T) {
	publish := &sidecar.DaemonTlsPublishStatus{
		Name: "tls/8443/blog", Url: "https://blog.abcdefghij.sidecar.example:8443", Audience: "link", AppMode: "http", Passthrough: sidecar.TlsPublishPassthrough, Serving: true,
	}
	published, linked := &testUrBridgeDaemon{}, &testUrBridgeDaemon{}
	cli, out, stderr := startTestUrSocketCli(t,
		published.method(sidecar.DaemonMethodTlsPublish, false, func(callCount int) (any, error) {
			if callCount == 1 {
				return &sidecar.DaemonTlsPublishReply{Publish: publish, Link: publish.Url + "/one"}, nil
			}
			return &sidecar.DaemonTlsPublishReply{Publish: publish}, nil
		}),
		linked.method(sidecar.TlsMethodNameLink, false, func(callCount int) (any, error) {
			return &sidecar.TlsNamePublished{Name: &sidecar.TlsName{Key: publish.Name, Link: publish.Url + "/two"}}, nil
		}),
		(&testUrBridgeDaemon{}).method(sidecar.DaemonMethodTlsStatus, false, func(callCount int) (any, error) {
			return &sidecar.DaemonTlsStatusReply{Publishes: []*sidecar.DaemonTlsPublishStatus{publish}}, nil
		}))
	run := func(args ...string) string {
		t.Helper()
		out.Reset()
		if code := cli.main(context.Background(), append([]string{"ur", "bridge", "public-tls"}, args...)); code != urExitOk {
			t.Fatalf("%v: exit %d: %s", args, code, stderr.String())
		}
		return out.String()
	}
	if printed := run("blog:8080", "--port=8443", "--audience=link"); strings.Count(printed, publish.Url+"/one") != 1 || !strings.Contains(printed, "the link is a secret") {
		t.Fatalf("the publish: %s", printed)
	}
	if printed := run("--status"); strings.Contains(printed, "/one") || strings.Contains(printed, "secret") {
		t.Fatalf("the status: %s", printed)
	}
	if printed := run("--new-link", "blog", "--port=8443", "--network=acme"); !strings.Contains(printed, publish.Url+"/two") || !strings.Contains(printed, "the link before it has ended") {
		t.Fatalf("a new one: %s", printed)
	}
	calls, confirmed := linked.calls()
	params := &sidecar.TlsNameKeyParams{}
	if err := json.Unmarshal(calls[0], params); err != nil || confirmed[0] || params.Key != "tls/8443/blog" || params.Network != "acme" {
		t.Fatalf("the params: %+v, confirmed %v, %v", params, confirmed, err)
	}
	if printed := run("blog:8080", "--port=8443", "--audience=link"); !strings.Contains(printed, "ur bridge public-tls --new-link blog") {
		t.Fatalf("no link: %s", printed)
	}
}

// An http link publish prints the link its guests open, once and whole, where the person who published reads it.
func TestUrBridgePublicTlsPrintsTheGuestLink(t *testing.T) {
	daemon := &testUrBridgeDaemon{}
	guestLink := "https://docs.abcdefghij.sidecar.example/.well-known/ur/link?t=c3ludGhldGlj"
	cli, out, _ := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodTlsPublish, false, func(callCount int) (any, error) {
		return &sidecar.DaemonTlsPublishReply{Publish: &sidecar.DaemonTlsPublishStatus{
			Name: "tls/443/docs", Url: "https://docs.abcdefghij.sidecar.example", Audience: "link", AppMode: "http",
			Passthrough: sidecar.TlsPublishPassthrough, Serving: true,
		}, Link: guestLink}, nil
	}))
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "docs:8080", "--audience=link"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if printed := out.String(); strings.Count(printed, "link       "+guestLink+"\n") != 1 || !strings.Contains(printed, "audience   link") {
		t.Fatalf("printed %q", printed)
	}
}

// --stop ends the publish unconfirmed, the subject's own filing, and exits 1 for a name this device does not publish;
// --status lists the publishes, the certificates and a degraded CT watch.
func TestUrBridgePublicTlsStopAndStatus(t *testing.T) {
	daemon := &testUrBridgeDaemon{}
	certId := sidecar.NewId()
	notAfter := time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC)
	cli, out, stderr := startTestUrSocketCli(t,
		daemon.method(sidecar.DaemonMethodTlsUnpublish, false, func(callCount int) (any, error) {
			return &sidecar.DaemonTlsUnpublishReply{Unpublished: callCount == 1}, nil
		}),
		daemon.method(sidecar.DaemonMethodTlsStatus, false, func(callCount int) (any, error) {
			return &sidecar.DaemonTlsStatusReply{
				Publishes: []*sidecar.DaemonTlsPublishStatus{{
					Name: "tls/443/blog", Url: "https://blog.abcdefghij.sidecar.example", Audience: "public", Passthrough: sidecar.TlsPublishPassthrough, Serving: true,
					OlderTlsSessionCount: 3,
				}},
				Certificates:    []*sidecar.DaemonTlsCertificateStatus{{CertId: certId, State: "issued", NotAfterMs: notAfter.UnixMilli(), Presented: true}},
				CtWatchDegraded: true,
			}, nil
		}))
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--stop", "blog", "--port=8443", "--network=acme"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(out.String(), "unpublished  blog") {
		t.Fatalf("stdout %q", out.String())
	}
	calls, confirmed := daemon.calls()
	params := &sidecar.DaemonTlsUnpublishParams{}
	if err := json.Unmarshal(calls[0], params); err != nil || confirmed[0] || params.Host != "blog" || params.Port != 8443 || params.Network != "acme" {
		t.Fatalf("the params: %+v, confirmed %v, %v", params, confirmed, err)
	}
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--stop", "blog"}); code != urExitFailed || !strings.Contains(stderr.String(), "does not publish blog") {
		t.Fatalf("a second stop: exit %d, stderr %q", code, stderr.String())
	}
	out.Reset()
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--status"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	printed := out.String()
	for _, want := range []string{"published  https://blog.abcdefghij.sidecar.example", "audience   public",
		"older TLS  3 visitor sessions had no post-quantum protection", "certificate  " + certId.String() + "  network  issued until 2026-06-01T00:00:00Z, presented", "CT watch degraded"} {
		if !strings.Contains(printed, want) {
			t.Fatalf("no %q in: %s", want, printed)
		}
	}
}

// --sign-in, --route, --visitors-pay and --invite on the params, and each refused where it means nothing: a route,
// visitors paying or sign-in under --tcp, link or public, an invite outside invited, a route the block cannot hold.
func TestUrBridgePublicTlsParsesTheSignInFlags(t *testing.T) {
	params, err := parseUrBridgePublicTls("blog:8080", "", "", "", "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseUrBridgePublicTlsSignIn(params, true, []string{"/=required", "/api=public", "/a=b=optional"}, "ask", nil); err != nil {
		t.Fatal(err)
	}
	want := []sidecar.TlsSignInRoute{{Prefix: "/", Mode: "required"}, {Prefix: "/api", Mode: "public"}, {Prefix: "/a=b", Mode: "optional"}}
	if !params.SignIn || params.VisitorsPay != "ask" || !reflect.DeepEqual(params.Routes, want) || params.Invites != nil {
		t.Fatalf("the sign-in params %+v", params)
	}
	invited, err := parseUrBridgePublicTls("team:8080", "", "", "invited", "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := parseUrBridgePublicTlsSignIn(invited, false, nil, "", []string{"Ada@Example.com", "ada@example.com"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(invited.Invites, []string{"ada@example.com"}) || invited.Routes != nil {
		t.Fatalf("the invited params %+v", invited)
	}
	// no sign-in flag leaves the params as they were, so a plain publish sends what it did
	plain, _ := parseUrBridgePublicTls("blog:8080", "", "", "", "", false, false)
	if err := parseUrBridgePublicTlsSignIn(plain, false, nil, "", nil); err != nil || !reflect.DeepEqual(plain, &sidecar.DaemonTlsPublishParams{Host: "blog", Target: "8080"}) {
		t.Fatalf("a plain publish %+v, %v", plain, err)
	}
	cases := []struct {
		name        string
		audience    string
		tcp         bool
		signIn      bool
		routes      []string
		visitorsPay string
		invites     []string
	}{
		{name: "a route under --tcp", audience: "public", tcp: true, routes: []string{"/=required"}},
		{name: "a route under link", audience: "link", routes: []string{"/api=public"}},
		{name: "a route under public", audience: "public", routes: []string{"/api=public"}},
		{name: "visitors pay under link", audience: "link", visitorsPay: "ask"},
		{name: "visitors pay under public", audience: "public", visitorsPay: "required"},
		{name: "visitors pay under --tcp", audience: "public", tcp: true, visitorsPay: "ask"},
		{name: "sign-in under link", audience: "link", signIn: true},
		{name: "sign-in under --tcp", tcp: true, signIn: true},
		{name: "an invite under accounts", signIn: true, invites: []string{"ada@example.com"}},
		{name: "an invite under members", invites: []string{"ada@example.com"}},
		{name: "a visitors-pay mode that is none", signIn: true, visitorsPay: "sometimes"},
		{name: "a route with no mode", signIn: true, routes: []string{"/api"}},
		{name: "a route with no prefix", signIn: true, routes: []string{"=public"}},
		{name: "a route mode that is none", signIn: true, routes: []string{"/api=open"}},
		{name: "a prefix off the grammar", signIn: true, routes: []string{"api=public"}},
		{name: "a prefix with a trailing slash", signIn: true, routes: []string{"/api/=public"}},
		{name: "a prefix twice", signIn: true, routes: []string{"/api=public", "/api=required"}},
		{name: "an invite that is no email", audience: "invited", invites: []string{"not-an-email"}},
	}
	for _, c := range cases {
		params := &sidecar.DaemonTlsPublishParams{Host: "blog", Target: "8080", Audience: c.audience, Tcp: c.tcp}
		err := parseUrBridgePublicTlsSignIn(params, c.signIn, c.routes, c.visitorsPay, c.invites)
		exit, ok := err.(*urExitError)
		if !ok || exit.code != urExitUsage {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		for _, given := range append(slices.Clone(c.routes), c.invites...) {
			if strings.Contains(err.Error(), given) {
				t.Errorf("%s: the refusal echoes %q", c.name, given)
			}
		}
	}
}

// Routes and invites are printed and asked on /dev/tty; only a yes sends the publish, confirmed, with them, its
// sign-in and its visitors pay; what became of them is printed once, and the publish's sign-in lines after it.
func TestUrBridgePublicTlsAsksThenSendsTheRulesConfirmed(t *testing.T) {
	setTestUrBridgeWait(t, &urBridgeSettings{ApprovalPollInterval: time.Second, ApprovalWaitTimeout: time.Minute})
	daemon := &testUrBridgeDaemon{}
	approvalId := sidecar.NewId()
	cli, out, _ := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodTlsPublish, false, func(callCount int) (any, error) {
		if callCount < 2 {
			return &sidecar.DaemonTlsPublishReply{ApprovalId: &approvalId, Rules: sidecar.TlsSignInRulesSaved}, nil
		}
		return &sidecar.DaemonTlsPublishReply{Rules: sidecar.TlsSignInRulesUnchanged, Publish: &sidecar.DaemonTlsPublishStatus{
			Name: "tls/443/blog", Url: "https://blog.abcdefghij.sidecar.example", Audience: "accounts", AppMode: "http",
			OpenRoutes: true, VisitorPays: "ask", Passthrough: sidecar.TlsPublishPassthrough, Serving: true,
		}}, nil
	}))
	tty := &testTty{lines: []string{"y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "blog:8080", "--sign-in", "--route=/=required", "--route=/api=public",
		"--visitors-pay=ask", "--network=acme"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	printed := out.String()
	for _, want := range []string{
		"the route table of tls/443/blog in the network's config becomes:\n  /  required\n  /api  public\n",
		"rules      saved in the network's config", "audience   accounts", "open routes  yes", "visitors pay  ask",
	} {
		if !strings.Contains(printed, want) {
			t.Fatalf("no %q in: %s", want, printed)
		}
	}
	if strings.Count(printed, "rules      ") != 1 || !strings.Contains(tty.written.String(), "Write these to the network's config? [y/N]") {
		t.Errorf("the rules line or the question: %s / %s", printed, tty.written.String())
	}
	calls, confirmed := daemon.calls()
	if len(calls) != 2 || !confirmed[0] || !confirmed[1] {
		t.Fatalf("%d calls, confirmed %v", len(calls), confirmed)
	}
	params := &sidecar.DaemonTlsPublishParams{}
	if err := json.Unmarshal(calls[1], params); err != nil || !params.SignIn || params.VisitorsPay != "ask" || params.Network != "acme" ||
		!reflect.DeepEqual(params.Routes, []sidecar.TlsSignInRoute{{Prefix: "/", Mode: "required"}, {Prefix: "/api", Mode: "public"}}) {
		t.Fatalf("the params: %+v, %v", params, err)
	}
}

// No yes, or no terminal, sends nothing: the rules are the person's to confirm (D-CORE-13).
func TestUrBridgePublicTlsRulesNeedTheTerminalsYes(t *testing.T) {
	daemon := &testUrBridgeDaemon{}
	cli, out, stderr := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodTlsPublish, false, func(callCount int) (any, error) {
		return nil, errors.New("no call reaches the daemon")
	}))
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "team:8080", "--audience=invited", "--invite=ada@example.com"}); code != urExitFailed {
		t.Fatalf("a no: exit %d", code)
	}
	if !strings.Contains(stderr.String(), "not confirmed") || !strings.Contains(out.String(), "the invite list of tls/443/team") {
		t.Errorf("stdout %q, stderr %q", out.String(), stderr.String())
	}
	cli.openTty = func() (urTty, error) { return nil, os.ErrNotExist }
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "blog:8080", "--sign-in", "--route=/api=public"}); code == urExitOk {
		t.Fatalf("no terminal: exit %d", code)
	}
	if !strings.Contains(stderr.String(), "this needs a terminal") {
		t.Errorf("stderr %q", stderr.String())
	}
	if calls, _ := daemon.calls(); len(calls) != 0 {
		t.Fatalf("%d calls sent unconfirmed", len(calls))
	}
}

// --sign-in alone names no rule, so nothing is asked and the call goes unconfirmed, the gate asking the person.
func TestUrBridgePublicTlsSignInAloneAsksNothing(t *testing.T) {
	daemon := &testUrBridgeDaemon{}
	cli, out, _ := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodTlsPublish, false, func(callCount int) (any, error) {
		return &sidecar.DaemonTlsPublishReply{Publish: &sidecar.DaemonTlsPublishStatus{
			Name: "tls/443/blog", Url: "https://blog.abcdefghij.sidecar.example", Audience: "accounts", AppMode: "http",
			VisitorPays: "off", Passthrough: sidecar.TlsPublishPassthrough, Serving: true,
		}}, nil
	}))
	cli.openTty = func() (urTty, error) {
		t.Error("the terminal was asked")
		return nil, os.ErrNotExist
	}
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "blog:8080", "--sign-in"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	calls, confirmed := daemon.calls()
	params := &sidecar.DaemonTlsPublishParams{}
	if len(calls) != 1 || confirmed[0] || json.Unmarshal(calls[0], params) != nil || !params.SignIn || params.Routes != nil || params.Invites != nil {
		t.Fatalf("the call %s, confirmed %v", calls, confirmed)
	}
	if !strings.Contains(out.String(), "open routes  no") || strings.Contains(out.String(), "rules      ") {
		t.Errorf("printed %s", out.String())
	}
}

// On a device that is no config writer the daemon saves nothing and publishes: ur says an admin's device must set the
// rules, and that every route requires sign-in until then, and exits 0.
func TestUrBridgePublicTlsOnANonWriterSaysAnAdminMustSetThem(t *testing.T) {
	daemon := &testUrBridgeDaemon{}
	cli, out, _ := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodTlsPublish, false, func(callCount int) (any, error) {
		return &sidecar.DaemonTlsPublishReply{Rules: sidecar.TlsSignInRulesNotConfigWriter, Publish: &sidecar.DaemonTlsPublishStatus{
			Name: "tls/443/blog", Url: "https://blog.abcdefghij.sidecar.example", Audience: "accounts", AppMode: "http",
			OpenRoutes: true, VisitorPays: "off", Passthrough: sidecar.TlsPublishPassthrough, Serving: true,
		}}, nil
	}))
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "blog:8080", "--sign-in", "--route=/api=public"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	printed := out.String()
	for _, want := range []string{
		"warning: this device is no config writer, so the routes and invites were not saved: an admin's device must set them (ur bridge public-tls --rules blog there, or the app); until then every route requires sign-in",
		"published  https://blog.abcdefghij.sidecar.example",
	} {
		if !strings.Contains(printed, want) {
			t.Fatalf("no %q in: %s", want, printed)
		}
	}
}

// Where the person's role is why, ur says whom to ask, never that the device is no config writer, and still publishes.
func TestUrBridgePublicTlsUnderARoleThatSetsNoRulesSaysWhomToAsk(t *testing.T) {
	daemon := &testUrBridgeDaemon{}
	cli, out, _ := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodTlsPublish, false, func(callCount int) (any, error) {
		return &sidecar.DaemonTlsPublishReply{Rules: sidecar.TlsSignInRulesNotConfigWriter, RoleRefused: true, Publish: &sidecar.DaemonTlsPublishStatus{
			Name: "tls/443/blog", Url: "https://blog.abcdefghij.sidecar.example", Audience: "accounts", AppMode: "http",
			OpenRoutes: true, VisitorPays: "off", Passthrough: sidecar.TlsPublishPassthrough, Serving: true,
		}}, nil
	}))
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "blog:8080", "--sign-in", "--route=/api=public"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	printed := out.String()
	if !strings.Contains(printed, "warning: "+urAclPolicyRoleText+" The routes and invites were not saved") ||
		strings.Contains(printed, "config writer") || !strings.Contains(printed, "published  https://blog.abcdefghij.sidecar.example") {
		t.Errorf("printed %s", printed)
	}
}

// --rules sets the routes and invites alone through the two Confirm methods, after the person's yes, and says when the
// grant must ask for open routes; a non-writer exits 1 having saved nothing; nothing to set is a usage error.
func TestUrBridgePublicTlsRulesAlone(t *testing.T) {
	daemon := &testUrBridgeDaemon{}
	writer, roleRefused := true, false
	cli, out, stderr := startTestUrSocketCli(t,
		daemon.method(sidecar.DaemonMethodTlsSetRoutes, true, func(callCount int) (any, error) {
			if !writer {
				return &sidecar.TlsSignInRulesResult{Rules: sidecar.TlsSignInRulesNotConfigWriter, RoleRefused: roleRefused}, nil
			}
			return &sidecar.TlsSignInRulesResult{Rules: sidecar.TlsSignInRulesSaved, GrantNeeded: true}, nil
		}),
		daemon.method(sidecar.DaemonMethodTlsSetInvites, true, func(callCount int) (any, error) {
			return &sidecar.TlsSignInRulesResult{Rules: sidecar.TlsSignInRulesSaved}, nil
		}),
		// another device publishes the name
		daemon.method(sidecar.DaemonMethodTlsStatus, false, func(callCount int) (any, error) {
			return &sidecar.DaemonTlsStatusReply{}, nil
		}),
	)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--rules", "blog", "--port=8443", "--route=/=required",
		"--route=/docs=optional", "--route=/api=public", "--invite=Ada@Example.com", "--invite=ben@example.com", "--network=acme"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(out.String(), "rules      saved in the network's config") || !strings.Contains(out.String(), "note: the name's grant carries no open routes") {
		t.Errorf("printed %s", out.String())
	}
	calls, confirmed := daemon.calls()
	if len(calls) != 3 || !confirmed[0] || !confirmed[1] || confirmed[2] {
		t.Fatalf("%d calls, confirmed %v", len(calls), confirmed)
	}
	routes := &sidecar.DaemonTlsSetRoutesParams{}
	invites := &sidecar.DaemonTlsSetInvitesParams{}
	if json.Unmarshal(calls[0], routes) != nil || routes.Name != "tls/8443/blog" || routes.Network != "acme" ||
		!reflect.DeepEqual(routes.Routes, []sidecar.TlsSignInRoute{{Prefix: "/", Mode: "required"}, {Prefix: "/docs", Mode: "optional"}, {Prefix: "/api", Mode: "public"}}) {
		t.Errorf("set_routes %s", calls[0])
	}
	if json.Unmarshal(calls[1], invites) != nil || invites.Name != "tls/8443/blog" || !reflect.DeepEqual(invites.Invites, []string{"ada@example.com", "ben@example.com"}) {
		t.Errorf("set_invites %s", calls[1])
	}
	writer = false
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--rules", "blog", "--route=/docs=optional"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), "no config writer") {
		t.Errorf("a non-writer: exit %d, %s", code, stderr.String())
	}
	roleRefused = true
	stderr.Reset()
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--rules", "blog", "--route=/docs=optional"}); code != urExitFailed ||
		!strings.Contains(stderr.String(), urAclPolicyRoleText+" Nothing was saved") || strings.Contains(stderr.String(), "config writer") {
		t.Errorf("a role that sets none: exit %d, %s", code, stderr.String())
	}
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--rules", "blog"}); code != urExitUsage {
		t.Errorf("nothing to set: exit %d", code)
	}
}

// --status prints each publish's routes as --route spells them, its invites' count, open routes and visitors pay, and
// says when the table opens a route the grant does not; a link publish prints none of them.
func TestUrBridgePublicTlsStatusShowsTheSignIn(t *testing.T) {
	daemon := &testUrBridgeDaemon{}
	cli, out, stderr := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodTlsStatus, false, func(callCount int) (any, error) {
		return &sidecar.DaemonTlsStatusReply{Publishes: []*sidecar.DaemonTlsPublishStatus{
			{Name: "tls/443/blog", Url: "https://blog.abcdefghij.sidecar.example", Audience: "invited", AppMode: "http", VisitorPays: "required",
				Routes: []sidecar.TlsSignInRoute{{Prefix: "/", Mode: "required"}, {Prefix: "/api", Mode: "public"}}, InviteCount: 2,
				Passthrough: sidecar.TlsPublishPassthrough, Serving: true},
			{Name: "tls/5671/db", Url: "db.abcdefghij.sidecar.example:5671", Audience: "link", AppMode: "raw", VisitorPays: "off",
				Passthrough: sidecar.TlsPublishPassthrough, Serving: true},
		}}, nil
	}))
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--status"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	printed := out.String()
	for _, want := range []string{
		"routes     /=required /api=public", "invites    2", "open routes  no", "visitors pay  required",
		"note: this publish has no open routes yet. ur bridge public-tls --rules blog --route=/=required --route=/api=public opens them, or finishes an opening that was cut off\n",
	} {
		if !strings.Contains(printed, want) {
			t.Fatalf("no %q in: %s", want, printed)
		}
	}
	if strings.Count(printed, "open routes  ") != 1 || strings.Count(printed, "visitors pay  ") != 1 {
		t.Errorf("the link publish printed sign-in lines: %s", printed)
	}
}

// One name that this device's daemon publishes, or doesn't, and what --rules asks of it.
type testUrNameDaemon struct {
	stateLock sync.Mutex
	// what the daemon answers
	publish     *sidecar.DaemonTlsPublishStatus
	rules       *sidecar.TlsSignInRulesResult
	setSignIn   func(callCount int) (any, error)
	signInCount int
	// the methods called, in order, each confirmed one with a !
	names   []string
	signIns []*sidecar.DaemonTlsSetSignInParams
	invites []json.RawMessage
}

func (self *testUrNameDaemon) methods() []*sidecar.DaemonMethod {
	method := func(name string, confirm bool, answer func(call *sidecar.DaemonCall) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			called := name
			if call.Confirmed {
				called += "!"
			}
			self.names = append(self.names, called)
			return answer(call)
		}}
	}
	return []*sidecar.DaemonMethod{
		method(sidecar.DaemonMethodTlsSetRoutes, true, func(call *sidecar.DaemonCall) (any, error) { return self.rules, nil }),
		method(sidecar.DaemonMethodTlsSetInvites, true, func(call *sidecar.DaemonCall) (any, error) {
			self.invites = append(self.invites, append(json.RawMessage{}, call.Params...))
			return self.rules, nil
		}),
		method(sidecar.DaemonMethodTlsStatus, false, func(call *sidecar.DaemonCall) (any, error) {
			reply := &sidecar.DaemonTlsStatusReply{}
			if self.publish != nil {
				reply.Publishes = append(reply.Publishes, self.publish)
			}
			return reply, nil
		}),
		method(sidecar.DaemonMethodTlsSetSignIn, true, func(call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonTlsSetSignInParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			self.signIns = append(self.signIns, params)
			self.signInCount += 1
			return self.setSignIn(self.signInCount)
		}),
	}
}

func testUrNameUp(audience string, routes ...sidecar.TlsSignInRoute) *sidecar.DaemonTlsPublishStatus {
	return &sidecar.DaemonTlsPublishStatus{
		Name: "tls/443/blog", Url: "https://blog.abcdefghij.sidecar.example", GrantId: "0a0b", Audience: audience, AppMode: "http",
		VisitorPays: "ask", Routes: routes, Passthrough: sidecar.TlsPublishPassthrough, Serving: true,
	}
}

// --rules on the device that publishes the name opens a route while the name stays up (BR5; owner decision 1528): the
// table is saved first, then the grant is asked anew with open routes and the publish's own audience and visitors pay,
// after its own approval. Nothing is published or ended.
func TestUrBridgePublicTlsRulesOpenARouteWhileTheNameIsUp(t *testing.T) {
	waits := setTestUrBridgeWait(t, &urBridgeSettings{ApprovalPollInterval: time.Second, ApprovalWaitTimeout: time.Minute})
	approvalId := sidecar.NewId()
	opened := testUrNameUp("invited")
	opened.OpenRoutes = true
	daemon := &testUrNameDaemon{
		publish: testUrNameUp("invited"),
		rules:   &sidecar.TlsSignInRulesResult{Rules: sidecar.TlsSignInRulesSaved, GrantNeeded: true},
		setSignIn: func(callCount int) (any, error) {
			if callCount < 3 {
				return &sidecar.DaemonTlsSetSignInReply{ApprovalId: &approvalId}, nil
			}
			return &sidecar.DaemonTlsSetSignInReply{Publish: opened}, nil
		},
	}
	cli, out, stderr := startTestUrSocketCli(t, daemon.methods()...)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--rules", "blog", "--route=/=required", "--route=/docs=public",
		"--network=acme"}); code != urExitOk {
		t.Fatalf("exit %d: %s%s", code, out.String(), stderr.String())
	}
	if want := []string{"tls.set_routes!", "tls.status", "tls.set_sign_in!", "tls.set_sign_in!", "tls.set_sign_in!"}; !reflect.DeepEqual(daemon.names, want) {
		t.Fatalf("called %v", daemon.names)
	}
	for _, params := range daemon.signIns {
		if want := (sidecar.DaemonTlsSetSignInParams{Network: "acme", Name: "tls/443/blog", Audience: "invited", VisitorPays: "ask", OpenRoutes: true}); *params != want {
			t.Errorf("asked %+v", params)
		}
	}
	printed := out.String()
	for _, want := range []string{
		"let visitors in without signing in. If tls/443/blog has open routes already, these open at once, without another question", "  /docs  public\n", "rules      saved in the network's config",
		"open routes  yes; https://blog.abcdefghij.sidecar.example stayed up",
	} {
		if !strings.Contains(printed, want) {
			t.Errorf("no %q in: %s", want, printed)
		}
	}
	if *waits != 2 || strings.Count(printed, approvalId.String()) != 1 || strings.Contains(printed, "note:") {
		t.Errorf("%d waits, printed %s", *waits, printed)
	}
}

// An opening that fails says that nothing is open only where that is certain: the approval is waited for still, or the
// daemon refused before any grant stood. Otherwise the routes may be open, and the command says so.
func TestUrBridgePublicTlsRulesThatDontOpenSayWhatIsCertain(t *testing.T) {
	approvalId := sidecar.NewId()
	answers := func(err error) func(callCount int) (any, error) {
		return func(callCount int) (any, error) { return nil, err }
	}
	refused := func(reason error) error { return fmt.Errorf("%w: %w", sidecar.ErrTlsRefileRefused, reason) }
	for name, test := range map[string]struct {
		setSignIn func(callCount int) (any, error)
		// the network's rules open the name's routes already
		granted bool
		closed  bool
	}{
		"still pending": {setSignIn: func(callCount int) (any, error) {
			return &sidecar.DaemonTlsSetSignInReply{ApprovalId: &approvalId}, nil
		}, closed: true},
		"denied":                  {setSignIn: answers(sidecar.ErrApprovalDenied), closed: true},
		"not done":                {setSignIn: answers(fmt.Errorf("a grant: %w", sidecar.ErrSidecarEffectNotDone)), closed: true},
		"refused":                 {setSignIn: answers(refused(errors.New("a standing grant"))), closed: true},
		"refused, though granted": {setSignIn: answers(refused(errors.New("another grant"))), granted: true},
		"changed once it stood":   {setSignIn: answers(refused(sidecar.ErrTlsRefileChanged))},
		"not in the engine yet":   {setSignIn: answers(sidecar.ErrTlsPublishUnavailable)},
		"a grant, but none opened": {setSignIn: func(callCount int) (any, error) {
			return &sidecar.DaemonTlsSetSignInReply{Publish: testUrNameUp("accounts")}, nil
		}},
		"nothing back": {setSignIn: func(callCount int) (any, error) { return &sidecar.DaemonTlsSetSignInReply{}, nil }},
		"lost once it was approved": {setSignIn: func(callCount int) (any, error) {
			if callCount == 1 {
				return &sidecar.DaemonTlsSetSignInReply{ApprovalId: &approvalId}, nil
			}
			return nil, sidecar.ErrTlsPublishUnavailable
		}},
	} {
		t.Run(name, func(t *testing.T) {
			setTestUrBridgeWait(t, &urBridgeSettings{ApprovalPollInterval: time.Second, ApprovalWaitTimeout: 2 * time.Second})
			daemon := &testUrNameDaemon{
				publish:   testUrNameUp("accounts"),
				rules:     &sidecar.TlsSignInRulesResult{Rules: sidecar.TlsSignInRulesUnchanged, GrantNeeded: !test.granted},
				setSignIn: test.setSignIn,
			}
			cli, out, _ := startTestUrSocketCli(t, daemon.methods()...)
			cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
			if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--rules", "blog", "--route=/docs=public"}); code == urExitOk {
				t.Fatalf("exit %d: %s", code, out.String())
			}
			if strings.Contains(out.String(), "nothing is open yet, so every route requires sign-in") != test.closed ||
				strings.Contains(out.String(), "routes may be open now") == test.closed || strings.Contains(out.String(), "open routes  yes") {
				t.Errorf("printed %s", out.String())
			}
		})
	}
}

// An opening whose answer was lost left the network's rules with the grant and this publish without it. The same
// command asks the daemon again, which takes the grant up, though no grant is needed any more.
func TestUrBridgePublicTlsRulesFinishAnOpeningWhoseAnswerWasLost(t *testing.T) {
	opened := testUrNameUp("accounts")
	opened.OpenRoutes = true
	daemon := &testUrNameDaemon{
		publish:   testUrNameUp("accounts"),
		rules:     &sidecar.TlsSignInRulesResult{Rules: sidecar.TlsSignInRulesUnchanged},
		setSignIn: func(callCount int) (any, error) { return &sidecar.DaemonTlsSetSignInReply{Publish: opened}, nil },
	}
	cli, out, stderr := startTestUrSocketCli(t, daemon.methods()...)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--rules", "blog", "--route=/docs=public"}); code != urExitOk {
		t.Fatalf("exit %d: %s%s", code, out.String(), stderr.String())
	}
	if want := []string{"tls.set_routes!", "tls.status", "tls.set_sign_in!"}; !reflect.DeepEqual(daemon.names, want) || !strings.Contains(out.String(), "open routes  yes") {
		t.Errorf("called %v, printed %s", daemon.names, out.String())
	}
}

// The command that --status spells out to copy never holds a prefix that a shell would read as more than a word: the
// prefixes are the network's config's, whoever wrote it.
func TestUrBridgePublicTlsSpellsNoCommandThatAShellReadsOtherwise(t *testing.T) {
	for prefix, spelled := range map[string]bool{
		"/docs/v1.2": true,
		"/a;touch x": false, "/$(id)": false, "/`id`": false, "/a|sh": false, "/a&b": false, "/it's;id;'": false, "/a b": false, "/a\u202eb": false,
	} {
		command := urBridgePublicTlsRulesCommand(testUrNameUp("accounts", sidecar.TlsSignInRoute{Prefix: "/", Mode: "required"}, sidecar.TlsSignInRoute{Prefix: prefix, Mode: "public"}))
		if spelled && command != "ur bridge public-tls --rules blog --route=/=required --route="+prefix+"=public" {
			t.Errorf("%q: %s", prefix, command)
		}
		if !spelled && (strings.Contains(command, prefix) || !strings.Contains(command, "--rules <host>")) {
			t.Errorf("%q is in a command to copy: %s", prefix, command)
		}
	}
}

// Nothing but the table is written where this device has no publish that a change of sign-in can open: another device's
// name, a standing grant, a raw one, or an audience that signs nobody in. Nor where the table opens nothing.
func TestUrBridgePublicTlsRulesAskNoGrantWhereNoneCanOpen(t *testing.T) {
	standing, raw, other, open := testUrNameUp("accounts"), testUrNameUp("accounts"), testUrNameUp("accounts"), testUrNameUp("accounts")
	standing.GrantId, raw.AppMode, other.Name, open.OpenRoutes = "", "raw", "tls/8443/blog", true
	for name, test := range map[string]struct {
		publish     *sidecar.DaemonTlsPublishStatus
		route       string
		grantNeeded bool
		names       []string
	}{
		"not here":      {route: "/docs=public", grantNeeded: true, names: []string{"tls.set_routes!", "tls.status"}},
		"standing":      {publish: standing, route: "/docs=public", grantNeeded: true, names: []string{"tls.set_routes!", "tls.status"}},
		"raw":           {publish: raw, route: "/docs=public", grantNeeded: true, names: []string{"tls.set_routes!", "tls.status"}},
		"another port":  {publish: other, route: "/docs=public", grantNeeded: true, names: []string{"tls.set_routes!", "tls.status"}},
		"public":        {publish: testUrNameUp("public"), route: "/docs=public", grantNeeded: true, names: []string{"tls.set_routes!", "tls.status"}},
		"open already":  {publish: open, route: "/docs=public", names: []string{"tls.set_routes!", "tls.status"}},
		"open there":    {route: "/docs=public", names: []string{"tls.set_routes!", "tls.status"}},
		"opens nothing": {publish: testUrNameUp("accounts"), route: "/docs=required", names: []string{"tls.set_routes!"}},
	} {
		t.Run(name, func(t *testing.T) {
			daemon := &testUrNameDaemon{
				publish:   test.publish,
				rules:     &sidecar.TlsSignInRulesResult{Rules: sidecar.TlsSignInRulesSaved, GrantNeeded: test.grantNeeded},
				setSignIn: func(callCount int) (any, error) { return nil, errors.New("no grant is asked") },
			}
			cli, out, stderr := startTestUrSocketCli(t, daemon.methods()...)
			cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
			if code := cli.main(context.Background(), []string{"ur", "bridge", "public-tls", "--rules", "blog", "--route=" + test.route}); code != urExitOk {
				t.Fatalf("exit %d: %s%s", code, out.String(), stderr.String())
			}
			if !reflect.DeepEqual(daemon.names, test.names) || strings.Contains(out.String(), "note: the name's grant carries no open routes") != test.grantNeeded {
				t.Errorf("called %v, printed %s", daemon.names, out.String())
			}
			here := test.publish != nil && test.publish.Name == "tls/443/blog"
			if test.grantNeeded && strings.Contains(out.String(), "stop the name and publish it again") != here {
				t.Errorf("printed %s", out.String())
			}
		})
	}
}

// The device that publishes the name may be no config writer: once an admin's device has saved the table it opens the
// routes here, and any other table is refused as before, whoever publishes the name.
func TestUrBridgePublicTlsRulesOpenHereWhatAnAdminSaved(t *testing.T) {
	opened := testUrNameUp("accounts")
	opened.OpenRoutes = true
	table := []sidecar.TlsSignInRoute{{Prefix: "/docs", Mode: "public"}, {Prefix: "/", Mode: "required"}}
	for name, test := range map[string]struct {
		publish *sidecar.DaemonTlsPublishStatus
		flags   []string
		opens   bool
	}{
		"the same table":       {publish: testUrNameUp("accounts", table...), flags: []string{"--route=/docs=public"}, opens: true},
		"another table":        {publish: testUrNameUp("accounts", table...), flags: []string{"--route=/docs=public", "--route=/api=public"}},
		"not here":             {flags: []string{"--route=/docs=public"}},
		"with the invitations": {publish: testUrNameUp("invited", table...), flags: []string{"--route=/docs=public", "--no-invites"}},
	} {
		t.Run(name, func(t *testing.T) {
			daemon := &testUrNameDaemon{
				publish:   test.publish,
				rules:     &sidecar.TlsSignInRulesResult{Rules: sidecar.TlsSignInRulesNotConfigWriter, RoleRefused: true},
				setSignIn: func(callCount int) (any, error) { return &sidecar.DaemonTlsSetSignInReply{Publish: opened}, nil },
			}
			cli, out, stderr := startTestUrSocketCli(t, daemon.methods()...)
			cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
			code := cli.main(context.Background(), append([]string{"ur", "bridge", "public-tls", "--rules", "blog"}, test.flags...))
			if (code == urExitOk) != test.opens || (len(daemon.signIns) == 1) != test.opens || strings.Contains(out.String(), "open routes  yes") != test.opens {
				t.Errorf("exit %d, called %v: %s%s", code, daemon.names, out.String(), stderr.String())
			}
			if !test.opens && !strings.Contains(stderr.String(), urAclPolicyRoleText+" Nothing was saved") {
				t.Errorf("said %s", stderr.String())
			}
		})
	}
}

// --no-invites sends an empty list, the last invitation with it, on the person's yes alone, and takes no --invite.
func TestUrBridgePublicTlsNoInvitesEmptiesTheList(t *testing.T) {
	daemon := &testUrNameDaemon{rules: &sidecar.TlsSignInRulesResult{Rules: sidecar.TlsSignInRulesSaved}}
	cli, out, stderr := startTestUrSocketCli(t, daemon.methods()...)
	answer := "n"
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{answer}}, nil }
	args := []string{"ur", "bridge", "public-tls", "--rules", "blog", "--no-invites"}
	if code := cli.main(context.Background(), args); code != urExitFailed || len(daemon.names) != 0 {
		t.Fatalf("a no: exit %d, called %v", code, daemon.names)
	}
	if code := cli.main(context.Background(), append(args, "--invite=ada@example.com")); code != urExitUsage || len(daemon.names) != 0 {
		t.Fatalf("with an invitation: exit %d, called %v", code, daemon.names)
	}
	answer = "y"
	if code := cli.main(context.Background(), args); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(out.String(), "the invite list of tls/443/blog in the network's config becomes empty: nobody can sign in under --audience invited then. Optional and public routes stay open\n") {
		t.Errorf("printed %s", out.String())
	}
	if !reflect.DeepEqual(daemon.names, []string{"tls.set_invites!"}) || len(daemon.invites) != 1 || !strings.Contains(string(daemon.invites[0]), `"invites":[]`) {
		t.Errorf("called %v with %s", daemon.names, daemon.invites)
	}
}
