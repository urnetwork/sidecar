package scriptevs

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/curl"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
	"github.com/urnetwork/sidecar/urbash"
)

// The way out to the fake web, whose private addresses are refused as the egress refuses them.
type testWebSession struct{ web *computetest.FakeWeb }

func (self *testWebSession) check(addrs []netip.Addr) error {
	for _, addr := range addrs {
		if !self.web.StandsForPublic(addr) {
			return &sidecar.SidecarEgressError{Code: sidecar.SidecarEgressCodeAddressRefused}
		}
	}
	return nil
}

func (self *testWebSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, self.check([]netip.Addr{addr})
	}
	addrs, err := self.web.Resolve(ctx, host)
	if err != nil {
		return nil, &sidecar.SidecarEgressError{Code: sidecar.SidecarEgressCodeNoSuchHost, Err: err}
	}
	return addrs, self.check(addrs)
}

func (self *testWebSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if err := self.check(addrs); err != nil {
		return nil, err
	}
	return self.web.DialPinned(ctx, host, int(port), addrs)
}

func (*testWebSession) Close() error { return nil }

// A script's curl over the fake web, with /tmp in memory.
type testWeb struct {
	t        *testing.T
	web      *computetest.FakeWeb
	sender   *WebSender
	settings *curl.Settings
	files    bash.Files

	stateLock sync.Mutex
	// What api.example was sent: its method, its path and its body.
	sent []string
}

func newTestWeb(t *testing.T) *testWeb {
	t.Helper()
	web, err := computetest.NewFakeWeb(nil, "script curl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(web.Close)
	client, err := sidecar.NewFetchClient(&sidecar.FetchClientArgs{RootCAs: web.RootCAs(), Clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart())})
	if err != nil {
		t.Fatal(err)
	}
	world := &testWeb{t: t, web: web, settings: curl.DefaultSettings(), files: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now)}
	world.sender = &WebSender{Exchange: func(ctx context.Context, request *sidecar.WebRequest) (*sidecar.WebAnswer, error) {
		return client.Exchange(ctx, request, &sidecar.WebExchangeArgs{Open: func(context.Context) (sidecar.FetchSession, error) { return &testWebSession{web: web}, nil }})
	}}
	web.AddSite(&computetest.FakeWebSite{Name: "api.example", Answers: [][]netip.Addr{{netip.MustParseAddr("203.0.113.99")}}, Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.sent = append(world.sent, request.Method+" "+request.URL.Path+" "+strings.Join(request.TransferEncoding, "")+" "+string(body))
		_, _ = io.WriteString(writer, "kept\n")
	})})
	return world
}

// Runs a script whose only way out is the world's.
func (self *testWeb) run(script string) (status int, stdout string, stderr string) {
	self.t.Helper()
	out, said := &strings.Builder{}, &strings.Builder{}
	status, err := urbash.Run(self.t.Context(), &urbash.Args{Temporary: self.files, Evs: &Evs{Call: (&testRun{t: self.t}).files}, Dir: "/tmp", Now: time.Now,
		Commands: map[string]bash.Command{"curl": urbash.CurlCommand(&urbash.CurlArgs{Sender: self.sender, Settings: self.settings})}, Stdout: out, Stderr: said}, script)
	if err != nil {
		self.t.Fatal(err)
	}
	return status, out.String(), said.String()
}

// Curl goes where the way out lets it, at each redirect anew, and says in one line what it doesn't open.
func TestCurlOverTheWayOut(t *testing.T) {
	world := newTestWeb(t)
	const inside = " leads to this computer or a private network, and curl here opens public addresses alone. Your network's own programs are at https://<name>.<network>.ur.network\n"
	for _, each := range []struct {
		script string
		status int
		stdout string
		stderr string
	}{
		{script: "curl -sSL https://site.example/redirect/other | grep -o Another.site.s.page", stdout: "Another site's page\n"},
		{script: "curl -sS -o /tmp/a.html -w '%{http_code} %{num_redirects} %{remote_ip}\\n' https://other.example/; wc -l < /tmp/a.html", stdout: "200 0 "},
		{script: "curl -sSL https://site.example/redirect/private", status: 9, stderr: "curl: (9) 10.0.0.5" + inside},
		{script: "curl -sSL https://site.example/redirect/private-name", status: 9, stderr: "curl: (9) internal.example" + inside},
		{script: "curl -sSL https://site.example/redirect/metadata", status: 9, stderr: "curl: (9) 169.254.169.254" + inside},
		{script: "curl -sS http://127.0.0.1/", status: 9, stderr: "curl: (9) 127.0.0.1" + inside},
		{script: "curl -sS -o /dev/null https://rebind.example/ && curl -sS https://rebind.example/", status: 9, stderr: "curl: (9) rebind.example" + inside},
		{script: "curl -sS http://nobody.example/", status: 6, stderr: "curl: (6) Could not resolve host: nobody.example\n"},
		{script: "curl -sS http://site.example:25/", status: 9, stderr: "curl: (9) port 25 isn't open to curl here. 80, 443 and most of those from 1024 on are\n"},
		{script: "curl -sS http://site.example:8080/ 2>&1 | sed 's/after [0-9]* ms/after N ms/'", stdout: "curl: (7) Failed to connect to site.example port 8080 after N ms: Could not connect to server\n"},
	} {
		status, stdout, stderr := world.run(each.script)
		if status != each.status || !strings.HasPrefix(stdout, each.stdout) || each.stdout == "" && stdout != "" || stderr != each.stderr {
			t.Errorf("%s\nended with %d and %q %q", each.script, status, stdout, stderr)
		}
	}
	if dials := world.web.NonPublicDials(); len(dials) != 0 {
		t.Errorf("a private address was dialed: %+v", dials[0])
	}
}

// What a call signs in with stays with the host that it is for, however it is given.
func TestCurlKeepsCredentialsAtTheirHost(t *testing.T) {
	world := newTestWeb(t)
	for _, words := range []string{"-u kiln:pw", "-H 'Authorization: Bearer kiln'", "--oauth2-bearer kiln", "-b kiln=1", "-H 'Cookie: kiln=1'"} {
		before := len(world.web.Requests())
		if status, _, stderr := world.run("curl -sSL -o /dev/null " + words + " https://site.example/redirect/other"); status != 0 {
			t.Fatalf("%s: %d %s", words, status, stderr)
		}
		requests := world.web.Requests()[before:]
		if len(requests) != 2 || requests[0].Header.Get("Authorization")+requests[0].Header.Get("Cookie") == "" || requests[1].Host != "other.example" ||
			requests[1].Header.Get("Authorization")+requests[1].Header.Get("Cookie") != "" {
			t.Errorf("%s: %d requests, the last with %v", words, len(requests), requests[len(requests)-1].Header)
		}
	}
}

// A small answer that unpacks to a large one ends at the limit, and says so.
func TestCurlEndsACompressionBomb(t *testing.T) {
	world := newTestWeb(t)
	world.settings.BodyByteCount = 1024 * 1024
	status, stdout, stderr := world.run("curl -sS --compressed -o /tmp/a https://site.example/bomb/gzip; echo $?; wc -c < /tmp/a")
	lines := strings.Fields(stdout)
	if status != 0 || len(lines) != 2 || !slices.Contains([]string{"23", "63"}, lines[0]) || stderr == "" || strings.Count(stderr, "\n") != 1 {
		t.Errorf("%q %q", stdout, stderr)
	}
}

// What a call sends arrives whole: from a word, a file or a pipe, as chunks where only the pipe knows its end, and with its
// size where the way out has to see it first.
func TestCurlSendsOverTheWayOut(t *testing.T) {
	world := newTestWeb(t)
	const script = "curl -sS -d a=b --data-urlencode 'c= d' https://api.example/form && printf 'one\\ntwo\\n' > /tmp/f && curl -sS -T /tmp/f https://api.example/f && " +
		"printf 'piped' | curl -sS -T - https://api.example/p && curl -sS -X DELETE https://api.example/f"
	want := []string{"POST /form  a=b&c=+d", "PUT /f  one\ntwo\n", "PUT /p chunked piped", "DELETE /f  "}
	if status, stdout, stderr := world.run(script); status != 0 || stdout != strings.Repeat("kept\n", 4) || !slices.Equal(world.sent, want) {
		t.Errorf("%d %q %q sent %q", status, stdout, stderr, world.sent)
	}
	world.sent, want[2] = nil, "PUT /p  piped"
	world.sender.HoldsBody, world.sender.BodyMostByteCount = true, 16
	if status, _, stderr := world.run(script); status != 0 || !slices.Equal(world.sent, want) {
		t.Errorf("held: %d %q sent %q", status, stderr, world.sent)
	}
	world.sent = nil
	if status, _, stderr := world.run("printf '%032d' 1 | curl -sS -T - https://api.example/p"); status != 25 || !strings.HasPrefix(stderr, "curl: (25) more than ") || len(world.sent) != 0 {
		t.Errorf("too much: %d %q sent %q", status, stderr, world.sent)
	}
}

// An agent's curl goes by its run's way: each request is the run's to decide, a redirect too, with its body whole. What the
// run refuses is said in its words, and no option gives more redirects than a fetch follows.
func TestShellCurlGoesByItsRun(t *testing.T) {
	sent, run := []string{}, &testRun{t: t, notesId: sidecar.NewId()}
	run.web = func(ctx context.Context, request *sidecar.WebRequest) (*sidecar.WebAnswer, error) {
		body := []byte{}
		if request.Body != nil {
			body, _ = io.ReadAll(request.Body)
		}
		line := request.Method + " " + request.Address() + " " + string(body)
		if request.IsRedirect {
			line += "(redirect)"
		}
		sent = append(sent, line)
		if !slices.Contains(request.Headers, "User-Agent: curl/8.14.1 test") {
			t.Errorf("sent with %q", request.Headers)
		}
		answer := "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n"
		if request.Target == "/loop" {
			answer = "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n"
		} else if request.Target == "/off" {
			return nil, &sidecar.FetchError{Code: sidecar.FetchCodeDenied, Message: "nobody is here to allow this request, so it wasn't sent"}
		}
		stream := io.Reader(strings.NewReader(answer))
		if code := map[string]string{"/long": sidecar.FetchCodeTooLarge, "/late": sidecar.FetchCodeTimeout}[request.Target]; code != "" {
			stream = io.MultiReader(strings.NewReader("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nok\n"), iotest.ErrReader(&sidecar.FetchError{Code: code, Message: "no more of it"}))
		}
		return &sidecar.WebAnswer{Stream: io.NopCloser(stream)}, nil
	}
	for _, each := range []struct {
		script string
		status int
		stdout string
		stderr string
		sent   []string
	}{
		{"curl -s http://api.example/a", 0, "ok\n", "", []string{"GET http://api.example/a "}},
		{"printf 'a=1' | curl -s -d @- http://api.example/a > /tmp/a; wc -l < /tmp/a", 0, "1\n", "", []string{"POST http://api.example/a a=1"}},
		{"printf 'a=1' | curl -s -T - http://api.example/a", 0, "ok\n", "", []string{"PUT http://api.example/a a=1"}},
		{"printf '%1048577s' | curl -sS -T - http://api.example/a", 25, "", "curl: (25) more than 1 MB, which is the most that you can send in one request. Send it in parts\n", nil},
		{"curl -sSL --max-redirs 9 http://api.example/loop", 47, "", "curl: (47) Maximum (2) redirects followed\n", []string{"GET http://api.example/loop ", "GET http://api.example/loop (redirect)", "GET http://api.example/loop (redirect)"}},
		{"curl -sS http://api.example/long", 63, "ok\n", "curl: (63) no more of it\n", []string{"GET http://api.example/long "}},
		{"curl -sS http://api.example/late", 28, "ok\n", "curl: (28) no more of it\n", []string{"GET http://api.example/late "}},
		{"ur curl -s http://api.example/a", 0, "ok\n", "", []string{"GET http://api.example/a "}},
		{"ur curl --network=work http://api.example/a", 1, "", "ur: curl: a script's requests go by the script's own network. Leave --network out\n", nil},
		{"curl -sSk http://api.example/a", 9, "", "curl: (9) " + curl.InsecureText + "\n", nil},
		{"curl -s -d @ur://plum-home/notes/a.txt http://api.example/a", 0, "ok\n", "", []string{"POST http://api.example/a wicklamp"}},
		{"curl -s -d @ur://notes/a.txt http://api.example/a", 0, "ok\n", "", []string{"POST http://api.example/a wicklamp"}},
		{"curl -s -d @/notes/a.txt http://api.example/a", 0, "ok\n", "", []string{"POST http://api.example/a wicklamp"}},
		{"curl -s -d @evs/notes/a.txt http://api.example/a", 0, "ok\n", "", []string{"POST http://api.example/a wicklamp"}},
		{"curl -sS -d @ur://work/notes/a.txt http://api.example/a", 26, "", "curl: Failed to open ur://work/notes/a.txt: the files here are those of the \ncurl: network plum-home, and work is neither that nor one of its repositories\n" +
			"curl: option -d: error encountered when reading a file\ncurl: try 'curl --help' or 'curl --manual' for more information\n", nil},
		{"curl -s -o ur://plum-home/notes/b.txt http://api.example/a", 0, "", "", []string{"GET http://api.example/a "}},
		{"curl -sS http://api.example/off", 9, "", "curl: (9) nobody is here to allow this request, so it wasn't sent\n", []string{"GET http://api.example/off "}},
	} {
		sent = nil
		end, err := run.run(each.script)
		if err != nil || end.Status != each.status || end.Stdout != each.stdout || end.Stderr != each.stderr || !slices.Equal(sent, each.sent) {
			t.Errorf("%s\nended with %+v, %v and sent %q", each.script, end, err, sent)
		}
	}
	if want := []string{"b.txt=ok\n"}; !slices.Equal(run.saved, want) {
		t.Errorf("saved %q", run.saved)
	}
	run.web = nil
	if end, err := run.run("curl -sS http://api.example/"); err != nil || end.Status != 9 || !strings.Contains(end.Stderr, "no way to the web in this session") {
		t.Errorf("without a way out: %+v, %v", end, err)
	}
}

// A page's text goes on through a pipe, by either name of the command.
func TestShellFetchGoesThroughAPipe(t *testing.T) {
	run := &testRun{t: t, notesId: sidecar.NewId()}
	run.answer = func(words []string, stdin *string) (*sidecar.HarnessScriptAnswer, error) {
		return &sidecar.HarnessScriptAnswer{Stdout: "On wicks\nhttps://docs.example/a\n\nA wick is long.\nA lamp isn't.\n"}, nil
	}
	for _, command := range []string{"ur fetch https://docs.example/a", "fetch https://docs.example/a"} {
		run.commands = nil
		if end, err := run.run(command + " | rg -c '^A '"); err != nil || end.Status != 0 || end.Stdout != "2\n" || !slices.Equal(run.commands, []string{"fetch https://docs.example/a"}) {
			t.Errorf("%s: %+v, %v after %q", command, end, err, run.commands)
		}
	}
}

// The version that an agent's curl says it is.
func TestShellCurlSaysItsVersion(t *testing.T) {
	if want := "curl/" + curl.Version; !strings.HasPrefix(sidecar.HarnessCurlUserAgent(), want+" ur-fetch/") {
		t.Errorf("%q isn't %s", sidecar.HarnessCurlUserAgent(), want)
	}
}

// A person's curl reaches this computer and its network by itself, where the daemon says that a person asks. No site
// sends it there.
func TestCurlOverAPersonsOwnNetwork(t *testing.T) {
	world := newTestWeb(t)
	here := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/on" {
			http.Redirect(writer, request, "/", http.StatusFound)
			return
		}
		body, _ := io.ReadAll(request.Body)
		_, _ = io.WriteString(writer, request.Method+" "+string(body)+"\n")
	}))
	defer here.Close()
	port := here.URL[strings.LastIndex(here.URL, ":")+1:]
	asked, refusal := []string{}, error(nil)
	world.sender.MayDial = func(_ context.Context, host string) error {
		asked = append(asked, host)
		return refusal
	}
	world.sender.LookUp = func(_ context.Context, host string) ([]netip.Addr, error) {
		return map[string][]netip.Addr{"nas": {netip.MustParseAddr("127.0.0.1")}, "shop": {netip.MustParseAddr("203.0.113.9")}}[host], nil
	}
	for _, each := range []struct {
		script string
		status int
		stdout string
		stderr string
	}{
		{"curl -sS -d a=1 http://127.0.0.1:" + port, 0, "POST a=1\n", ""},
		{"curl -sSL http://localhost:" + port + "/on", 0, "GET \n", ""},
		{"curl -sS http://nas:" + port, 0, "GET \n", ""},
		{"curl -sS http://shop:" + port, 9, "", "curl: (9) shop leads to a public address here. Write the site's whole name\n"},
		{"curl -sS http://none:" + port, 6, "", "curl: (6) Could not resolve host: none\n"},
		{"curl -sSL https://site.example/redirect/private", 9, "", "curl: (9) site.example sends this on to 10.0.0.5, which is this computer or its network. If you mean it, ask for that address itself\n"},
	} {
		status, stdout, stderr := world.run(each.script)
		if status != each.status || stdout != each.stdout || stderr != each.stderr {
			t.Errorf("%s\nended with %d and %q %q", each.script, status, stdout, stderr)
		}
	}
	if want := []string{"127.0.0.1", "localhost", "localhost", "nas", "shop", "none"}; !slices.Equal(asked, want) {
		t.Errorf("asked of %q", asked)
	}
	refusal = &sidecar.FetchError{Code: string(sidecar.SidecarEgressCodeAddressRefused)}
	if status, _, stderr := world.run("curl -sS http://127.0.0.1:" + port); status != 9 || !strings.Contains(stderr, "this computer or a private network") {
		t.Errorf("an agent: %d %q", status, stderr)
	}
}

// -k is for a person's own computer and network alone: for no address on the internet, for no agent, and not where a site
// of the person's own sends the call on to the internet.
func TestInsecureIsForAPersonsOwnNetworkAlone(t *testing.T) {
	world := newTestWeb(t)
	here := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/away" {
			http.Redirect(writer, request, "https://site.example/", http.StatusFound)
			return
		}
		_, _ = io.WriteString(writer, "here\n")
	}))
	defer here.Close()
	exchanges, refusal := 0, error(nil)
	exchange := world.sender.Exchange
	world.sender.Exchange = func(ctx context.Context, request *sidecar.WebRequest) (*sidecar.WebAnswer, error) {
		exchanges += 1
		return exchange(ctx, request)
	}
	mayDial := func(context.Context, string) error { return refusal }
	const away = "curl: (9) site.example isn't this computer or its network, and only there does -k leave certificates unchecked. Leave it out\n"
	for _, each := range []struct {
		// Nobody may dial here: the script is an agent's in our Harness. isRefused is an agent's of another one.
		isAgent   bool
		isRefused bool
		script    string
		status    int
		stdout    string
		stderr    string
	}{
		{script: "curl -sSk " + here.URL, stdout: "here\n"},
		{script: "curl -sSk " + strings.Replace(here.URL, "127.0.0.1", "localhost", 1), stdout: "here\n"},
		{script: "curl -sS " + here.URL + " 2>&1 | head -n 1", stdout: "curl: (60) SSL certificate problem: self-signed certificate\n"},
		{script: "curl -sSkL " + here.URL + "/away", status: 9, stderr: away},
		{script: "curl -sSk https://site.example/", status: 9, stderr: away},
		{script: "curl -sSk http://site.example/", status: 9, stderr: away},
		{isRefused: true, script: "curl -sSk " + here.URL, status: 9, stderr: "curl: (9) 127.0.0.1 leads to this computer or a private network, and curl here opens public addresses alone. Your network's own programs are at https://<name>.<network>.ur.network\n"},
		{isRefused: true, script: "curl -sSk https://site.example/", status: 9, stderr: away},
		{isAgent: true, script: "curl -sSk " + here.URL, status: 9, stderr: "curl: (9) " + curl.InsecureText + "\n"},
		{isAgent: true, script: "curl -sSk https://site.example/", status: 9, stderr: "curl: (9) " + curl.InsecureText + "\n"},
	} {
		world.sender.MayDial, refusal = mayDial, nil
		if each.isAgent {
			world.sender.MayDial = nil
		}
		if each.isRefused {
			refusal = &sidecar.FetchError{Code: string(sidecar.SidecarEgressCodeAddressRefused)}
		}
		if status, stdout, stderr := world.run(each.script); status != each.status || stdout != each.stdout || stderr != each.stderr {
			t.Errorf("%s (an agent: %v, %v)\nended with %d and %q %q", each.script, each.isAgent, each.isRefused, status, stdout, stderr)
		}
	}
	if exchanges != 0 {
		t.Errorf("%d requests went to the internet with -k", exchanges)
	}
}
