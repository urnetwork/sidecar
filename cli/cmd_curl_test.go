package cli

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// ur curl in a terminal does as in ur bash: it sends by the daemon, its bytes go to the standard output and its words to the
// standard error, and it ends with curl's statuses. A file is one of the folder that it was started in, or one of the
// network's in every form of its name, for reading and for writing.
func TestUrCurl(t *testing.T) {
	here := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(writer, "here\n") }))
	defer here.Close()
	const usage = "curl: try 'curl --help' or 'curl --manual' for more information\n"
	for _, each := range []struct {
		args   []string
		stdin  string
		status int
		stdout string
		stderr string
		// What the daemon was asked for, "" for nothing.
		sent string
		// A header that went with it.
		header string
		// A file that is there afterwards, of the folder or, as notes/<name>, of the network, and what is in it.
		file    string
		content string
	}{
		{args: []string{"-sS", "https://plum.example/a"}, stdout: "plum\n", sent: " GET https://plum.example/a "},
		{args: []string{"--network=home", "-s", "https://plum.example/a"}, stdout: "plum\n", sent: "home GET https://plum.example/a "},
		{args: []string{"--network", "home", "-s", "https://plum.example/a"}, stdout: "plum\n", sent: "home GET https://plum.example/a "},
		{args: []string{"-s", "https://plum.example/binary"}, stdout: "\x00\xff\r\n\x80a", sent: " GET https://plum.example/binary "},
		{args: []string{"-s", here.URL}, stdout: "here\n"},
		{args: []string{"-sS", "http://localhost:1/"}, status: 9, stderr: "curl: (9) localhost leads to this computer or a private network, and curl here opens public addresses alone. Your network's own programs are at https://<name>.<network>.ur.network\n"},
		{args: []string{"-sSk", "https://plum.example/a"}, status: 9, stderr: "curl: (9) plum.example isn't this computer or its network, and only there does -k leave certificates unchecked. Leave it out\n"},
		// what it ends with
		{args: []string{"-sS", "-f", "https://plum.example/missing"}, status: 22, stderr: "curl: (22) The requested URL returned error: 404\n", sent: " GET https://plum.example/missing "},
		{args: []string{"-sS", "https://plum.example/robots"}, status: 9, stderr: "curl: (9) not that one\n", sent: " GET https://plum.example/robots "},
		{args: []string{"--nosuch"}, status: 2, stderr: "curl: option --nosuch: is unknown\n" + usage},
		// what it sends
		{args: []string{"-s", "-d", "x=1", "https://plum.example/a"}, stdout: "plum\n", sent: " POST https://plum.example/a x=1"},
		{args: []string{"-s", "-d", "@-", "https://plum.example/a"}, stdin: "from=stdin\n", stdout: "plum\n", sent: " POST https://plum.example/a from=stdin"},
		{args: []string{"-s", "-T", "-", "https://plum.example/a"}, stdin: "piped\n", stdout: "plum\n", sent: " PUT https://plum.example/a 6\r\npiped\n\r\n0\r\n\r\n"},
		{args: []string{"-s", "-T", "own.txt", "https://plum.example/a"}, stdout: "plum\n", sent: " PUT https://plum.example/a wick\n"},
		{args: []string{"-s", "-T", "ur://plum-home/notes/todo.md", "https://plum.example/in/"}, stdout: "plum\n", sent: " PUT https://plum.example/in/todo.md fix the gate\n"},
		{args: []string{"-s", "-d", "@/evs/notes/2026/may.md", "https://plum.example/a"}, stdout: "plum\n", sent: " POST https://plum.example/a Plum Ltd"},
		{args: []string{"-s", "-d", "@evs/notes/todo.md", "https://plum.example/a"}, stdout: "plum\n", sent: " POST https://plum.example/a fix the gate"},
		{args: []string{"-s", "-d", "@/notes/todo.md", "https://plum.example/a"}, stdout: "plum\n", sent: " POST https://plum.example/a fix the gate"},
		{args: []string{"-s", "-d", "@ur://notes/todo.md", "https://plum.example/a"}, stdout: "plum\n", sent: " POST https://plum.example/a fix the gate"},
		{args: []string{"-s", "-H", "@ur://plum-home/notes/headers", "https://plum.example/a"}, stdout: "plum\n", sent: " GET https://plum.example/a ", header: "X-Wick: long"},
		{args: []string{"-s", "-b", "/evs/notes/cookies", "https://plum.example/a"}, stdout: "plum\n", sent: " GET https://plum.example/a ", header: "Cookie: wick=short"},
		{args: []string{"-K", "ur://plum-home/notes/options"}, stdout: "plum\n", sent: " POST https://plum.example/b y=2"},
		{args: []string{"-sS", "-d", "@ur://work/todo.md", "https://plum.example/a"}, status: 26, stderr: "curl: Failed to open ur://work/todo.md: daemon rpc -32002: no network of that \ncurl: name is here\ncurl: option -d: error encountered when reading a file\n" + usage},
		// what it writes
		{args: []string{"-s", "-o", "own.txt", "https://plum.example/a"}, sent: " GET https://plum.example/a ", file: "own.txt", content: "plum\n"},
		{args: []string{"-s", "-O", "https://plum.example/tides.csv"}, sent: " GET https://plum.example/tides.csv ", file: "tides.csv", content: "plum\n"},
		{args: []string{"-s", "--create-dirs", "-o", "a/b/c.csv", "https://plum.example/a"}, sent: " GET https://plum.example/a ", file: "a/b/c.csv", content: "plum\n"},
		{args: []string{"-s", "-o", "ur://plum-home/notes/tides.csv", "https://plum.example/a"}, sent: " GET https://plum.example/a ", file: "notes/tides.csv", content: "plum\n"},
		{args: []string{"-s", "--create-dirs", "-o", "/evs/notes/2027/tides.csv", "https://plum.example/a"}, sent: " GET https://plum.example/a ", file: "notes/2027/tides.csv", content: "plum\n"},
		{args: []string{"-s", "-o", "/notes/tides.csv", "https://plum.example/a"}, sent: " GET https://plum.example/a ", file: "notes/tides.csv", content: "plum\n"},
		{args: []string{"-s", "-O", "--output-dir", "ur://plum-home/notes", "https://plum.example/tides.csv"}, sent: " GET https://plum.example/tides.csv ", file: "notes/tides.csv", content: "plum\n"},
		{args: []string{"-s", "-o", "/dev/null", "-c", "ur://plum-home/notes/jar", "https://plum.example/binary"}, sent: " GET https://plum.example/binary ", file: "notes/jar", content: "wick\tlong\n"},
		{args: []string{"-sS", "-o", "/evs/notes/refused", "https://plum.example/a"}, status: 23, stderr: "curl: /evs/notes/refused: not here\n", sent: " GET https://plum.example/a "},
		{args: []string{"-sS", "-o", "ur://plum-home/nots/x", "https://plum.example/a"}, status: 23, stderr: "curl: (23) client returned ERROR on write of 5 bytes: there is no repository \"nots\". There are 2: notes, plum\n", sent: " GET https://plum.example/a "},
	} {
		web := &testWebMode{}
		daemon, socketPath := startTestScriptDaemon(t, func(daemon *sidecar.Daemon) { web.register(t, daemon) })
		daemon.files["headers"], daemon.files["cookies"] = "X-Wick: long\n", "Set-Cookie: wick=short; domain=plum.example\n"
		daemon.files["options"] = "-s\nurl = https://plum.example/b\ndata = \"y=2\"\n"
		cli, stdout, stderr := newTestUrCli(socketPath)
		folder := t.TempDir()
		if err := os.WriteFile(filepath.Join(folder, "own.txt"), []byte("wick\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cli.cwd, cli.stdin = func() (string, error) { return folder, nil }, strings.NewReader(each.stdin)
		status := cli.main(t.Context(), append([]string{"ur", "curl"}, each.args...))
		if status != each.status || stdout.String() != each.stdout || stderr.String() != each.stderr || strings.Join(web.heads, "|") != each.sent {
			t.Errorf("%q ended with %d, want %d\nprinted %q, want %q\nsaid %q\nwant %q\nsent %q, want %q", each.args, status, each.status, stdout, each.stdout, stderr, each.stderr, web.heads, each.sent)
		}
		if each.header != "" && !slices.Contains(web.headers, each.header) {
			t.Errorf("%q sent %q", each.args, web.headers)
		}
		if each.file == "" {
			continue
		}
		content := ""
		if name, ok := strings.CutPrefix(each.file, "notes/"); ok {
			content = daemon.files[name]
		} else if read, err := os.ReadFile(filepath.Join(folder, each.file)); err == nil {
			content = string(read)
		}
		if !strings.HasSuffix(content, each.content) || content == "" {
			t.Errorf("%q left %q in %s", each.args, content, each.file)
		}
	}
}

// The shell of an agent whose harness isn't ours reads with ur curl and sends nothing: the daemon judges by the process
// that asks, so ur curl is no way around what ur bash's curl may do. This computer is closed to it too.
func TestUrCurlOfAnAgentSendsNothing(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	device, err := net.AddSidecarIn("device", sidecar.NewId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(device.NetworkId(), device.Sidecar()); err != nil {
			t.Fatal(err)
		}
		if err := daemon.RegisterMode(sidecar.DaemonModeWeb, sidecar.NewWebDaemonMode(daemon)); err != nil {
			t.Fatal(err)
		}
	})
	asked := make(chan string, 1)
	here := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) { asked <- request.Method }))
	defer here.Close()
	run := func(args ...string) (int, string) {
		t.Helper()
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		status := cli.main(ctx, append([]string{"ur", "curl", "-sS"}, args...))
		return status, stderr.String()
	}
	if status, said := run("-d", "x=1", here.URL); status != 0 || len(asked) != 1 {
		t.Fatalf("a person's own computer: %d %q", status, said)
	}
	<-asked
	process, err := sidecar.SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	runs, err := device.Sidecar().Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Create(ctx, &sidecar.RunFile{RunId: sidecar.NewId(), Harness: "fixture", ProcessId: os.Getpid(), ProcessStartMillis: process.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	const refusal = "curl: (9) curl only reads for an agent here (GET, HEAD). To send this, ask your person to run the same command in a terminal of their own, or use one of their connections (`ur connections ls`)\n"
	for _, args := range [][]string{
		{"-d", "x=1", "https://shop.example/orders"}, {"-F", "a=1", "https://shop.example/orders"}, {"-X", "DELETE", "https://shop.example/orders/1"}, {"-T", "-", "https://shop.example/orders"},
	} {
		if status, said := run(args...); status != 9 || said != refusal {
			t.Errorf("%q ended with %d and said %q", args, status, said)
		}
	}
	for _, args := range [][]string{{here.URL}, {"-d", "x=1", here.URL}, {"-k", here.URL}} {
		if status, said := run(args...); status != 9 || !strings.Contains(said, "leads to this computer or a private network") {
			t.Errorf("%q ended with %d and said %q", args, status, said)
		}
	}
	if len(asked) != 0 {
		t.Error("an agent reached this computer")
	}
}

// Help is ur's own where nothing more is asked, says when to take ur fetch instead, and curl's own is where curl has it. In
// ur bash ur curl is curl.
func TestUrCurlHelp(t *testing.T) {
	_, socketPath := startTestScriptDaemon(t)
	run := func(args ...string) string {
		t.Helper()
		cli, stdout, stderr := newTestUrCli(socketPath)
		cli.settings.ScriptTemporary = t.TempDir()
		if code := cli.main(t.Context(), append([]string{"ur"}, args...)); code != urExitOk || stderr.Len() != 0 {
			t.Errorf("%q ended with %d and said %q", args, code, stderr)
		}
		return stdout.String()
	}
	ours := run("help", "curl")
	if !strings.HasPrefix(ours, "ur curl: ") || !strings.Contains(ours, "\nUsage:\n"+urCurlUsage+"\n") || !strings.Contains(ours, "use ur fetch") || !strings.Contains(ours, "ur://") {
		t.Errorf("ur help curl prints %q", ours)
	}
	for line := range strings.Lines(ours) {
		if 81 < len(line) {
			t.Errorf("a line of the help is too long: %q", line)
		}
	}
	for _, args := range [][]string{{"curl", "--help"}, {"curl", "-h"}, {"curl", "--network=home", "--help"}} {
		if printed := run(args...); printed != ours {
			t.Errorf("%q prints %q", args, printed)
		}
	}
	if all := run("curl", "--help", "all"); !strings.HasPrefix(all, "Usage: curl [options...] <url>\n") || !strings.Contains(all, "--data-urlencode") {
		t.Errorf("curl's own help is %q", all)
	}
	list := run("help")
	for name, other := range map[string]string{"curl": "ur fetch", "fetch": "ur curl"} {
		at := strings.Index(list, "\n  "+name+" ")
		if line, _, _ := strings.Cut(list[at+1:], "\n"); at < 0 || !strings.Contains(line, other) {
			t.Errorf("ur help says of %s: %q", name, line)
		}
	}
	if one, other := run("bash", "ur curl --version"), run("bash", "curl --version"); one != other || !strings.HasPrefix(one, "curl ") {
		t.Errorf("in ur bash: %q and %q", one, other)
	}
}
