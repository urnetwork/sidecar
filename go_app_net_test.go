//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A name of the network is asked for by itself in each direction, for this exact file. A visitor's bytes go both ways,
// and the dialing side tells which Go app it is.
func TestGoAppNamesInsideTheNetwork(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	connector := &device.network.connector
	visited, done := make(chan struct{}), make(chan struct{})
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		listener := program.call("net.listen", map[string]any{"address": "tcp/5000/notes"}, "")
		listener.want(t, "listening", 0)
		visitor := listener.accept(t)
		go io.WriteString(visitor, "hello")
		<-visited
		dialed := program.call("net.dial", map[string]any{"address": "tcp/5000/notes"}, "")
		dialed.want(t, "connecting", 0)
		if remote, ok := dialed.head["remoteAddress"]; ok {
			t.Errorf("it is told which device answered: %v", remote)
		}
		dialed.wantJoined(t, "the name", connector.end(0))
		listener.stream.Close()
		<-done
		return 0
	})
	device.run()
	question := device.question("tcp/5000/notes")
	if question.Area != GoAppPermitListen {
		t.Errorf("listening asks for %s", question.Area)
	}
	device.answer("tcp/5000/notes", &GoAppAnswer{Access: GoAppAccessAllow})
	world.await("the name", func() bool { _, _, count := connector.counts(); return count == 1 })
	theirs, ours := net.Pipe()
	other := &SocketGoApp{Name: "planner", Sha256: strings.Repeat("ab", 32)}
	connector.nameServed["tcp/5000/notes"].visitors <- &goAppTestConn{Conn: theirs, app: other}
	heard := make([]byte, 5)
	if _, err := io.ReadFull(ours, heard); err != nil || string(heard) != "hello" {
		t.Errorf("the visitor heard %q, %v", heard, err)
	}
	ours.Close()
	if lines, _, err := device.apps.Log(t.Context(), world.key, nil, "planner (abababababab)", 0, 10); err != nil || len(lines) != 1 || !lines[0].App {
		t.Errorf("the log tells of the visitor as %v, %v", lines, err)
	}
	close(visited)
	// the yes to listening is none to connecting
	if question = device.question("tcp/5000/notes"); question.Area != GoAppPermitDial {
		t.Errorf("connecting asks for %s", question.Area)
	}
	device.answer("tcp/5000/notes", &GoAppAnswer{Access: GoAppAccessAllow})
	world.await("the name to close", func() bool { return device.network.recordedCounts(t)["net.close done"] == 1 })
	close(done)
	device.awaitState(GoAppStateFinished)
	if got, want := connector.dialed(), "dial tcp/5000/notes by notes-api "+sha256; len(got) != 1 || got[0] != want {
		t.Errorf("the other side is told %v, want %q", got, want)
	}
	if device.apps.keyRuns[world.key].run.harness.Tainted() {
		t.Error("the network's own devices tainted it")
	}
	if counts := device.network.recordedCounts(t); counts["net.listen done"] != 1 || counts["net.dial done"] != 1 {
		t.Errorf("the record has %v", counts)
	}
}

// Only an application name of this network, in both directions: what belongs to another part of it, to nobody or to
// another network is refused without a question, and so is what only ur.tls takes.
func TestGoAppNamesOfOthersAreRefused(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	names := []string{"", "tls/443/api", "tls/443/mta-sts", "smtp/25/mx", "share/" + strings.Repeat("a", 26), "ur/smtpedge", "evs/store", "sys/x", "c/x", "_x/y",
		"othernet:tcp/5000/notes", "tcp//notes", "/tcp/5000", "feeds.example.com:443"}
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		for _, name := range names {
			program.call("net.dial", map[string]any{"address": name}, "").want(t, "connecting to "+name, GoAppCodeInvalid)
			program.call("net.listen", map[string]any{"address": name}, "").want(t, "listening on "+name, GoAppCodeInvalid)
		}
		program.call("net.dial", map[string]any{"address": "tcp/5000/notes", "network": "tcp"}, "").want(t, "a network", GoAppCodeInvalid)
		program.call("net.listen", map[string]any{"address": "tcp/5000/notes", "audience": "public"}, "").want(t, "an audience", GoAppCodeInvalid)
		program.call("net.listen", map[string]any{"address": "tcp/5000/notes", "durationMillis": 5}, "").want(t, "a time", GoAppCodeInvalid)
		return 0
	})
	device.run()
	if view := device.awaitState(GoAppStateFinished); len(view.Questions) != 0 {
		t.Errorf("it asks %v", view.Questions)
	}
	if _, _, listened := device.network.connector.counts(); listened != 0 || len(device.network.connector.dialed()) != 0 {
		t.Errorf("%d names, connections %v", listened, device.network.connector.dialed())
	}
}

// A page can't be connected to, says which devices can, and asks nobody; it still connects to others. What the network
// refuses reaches the file as an error of its own.
func TestGoAppNetRefusalsAreErrors(t *testing.T) {
	refusals := map[string]struct {
		err  error
		want GoAppCode
	}{
		"tcp/5000/denied":  {err: &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketDenied}}, want: GoAppCodeRefused},
		"tcp/5000/taken":   {err: &net.OpError{Op: "listen", Net: "ur", Err: errSocketNameTaken}, want: GoAppCodeRefused},
		"tcp/5000/nobody":  {err: &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketNoListener}}, want: GoAppCodeNotFound},
		"tcp/5000/busy":    {err: &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketBusy}}, want: GoAppCodeOverLimit},
		"tcp/5000/offline": {err: &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketUnavailable}}, want: GoAppCodeFailed},
	}
	world := newGoAppTestWorld(t)
	host := world.host()
	host.InPage = true
	device := world.addDevice("page", host)
	connector := &device.network.connector
	connector.nameErrs = map[string]error{}
	for name, refusal := range refusals {
		connector.nameErrs[name] = refusal.err
	}
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		listened := program.call("net.listen", map[string]any{"address": "tcp/5000/notes"}, "")
		listened.want(t, "listening in a page", GoAppCodeCannotListen)
		if fmt.Sprint(listened.head["devices"]) != "[nas]" {
			t.Errorf("the devices that can are %v", listened.head["devices"])
		}
		program.call("net.dial", map[string]any{"address": "tcp/5000/notes"}, "").want(t, "connecting from a page", 0)
		for name, refusal := range refusals {
			answer := program.call("net.dial", map[string]any{"address": name}, "")
			answer.want(t, name, refusal.want)
			if message := fmt.Sprint(answer.head["message"]); strings.Contains(message, "socket") {
				t.Errorf("%s: the Go app is told %q", name, message)
			}
		}
		host.InPage = false
		program.call("net.listen", map[string]any{"address": "tcp/5000/taken"}, "").want(t, "a name that is taken", GoAppCodeRefused)
		return 0
	})
	device.run()
	answered := map[string]bool{}
	world.await("the end", func() bool {
		view := device.view()
		for _, question := range view.Questions {
			if key := question.Key + question.Digest; !answered[key] {
				answered[key] = true
				if err := device.apps.Answer(t.Context(), world.key, question.Key, question.Digest, &GoAppAnswer{Access: GoAppAccessAllow}); err != nil {
					t.Error(err)
				}
			}
		}
		return view.State == GoAppStateFinished
	})
	if len(answered) != len(refusals)+2 {
		t.Errorf("it asked %d times", len(answered))
	}
}

// The dialer tells the other side which Go app it is, in one line of bounded length, and anything else that stands there
// is no Go app.
func TestSocketGoAppIsToldAndRead(t *testing.T) {
	sum := strings.Repeat("0f", 32)
	metadata, err := (&SocketGoApp{Name: "notes\n\x1b[31m\u202eapi " + strings.Repeat("é", 200), Sha256: sum}).metadata()
	if err != nil {
		t.Fatal(err)
	}
	app := socketGoAppOf(metadata)
	if app == nil || app.Sha256 != sum || !strings.HasPrefix(app.Name, "notes[31mapi éé") || socketGoAppNameByteCount < len(app.Name) || strings.ContainsRune(app.Name, '\uFFFD') {
		t.Errorf("it reads as %+v", app)
	}
	// the longest that a name can become on its way
	longest, err := (&SocketGoApp{Name: strings.Repeat("<", 1000), Sha256: sum}).metadata()
	if err != nil || DefaultSidecarProtocolSettings().StreamMetadataMaxByteCount < len(longest) {
		t.Errorf("%d bytes, %v", len(longest), err)
	}
	if metadata, err := (*SocketGoApp)(nil).metadata(); metadata != nil || err != nil {
		t.Errorf("no Go app is told as %q, %v", metadata, err)
	}
	for _, other := range []string{"", "{}", "x", `{"go_app":null}`, `{"go_app":{"name":"a"}}`, `{"go_app":{"name":"a","sha256":"0f"}}`, `{"go_app":{"name":"a","sha256":"` + strings.Repeat("zz", 32) + `"}}`} {
		if app := socketGoAppOf([]byte(other)); app != nil {
			t.Errorf("%q reads as %+v", other, app)
		}
	}

	listener := newTestDialListener("one")
	fixture := newTestDialFixture(t, listener)
	fixture.service.answers = [][]*testDialListener{{listener}}
	address, err := ParseSocketAddress(testDialName)
	if err != nil {
		t.Fatal(err)
	}
	for i, dialer := range []*SocketGoApp{{Name: "notes-api", Sha256: sum}, nil} {
		conn, err := fixture.dialer.dial(t.Context(), address, &SocketDialSettings{GoApp: dialer}, false)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Abort()
		if told := socketGoAppOf(fixture.opener.requests[i].Metadata); (told == nil) != (dialer == nil) || told != nil && *told != *dialer {
			t.Errorf("the open tells %+v, want %+v", told, dialer)
		}
	}
}

// The device that a Go app comes to writes its name and file into its own record, once a minute for each, and nothing
// for a visitor that is none.
func TestSocketGoAppVisitIsRecorded(t *testing.T) {
	clock, drafts := newTokenTestClock(), make(chan *RecordDraft, 8)
	component := &SocketComponent{clock: clock, log: NewNoopLogger()}
	component.goAppVisits.record = func(draft *RecordDraft) error { drafts <- draft; return nil }
	sum, dialerId := strings.Repeat("0f", 32), NewId()
	metadata, err := (&SocketGoApp{Name: "notes-api", Sha256: sum}).metadata()
	if err != nil {
		t.Fatal(err)
	}
	visit := func(namespace SocketNamespace, name string, metadata []byte) {
		listener := &SocketListener{component: component, namespace: namespace, name: name}
		component.noteGoApp(listener, newSocketConn(nil, nil, nil, nil, metadata), dialerId)
	}
	visit(SocketNamespaceApplication, "tcp/5000/plain", nil)
	visit(SocketNamespaceTls, "tls/443/api", metadata)
	visit(SocketNamespaceApplication, "tcp/5000/notes", metadata)
	visit(SocketNamespaceApplication, "tcp/5000/notes", metadata)
	draft := <-drafts
	input := map[string]string{}
	body := draft.Body.(*protocol.ToolCallBody)
	if err := json.Unmarshal(body.Input, &input); err != nil {
		t.Fatal(err)
	}
	if body.ToolName != "go-app/net.visit" || input["app"] != "notes-api" || input["sha256"] != sum || input["thing"] != "tcp/5000/notes" || input["from"] != dialerId.String() {
		t.Errorf("the entry is %s %v", body.ToolName, input)
	}
	if draft.RunId != nil || draft.NoSession {
		t.Errorf("the entry isn't kept as others' text: %+v", draft)
	}
	if len(component.goAppVisits.seen) != 1 {
		t.Errorf("%d visits were noted in this minute", len(component.goAppVisits.seen))
	}
	clock.Advance(61e9)
	visit(SocketNamespaceApplication, "tcp/5000/notes", metadata)
	<-drafts
	if len(drafts) != 0 {
		t.Errorf("%d more entries", len(drafts))
	}
}
