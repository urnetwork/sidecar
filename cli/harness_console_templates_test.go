// The console shares the same preview and approval methods as ur program new.
// A local fixture observes the confirmation boundary without any live runner.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A queued answer, pasted y, escape or missing tool must never file a request.
func TestUrProgramTemplateConsole(t *testing.T) {
	row := sidecar.ProgramTemplates()[0]
	digest := strings.Repeat("b", 64)
	var writes atomic.Int32
	var reads atomic.Int32
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		// as a release answers: nobody provides imports, and the person's own agents' enclave takes templates
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodEnclaveProvider, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) {
			return &sidecar.EnclaveProviderAnswer{None: true, Templates: true}, nil
		}}); err != nil {
			t.Fatal(err)
		}
		for _, method := range []string{sidecar.DaemonMethodProgramTemplatePreview, sidecar.DaemonMethodProgramTemplateInstall} {
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var request sidecar.ProgramTemplateRequest
				if json.Unmarshal(call.Params, &request) != nil || request.Update || request.Template != row.Id || request.Network != "net" || request.Repository != "acme/api" {
					return nil, sidecar.ErrProgramInvalid
				}
				if method == sidecar.DaemonMethodProgramTemplatePreview {
					if call.Confirmed || request.PreviewSha256 != "" {
						return nil, sidecar.ErrProgramInvalid
					}
					reads.Add(1)
					return &sidecar.ProgramTemplatePreview{
						Template: row.Id, Name: row.Name, Task: row.Task, Sha256: row.Sha256, Version: row.Version,
						Repository: request.Repository, Prefix: "ur/" + row.Id + "/", PreviewSha256: digest,
						Instructions: "First line\n\x1b[2J config \u202e\n" + strings.Repeat("line\n", 30),
						CanInstall:   true, Trigger: "weekly", Zone: "UTC", RunNanoUsd: 100, MonthNanoUsd: 400,
					}, nil
				}
				if !call.Confirmed || request.PreviewSha256 != digest {
					return nil, sidecar.ErrProgramInvalid
				}
				writes.Add(1)
				return &sidecar.ProgramTemplateResult{Pending: "review"}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(started.socketPath)
	view := &urHarnessView{cli: cli, network: "net", person: true, agent: &sidecar.HarnessAgentReply{}}
	size := urHarnessConsoleSize{columns: 90, rows: 15}
	ctx := t.Context()
	screen := &urHarnessLiveScreen{view: view}
	if err := screen.submit(ctx, "/templates"); err != nil {
		t.Fatal(err)
	}
	gallery := screen.templates
	key := func(key urHarnessConsoleKey, text string) bool {
		return gallery.receive(ctx, view, &urHarnessConsoleInputEvent{key: key, text: text})
	}
	draw := func() string {
		t.Helper()
		data := strings.Join(gallery.layout(size).rows, "\n")
		if strings.ContainsAny(data, "\x1b\u202e") {
			t.Fatal("untrusted controls reached display")
		}
		return data
	}
	if !strings.Contains(draw(), "› Guardrails") {
		t.Fatal("gallery selection missing")
	}
	key(urHarnessKeyDown, "")
	if !strings.Contains(draw(), "› "+gallery.rows[1].Name) {
		t.Fatal("second release missing")
	}
	key(urHarnessKeyUp, "")
	draw()
	key(urHarnessKeyEnter, "")
	if !strings.Contains(draw(), "Repository") {
		t.Fatal("did not ask for a repository")
	}
	key(urHarnessKeyPaste, "acme/api")
	key(urHarnessKeyEnter, "")
	key(urHarnessKeyText, "y")
	if gallery.preview == nil || reads.Load() != 1 || writes.Load() != 0 {
		t.Fatalf("unexpected read or approval %s", gallery.message)
	}
	if !strings.Contains(draw(), row.Name) || gallery.ask {
		t.Fatal("confirmed without showing complete preview")
	}
	for range 20 {
		if gallery.ask {
			break
		}
		key(urHarnessKeyPageDown, "")
		draw()
	}
	if !gallery.ask || !strings.Contains(draw(), "Install guardrails in acme/api? [y/N]") {
		t.Fatal("no question after paging through the diff")
	}
	key(urHarnessKeyPaste, "y")
	if writes.Load() != 0 || key(urHarnessKeyEscape, "") {
		t.Fatal("paste or Escape accepted")
	}
	fresh, err := openUrTemplateConsole(view, "acme/api")
	if err != nil {
		t.Fatal(err)
	}
	gallery = fresh
	size.rows = 140
	draw()
	key(urHarnessKeyEnter, "")
	draw()
	gallery.preview.MissingPins = []string{"fixture"}
	draw()
	key(urHarnessKeyText, "y")
	if writes.Load() != 0 || gallery.ask {
		t.Fatal("unresolved tool pin accepted")
	}
	gallery.preview.MissingPins = nil
	draw()
	key(urHarnessKeyText, "y")
	key(urHarnessKeyText, "y")
	if !strings.Contains(draw(), "Waiting for approval review") || writes.Load() != 1 {
		t.Fatalf("wanted one filing, got %d", writes.Load())
	}
}

// Beside a daemon that installs no template they are listed, and Enter asks neither for a repository nor for a preview: one that
// says so, one from before it had to say, and one from before the question.
func TestUrProgramTemplateConsoleNotYet(t *testing.T) {
	for name, answer := range map[string]map[string]any{"none": {"none": true, "templates": false}, "no word of templates": {"none": false}, "no such method": nil} {
		t.Log(name)
		{
			testUrProgramTemplateConsoleNotYet(t, answer)
		}
	}
}

// answer is the daemon's, nil for one that lacks the method.
func testUrProgramTemplateConsoleNotYet(t *testing.T, answer map[string]any) {
	var asked atomic.Int32
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []string{sidecar.DaemonMethodEnclaveProvider, sidecar.DaemonMethodProgramTemplatePreview} {
			if answer == nil && method == sidecar.DaemonMethodEnclaveProvider {
				continue
			}
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if method != sidecar.DaemonMethodEnclaveProvider || string(call.Params) != `{"network":"net"}` {
					t.Error(method, string(call.Params))
					return nil, sidecar.ErrProgramInvalid
				}
				asked.Add(1)
				return answer, nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(started.socketPath)
	view := &urHarnessView{cli: cli, network: "net", person: true, agent: &sidecar.HarnessAgentReply{}}
	size := urHarnessConsoleSize{columns: 90, rows: 15}
	for _, repository := range []string{"", "acme/api"} {
		gallery, err := openUrTemplateConsole(view, repository)
		if err != nil {
			t.Fatal(err)
		}
		if list := strings.Join(gallery.layout(size).rows, "\n"); !strings.Contains(list, "› Guardrails") {
			t.Fatal("the templates are not listed", list)
		}
		gallery.receive(t.Context(), view, &urHarnessConsoleInputEvent{key: urHarnessKeyEnter})
		text := strings.Join(gallery.layout(size).rows, "\n")
		if !strings.Contains(text, urNoCloudComputer) || gallery.repositoryInput || gallery.preview != nil || gallery.ask {
			t.Fatal("reviewed without a provider", text)
		}
	}
	want := int32(2)
	if answer == nil {
		want = 0
	}
	if asked.Load() != want {
		t.Fatal("asked", asked.Load())
	}
}

// A repository is never inferred from a prompt, and an unowned input is refused.
func TestUrProgramTemplateConsoleRefusal(t *testing.T) {
	view := &urHarnessView{}
	if _, err := openUrTemplateConsole(view, "acme/api"); !errors.Is(err, errUrNoTty) {
		t.Fatal("accepted unowned input")
	}
	view.person = true
	for _, repository := range []string{"../repo", "./repo", "acme/.git", "acme/other.", "/abs", "foo:bar", "acme/\u202eapi", "a\nfile"} {
		if _, err := openUrTemplateConsole(view, repository); !errors.Is(err, sidecar.ErrProgramInvalid) {
			t.Fatalf("accepted %q", repository)
		}
	}
	gallery, err := openUrTemplateConsole(view, "acme/api")
	if err != nil {
		t.Fatal(err)
	}
	view.network = "other"
	if gallery.receive(t.Context(), view, &urHarnessConsoleInputEvent{key: urHarnessKeyEnter}) {
		t.Fatal("session survived changed owner")
	}
}
