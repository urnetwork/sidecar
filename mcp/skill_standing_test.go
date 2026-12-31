//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Every tool that the standing text names is in the catalog.
func TestStandingTextNamesOnlyRealTools(t *testing.T) {
	names := regexp.MustCompile("`([a-z]+(?:_[a-z]+)+)`").FindAllStringSubmatch(sidecar.SkillStandingText(), -1)
	for _, name := range names {
		if name[1] == "approval_pending" {
			// what a tool answers
			continue
		}
		if !slices.ContainsFunc(mcpCatalogDesign, func(tool mcpCatalogDesignTool) bool { return tool.name == name[1] }) {
			t.Errorf("there is no tool %s", name[1])
		}
	}
	if len(names) < 30 {
		t.Errorf("%d tools", len(names))
	}
}

// A session starts with the standing text, which is the release's own and taints nothing, then the open threads of its
// folder, both within the most a harness adds from one hook. A session that goes on with an earlier one's context has the
// text already and gets the threads alone, and one whose context was cleared or compacted gets it again. With the text
// off nothing is added.
func TestStandingTextIsGivenOnceWithinOneHook(t *testing.T) {
	env := newIngestTestEnv(t)
	env.daemon.hostNetwork(env.networkId, newFakeMcpToolNetwork(env.network, testToolCredential))
	network := &testMcpHookThreadNetwork{fakeMcpNetwork: env.network}
	most := env.server.settings.Ingest.HookContextByteCount
	open := false
	opened := hookThreadOpening
	hookThreadOpening = func(ctx context.Context, host ingestThreadHost, source sidecar.ThreadSource, limit int) (*sidecar.ThreadOpening, error) {
		if !open {
			return &sidecar.ThreadOpening{}, nil
		}
		// more threads than there is room for
		return &sidecar.ThreadOpening{Count: 1, Context: strings.Repeat("t", limit)}, nil
	}
	t.Cleanup(func() { hookThreadOpening = opened })
	standing := sidecar.SkillStandingText()
	given := func(kind string, session string, source string) string {
		t.Helper()
		params := &HookEventParams{Attached: &HookTaskRequest{Version: 1}}
		harness := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, kind, env.cwd, func(hello *sidecar.DaemonHello, payload []byte) error {
			params.Payload, params.ByteCount = payload, int64(len(payload))
			return env.server.handleHook(t.Context(), hello, env.networkId, network, params, nil)
		})
		if err := harness.SessionStart(session, source); err != nil {
			t.Fatalf("%s, %s: %v", kind, source, err)
		}
		if params.reply == nil {
			return ""
		}
		return params.reply.Text
	}
	for _, kind := range []string{sidecartest.FakeHarnessClaudeCode, sidecartest.FakeHarnessCodex} {
		open = false
		if text := given(kind, "alone", "startup"); text != standing {
			t.Errorf("%s starts in a folder with nothing open with %q", kind, text)
		}
		if env.network.runs.Tainted(env.runOf(kind, "alone")) {
			t.Errorf("%s: the release's own text tainted a run", kind)
		}
		open = true
		for _, source := range []string{"startup", "clear", "compact"} {
			text := given(kind, "session "+source, source)
			if threads, ok := strings.CutPrefix(text, standing+"\n\n"); !ok || threads == "" || strings.Trim(threads, "t") != "" {
				t.Errorf("%s, %s: the session starts with %q", kind, source, text)
			}
			if most < len(text) {
				t.Errorf("%s, %s: the session starts with %d bytes, and a harness adds %d", kind, source, len(text), most)
			}
		}
		for _, source := range []string{"resume", "fork"} {
			if text := given(kind, "session "+source, source); text != strings.Repeat("t", most) {
				t.Errorf("%s, %s: the session goes on with %d bytes, the standing text among them: %t", kind, source, len(text), strings.Contains(text, standing))
			}
		}
	}
	env.server.settings.Skill = sidecar.DefaultSkillSettings()
	env.server.settings.Skill.StandingText = false
	if text := given(sidecartest.FakeHarnessClaudeCode, "off", "startup"); text != strings.Repeat("t", most) {
		t.Errorf("with the text off a session starts with %d bytes", len(text))
	}
	open = false
	if text := given(sidecartest.FakeHarnessClaudeCode, "off and alone", "startup"); text != "" {
		t.Errorf("with the text off and nothing open a session starts with %q", text)
	}
}
