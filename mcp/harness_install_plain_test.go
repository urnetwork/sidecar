//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An entry of a person's own that starts ur with no command is named, in each harness's own file and form, and one that
// starts ur mcp, or another program, isn't.
func TestHarnessPlainUrServersAreNamed(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, row := range []struct {
		harness string
		path    string
		content string
		want    []string
	}{
		{harness: codexHookHarness, path: ".codex/config.toml", want: []string{"dotted", "inline", "own", "ur"}, content: `
[mcp_servers.ur]
command = "/usr/local/bin/ur"
[mcp_servers.own]
command = "ur"
args = ["--instance", "work"]
[mcp_servers.right]
command = "ur"
args = ["mcp"]
[mcp_servers.other]
command = "curl"
[mcp_servers]
inline = { command = "ur.exe", args = [] }
dotted.command = "ur"
`},
		{harness: claudeHookHarness, path: ".claude.json", want: []string{"sidecar", "windows"}, content: `{"mcpServers": {
			"sidecar": {"command": "ur", "args": []}, "windows": {"type": "stdio", "command": "C:\\ur\\ur.exe", "args": ["--instance=work"]},
			"ur": {"command": "ur", "args": ["mcp", "--harness", "claude"]}, "url": {"url": "https://mcp.example"}, "our": {"command": "/opt/our"}}}`},
		{harness: agyHookHarness, path: ".gemini/config/mcp_config.json", want: []string{"ur"}, content: `{"mcpServers": {"ur": {"command": "ur"}}}`},
		{harness: grokHookHarness, path: ".cursor/mcp.json", content: `{"mcpServers": {"ur": {"command": "ur"}`},
		{harness: grokHookHarness, path: ".cursor/other.json", content: `{"mcpServers": {"ur": {"command": "ur"}}}`},
	} {
		home := t.TempDir()
		path := filepath.Join(home, filepath.FromSlash(row.path))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(row.content), 0o600); err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, server := range HarnessPlainUrServers(row.harness, home, HarnessInstallLocations{}, ingest) {
			if server.Path != path || server.Replaced != (server.Server == "ur") {
				t.Errorf("%s: %+v", row.path, server)
			}
			got = append(got, server.Server)
		}
		if !slices.Equal(got, row.want) && len(got)+len(row.want) != 0 {
			t.Errorf("%s: %q, not %q", row.path, got, row.want)
		}
	}
	if found := HarnessPlainUrServers("nothing", t.TempDir(), HarnessInstallLocations{}, ingest); found != nil {
		t.Errorf("a harness that ur doesn't know: %v", found)
	}
}
