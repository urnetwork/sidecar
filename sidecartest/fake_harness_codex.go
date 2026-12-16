//go:build !js && !ios && !android && !sdk_mobile_bind

// Codex's kind of FakeHarness: its payloads, sessions and tool calls share Claude Code's shape (fake_harness_claude.go).

package sidecartest

// `ur hook`'s argument for Codex, and its process's name.
const FakeHarnessCodex = "codex"

// Registers Codex's kind.
func init() {
	registerFakeHarnessKind(FakeHarnessCodex, fakeClaudeShape())
}
