//go:build !ios_extension && !sidecar_http

// Clippy's lints in the manifest a Rust repository already has.
package sidecar

import "testing"

// A package's own manifest takes the lint and keeps every line it had. A workspace's, and a package that takes its
// workspace's lints, stay as they are, since cargo refuses both, and the check's command carries the lint there.
func TestProgramTemplateCargoLints(t *testing.T) {
	const lints = "\n[lints.clippy]\nallow_attributes_without_reason = \"warn\"\n"
	for _, row := range []struct{ before, after string }{
		{before: "[package]\nname = \"engine\" # ours\n", after: "[package]\nname = \"engine\" # ours\n" + lints},
		{before: "[package]\nname = \"engine\"\n\n[lints.clippy]\npedantic = \"allow\"\n", after: "[package]\nname = \"engine\"\n\n[lints.clippy]\nallow_attributes_without_reason = \"warn\"\npedantic = \"allow\"\n"},
		{before: "[workspace]\nmembers = [\"engine\"]\n", after: ""},
		{before: "[package]\nname = \"engine\"\n[lints]\nworkspace = true\n", after: ""},
		{before: "lints.workspace = true\n[package]\nname = \"engine\"\n", after: ""},
	} {
		if takes := templateCargoLints(row.before); takes != (row.after != "") {
			t.Fatalf("%q takes lints: %t", row.before, takes)
		}
		merged := ""
		for _, file := range releaseTemplate("guardrails").Template.Install {
			if options := templateOptions(map[string]string{"Cargo.toml": row.before}); file.Path == "Cargo.toml" && options[file.When] {
				merged, _ = templateMergeToml(row.before, file.Content)
			}
		}
		if merged != row.after {
			t.Errorf("%q becomes %q", row.before, merged)
		}
	}
}
