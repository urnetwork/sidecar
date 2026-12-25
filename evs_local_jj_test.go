//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"os"
	"strings"
	"testing"
)

// The settings `ur jj setup` writes: owner decision 81's committer, and new bookmarks under the sidecar's own refs.
func TestEvsJjSettings(t *testing.T) {
	clientId, sidecarId := evsTestId("client"), evsTestId("sidecar")
	settings := EvsJjSettingsOf(&EvsJjIdentity{ClientId: clientId, SidecarId: sidecarId, AgentLabel: "agent one"})
	want := [][2]string{
		{"user.name", `"agent one"`},
		{"user.email", `"` + clientId.String() + `@ur.invalid"`},
		{"templates.git_push_bookmark", `"\"ur/` + sidecarId.String() + `/\" ++ change_id.short()"`},
	}
	if len(settings) != len(want) {
		t.Fatalf("%d settings", len(settings))
	}
	for i := range want {
		if got := [2]string{settings[i].Name, settings[i].Value}; got != want[i] {
			t.Errorf("setting %d is %v, not %v", i, got, want[i])
		}
	}
}

// Each command survives a shell and jj's own reading of a value, which takes 2024 and true as TOML and not as names.
func TestEvsJjSettingCommand(t *testing.T) {
	for label, want := range map[string]string{
		"agent one":  `jj config set --repo user.name 'agent one'`,
		"planner":    `jj config set --repo user.name planner`,
		"2024":       `jj config set --repo user.name '"2024"'`,
		"true":       `jj config set --repo user.name '"true"'`,
		"it's":       `jj config set --repo user.name '"it'\''s"'`,
		`a "b" \ c`:  `jj config set --repo user.name '"a \"b\" \\ c"'`,
		"$(id)":      `jj config set --repo user.name '"$(id)"'`,
		"tab\there":  `jj config set --repo user.name '"tab\u0009here"'`,
		"né 7":       `jj config set --repo user.name '"né 7"'`,
		"-option":    `jj config set --repo user.name '"-option"'`,
		"[1]":        `jj config set --repo user.name '"[1]"'`,
		"a.b-c_d 9.": `jj config set --repo user.name 'a.b-c_d 9.'`,
	} {
		setting := EvsJjSettingsOf(&EvsJjIdentity{ClientId: evsTestId("client"), SidecarId: evsTestId("sidecar"), AgentLabel: label})[0]
		if command := setting.Command(); command != want {
			t.Errorf("%q:\n  %s\nnot\n  %s", label, command, want)
		}
	}
}

// The enclave image carries the newest release the jj row runs, so an agent's jj there is a tested one.
func TestEvsJjImagePin(t *testing.T) {
	lock, err := os.ReadFile("enclave/image/jj.lock")
	if err != nil {
		t.Fatal(err)
	}
	version := evsVersionText(evsJjNewestTestedVersion)
	// TestEnclaveImageDefinitionLint holds where it comes from
	if !strings.HasPrefix(string(lock), "version="+version+"\n") || !strings.Contains(string(lock), "/v"+version+"/jj-v"+version+"-") {
		t.Errorf("the image pins %q, not jj %s", lock, version)
	}
	// ur's own container has the same release, for both its architectures
	dockerfile, err := os.ReadFile("docker/ur/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	field := func(name string) string {
		for line := range strings.Lines(string(lock)) {
			if value, ok := strings.CutPrefix(line, name+"="); ok {
				return strings.TrimSpace(value)
			}
		}
		return ""
	}
	archive := "/v" + version + "/jj-v" + version + "-"
	if !strings.Contains(string(dockerfile), "ADD --checksum=sha256:"+field("sha256")+" "+field("url")+" ") ||
		strings.Count(string(dockerfile), archive) != 2 || strings.Count(string(dockerfile), "/jj/releases/download/") != 2 {
		t.Errorf("docker/ur/Dockerfile's jj isn't that of enclave/image/jj.lock")
	}
}
