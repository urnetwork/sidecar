//go:build sidecar_testhooks && (darwin || linux) && !ios_extension && !sidecar_http

package sidecar

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"io"
	"slices"
	"strings"
	"testing"
)

// A tool of a made up image, each file a script.
type testTemplateImageTool struct{ *bytes.Reader }

// See io.Closer.
func (testTemplateImageTool) Close() error { return nil }

func testTemplateImageTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	data := &bytes.Buffer{}
	archive := tar.NewWriter(data)
	for name, text := range files {
		if err := archive.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "./" + name, Size: int64(len(text)), Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(archive, text); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

// A repository on a git host is checked with the tools that the enclave carries: each check finds its own tool first and
// then what that needs, two versions of one command never meet, and bytes that aren't the release's never run.
func TestProgramTemplateToolsOfTheImage(t *testing.T) {
	ctx := t.Context()
	settings := testTemplateNativeSettings(t)
	held := map[string][]byte{
		"node@1": testTemplateImageTar(t, map[string]string{"bin/node": "#!/bin/sh\necho node 1\n", "bin/lint": "#!/bin/sh\necho not this one\n"}),
		// a script finds its own files beside it, as npm's do
		"lint@2": testTemplateImageTar(t, map[string]string{"bin/lint": "#!/bin/sh\necho lint 2 $(cat \"$(dirname \"$0\")/../lib/words\") $(node)\n", "lib/words": "own"}),
		"lint@3": testTemplateImageTar(t, map[string]string{"bin/lint": "#!/bin/sh\necho lint 3\n"}),
		"bare@1": testTemplateImageTar(t, map[string]string{"lib/words": "no command"}),
	}
	pin := func(key string, needs ...*ProgramTemplateTool) *ProgramTemplateTool {
		name, version, _ := strings.Cut(key, "@")
		image := &templateTool{Tool: name, Version: version, Sha256: sha256.Sum256(held[key])}
		return &ProgramTemplateTool{Tool: name, Version: version, Sha256: image.Sha256.String(), Format: programTemplateToolTar, image: image, needs: needs}
	}
	opened := []string{}
	tools := &programTemplateTools{settings: settings, openTool: func(tool *templateTool) (templateToolSource, error) {
		opened = append(opened, tool.key())
		data := held[tool.key()]
		if data == nil {
			return nil, ErrProgramTemplateUnavailable
		}
		return testTemplateImageTool{Reader: bytes.NewReader(data)}, nil
	}}
	sandbox := newProgramTemplateSandbox(NewHarnessProcessContainerForTest(t, t.TempDir()), nil, settings, "")
	defer sandbox.Close()
	check := func(version string) string {
		t.Helper()
		output, exit, err := sandbox.check(ctx, map[string]string{"a.txt": "alpha\n"}, nil, ProgramTemplateCheck{Tool: "lint", Version: version, Command: []string{"lint"}}, nil)
		if err != nil || exit != 0 {
			t.Fatalf("lint %s ended with %d %v", version, exit, err)
		}
		return strings.TrimSpace(string(output))
	}
	node := pin("node@1")
	second, third := pin("lint@2", node), pin("lint@3", node)
	for _, each := range []struct {
		tool *ProgramTemplateTool
		want string
	}{{tool: second, want: "lint 2 own node 1"}, {tool: third, want: "lint 3"}, {tool: second, want: "lint 2 own node 1"}} {
		if err := tools.layImaged(ctx, sandbox, each.tool); err != nil {
			t.Fatal(err)
		}
		if got := check(each.tool.Version); got != each.want {
			t.Fatalf("lint %s answered %q, want %q", each.tool.Version, got, each.want)
		}
	}
	if want := []string{"node@1", "lint@2", "lint@3"}; !slices.Equal(opened, want) {
		t.Fatalf("unpacked %q, want %q", opened, want)
	}
	// other bytes than the release's, a tool without a command and one that the image doesn't have
	forged := pin("lint@3", node)
	held["lint@4"] = held["lint@3"]
	forged.image = &templateTool{Tool: "lint", Version: "4", Sha256: sha256.Sum256([]byte("the release's"))}
	forged.Sha256 = forged.image.Sha256.String()
	absent := pin("none@1")
	for name, tool := range map[string]*ProgramTemplateTool{"forged": forged, "bare": pin("bare@1"), "absent": absent} {
		if err := tools.layImaged(ctx, sandbox, tool); err == nil {
			t.Errorf("%s: it was laid", name)
		}
		outcome, err := sandbox.exec(ctx, &programTemplateCommand{argv: []string{"ls", "tools"}, limit: 4096})
		if err != nil || strings.Contains(outcome.stdout, tool.Sha256) {
			t.Errorf("%s: it stands: %v", name, err)
		}
	}
	// a new directory holds none of them
	if err := sandbox.renew(ctx); err != nil {
		t.Fatal(err)
	}
	opened = nil
	if err := tools.layImaged(ctx, sandbox, third); err != nil {
		t.Fatal(err)
	}
	if got := check("3"); got != "lint 3" || len(opened) != 2 {
		t.Fatalf("after a renewal it answered %q with %q", got, opened)
	}
}
