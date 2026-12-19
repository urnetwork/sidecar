// The terminal never translates a remote operand into a local file.
package main

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A person selects an already admitted host. It receives only the
// relative operand, never the current directory of the calling shell.
func TestUrOpenRemoteHost(t *testing.T) {
	const name = "out/report.txt"
	const host = "enclave:build1"
	editor := &urFileEditor{host: host, call: func(ctx context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
		if method != "files.card" || args.Host != host || args.AgentId != "" || args.Path != name {
			t.Fatal("unexpected target")
		}
		return &sidecar.FileEditorAnswer{Card: &sidecar.FileCardResult{Cards: []*sidecar.FileCard{{Path: name}}}}, nil
	}}
	card, err := editor.selectFile(t.Context(), "/private/cwd", name)
	if err != nil || card == nil || card.Path != name {
		t.Fatal("remote choice", err)
	}
}
