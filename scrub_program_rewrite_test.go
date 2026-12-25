//go:build !ios_extension && !sidecar_http

package sidecar

// A saved program rewritten without a redacted value (scrub_program_rewrite.go).

import (
	"bytes"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A saved prompt's replacement: its text and its agents' masked, its name taken again from the prompt since the old one
// held the value's first half, and a digest of its own, so an approval of the old one covers nothing. It keeps what is
// no text. A program of a kind held to what it was installed as takes none.
func TestScrubProgramRewrite(t *testing.T) {
	const value = "violet-lantern-door-of-the-orchard"
	list := newTestRedactionList(t, nil, 61)
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	settings := DefaultProgramSettings()
	prompt := "\n" + strings.Repeat("w", settings.NameMaxCharCount-len(value)/2) + value + "\nthen report"
	replaces := NewId()
	program := &Program{Id: NewId(), Kind: ProgramKindPrompt, Name: programPromptName(prompt, settings), Entry: "entry", Trusted: true, startingPrompt: prompt,
		Agents: []ProgramAgent{{Role: "Reviewer", Spec: HarnessAgentSpec{Name: "entry", Model: "example-model", Profile: HarnessProfileLocal,
			Instructions: "say \"" + value + "\" first"}}}}
	if !strings.Contains(program.Name, value[:len(value)/2]) || strings.Contains(program.Name, value) {
		t.Fatalf("the name does not cut the value: %q", program.Name)
	}
	body, err := programBodyOf(program, &replaces, settings)
	if err != nil {
		t.Fatal(err)
	}
	history := scrubHistory{RedactionList: list}
	clean, err := history.rewrite(RecordKindProgram, testScrubEncode(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(clean, []byte(value[:len(value)/2])) {
		t.Fatalf("the replacement holds a part of the value: %q", clean)
	}
	masked := &protocol.ProgramBody{}
	if err := proto.Unmarshal(clean, masked); err != nil {
		t.Fatal(err)
	}
	shown, err := programFromBody(masked, settings)
	if err != nil {
		t.Fatalf("the replacement does not read: %v", err)
	}
	if !strings.Contains(shown.startingPrompt, "[REDACTED:redact:") || !strings.HasSuffix(shown.startingPrompt, "\nthen report") ||
		!strings.Contains(shown.Agents[0].Spec.Instructions, "[REDACTED:redact:") || shown.Id != program.Id || shown.Entry != "entry" ||
		shown.Agents[0].Spec.Model != "example-model" || !bytes.Equal(masked.GetReplaces(), replaces.Bytes()) {
		t.Fatalf("the replacement reads %+v", shown)
	}
	if bytes.Equal(masked.GetManifestSha256(), body.GetManifestSha256()) {
		t.Fatal("an approval of the old words covers the new ones")
	}
	for _, kind := range []ProgramKind{ProgramKindTemplate, ProgramKindImport} {
		installed := proto.CloneOf(body)
		installed.Kind = programKindNumber(kind)
		if _, err := history.rewrite(RecordKindProgram, testScrubEncode(t, installed)); err == nil {
			t.Errorf("a program of kind %s took a replacement", kind)
		}
		if programShown(&ProgramVersion{Program: &Program{Kind: kind}}) {
			t.Errorf("a program of kind %s is shown by a replacement", kind)
		}
	}
}
