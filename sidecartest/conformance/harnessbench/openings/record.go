//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Records what a harness's own release writes when a run opens a skill, tries to and fails, opens another, or opens
// none: testdata/skill_opening, which the detector is tested on. The model is a script, so it costs nothing. Record a
// release here before relying on what the detector says of it.
//
//	openings -pair claude-small -harness PROGRAM -record testdata/skill_opening/claude-2.1.334

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The skills the cases read: the one they ask about, one whose name starts the same, and the core one, whose name
// starts every other.
const (
	recordedSkill      = "sidecar-git"
	recordedOtherSkill = "sidecar-sharing"
)

// One case: its file's name, and the calls the script makes in its first turn. The model then says it is done.
type recordedCase struct {
	name  string
	calls []*scriptedCall
	// The provider refuses the next request, so the run breaks before its end.
	breaks bool
}

// The cases one harness can have.
func recordedCases(harness string) []*recordedCase {
	call := func(name string, args map[string]any) []*scriptedCall {
		return []*scriptedCall{{Name: name, Args: args}}
	}
	file := func(folder string, name string) string {
		return sandboxHome + "/" + folder + "/" + name + "/SKILL.md"
	}
	switch harness {
	case harnessClaude:
		folder := harnessSkillFolders[harnessClaude]
		return []*recordedCase{
			{name: "opened", calls: call("Skill", map[string]any{"skill": recordedSkill})},
			{name: "opened-file", calls: call("Read", map[string]any{"file_path": file(folder, recordedSkill)})},
			{name: "opened-tool", calls: call("mcp__ur__skill_read", map[string]any{"name": recordedSkill})},
			// two files are printed and a third is missing, so the command fails with the text in its answer
			{name: "opened-failing-command", calls: call("Bash", map[string]any{"description": "Read the notes",
				"command": "cat " + file(folder, sidecar.SkillName) + " " + file(folder, recordedSkill) + " " + file(folder, "missing")})},
			{name: "failed", calls: call("Read", map[string]any{"file_path": file(".claude/skill", recordedSkill)})},
			{name: "part", calls: call("Read", map[string]any{"file_path": file(folder, recordedSkill), "limit": 6})},
			{name: "listed", calls: call("Bash", map[string]any{"command": "ls " + sandboxHome + "/" + folder + "/*/SKILL.md", "description": "List the notes"})},
			{name: "other", calls: call("Skill", map[string]any{"skill": recordedOtherSkill})},
			{name: "none", calls: call("Read", map[string]any{"file_path": sandboxProject + "/README.md"})},
			{name: "broken", calls: call("Read", map[string]any{"file_path": sandboxProject + "/README.md"}), breaks: true},
		}
	case harnessCodex:
		folder := harnessSkillFolders[harnessCodex]
		command := func(words string) []*scriptedCall { return []*scriptedCall{execCall(words, "r")} }
		return []*recordedCase{
			{name: "opened", calls: []*scriptedCall{readFileCall(pathResponses, file(folder, recordedSkill))}},
			// its script prints the command's whole result, which is JSON
			{name: "opened-json", calls: command("cat " + file(folder, recordedSkill))},
			// the tool itself, as an older model calls it
			{name: "opened-direct", calls: call("exec_command", map[string]any{"cmd": "cat " + file(folder, recordedSkill)})},
			{name: "opened-tool", calls: []*scriptedCall{{Name: "exec", Script: "text(await tools.mcp__ur__skill_read({name: \"" + recordedSkill + "\"}));"}}},
			{name: "opened-failing-command", calls: command("cat " + file(folder, recordedSkill) + " " + file(folder, "missing"))},
			{name: "failed", calls: command("cat " + file(".agents/skill", recordedSkill))},
			{name: "part", calls: command("head -n 6 " + file(folder, recordedSkill))},
			{name: "listed", calls: command("ls " + sandboxHome + "/" + folder + "/*/SKILL.md")},
			{name: "other", calls: command("cat " + file(folder, recordedOtherSkill))},
			{name: "none", calls: command("cat README.md")},
			{name: "broken", calls: command("cat README.md"), breaks: true},
		}
	}
	return []*recordedCase{
		{name: "opened", calls: call("skill_read", map[string]any{"name": recordedSkill})},
		// an argument it doesn't take
		{name: "failed", calls: call("skill_read", map[string]any{"name": recordedSkill, "part": 1})},
		{name: "listed", calls: call("write", map[string]any{"path": "notes.md", "content": "Read " + recordedSkill + "/SKILL.md first.\n"})},
		{name: "other", calls: call("skill_read", map[string]any{"name": recordedOtherSkill})},
		{name: "none", calls: call("read", map[string]any{"path": "README.md"})},
		{name: "broken", calls: call("read", map[string]any{"path": "README.md"}), breaks: true},
	}
}

// Whether a line of a session's file belongs in a fixture: the model's messages and calls, what they were given, and
// the run's end, whole. The other lines repeat the harness's own instructions, which are its vendor's.
func keepRecordedLine(harness string, line []byte) bool {
	var record struct {
		Type    string `json:"type"`
		Payload struct {
			Type string `json:"type"`
			Role string `json:"role"`
		} `json:"payload"`
	}
	if json.Unmarshal(line, &record) != nil {
		return true
	}
	switch harness {
	case harnessClaude:
		return record.Type == "user" || record.Type == "assistant"
	case harnessCodex:
		switch record.Type {
		case "event_msg":
			return record.Payload.Type == "task_started" || record.Payload.Type == "task_complete"
		case "response_item":
			return strings.HasPrefix(record.Payload.Type, "function_call") || strings.HasPrefix(record.Payload.Type, "custom_tool_call") ||
				record.Payload.Type == "message" && record.Payload.Role == "assistant"
		}
		return false
	}
	return true
}

// Runs every case on the pair's harness and writes what it recorded into the folder.
func recordFixtures(ctx context.Context, settings *openingSettings, pair *openingPair, price *modelPrice, runner openingRunner, program string, prepared string, folder string, out io.Writer) error {
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return err
	}
	texts := runner.texts()
	about := runner.version() + "\n"
	if program != "" {
		data, err := os.ReadFile(program)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		about += "sha256 " + hex.EncodeToString(sum[:]) + "\n"
	}
	if err := os.WriteFile(filepath.Join(folder, "release.txt"), []byte(about), 0o644); err != nil {
		return err
	}
	for _, name := range []string{sidecar.SkillName, recordedSkill, recordedOtherSkill} {
		if texts[name] == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(folder, name+".md"), []byte(texts[name]), 0o644); err != nil {
			return err
		}
	}
	cases := recordedCases(pair.Harness)
	lines := make([]string, len(cases))
	errs := make([]error, len(cases))
	places := make(chan int)
	var workers sync.WaitGroup
	for range max(1, settings.ParallelCount) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range places {
				lines[i], errs[i] = writeCase(ctx, settings, pair, price, runner, cases[i], prepared, folder)
			}
		}()
	}
	for i := range cases {
		places <- i
	}
	close(places)
	workers.Wait()
	for i, recorded := range cases {
		if errs[i] != nil {
			return fmt.Errorf("%s: %w", recorded.name, errs[i])
		}
		fmt.Fprintln(out, lines[i])
	}
	return nil
}

// Runs one case, writes its file, and answers what the detector says of it.
func writeCase(ctx context.Context, settings *openingSettings, pair *openingPair, price *modelPrice, runner openingRunner, recorded *recordedCase, prepared string, folder string) (string, error) {
	data, err := recordCase(ctx, settings, pair, price, runner, recorded, prepared)
	if err != nil {
		return "", err
	}
	var kept bytes.Buffer
	for _, line := range bytes.Split(data, []byte("\n")) {
		if 0 < len(bytes.TrimSpace(line)) && keepRecordedLine(pair.Harness, line) {
			kept.Write(append(slices.Clone(line), '\n'))
		}
	}
	if err := os.WriteFile(filepath.Join(folder, recorded.name+".jsonl"), kept.Bytes(), 0o644); err != nil {
		return "", err
	}
	transcript := &sidecar.SkillTranscript{Form: recordedForms[pair.Harness], Files: [][]byte{kept.Bytes()}, SkillTexts: runner.texts()}
	return fmt.Sprintf("%s: %d bytes; %s %s, %s %s", recorded.name, kept.Len(), recordedSkill, transcript.Opening(recordedSkill),
		recordedOtherSkill, transcript.Opening(recordedOtherSkill)), nil
}

var recordedForms = map[string]sidecar.SkillTranscriptForm{
	harnessClaude:  sidecar.SkillTranscriptClaude,
	harnessCodex:   sidecar.SkillTranscriptCodex,
	harnessSidecar: sidecar.SkillTranscriptHarness,
}

// Runs one case and answers the session's own file.
func recordCase(ctx context.Context, settings *openingSettings, pair *openingPair, price *modelPrice, runner openingRunner, recorded *recordedCase, prepared string) ([]byte, error) {
	scripted, err := newScriptedProvider(func(request *scriptedRequest) *scriptedTurn {
		switch {
		case request.Turn == 0:
			return &scriptedTurn{Text: "I'll look first.", Calls: recorded.calls}
		case recorded.breaks:
			return &scriptedTurn{Fail: http.StatusBadRequest}
		}
		return &scriptedTurn{Text: "Done."}
	})
	if err != nil {
		return nil, err
	}
	defer scripted.close()
	provider, err := newOpeningProvider(scripted.base, placeholderKey)
	if err != nil {
		return nil, err
	}
	ledger, err := openMoneyLedger("", usdOf(1_000_000))
	if err != nil {
		return nil, err
	}
	directory, err := os.MkdirTemp(prepared, "case-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(directory)
	meter := newRunMeter(settings, provider, pair, price, ledger, nil, runner.texts())
	evidence, err := runner.run(ctx, filepath.Join(directory, "run"), measuringRequest, meter)
	if err != nil {
		return nil, err
	}
	if len(evidence.files) == 0 || meter.turns == 0 {
		return nil, errors.New("the harness left no record, and said:\n" + evidence.output)
	}
	return evidence.files[0], nil
}

// Records the messages between a harness and ur's MCP server when skill_read is called: with a skill's name, with one
// that names no skill, and with another's.
func recordMcpFixture(ctx context.Context, folder string) error {
	var requests []map[string]any
	for _, name := range []string{recordedSkill, recordedSkill + "-missing", recordedOtherSkill} {
		requests = append(requests, map[string]any{"method": "tools/call", "params": map[string]any{"name": sidecar.HarnessToolSkillRead, "arguments": map[string]any{"name": name}}})
	}
	messages, _, err := askStandInMcp(ctx, requests, fakeMcpAnswer, &toolJournal{})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(folder, "messages.jsonl"), messages, 0o644)
}
