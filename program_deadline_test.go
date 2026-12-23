//go:build !ios_extension && !sidecar_http

// Deadlines change the approved execution. Legacy programs contribute
// no new bytes to the archive or their standing approval digest.
package sidecar

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"math"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// DUE-12 and QD-2046. A definition keeps the same bound from archive
// through review, storage and the subsequent authenticated run.
func TestProgramDeadlineRoundTrip(t *testing.T) {
	for _, open := range []bool{false, true} {
		program := testProgramDefinition()
		if open {
			program.DeclaredWork = &AgentWorkPlan{Goal: "Support mail", OpenEnded: true}
		}
		before, err := ProgramManifestSha256(program)
		if err != nil {
			t.Fatal(err)
		}
		if open {
			program.ItemDeadline = 2 * time.Hour
		} else {
			program.Deadline = 30 * time.Minute
		}
		full, err := ProgramManifestSha256(program)
		if err != nil || full == before {
			t.Fatalf("unchanged approval %x %v", full, err)
		}
		encoded, err := encodeAgentxDefinition(program, testAgentxWrittenTime(), nil)
		if err != nil {
			t.Fatal(err)
		}
		archive := testReadAgentxWrittenDefinition(t, encoded, nil)
		current := archive.definition
		if current.Deadline != program.Deadline || current.ItemDeadline != program.ItemDeadline {
			t.Fatalf("lost deadline %v %v", current.Deadline, current.ItemDeadline)
		}
		settings := DefaultProgramSettings()
		body, err := programBodyOf(program, nil, settings)
		if err != nil || !bytes.Equal(body.GetManifestSha256(), full[:]) {
			t.Fatalf("program body %v", err)
		}
		fromBody, err := programFromBody(body, settings)
		if err != nil || fromBody.Deadline != program.Deadline || fromBody.ItemDeadline != program.ItemDeadline {
			t.Fatalf("stored program %+v %v", fromBody, err)
		}
		wire, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		for _, number := range []protowire.Number{19, 20} {
			extra := protowire.AppendTag(bytes.Clone(wire), number, protowire.VarintType)
			if _, err := programStoredWorkPresent(protowire.AppendVarint(extra, 60), settings); !errors.Is(err, ErrProgramInvalid) {
				t.Fatalf("accepted conflicting wire deadline %d", number)
			}
		}
		if open {
			body.ItemDeadlineSeconds++
		} else {
			body.DeadlineSeconds++
		}
		if _, err := programFromBody(body, settings); err == nil {
			t.Fatal("retained approval after changing the window")
		}
	}
}

// K-95. A program's own question timeout is part of what its approval covers, from the archive to the stored version, on
// finite and open-ended work alike, and a program without one keeps its digest and its bytes.
func TestProgramQuestionTimeoutRoundTrip(t *testing.T) {
	settings := DefaultProgramSettings()
	for _, open := range []bool{false, true} {
		program := testProgramDefinition()
		if open {
			program.DeclaredWork = &AgentWorkPlan{Goal: "Support mail", OpenEnded: true}
			program.ItemDeadline = 2 * time.Hour
		} else {
			program.Deadline = 30 * time.Minute
		}
		before, err := ProgramManifestSha256(program)
		if err != nil {
			t.Fatal(err)
		}
		program.QuestionTimeout = 45 * time.Minute
		full, err := ProgramManifestSha256(program)
		if err != nil || full == before {
			t.Fatalf("open=%t: the timeout is outside the approval: %v", open, err)
		}
		encoded, err := encodeAgentxDefinition(program, testAgentxWrittenTime(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if read := testReadAgentxWrittenDefinition(t, encoded, nil).definition; read.QuestionTimeout != program.QuestionTimeout {
			t.Fatalf("open=%t: the archive reads back %v", open, read.QuestionTimeout)
		}
		body, err := programBodyOf(program, nil, settings)
		if err != nil || body.GetQuestionTimeoutSeconds() != 2700 || !bytes.Equal(body.GetManifestSha256(), full[:]) {
			t.Fatalf("open=%t: the program's body: %v", open, err)
		}
		if stored, err := programFromBody(body, settings); err != nil || stored.QuestionTimeout != program.QuestionTimeout {
			t.Fatalf("open=%t: the stored program: %v", open, err)
		}
		wire, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := programStoredWorkPresent(wire, settings); err != nil {
			t.Fatalf("open=%t: refused one window beside one timeout: %v", open, err)
		}
		twice := protowire.AppendTag(bytes.Clone(wire), programQuestionField, protowire.VarintType)
		if _, err := programStoredWorkPresent(protowire.AppendVarint(twice, 60), settings); !errors.Is(err, ErrProgramInvalid) {
			t.Fatalf("open=%t: accepted two timeouts: %v", open, err)
		}
		body.QuestionTimeoutSeconds += 1
		if _, err := programFromBody(body, settings); err == nil {
			t.Fatalf("open=%t: the approval outlived a change of the timeout", open)
		}
	}
	program := testProgramDefinition()
	for _, wait := range []time.Duration{-time.Second, time.Minute + time.Nanosecond} {
		program.QuestionTimeout = wait
		if _, err := ProgramManifestSha256(program); !errors.Is(err, ErrProgramInvalid) {
			t.Fatalf("accepted a timeout of %v: %v", wait, err)
		}
	}
	if err := program.setDeadlineSeconds(0, 0, math.MaxUint64); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("a timeout past a duration's end: %v", err)
	}
}

// Precision and presence are checked before conversion on every path.
func TestProgramDeadlineRefusesAmbiguity(t *testing.T) {
	for _, raw := range []string{"null", "false", `"15"`, "0", "-1", "1.0", "1e2", "9223372037", "18446744073709551616"} {
		var duration agentxDeadlineSeconds
		if err := jsonv2.Unmarshal([]byte(raw), &duration); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	program := testProgramDefinition()
	if err := program.setDeadlineSeconds(math.MaxUint64, 0, 0); err == nil {
		t.Fatal("overflow")
	}
	for _, span := range []time.Duration{-time.Second, time.Nanosecond, time.Minute + time.Nanosecond} {
		program.Deadline = span
		if _, err := ProgramManifestSha256(program); err == nil {
			t.Fatalf("accepted %s", span)
		}
	}
	program.Deadline, program.ItemDeadline = 0, time.Hour
	if err := program.Validate(nil); err == nil {
		t.Fatal("finite work took an item clock")
	}
	program.DeclaredWork = &AgentWorkPlan{Goal: "Support mail", OpenEnded: true}
	program.Deadline = time.Minute
	if err := program.Validate(nil); err == nil {
		t.Fatal("continuous work took a run clock")
	}
}
