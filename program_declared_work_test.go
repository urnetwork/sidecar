//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

const legacyProgramDeclaredWorkManifest = `{"agents":[{"budget":null,"instructions":"  List\nfirst  ","model":"model-a","name":"alpha","profile":"local","role":"Entry","tools":["file_read"]},{"budget":null,"instructions":"","model":"model-b","name":"beta","profile":"enclave","role":"Helper","tools":[]}],"edges":[{"from":"alpha","kind":"launches","to":"beta"},{"from":"beta","kind":"messages","to":"alpha"}],"entry":"alpha","format":1,"inputs":[{"kind":"text","name":"query","prompt":"What to list?"}],"kind":"prompt"}`

func TestProgramDeclaredWorkAbsentKeepsLegacyBytesAndHash(t *testing.T) {
	if got, err := encodeProgramDeclaredWork(nil, nil); err != nil || got != nil {
		t.Fatalf("absent work encoded as %q: %v", got, err)
	}
	if got, err := decodeProgramDeclaredWork(nil, nil); err != nil || got != nil {
		t.Fatalf("absent work decoded as %+v: %v", got, err)
	}
	program := testProgramDefinition()
	want := sha256.Sum256([]byte(legacyProgramDeclaredWorkManifest))
	if got, err := ProgramManifestSha256(program); err != nil || got != want {
		t.Fatalf("legacy manifest hash %x, want %x: %v", got, want, err)
	}
	body, err := programBodyOf(program, nil)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	const legacyBodySha = "56c8976fe96ffd1a5d1b8d401139f059fcb8464b05d31ba58fdcce9636d7acbe"
	if got := fmt.Sprintf("%x", sha256.Sum256(stored)); len(stored) != 391 || got != legacyBodySha {
		t.Fatalf("legacy body length %d and digest %s", len(stored), got)
	}
}

func TestProgramDeclaredWorkCanonicalWideCounts(t *testing.T) {
	for _, test := range []struct {
		done   int64
		digest string
	}{
		{done: 1 << 53, digest: "cd1ab0b0eab9cad012f0e6f5604501e42120b918f868b74cc12cb4df30234d19"},
		{done: 1<<53 + 1, digest: "db12ed50f498179c096dcd8058c4735721b064ebcfd62d7f2147c97b447762ff"},
		{done: math.MaxInt64, digest: "59359413ac90cf1818aa1b6fa888815b1736fe77999361226acccd21160375cf"},
	} {
		plan := &AgentWorkPlan{
			Goal: "Check files",
			Steps: []AgentWorkStep{{
				Id: "scan", Title: "Scan files", State: AgentWorkDoing,
				Count: &AgentWorkCount{Done: test.done, Total: math.MaxInt64, Unit: "files"},
			}},
		}
		raw, err := encodeProgramDeclaredWork(plan, nil)
		want := fmt.Sprintf(`{"goal":"Check files","steps":[{"count":{"done":"%d","total":"9223372036854775807","unit":"files"},"id":"scan","state":"doing","title":"Scan files"}]}`, test.done)
		if err != nil || string(raw) != want {
			t.Fatalf("declared work %s, want %s: %v", raw, want, err)
		}
		got, err := decodeProgramDeclaredWork(raw, nil)
		if err != nil || !reflect.DeepEqual(got, plan) {
			t.Fatalf("decoded plan %+v, want %+v: %v", got, plan, err)
		}

		// The future manifest member sorts after kind. Check the exact proposed bytes independently.
		canonical := strings.TrimSuffix(legacyProgramDeclaredWorkManifest, "}") + `,"work":` + string(raw) + "}"
		if digest := fmt.Sprintf("%x", sha256.Sum256([]byte(canonical))); digest != test.digest {
			t.Fatalf("declared manifest hash %s, want %s", digest, test.digest)
		}
	}
}

func TestProgramDeclaredWorkNormalizationAndOwnership(t *testing.T) {
	input := []byte(`{
		"open_ended": false,
		"steps": [
			{"id":"z","title":"Read the word null","state":"pending","note":"","count":{"total":"12","done":"0","unit":""}},
			{"id":"a","title":"Finish","state":"completed"}
		],
		"goal": "Check <files>"
	}`)
	plan, err := decodeProgramDeclaredWork(input, nil)
	if err != nil {
		t.Fatal(err)
	}
	clear(input)
	const want = `{"goal":"Check <files>","steps":[{"count":{"done":"0","total":"12"},"id":"z","state":"todo","title":"Read the word null"},{"id":"a","state":"done","title":"Finish"}]}`
	normalized, err := encodeProgramDeclaredWork(plan, nil)
	if err != nil || string(normalized) != want {
		t.Fatalf("work normalized to %s, want %s: %v", normalized, want, err)
	}
	again, err := decodeProgramDeclaredWork(normalized, nil)
	if err != nil || !reflect.DeepEqual(again, plan) {
		t.Fatalf("normalized plan %+v, want %+v: %v", again, plan, err)
	}
	again.Steps[0].Count.Total = 20
	if plan.Steps[0].Count.Total != 12 {
		t.Fatal("a decoded count changed an earlier plan")
	}
	again.Steps[0].Count.Total = 12
	slices.Reverse(again.Steps)
	changed, err := encodeProgramDeclaredWork(again, nil)
	if err != nil || string(normalized) != want || string(changed) == want {
		t.Fatalf("changed work %s: %v", changed, err)
	}
	alias := &AgentWorkPlan{Goal: "Check", Steps: []AgentWorkStep{{Id: "one", Title: "Read", State: "pending"}}}
	if _, err := encodeProgramDeclaredWork(alias, nil); err != nil || alias.Steps[0].State != "pending" {
		t.Fatalf("encoding changed the caller's state alias: %+v, %v", alias, err)
	}

	open, err := decodeProgramDeclaredWork([]byte(`{"goal":"Watch for new work","open_ended":true}`), nil)
	if err != nil || open == nil || !open.OpenEnded || len(open.Steps) != 0 {
		t.Fatalf("open-ended plan %+v: %v", open, err)
	}
	openBytes, err := encodeProgramDeclaredWork(open, nil)
	if err != nil || string(openBytes) != `{"goal":"Watch for new work","open_ended":true,"steps":[]}` {
		t.Fatalf("open-ended work %s: %v", openBytes, err)
	}
}

func TestProgramDeclaredWorkRefusesInvalidShape(t *testing.T) {
	stepWith := func(extra string) string {
		return `{"goal":"Check","steps":[{"id":"scan","title":"Scan","state":"todo"` + extra + `}]}`
	}
	for name, raw := range map[string]string{
		"empty bytes":        "",
		"null declaration":   "null",
		"nonobject":          "[]",
		"empty object":       "{}",
		"null goal":          `{"goal":null}`,
		"blank goal":         `{"goal":" "}`,
		"duplicate goal":     `{"goal":"Check","goal":"Replace"}`,
		"trailing object":    `{"goal":"Check"}{}`,
		"source claim":       `{"goal":"Check","source":"agent"}`,
		"null flag":          `{"goal":"Check","open_ended":null}`,
		"null steps":         `{"goal":"Check","steps":null}`,
		"nonarray steps":     `{"goal":"Check","steps":{}}`,
		"null step":          `{"goal":"Check","steps":[null]}`,
		"duplicate step id":  `{"goal":"Check","steps":[{"id":"x","title":"First","state":"todo"},{"id":"x","title":"Second","state":"doing"}]}`,
		"blocked no note":    `{"goal":"Check","steps":[{"id":"x","title":"Wait","state":"blocked"}]}`,
		"unknown step value": stepWith(`,"items":[]`),
		"null note":          stepWith(`,"note":null`),
		"null count":         stepWith(`,"count":null`),
		"null unit":          stepWith(`,"count":{"done":"0","total":"2","unit":null}`),
		"null amount":        stepWith(`,"count":{"done":null,"total":"2"}`),
		"omitted amount":     stepWith(`,"count":{"total":"2"}`),
		"duplicate amount":   stepWith(`,"count":{"done":"0","done":"1","total":"2"}`),
		"numeric amount":     stepWith(`,"count":{"done":0,"total":"2"}`),
		"unapproved digits":  stepWith(`,"count":{"done":"00","total":"2"}`),
		"explicit plus":      stepWith(`,"count":{"done":"+0","total":"2"}`),
		"negative zero":      stepWith(`,"count":{"done":"-0","total":"2"}`),
		"negative amount":    stepWith(`,"count":{"done":"-1","total":"2"}`),
		"wide overflow":      stepWith(`,"count":{"done":"0","total":"9223372036854775808"}`),
		"zero total":         stepWith(`,"count":{"done":"0","total":"0"}`),
		"too much done":      stepWith(`,"count":{"done":"3","total":"2"}`),
		"count hides input":  stepWith(`,"count":{"done":"synthetic-private-input","total":"2"}`),
	} {
		plan, err := decodeProgramDeclaredWork([]byte(raw), nil)
		if plan != nil || !errors.Is(err, ErrProgramInvalid) {
			t.Errorf("%s accepted a declaration or returned the wrong error: %+v, %v", name, plan, err)
			continue
		}
		if strings.Contains(err.Error(), "synthetic-private-input") {
			t.Errorf("%s exposed input text in the refusal", name)
		}
	}
}

func TestProgramDeclaredWorkBoundsBeforeAndAfterNormalization(t *testing.T) {
	withoutSteps := []byte(`{"goal":"Check"}`)
	plan := &AgentWorkPlan{Goal: "Check"}
	settings := DefaultAgentWorkSettings()
	settings.ToolArgumentByteCount = len(withoutSteps)
	if got, err := decodeProgramDeclaredWork(withoutSteps, settings); got != nil || !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("the raw value expanded beyond its budget: %+v, %v", got, err)
	}
	if raw, err := encodeProgramDeclaredWork(plan, settings); raw != nil || !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("the encoder allowed oversized canonical work %q: %v", raw, err)
	}

	const canonical = `{"goal":"Check","steps":[]}`
	settings.ToolArgumentByteCount = len(canonical)
	if got, err := decodeProgramDeclaredWork(withoutSteps, settings); err != nil || got == nil || len(got.Steps) != 0 {
		t.Fatalf("normalized work at the limit %+v: %v", got, err)
	}
	if got, err := decodeProgramDeclaredWork([]byte(canonical+" "), settings); got != nil || !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("extra raw bytes reached the decoder: %+v, %v", got, err)
	}

	settings = DefaultAgentWorkSettings()
	for i := 0; i < settings.StepCount; i++ {
		plan.Steps = append(plan.Steps, AgentWorkStep{
			Id: fmt.Sprintf("step-%d", i), Title: "Review", State: AgentWorkTodo,
		})
	}
	limit, err := encodeProgramDeclaredWork(plan, settings)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeProgramDeclaredWork(limit, settings); err != nil || got == nil || len(got.Steps) != settings.StepCount {
		t.Fatalf("declared work at the step limit: %v", err)
	}
	overLimit := strings.TrimSuffix(string(limit), "]}") + `,{"id":"extra","state":"todo","title":"Review"}]}`
	if got, err := decodeProgramDeclaredWork([]byte(overLimit), settings); got != nil || !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("the oversized step array decoded: %+v, %v", got, err)
	}
	plan.Steps = append(plan.Steps, AgentWorkStep{Id: "extra", Title: "Review", State: AgentWorkTodo})
	if raw, err := encodeProgramDeclaredWork(plan, settings); raw != nil || !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("the oversized step array encoded: %s, %v", raw, err)
	}
}
