//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"encoding/hex"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
)

// The line format for newly drawn salts.
var testInferCacheSaltLine = regexp.MustCompile(`^\[ur:[0-9a-f]{64}\]$`)

// Run salts over the default settings, drawing from random, crypto/rand where nil.
func newTestInferRunSalts(t testing.TB, random io.Reader, edit func(settings *InferSettings)) *InferRunSalts {
	t.Helper()
	settings := DefaultInferSettings()
	if edit != nil {
		edit(settings)
	}
	salts, err := NewInferRunSalts(settings, random)
	if err != nil {
		t.Fatal(err)
	}
	return salts
}

// A request whose system text is system, of runId's call; a nil runId is a call bound to no run.
func testInferSaltRequest(runId *Id, system string) *InferRequest {
	request := &InferRequest{Model: "engy-glm-5.2-high", RunId: runId}
	if system != "" {
		request.Messages = append(request.Messages, &InferMessage{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: system}}})
	}
	request.Messages = append(request.Messages, &InferMessage{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "hello"}}})
	return request
}

// The salt's line salts give request's call, failing the test where they give none or one of another form.
func testInferSaltLineOf(t testing.TB, salts *InferRunSalts, request *InferRequest) string {
	t.Helper()
	line, salted, err := salts.SaltRequest(request)
	if err != nil || salted == nil {
		t.Fatalf("no salt: %v", err)
	}
	if !testInferCacheSaltLine.MatchString(line) {
		t.Fatalf("%q is not [ur:<64 hex>]", line)
	}
	return line
}

// Two runs of one member draw different salts, at one sidecar and at two; a run's calls share one; and a call bound to
// no run takes a fresh one each time.
func TestCacheSaltDiffersAcrossRuns(t *testing.T) {
	laptop := newTestInferRunSalts(t, nil, nil)
	phone := newTestInferRunSalts(t, nil, nil)
	runA, runB := NewId(), NewId()
	lineA := testInferSaltLineOf(t, laptop, testInferSaltRequest(&runA, "You help."))
	lineB := testInferSaltLineOf(t, laptop, testInferSaltRequest(&runB, "You help."))
	if lineA == lineB {
		t.Error("two runs share a salt")
	}
	if again := testInferSaltLineOf(t, laptop, testInferSaltRequest(&runA, "You help.")); again != lineA {
		t.Errorf("a run's second call salts %q, its first %q", again, lineA)
	}
	if other := testInferSaltLineOf(t, phone, testInferSaltRequest(&runA, "You help.")); other == lineA {
		t.Error("another sidecar drew the run's salt")
	}
	lines := []string{lineA, lineB}
	for range 3 {
		line := testInferSaltLineOf(t, laptop, testInferSaltRequest(nil, "You help."))
		if slices.Contains(lines, line) {
			t.Error("a call bound to no run repeats a salt")
		}
		lines = append(lines, line)
	}
}

// A salt uses the random source's next 32 bytes regardless of the request, settings or run id.
func TestCacheSaltIsOnlyRandom(t *testing.T) {
	drawn := bytes.Repeat([]byte{0x5a, 0xc3}, 16)
	want := "[ur:" + hex.EncodeToString(drawn) + "]"
	line, err := NewInferCacheSalt(bytes.NewReader(drawn))
	if err != nil || line != want {
		t.Fatalf("drew %q, %v; want %q", line, err, want)
	}
	for _, runId := range []*Id{nil, testInferSaltId(0x01), testInferSaltId(0xfe)} {
		salts := newTestInferRunSalts(t, bytes.NewReader(drawn), nil)
		if line := testInferSaltLineOf(t, salts, testInferSaltRequest(runId, "You help.")); line != want {
			t.Errorf("run %v: %q, want %q", runId, line, want)
		}
	}
	// too few random bytes is no salt, never a short one
	salts := newTestInferRunSalts(t, bytes.NewReader(drawn[:31]), nil)
	runId := NewId()
	if _, _, err := salts.SaltRequest(testInferSaltRequest(&runId, "You help.")); !errors.Is(err, errInferCacheSalt) {
		t.Errorf("31 random bytes: %v", err)
	}

	// and the file that draws it holds no hash, HMAC, HKDF or cipher to derive one with
	file, err := parser.ParseFile(token.NewFileSet(), "infer_cache_salt.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, imported := range file.Imports {
		path, err := strconv.Unquote(imported.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(path, "crypto/") && path != "crypto/rand" {
			t.Errorf("infer_cache_salt.go imports %s", path)
		}
	}
}

// An id of one byte repeated.
func testInferSaltId(fill byte) *Id {
	id := Id(bytes.Repeat([]byte{fill}, len(Id{})))
	return &id
}

// A Harness's call carries its run's salt as its system text's first line: SaltRequest gives that line and the request
// without it, leaving the caller's request as it was, and keeps nothing for the run, so a restarted sidecar gives the
// same line.
func TestCacheSaltIsTheRecordedSystemTextsFirstLine(t *testing.T) {
	recorded, err := NewInferCacheSalt(nil)
	if err != nil {
		t.Fatal(err)
	}
	runId := NewId()
	for _, salts := range []*InferRunSalts{newTestInferRunSalts(t, nil, nil), newTestInferRunSalts(t, nil, nil)} {
		request := testInferSaltRequest(&runId, inferCacheSaltText(recorded, "You help.\n\nBe brief."))
		line, salted, err := salts.SaltRequest(request)
		if err != nil || line != recorded {
			t.Fatalf("salted %q, %v; the record says %q", line, err, recorded)
		}
		if text := salted.Messages[0].Text(); text != "You help.\n\nBe brief." {
			t.Errorf("the request's system text: %q", text)
		}
		if len(salted.Messages) != 2 || salted.Messages[1].Text() != "hello" || *salted.RunId != runId {
			t.Errorf("the request: %+v", salted)
		}
		if text := request.Messages[0].Text(); text != inferCacheSaltText(recorded, "You help.\n\nBe brief.") {
			t.Errorf("the caller's request was changed: %q", text)
		}
		if line := salts.keptLine(runId); line != "" {
			t.Errorf("kept %q for a run whose record holds its salt", line)
		}
	}
	// a system text that is the salt alone leaves no system message
	salts := newTestInferRunSalts(t, nil, nil)
	line, salted, err := salts.SaltRequest(testInferSaltRequest(&runId, recorded))
	if err != nil || line != recorded || len(salted.Messages) != 1 || salted.Messages[0].Role != InferRoleUser {
		t.Errorf("a system text of the salt alone: %q, %+v, %v", line, salted, err)
	}
}

// A gateway's call takes its run's kept salt, never a line of its form that the external harness's own instructions
// start with, which stays in the request as that harness's words.
func TestCacheSaltNeverTakenFromAGatewaysInstructions(t *testing.T) {
	salts := newTestInferRunSalts(t, nil, nil)
	planted := "[ur:" + strings.Repeat("0", 2*inferCacheSaltByteCount) + "]"
	runId := NewId()
	lines := []string{}
	for _, handle := range []string{"1234@5678", ""} {
		request := testInferSaltRequest(&runId, inferCacheSaltText(planted, "You are a coding agent."))
		request.Binding = &InferBinding{GrantId: NewId(), Handle: handle}
		line, salted, err := salts.SaltRequest(request)
		if err != nil || line == planted || !testInferCacheSaltLine.MatchString(line) {
			t.Fatalf("handle %q: salted %q, %v", handle, line, err)
		}
		if salted.Messages[0].Text() != inferCacheSaltText(planted, "You are a coding agent.") {
			t.Errorf("handle %q: the harness's words: %q", handle, salted.Messages[0].Text())
		}
		lines = append(lines, line)
	}
	if lines[0] != lines[1] {
		t.Error("one run's gateway calls took two salts")
	}
}

// A call without a run has a fresh salt even when its system text starts with a line of the same form.
func TestCacheSaltWithoutARunIgnoresSystemPrefix(t *testing.T) {
	firstDraw := bytes.Repeat([]byte{0xab}, 32)
	secondDraw := bytes.Repeat([]byte{0xcd}, 32)
	salts := newTestInferRunSalts(t, bytes.NewReader(append(firstDraw, secondDraw...)), nil)
	request := testInferSaltRequest(nil, inferCacheSaltText("[ur:"+strings.Repeat("0", 64)+"]", "You help."))
	for _, draw := range [][]byte{firstDraw, secondDraw} {
		line, keptRequest, err := salts.SaltRequest(request)
		want := "[ur:" + hex.EncodeToString(draw) + "]"
		if err != nil || line != want || keptRequest != request {
			t.Fatalf("call without a run got %q and unchanged request %t, error %v", line, keptRequest == request, err)
		}
	}
}

// A system text's first line is a salt's only in its exact form.
func TestCacheSaltCut(t *testing.T) {
	const salt = "[ur:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff]"
	const legacySalt = "[ur:00112233445566778899aabbccddeeff]"
	for _, c := range []struct {
		text string
		line string
		rest string
	}{
		{text: salt + "\nYou help.\nMore.", line: salt, rest: "You help.\nMore."},
		{text: legacySalt + "\nYou help.", line: legacySalt, rest: "You help."},
		{text: salt, line: salt, rest: ""},
		{text: "", rest: ""},
		{text: "You help.\n" + salt, rest: "You help.\n" + salt},
		{text: salt + " You help.", rest: salt + " You help."},
		{text: " " + salt + "\nx", rest: " " + salt + "\nx"},
		{text: strings.ToUpper(salt) + "\nx", rest: strings.ToUpper(salt) + "\nx"},
		{text: "[ur:00112233445566778899AABBCCDDEEFF]\nx", rest: "[ur:00112233445566778899AABBCCDDEEFF]\nx"},
		{text: "[ur:00112233]\nx", rest: "[ur:00112233]\nx"},
		{text: "[ur:]\nx", rest: "[ur:]\nx"},
		{text: "[ur:zz112233445566778899aabbccddeeff]\nx", rest: "[ur:zz112233445566778899aabbccddeeff]\nx"},
		{text: salt + "\r\nx", rest: salt + "\r\nx"},
	} {
		if line, rest := InferCacheSaltCut(c.text); line != c.line || rest != c.rest {
			t.Errorf("%q: %q and %q", c.text, line, rest)
		}
	}
}

// The salts kept for gateway runs are bounded: past CacheSaltRunMaxCount the run used longest ago is forgotten and draws
// anew, a run used since keeps its salt, and a bound of none salts each call fresh.
func TestCacheSaltKeptRunsAreBounded(t *testing.T) {
	salts := newTestInferRunSalts(t, nil, func(settings *InferSettings) { settings.CacheSaltRunMaxCount = 2 })
	runA, runB, runC := NewId(), NewId(), NewId()
	line := func(runId Id) string {
		return testInferSaltLineOf(t, salts, testInferSaltRequest(&runId, "You help."))
	}
	lineA, lineB := line(runA), line(runB)
	if line(runA) != lineA {
		t.Fatal("a kept run's salt changed")
	}
	line(runC)
	if line(runA) != lineA {
		t.Error("the run used last was forgotten")
	}
	if line(runB) == lineB {
		t.Error("the run used longest ago was not forgotten")
	}

	none := newTestInferRunSalts(t, nil, func(settings *InferSettings) { settings.CacheSaltRunMaxCount = 0 })
	first := testInferSaltLineOf(t, none, testInferSaltRequest(&runA, "You help."))
	if testInferSaltLineOf(t, none, testInferSaltRequest(&runA, "You help.")) == first {
		t.Error("a keeper of no runs kept one")
	}
	if _, err := NewInferRunSalts(nil, nil); err == nil {
		t.Error("run salts with no settings")
	}
}

// A run's first calls at once take one salt, whichever of them keeps its draw.
func TestCacheSaltRacingFirstCallsTakeOne(t *testing.T) {
	salts := newTestInferRunSalts(t, nil, nil)
	runId := NewId()
	lines := make([]string, 16)
	start := make(chan struct{})
	wait := sync.WaitGroup{}
	for i := range lines {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			line, _, err := salts.SaltRequest(testInferSaltRequest(&runId, "You help."))
			if err == nil {
				lines[i] = line
			}
		}()
	}
	close(start)
	wait.Wait()
	for i, line := range lines {
		if line == "" || line != lines[0] {
			t.Errorf("call %d salts %q, the first %q", i, line, lines[0])
		}
	}
	// a draw that lost the race is never kept over the one that won
	if kept := salts.keepLine(runId, "[ur:"+strings.Repeat("f", 64)+"]"); kept != lines[0] {
		t.Errorf("a later draw was kept: %q", kept)
	}
}

// A read stops at the test's barrier until it supplies the next draw.
type testInferCacheSaltReader struct {
	entered chan struct{}
	draws   chan []byte
}

func (self *testInferCacheSaltReader) Read(buffer []byte) (int, error) {
	self.entered <- struct{}{}
	return copy(buffer, <-self.draws), nil
}

// Concurrent calls can read from an injected reader that permits just one read at a time.
func TestCacheSaltSerializesInjectedReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		random := &testInferCacheSaltReader{entered: make(chan struct{}, 2), draws: make(chan []byte)}
		salts := newTestInferRunSalts(t, random, nil)
		lines := make(chan string, 2)
		for range 2 {
			go func() {
				runId := NewId()
				line, _, err := salts.SaltRequest(testInferSaltRequest(&runId, "You help."))
				if err != nil {
					t.Error(err)
				}
				lines <- line
			}()
		}
		synctest.Wait()
		select {
		case <-random.entered:
		default:
			t.Error("the first draw should be reading")
		}
		select {
		case <-random.entered:
			t.Error("the second draw entered before the first completed")
		default:
		}
		random.draws <- bytes.Repeat([]byte{0x01}, 32)
		random.draws <- bytes.Repeat([]byte{0x02}, 32)
		if first, second := <-lines, <-lines; first == "" || second == "" || first == second {
			t.Error("each run should receive its own salt")
		}
	})
}
