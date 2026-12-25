// A capture that holds response bodies by their chunks reads the same of them as one that holds them whole, and holds
// what the server repeats once.

package sidecartest

import (
	"bytes"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestPrivacyChunksHoldOnceWhatAServerRepeats(t *testing.T) {
	whole, chunked := NewPrivacyCapture(), NewPrivacyCapture()
	chunked.HoldChunks()
	secret := make([]byte, 5000)
	statements := make([][]byte, 200)
	statementByteCount := 0
	for i := range statements {
		// no two of one length, so that no statement stands at the same place in two answers
		statements[i] = make([]byte, 3000+i)
		if _, err := rand.Read(statements[i]); err != nil {
			t.Fatal(err)
		}
		statementByteCount += len(statements[i])
	}
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	// longer than most chunks, so that it is cut; the 49 answers from the 51st on hold it
	copy(statements[150][100:], secret[:2800])
	whole.AddSecret("statement key", secret[:2800])
	chunked.AddSecret("statement key", secret[:2800])
	answers := [][]byte{{}, []byte("short")}
	answerByteCount := 0
	for from := range 100 {
		answers = append(answers, slices.Concat(statements[from:from+100]...))
		answerByteCount += len(answers[len(answers)-1])
	}
	for _, answer := range answers {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(answer) })
		request := httptest.NewRequest(http.MethodGet, "/log", nil)
		whole.WrapHandler("evs", chunked.WrapHandler("evs", handler)).ServeHTTP(httptest.NewRecorder(), request)
	}
	for _, capture := range []*PrivacyCapture{whole, chunked} {
		if bodies := capture.Bodies(PrivacyClassHandler, "evs response body"); !slices.EqualFunc(bodies, answers, bytes.Equal) {
			t.Fatalf("%d bodies held that are not the %d answered", len(bodies), len(answers))
		}
	}
	held := 0
	for _, chunk := range chunked.chunks.held {
		held += len(chunk)
	}
	// each answer's first and last chunk may stand nowhere else
	if limit := statementByteCount + 2*len(answers)*8*chunked.settings.ChunkByteCount; limit < held || answerByteCount < 10*held {
		t.Errorf("%d bytes held of %d answered from statements of %d", held, answerByteCount, statementByteCount)
	}
	found := func(capture *PrivacyCapture) []PrivacyFinding {
		findings := []PrivacyFinding{}
		for _, finding := range capture.Scan() {
			findings = append(findings, *finding)
		}
		return findings
	}
	// the same findings at the same offsets, one in each answer that holds the key and one more in each view of it that the
	// random bytes around the key open: an "=" before a line feed or two hex digits reads as quoted-printable
	want, got, inItself := found(whole), found(chunked), 0
	for _, finding := range want {
		if finding.View == "" {
			inItself++
		}
	}
	if inItself != 49 || !slices.Equal(want, got) {
		t.Errorf("the scan of the chunked bodies found the key %d times, of the whole ones %d, %d of these in the 49 answers that hold it",
			len(got), len(want), inItself)
	}
	// what followed the same in an answer before is not read again, but where the key stands
	if read := chunked.matcher.readByteCount.Load(); int64(answerByteCount/5) < read || whole.matcher.readByteCount.Load() < int64(answerByteCount) {
		t.Errorf("%d bytes read of %d answered from statements of %d", read, answerByteCount, statementByteCount)
	}
	// and is again once a key it may hold is looked for
	for _, capture := range []*PrivacyCapture{whole, chunked} {
		capture.AddSecret("a later key", statements[60][1000:1032])
	}
	if want, got := found(whole), found(chunked); !slices.ContainsFunc(want, func(finding PrivacyFinding) bool { return finding.Needle == "a later key" }) || !slices.Equal(want, got) {
		t.Errorf("with a later key the chunked bodies hold %d findings, the whole ones %d", len(got), len(want))
	}
}

// A body given again is held once and read once, and each item that gave it has its findings, under its own name.
func TestPrivacyChunksFindInEachItemOfARepeatedBody(t *testing.T) {
	whole, chunked := NewPrivacyCapture(), NewPrivacyCapture()
	chunked.HoldChunks()
	secret, answer := make([]byte, 64), make([]byte, 20000)
	for _, random := range [][]byte{secret, answer} {
		if _, err := rand.Read(random); err != nil {
			t.Fatal(err)
		}
	}
	copy(answer[7000:], secret)
	whole.AddSecret("statement key", secret)
	chunked.AddSecret("statement key", secret)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(answer) })
	engines := []string{"evs", "evs", "relay", "evs"}
	for _, engine := range engines {
		whole.WrapHandler(engine, chunked.WrapHandler(engine, handler)).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/read", nil))
	}
	bodies := map[*privacyChunkedBody]int{}
	for _, item := range chunked.items {
		if item.chunked != nil && item.chunked.byteCount == len(answer) {
			bodies[item.chunked]++
		}
	}
	if len(bodies) != 1 {
		t.Errorf("one body given %d times is held %d times", len(engines), len(bodies))
	}
	found := func(capture *PrivacyCapture) (findings []PrivacyFinding, sources []string) {
		for _, finding := range capture.Scan() {
			findings = append(findings, *finding)
			// random bytes may open as a view too, in which the key is found once more
			if finding.View == "" && finding.Offset == 7000 && finding.Needle == "statement key" {
				sources = append(sources, finding.Source)
			}
		}
		return findings, sources
	}
	wantSources := []string{}
	for _, engine := range engines {
		wantSources = append(wantSources, engine+" response body")
	}
	want, sources := found(whole)
	if !slices.Equal(sources, wantSources) {
		t.Errorf("whole bodies: the key is found in %v, want %v", sources, wantSources)
	}
	if got, _ := found(chunked); !slices.Equal(got, want) {
		t.Errorf("chunked bodies: found %v, whole ones %v", got, want)
	}
}

// What a server answered is counted by the route a request asked for, whether the capture holds bodies whole or by
// their chunks.
func TestPrivacyCaptureCountsWhatAServerAnswered(t *testing.T) {
	whole, chunked := NewPrivacyCapture(), NewPrivacyCapture()
	chunked.HoldChunks()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 100*len(r.URL.Path))) })
	for _, target := range []string{"/repos/a/read", "/repos/a/log?since=1", "/repos/ab/read"} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		whole.WrapHandler("evs", chunked.WrapHandler("evs", handler)).ServeHTTP(httptest.NewRecorder(), request)
	}
	for _, capture := range []*PrivacyCapture{whole, chunked} {
		if count := capture.AnsweredByteCount("evs", "/repos/a/"); count != 100*(len("/repos/a/read")+len("/repos/a/log")) {
			t.Errorf("the server answered %d bytes of repo a", count)
		}
		if count := capture.AnsweredByteCount("lfs", "/repos/a/"); count != 0 {
			t.Errorf("a server nobody asked answered %d bytes", count)
		}
	}
}
