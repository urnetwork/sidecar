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
	// the same findings at the same offsets, as many in each answer that holds the key
	if want, got := found(whole), found(chunked); len(want) == 0 || len(want)%49 != 0 || !slices.Equal(want, got) {
		t.Errorf("the scan of the chunked bodies found the key %d times, of the whole ones %d, in 49 answers that hold it", len(got), len(want))
	}
	// what followed the same in an answer before is not read again, but where the key stands
	if read := chunked.matcher.readByteCount.Load(); int64(answerByteCount/5) < read || whole.matcher.readByteCount.Load() != int64(answerByteCount+len("short")) {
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
