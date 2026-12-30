//go:build !ios_extension && !sidecar_http

// A person's provider key through its whole life (DESIGN-THIRD-PASS §56.4, OWN-2): typed, asked about, called with, refused
// in words that repeat it, held by a crash and removed. After each step nothing but the request to its own provider has
// any of it. The router, its checks and the key's store are the real ones; provider_key_path_test.go has their world.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/prototext"
)

// A crash's stacks without what is the program's own: the lines that name a source file, this one's name among them, which
// has a word of the test's key. What is left has the functions, the labels, the numbers and any text a stack shows.
func testProviderKeyStacks(stacks string) string {
	kept := []string{}
	for _, line := range strings.Split(stacks, "\n") {
		if !strings.HasPrefix(line, "\t") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// A run of digits in a test's key is found in the address of any pointer that fmt writes, so a test that looks for the key
// would fail by chance, and say that it leaked.
func TestProviderKeyCanariesHoldNoNumber(t *testing.T) {
	for _, key := range []string{testProviderKeyCanary, testProviderKeyCanaryNext, testProviderKeyCanaryThief, testProviderKeyCanaryWork, testProviderKeyCanaryWork2} {
		for start := 0; start+providerKeySharedByteCount <= len(key); start += 1 {
			if run := key[start : start+providerKeySharedByteCount]; strings.Trim(run, "0123456789abcdefABCDEFxX") == "" {
				t.Errorf("%s: %q may be a part of a number", key, run)
			}
		}
	}
}

// OWN-2. The key is in no log, record, error, list, file as the server has it, crash or child's environment, after a
// connect, a call, a provider's refusal that repeats it whole and shortened, a panic and a removal.
func TestProviderKeyIsSeenByNobody(t *testing.T) {
	const key = testProviderKeyCanary
	repeats, err := json.Marshal(map[string]any{"type": "error", "error": map[string]any{"type": "authentication_error",
		"message": "Incorrect API key provided: " + key + ", or " + key[:8] + "..." + key[len(key)-4:]}})
	if err != nil {
		t.Fatal(err)
	}
	world := newTestProviderKeyCallWorld(t, testProviderKeyStreams(testProviderKeyMessagesStream), testProviderKeyAnswer(http.StatusUnauthorized, string(repeats)))
	lines := []string{}
	log := recordingLogger{recordingConnectLogger: recordingConnectLogger{lines: &lines}}
	world.desktop.keys.log, world.path.log = log, log

	// what each place says, by its name
	said := map[string]string{}
	shown := func(where string, value any) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("%s: %v", where, err)
		}
		said[where] += testProviderKeyWritten(value) + string(raw)
	}
	check := func(step string) {
		t.Helper()
		catalog, err := world.router.Catalog(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		listing := InferModelsListingOf(catalog, nil, nil, nil)
		shown("the person's list", listing)
		listing.hideKeys()
		shown("an agent's list", listing)
		entries, err := world.desktop.keys.List(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		for _, entry := range entries {
			shown("the keys' page", providerKeyViewOf(entry, world.desktop.id))
		}
		files := world.seals.everything()
		if len(files) == 0 {
			t.Errorf("%s: no file is kept, so none was looked at", step)
		}
		for _, content := range files {
			said["the server's files"] += string(content)
		}
		said["the log"] = strings.Join(lines, "\n")
		// what a program that is started now is given
		said["a child's environment"] = strings.Join(os.Environ(), "\n")
		for where, text := range said {
			part := ""
			if where == "the server's files" {
				// a sealed file may hold any few letters, so there only a longer piece is the key's
				part = testProviderKeyShown(text, key, 12)
			} else if part = testProviderKeyShown(text, key, providerKeySharedByteCount); part == "" {
				part = testProviderKeyShown(text, key[len(key)-providerKeyEndByteCount:], providerKeyEndByteCount)
			}
			if part != "" {
				t.Errorf("%s: %s has a part of the key: %s", step, where, part)
			}
		}
		if held, err := world.desktop.keys.CustodyCredentials(t.Context()); err != nil || len(held) != 0 {
			t.Errorf("%s: %d keys are still open, %v", step, len(held), err)
		}
	}

	connected, err := world.desktop.keys.Connect(t.Context(), testProviderKeyDraft(key, nil), true)
	if err != nil {
		t.Fatal(err)
	}
	shown("a connected key", connected.Slug)
	check("after a connect")

	events, failed := world.ask(t, t.Context(), testProviderKeyOpus)
	usage := testProviderKeyUsageOf(events)
	if failed != nil || usage == nil {
		t.Fatalf("the call: %+v, %+v", usage, failed)
	}
	shown("a call's events", events)
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.Resolve(testProviderKeyOpus, "")
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := InferModelCall(&InferModelCallArgs{Call: &InferCall{Entry: resolution.Entry, Effort: InferEffortHigh, Name: testProviderKeyOpus}, Usage: usage, StartedAt: time.Unix(1_766_000_000, 0)})
	if err != nil {
		t.Fatal(err)
	}
	said["the record"] = prototext.Format(receipt)
	check("after a call")

	_, failed = world.ask(t, t.Context(), testProviderKeyOpus)
	if failed == nil || failed.Code != InferErrorKeyRefused || !strings.Contains(failed.ProviderText.Shown(), "Incorrect API key provided") {
		t.Fatalf("the refused call: %+v", failed)
	}
	shown("a refusal", failed)
	said["the provider's words"] = failed.ProviderText.Shown()
	check("after a refusal")

	func() {
		defer func() {
			stacks := make([]byte, 1<<20)
			said["a crash"] = fmt.Sprintf("panic: %v\n%s", recover(), testProviderKeyStacks(string(stacks[:runtime.Stack(stacks, true)])))
		}()
		panic(failed)
	}()
	check("after a panic")

	// a removal that can't be finished is told to who asked, and the next change that tries it again says so in the log
	world.desktop.repos.deleteErr = errors.New("no connection")
	if err := world.desktop.keys.Remove(t.Context(), "anthropickey", true); err == nil {
		t.Error("a deletion that failed was answered as done")
	} else {
		said["a removal's error"] = testProviderKeyWritten(err)
	}
	world.desktop.save(t, testProviderKeySave(testProviderKeyCanaryNext))
	if !slices.ContainsFunc(lines, func(line string) bool { return strings.Contains(line, "was not deleted") }) {
		t.Errorf("the removal that waits was not logged, so its line was not looked at: %q", lines)
	}
	check("after a removal")

	// its own provider had it in one header, and nobody else had it at all
	requests := world.online.requests(testProviderKeyAnthropicHost)
	if !slices.ContainsFunc(requests, func(request *testProviderKeyRequest) bool {
		return request.Header.Get("Authorization") == "Bearer "+key
	}) {
		t.Error("the provider never had the key, so nothing was tried")
	}
	for _, request := range requests {
		request.Header.Del("Authorization")
	}
	for _, request := range append(requests, world.online.requests("models.acme-hosting.example.com")...) {
		if testProviderKeyShows(fmt.Sprint(request.Path, request.Query, request.Header, string(request.Body)), key) {
			t.Errorf("a request to %s%s has a part of the key", request.Host, request.Path)
		}
	}
}
