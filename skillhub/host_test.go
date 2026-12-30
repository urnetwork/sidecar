package skillhub

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/urnetwork/connect/releasesig"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/skillpack"
)

const testChunkByteCount = 1024 * 1024

// Our api with one library, which notes each request whole.
type testApi struct {
	t       *testing.T
	classic ed25519.PrivateKey
	quantum *mldsa.PrivateKey

	stateLock sync.Mutex
	document  []byte
	content   []byte
	index     *sidecar.InferModelIndex
	asked     []string
	changed   bool
}

func (self *testApi) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	headers := []string{}
	for name, values := range r.Header {
		headers = append(headers, name+"="+strings.Join(values, ","))
	}
	slices.Sort(headers)
	self.asked = append(self.asked, r.Method+" "+r.URL.String()+" "+strings.Join(headers, " "))
	prefix := "/compute/models/" + self.index.FileSha256()
	switch {
	case r.URL.Path == "/skills/pack":
		_, _ = w.Write(self.document)
	case r.URL.Path == prefix+"/index":
		_, _ = w.Write(self.index.Bytes())
	case strings.HasPrefix(r.URL.Path, prefix+"/chunks/"):
		n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, prefix+"/chunks/"))
		chunk, ok := self.index.Chunk(n)
		if err != nil || !ok {
			http.NotFound(w, r)
			return
		}
		part := bytes.Clone(self.content[chunk.Offset : chunk.Offset+chunk.ByteCount])
		if self.changed {
			part[0] ^= 1
		}
		_, _ = w.Write(part)
	default:
		http.NotFound(w, r)
	}
}

func (self *testApi) requests() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asked)
}

// Publishes a library of these skills, each a name and its text.
func (self *testApi) publish(counter uint64, nameTexts map[string]string) {
	self.t.Helper()
	settings := skillpack.DefaultSettings()
	source := fstest.MapFS{"licenses/a/LICENSE": {Data: []byte("MIT License\n")}}
	table := "skill_group,skill_id,license,source_link,local_path\n"
	for name, text := range nameTexts {
		table += fmt.Sprintf("g,%s,MIT,https://git.example/author/%s,SkillHub/skills/%s/SKILL.md\n", name, name, name)
		source["skills/"+name+"/SKILL.md"] = &fstest.MapFile{Data: []byte("---\nname: " + name + "\ndescription: About " + name + "\n---\n" + text + "\n")}
		source["skills/"+name+"/scripts/run.sh"] = &fstest.MapFile{Data: []byte("echo " + name + "\n")}
	}
	source["skillhub_source_licenses.csv"] = &fstest.MapFile{Data: []byte(table)}
	skills, leftOut, err := skillpack.ReadSource(source, settings, nil)
	if err != nil || len(leftOut) != 0 {
		self.t.Fatal(leftOut, err)
	}
	content := &bytes.Buffer{}
	if err := skillpack.Write(content, skillpack.NewCatalog(skills, counter, "c"), skills, nil, skillpack.KindFull, settings); err != nil {
		self.t.Fatal(err)
	}
	index, err := sidecar.InferModelIndexBuild(bytes.NewReader(content.Bytes()), testChunkByteCount, sidecar.DefaultInferSettings())
	if err != nil {
		self.t.Fatal(err)
	}
	statement, err := (&skillpack.Statement{Format: skillpack.StatementFormat, Counter: counter, MadeMillis: 1700000000000, Files: []*skillpack.StatementFile{
		{Kind: skillpack.KindFull, ByteCount: index.ByteCount(), Sha256: index.FileSha256(), IndexSha256: index.IndexSha256()},
	}}).Encode(settings)
	if err != nil {
		self.t.Fatal(err)
	}
	signature, err := self.quantum.Sign(nil, statement, &mldsa.Options{Context: releasesig.ReleaseContext})
	if err != nil {
		self.t.Fatal(err)
	}
	public := self.classic.Public().(ed25519.PublicKey)
	document, err := skillpack.Publish(statement, releasesig.RenderSigs([]releasesig.SigLine{
		{Name: releasesig.Ed25519Name, KeyId: releasesig.KeyId(releasesig.Ed25519Name, public), Signature: ed25519.Sign(self.classic, statement)},
		{Name: releasesig.MlDsa87Name, KeyId: releasesig.KeyId(releasesig.MlDsa87Name, self.quantum.PublicKey().Bytes()), Signature: signature},
	}))
	if err != nil {
		self.t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.content, self.index, self.document = content.Bytes(), index, document
}

func newTestApi(t *testing.T) (*testApi, *httptest.Server) {
	t.Helper()
	_, classic, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	quantum, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	api := &testApi{t: t, classic: classic, quantum: quantum}
	server := httptest.NewTLSServer(api)
	t.Cleanup(server.Close)
	return api, server
}

func newTestHost(t *testing.T, api *testApi, server *httptest.Server, unmetered func() bool) *Host {
	t.Helper()
	// a host whose own looks have ended, so that the test makes each
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	keys := releasesig.Keys{Ed25519: []ed25519.PublicKey{api.classic.Public().(ed25519.PublicKey)}, MlDsa87: []*mldsa.PublicKey{api.quantum.PublicKey()}}
	host, err := NewHost(ctx, &HostArgs{Directory: filepath.Join(t.TempDir(), "skills"), Kind: skillpack.KindFull, Keys: keys, ApiUrl: server.URL, Unmetered: unmetered,
		Clock: sidecartest.NewFakeClock(time.UnixMilli(1800000000000)), Log: sidecar.NewNoopLogger()})
	if err != nil {
		t.Fatal(err)
	}
	host.apis.add(server.Client().Transport)
	if err := host.SetKept(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	return host
}

func find(t *testing.T, host *Host, needed string, own []*sidecar.SkillEntry, library bool) string {
	t.Helper()
	found, err := host.Find(t.Context(), needed, 3, own, library)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, skill := range found {
		names = append(names, skill.Name+" "+skill.Origin)
	}
	return strings.Join(names, ", ")
}

// The library comes from our api and is searched here with the person's own skills. A session with it off finds the own
// ones alone.
func TestHostFindsAndOpens(t *testing.T) {
	api, server := newTestApi(t)
	api.publish(1, map[string]string{"wick": "Trim the wick of a lamp.", "gate": "Mend the hinges of a gate."})
	host := newTestHost(t, api, server, nil)
	own := []*sidecar.SkillEntry{{Name: "our-lamps", Description: "Lamps at Plum", Origin: sidecar.SkillOriginOwn, Text: "Trim the wick, then log the lamp in lamps.csv."}}
	if got := find(t, host, "trim a wick", own, true); got != "our-lamps own" {
		t.Errorf("before the library came: %s", got)
	}
	if err := host.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := find(t, host, "trim a wick", own, true); got != "wick library, our-lamps own" && got != "our-lamps own, wick library" {
		t.Errorf("with the library: %s", got)
	}
	if got := find(t, host, "trim a wick", own, false); got != "our-lamps own" {
		t.Errorf("with it off: %s", got)
	}
	opened, err := host.Open(t.Context(), "gate", "SKILL.md")
	if err != nil || !strings.Contains(string(opened.Content), "hinges") || !slices.Equal(opened.Files, []string{"scripts/run.sh"}) || opened.License != "MIT" || opened.Digest == "" {
		t.Errorf("a skill opened as %+v, %v", opened, err)
	}
	if script, err := host.Open(t.Context(), "gate", "scripts/run.sh"); err != nil || string(script.Content) != "echo gate\n" {
		t.Errorf("a script opened as %+v, %v", script, err)
	}
	if _, err := host.Open(t.Context(), "gate", "../wick/SKILL.md"); !errors.Is(err, sidecar.ErrSkillFileAbsent) {
		t.Errorf("a file of another skill: %v", err)
	}
	if _, err := host.Open(t.Context(), "zebra", "SKILL.md"); !errors.Is(err, sidecar.ErrSkillAbsent) {
		t.Errorf("no such skill: %v", err)
	}
	if status, err := host.Status(t.Context()); err != nil || status.Counter != 1 || status.SkillCount != 2 || status.CheckedMillis == 0 || status.Problem != "" {
		t.Errorf("the status: %+v, %v", status, err)
	}
}

// Two devices that differ in what they have, search and open ask the api the same, and nothing of that is in a request
// (SKL-1, SKL-2).
func TestEveryDeviceAsksTheSame(t *testing.T) {
	const canary = "canaryword"
	requests := [][]string{}
	for _, one := range []struct {
		needed string
		own    []*sidecar.SkillEntry
	}{{needed: "trim"}, {needed: canary, own: []*sidecar.SkillEntry{{Name: canary, Text: canary, Origin: sidecar.SkillOriginOwn}}}} {
		api, server := newTestApi(t)
		api.publish(1, map[string]string{"wick": "Trim it."})
		host := newTestHost(t, api, server, nil)
		for range 2 {
			if err := host.look(t.Context(), false); err != nil {
				t.Fatal(err)
			}
			find(t, host, one.needed, one.own, true)
			_, _ = host.Open(t.Context(), "wick", "SKILL.md")
		}
		api.publish(2, map[string]string{"wick": "Trim it.", "gate": "Mend it."})
		if err := host.look(t.Context(), false); err != nil {
			t.Fatal(err)
		}
		asked := api.requests()
		for i := range asked {
			// the files differ by the keys' own bytes alone
			asked[i] = strings.ReplaceAll(asked[i], server.URL, "")
		}
		requests = append(requests, asked)
	}
	if !slices.Equal(requests[0], requests[1]) {
		t.Errorf("two devices ask differently:\n%s\n%s", strings.Join(requests[0], "\n"), strings.Join(requests[1], "\n"))
	}
	for _, request := range requests[1] {
		if strings.Contains(request, canary) || strings.Contains(strings.ToLower(request), "authorization") || strings.Contains(request, "Cookie") {
			t.Errorf("a request says too much: %s", request)
		}
	}
	if len(requests[0]) != 7 {
		// a statement each time, and an index and a part for each of the two files
		t.Errorf("%d requests: %v", len(requests[0]), requests[0])
	}
}

// A part that was changed on its way leaves the library that is here (SKL-3), and a deleted one stays away until the
// person asks for it.
func TestHostKeepsAndDeletes(t *testing.T) {
	api, server := newTestApi(t)
	api.publish(1, map[string]string{"wick": "Trim it."})
	host := newTestHost(t, api, server, func() bool { return false })
	if err := host.look(t.Context(), false); !errors.Is(err, errNotNow) || len(api.requests()) != 0 {
		t.Errorf("a phone that pays by the byte: %v, %v", err, api.requests())
	}
	if status, err := host.Status(t.Context()); err != nil || !status.Waits || status.Problem != "" || !status.Kept {
		t.Errorf("the status while it waits: %+v, %v", status, err)
	}
	if err := host.Update(t.Context()); err != nil {
		t.Fatalf("the person asked: %v", err)
	}
	api.publish(2, map[string]string{"gate": "Mend it."})
	api.stateLock.Lock()
	api.changed = true
	api.stateLock.Unlock()
	if err := host.look(t.Context(), true); err == nil {
		t.Error("a changed part was taken")
	}
	if got := find(t, host, "trim", nil, true); got != "wick library" {
		t.Errorf("after a changed part: %q", got)
	}
	if status, err := host.Status(t.Context()); err != nil || status.Problem == "" || status.Counter != 1 {
		t.Errorf("the status: %+v, %v", status, err)
	}
	api.stateLock.Lock()
	api.changed = false
	api.stateLock.Unlock()
	if err := host.look(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if got := find(t, host, "trim", nil, true); got != "" {
		t.Errorf("a withdrawn skill is found: %q", got)
	}
	if err := host.SetKept(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if status, err := host.Status(t.Context()); err != nil || status.Kept || status.Counter != 0 || status.Problem != "" {
		t.Errorf("the status of a deleted one: %+v, %v", status, err)
	}
	if left, err := os.ReadDir(host.filesDirectory()); err != nil || len(left) != 0 {
		t.Errorf("after it was deleted: %v, %v", left, err)
	}
	if got := find(t, host, "mend", nil, true); got != "" {
		t.Errorf("a deleted library is found: %q", got)
	}
	select {
	case <-host.wake:
	default:
	}
	if err := host.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := find(t, host, "mend", nil, true); got != "gate library" {
		t.Errorf("after the person asked again: %q", got)
	}
}

// A device asks for nothing until somebody on it wants the library, and then by itself, now and after a restart.
func TestHostAsksOnlyOnceItIsWanted(t *testing.T) {
	api, server := newTestApi(t)
	api.publish(1, map[string]string{"wick": "Trim it."})
	keys := releasesig.Keys{Ed25519: []ed25519.PublicKey{api.classic.Public().(ed25519.PublicKey)}, MlDsa87: []*mldsa.PublicKey{api.quantum.PublicKey()}}
	settings, clock := DefaultSettings(), sidecartest.NewFakeClock(time.UnixMilli(1800000000000))
	args := &HostArgs{Directory: filepath.Join(t.TempDir(), "skills"), Kind: skillpack.KindFull, Keys: keys, ApiUrl: server.URL, Clock: clock, Log: sidecar.NewNoopLogger(), Settings: settings}
	start := func() *Host {
		t.Helper()
		host, err := NewHost(t.Context(), args)
		if err != nil {
			t.Fatal(err)
		}
		host.apis.add(server.Client().Transport)
		return host
	}
	host := start()
	if err := clock.AwaitTimers(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	clock.Advance(settings.FirstWait)
	// it waits again, and so has had its look
	if err := clock.AwaitTimers(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if asked := api.requests(); len(asked) != 0 {
		t.Fatalf("a device where nobody wants it asked for %v", asked)
	}
	if status, err := host.Status(t.Context()); err != nil || status.Kept || status.Counter != 0 || status.Problem != "" {
		t.Errorf("the status: %+v, %v", status, err)
	}
	if err := host.SetKept(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Minute); ; {
		if status, err := host.Status(t.Context()); err == nil && status.Counter == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the library didn't come")
		}
		runtime.Gosched()
	}
	if again := start(); !again.isKept() {
		t.Error("after a restart nobody wants it")
	}
}
