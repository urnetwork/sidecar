//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goappengine"
	"github.com/urnetwork/sidecar/protocol/wire"
)

// The person's program of WASM-1: Go's own http.Serve on a name of the network, and a note in the storage. ur_standin
// builds it with the installed Go in place of ours.
const goAppNotesProgram = `package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"

	ur "UR_PACKAGE"
)

//go:wasmexport ur_start
func urStart() { ur.StandinStart(serve) }

func main() {}

func serve() {
	listener, err := (&ur.ListenConfig{Audience: ur.AudiencePublic}).ListenTls(context.Background(), "tls/443/api")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("serving", listener.Url())
	fmt.Println(http.Serve(listener, http.HandlerFunc(answer)))
}

func answer(w http.ResponseWriter, r *http.Request) {
	note, version, err := ur.ReadFile("notes/a")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if r.Method != http.MethodPost {
		w.Write(note)
		return
	}
	content, err := io.ReadAll(r.Body)
	if err == nil {
		version, err = ur.WriteFile("notes/a", content, version)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	fmt.Fprintf(w, "saved, waiting: %v", version.IsWaiting())
}
`

// Builds source as a package of this module, for this build alone.
func buildGoAppTestFile(t *testing.T, source string) []byte {
	t.Helper()
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	urPackage := reflect.TypeFor[sidecar.GoAppEnd]().PkgPath() + "/ur"
	written, overlayPath, built := filepath.Join(directory, "main.go"), filepath.Join(directory, "overlay.json"), filepath.Join(directory, "notes.wasm")
	if err := os.WriteFile(written, []byte(strings.ReplaceAll(source, "UR_PACKAGE", urPackage)), 0o600); err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(here, "goapptestprogram", "main.go"): written}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("go", "build", "-overlay", overlayPath, "-tags", "ur_standin", "-buildmode", "c-shared", "-ldflags", "-s -w", "-o", built, "./goapptestprogram")
	command.Dir = here
	command.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("building the Go app: %v\n%s", err, output)
	}
	file, err := os.ReadFile(built)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// An app's end of the pipe that refuses each call.
type refusingPipe struct {
	pipe *wire.Pipe
}

func (self *refusingPipe) Attach(send func(frames []byte)) {
	self.pipe = wire.NewPipe(&wire.PipeSettings{IsHost: true, Send: send})
}

func (self *refusingPipe) Open(area string, id uint32) {
	stream, err := self.pipe.Opened(id)
	if err != nil {
		return
	}
	go func() {
		defer stream.Close()
		wire.WriteMessage(stream, &wire.AnswerHead{Code: wire.CodeRefused}, nil)
	}()
}

func (self *refusingPipe) Write(frames []byte) {
	self.pipe.Receive(frames)
}

// WASM-1 with a real file: an API that Go's own http.Serve answers keeps a visitor's note in the storage from a phone.
// One yes starts the same file on the nas under the same name, and with the phone's app closed the note is still read
// there. With the storage away it reads what the nas kept, and a save waits. The phone's engine here is the desktops'.
func TestGoAppServesAndGoesOnElsewhere(t *testing.T) {
	file := buildGoAppTestFile(t, goAppNotesProgram)
	engine, err := goappengine.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { engine.Close(context.Background()) })
	// compiling takes real seconds, which the scene's clock would count as minutes: this run, which is refused its name,
	// leaves the compiled file to the scene's
	refused := &bytes.Buffer{}
	end, err := engine.RunGoApp(t.Context(), &sidecar.GoAppEngineRun{File: file, Args: []string{"notes"}, MaxMemoryByteCount: 256 * 1024 * 1024, MaxFileByteCount: 1024 * 1024,
		Areas: sidecar.GoAppAreas(), Pipe: &refusingPipe{}, Started: func(areas []string) {},
		Output: func(isErr bool, content []byte, droppedByteCount int64) { refused.Write(content) }})
	if err != nil || end.Reason != sidecar.GoAppEndExited || end.ExitCode != 1 {
		t.Fatalf("a run that may not publish: %+v, %v\n%s", end, err, refused)
	}

	scene := sidecar.NewGoAppTestScene(t, engine, file, []string{"ur.evs", "ur.tls"})
	visit := func(onNas bool, method string, content string) <-chan string {
		answered := make(chan string, 1)
		go func() {
			client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true,
				DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
					return scene.Visit(ctx, onNas)
				}}}
			request, err := http.NewRequestWithContext(t.Context(), method, "http://api.net.example/", strings.NewReader(content))
			if err != nil {
				answered <- err.Error()
				return
			}
			response, err := client.Do(request)
			if err != nil {
				answered <- err.Error()
				return
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				body = append(body, err.Error()...)
			}
			answered <- string(body)
		}()
		return answered
	}
	want := func(what string, answered <-chan string, want string) {
		t.Helper()
		if got := scene.Await(what, answered); got != want {
			t.Fatalf("%s: %q, want %q", what, got, want)
		}
	}

	scene.RunOnPhone()
	saved := visit(false, http.MethodPost, "the note")
	scene.AllowNotes()
	want("saving a note on the phone", saved, "saved, waiting: false")
	want("reading it on the phone", visit(false, http.MethodGet, ""), "the note")
	if stored := scene.StoredNote(); stored != "the note" {
		t.Errorf("the storage has %q", stored)
	}

	scene.KeepOnNasAndClosePhone()
	want("reading it on the nas", visit(true, http.MethodGet, ""), "the note")
	scene.SetStorageAway(true)
	want("reading it with the storage away", visit(true, http.MethodGet, ""), "the note")
	want("saving with the storage away", visit(true, http.MethodPost, "a second note"), "saved, waiting: true")
	want("reading what waits", visit(true, http.MethodGet, ""), "a second note")
	if stored := scene.StoredNote(); stored != "the note" {
		t.Errorf("the storage has %q before it is back", stored)
	}
}
