//go:build wasip1

// goappbuild is goapp's driver as a program of the web engine, for ur.io (DESIGN-COMPUTE.md §58.3, §58.4; CO-193, CO-194).
// The page Worker there holds the member's keys and links nothing that builds, so the driver runs where the compiler does:
// in a frame that belongs to no origin. cmd/gotoolchain builds it into the toolchain, as go-build.wasm.
//
// It builds one Go app and ends. Everything it needs it asks of the page Worker, by the import module ur.build
// (sdk/sidecar_go_app_build_page.go answers). A request and an answer are each four bytes, little endian, with the length
// of a JSON head, the head, then bytes:
//
//	begin    {} → {addModules, files} + the toolchain's manifest, then the Go app's folder, go.mod at its top
//	progress {phase, doneCount, totalCount} → nothing
//	fetch    {url, maxByteCount} → {} + what the address gave, or {missing} where it has nothing, or {message}
//	tool     {arguments, files, outputs} + the files' bytes → {exitCode, files} + stdout, stderr and the outputs, or {message}
//	kept     {name} → {} + what an earlier build left under this name, or {missing}
//	keep     {name} + bytes → nothing
//	end      {goVersion, modules, files} + the .wasm file and the changed files, or {faults}, or {missingModules, message},
//	         or {message} → nothing
//
// `files` names what lies in the bytes, in order: {path, byteCount}, or in a tool's request {path, name} for a file of the
// toolchain, and in its answer {path, missing} for an output that isn't there.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"testing/fstest"

	"github.com/urnetwork/sidecar/goapp"
)

// One of the files that lie in a message's bytes.
type messageFile struct {
	Path string `json:"path,omitempty"`
	// a file of the toolchain
	Name      string `json:"name,omitempty"`
	ByteCount int    `json:"byteCount"`
	Missing   bool   `json:"missing,omitempty"`
}

// The heads of all messages, each with the fields of its own (above).
type messageHead struct {
	Files []messageFile `json:"files,omitempty"`

	AddModules bool `json:"addModules,omitempty"`

	Phase      goapp.BuildPhase `json:"phase,omitempty"`
	DoneCount  int              `json:"doneCount,omitempty"`
	TotalCount int              `json:"totalCount,omitempty"`

	Url          string `json:"url,omitempty"`
	MaxByteCount int64  `json:"maxByteCount,omitempty"`
	Missing      bool   `json:"missing,omitempty"`

	// of what one build leaves for the next
	Name string `json:"name,omitempty"`

	Arguments []string `json:"arguments,omitempty"`
	Outputs   []string `json:"outputs,omitempty"`
	ExitCode  int      `json:"exitCode,omitempty"`

	GoVersion      string              `json:"goVersion,omitempty"`
	Modules        []string            `json:"modules,omitempty"`
	Faults         []*goapp.Diagnostic `json:"faults,omitempty"`
	MissingModules []string            `json:"missingModules,omitempty"`

	// why the page Worker couldn't, or the build
	Message string `json:"message,omitempty"`
}

func (self *messageHead) add(path string, content []byte, body []byte) []byte {
	self.Files = append(self.Files, messageFile{Path: path, ByteCount: len(content)})
	return append(body, content...)
}

func encodeMessage(head *messageHead, body []byte) []byte {
	headBytes, err := json.Marshal(head)
	if err != nil {
		panic(err)
	}
	message := binary.LittleEndian.AppendUint32(make([]byte, 0, 4+len(headBytes)+len(body)), uint32(len(headBytes)))
	return append(append(message, headBytes...), body...)
}

// A message's head, and its files in order; nil for one that isn't there.
func decodeMessage(message []byte) (*messageHead, [][]byte, []byte, error) {
	if len(message) < 4 || uint64(len(message)-4) < uint64(binary.LittleEndian.Uint32(message)) {
		return nil, nil, nil, errors.New("the host's answer is cut off")
	}
	headByteCount := int(binary.LittleEndian.Uint32(message))
	head := &messageHead{}
	if err := json.Unmarshal(message[4:4+headByteCount], head); err != nil {
		return nil, nil, nil, err
	}
	body := message[4+headByteCount:]
	contents := [][]byte{}
	for _, file := range head.Files {
		if file.Missing || file.Name != "" {
			contents = append(contents, nil)
			continue
		}
		if file.ByteCount < 0 || len(body) < file.ByteCount {
			return nil, nil, nil, errors.New("the host's answer is cut off")
		}
		contents = append(contents, body[:file.ByteCount:file.ByteCount])
		body = body[file.ByteCount:]
	}
	return head, contents, body, nil
}

// Asks the page Worker and waits for its answer.
func ask(ctx context.Context, call func(id uint32, request []byte), head *messageHead, body []byte) (*messageHead, [][]byte, []byte, error) {
	answer, err := callHost(ctx, call, encodeMessage(head, body))
	if err != nil {
		return nil, nil, nil, err
	}
	answerHead, contents, rest, err := decodeMessage(answer)
	if err == nil && answerHead.Message != "" {
		err = errors.New(answerHead.Message)
	}
	return answerHead, contents, rest, err
}

// See goapp.ModuleFetcher. The page Worker sends the request by the network's way out.
type hostFetcher struct{}

func (hostFetcher) FetchModuleUrl(ctx context.Context, url string, maxByteCount int64) ([]byte, error) {
	head, _, content, err := ask(ctx, buildFetch, &messageHead{Url: url, MaxByteCount: maxByteCount}, nil)
	if err != nil {
		return nil, err
	}
	if head.Missing {
		return nil, fmt.Errorf("%s: %w", url, goapp.ErrModuleNotFound)
	}
	return content, nil
}

// See goapp.ToolRunner. The page Worker has the engine that runs the compiler and the linker.
type hostToolRunner struct{}

func (hostToolRunner) RunTool(ctx context.Context, call *goapp.ToolCall) (*goapp.ToolResult, error) {
	request := &messageHead{Arguments: call.Arguments, Outputs: call.OutputPaths}
	body := []byte{}
	for _, path := range slices.Sorted(maps.Keys(call.PathFiles)) {
		file := call.PathFiles[path]
		if file.ToolchainFile != "" {
			request.Files = append(request.Files, messageFile{Path: path, Name: file.ToolchainFile})
			continue
		}
		body = request.add(path, file.Content, body)
	}
	head, contents, _, err := ask(ctx, buildTool, request, body)
	if err != nil {
		return nil, err
	}
	if len(contents) < 2 {
		return nil, errors.New("the host's answer has no output")
	}
	result := &goapp.ToolResult{ExitCode: head.ExitCode, Stdout: contents[0], Stderr: contents[1], PathOutputs: map[string][]byte{}}
	for i, content := range contents[2:] {
		if content != nil {
			result.PathOutputs[head.Files[i+2].Path] = content
		}
	}
	return result, nil
}

// See goapp.ModuleStore and goapp.CompileCache. The page Worker keeps both in memory while ur.io is open, so that a second
// build downloads and compiles only what is new. A build does without them where it can't.
type hostKeep struct {
	ctx context.Context
}

func (self hostKeep) kept(name string) ([]byte, bool) {
	head, _, content, err := ask(self.ctx, buildKept, &messageHead{Name: name}, nil)
	if err != nil || head.Missing {
		return nil, false
	}
	return content, true
}

func (self hostKeep) keep(name string, content []byte) {
	// nobody waits for this answer
	startCall(buildKeep, encodeMessage(&messageHead{Name: name}, content))
}

func (self hostKeep) GetCompiled(key string) ([]byte, bool) {
	return self.kept("compiled/" + key)
}

func (self hostKeep) PutCompiled(key string, archive []byte) {
	self.keep("compiled/"+key, archive)
}

func (self hostKeep) ReadModuleFile(_ context.Context, name string) ([]byte, error) {
	content, ok := self.kept("modules/" + name)
	if !ok {
		return nil, fmt.Errorf("%s: %w", name, fs.ErrNotExist)
	}
	return content, nil
}

func (self hostKeep) WriteModuleFile(_ context.Context, name string, content []byte) error {
	self.keep("modules/"+name, content)
	return nil
}

func build(ctx context.Context) (*messageHead, []byte, error) {
	begun, contents, _, err := ask(ctx, buildBegin, &messageHead{}, nil)
	if err != nil {
		return nil, nil, err
	}
	if len(contents) == 0 {
		return nil, nil, errors.New("the host gave no toolchain")
	}
	toolchain, err := goapp.ReadToolchain(contents[0])
	if err != nil {
		return nil, nil, err
	}
	source := fstest.MapFS{}
	for i, content := range contents[1:] {
		source[begun.Files[i+1].Path] = &fstest.MapFile{Data: content, Mode: 0o444}
	}
	result, err := goapp.Build(ctx, &goapp.BuildArgs{
		Toolchain: toolchain, Runner: hostToolRunner{}, Source: source, Fetcher: hostFetcher{}, AddModules: begun.AddModules,
		Store: hostKeep{ctx: ctx}, Cache: hostKeep{ctx: ctx},
		Progress: func(progress goapp.BuildProgress) {
			// nobody waits for this answer
			startCall(buildProgress, encodeMessage(&messageHead{Phase: progress.Phase, DoneCount: progress.DoneCount, TotalCount: progress.TotalCount}, nil))
		},
	})
	if err != nil {
		return nil, nil, err
	}
	modules, err := goapp.AppAreas(result.File)
	if err != nil {
		return nil, nil, err
	}
	end := &messageHead{GoVersion: result.GoVersion, Modules: modules}
	body := end.add("", result.File, nil)
	for _, path := range slices.Sorted(maps.Keys(result.ChangedFiles)) {
		body = end.add(path, result.ChangedFiles[path], body)
	}
	return end, body, nil
}

func main() {
	ctx := context.Background()
	end, body, err := build(ctx)
	if err != nil {
		sourceErr, fetchErr := (*goapp.SourceError)(nil), (*goapp.ModuleFetchError)(nil)
		switch {
		case errors.As(err, &sourceErr):
			end = &messageHead{Faults: sourceErr.Diagnostics}
		case errors.As(err, &fetchErr):
			end = &messageHead{MissingModules: fetchErr.Modules, Message: fetchErr.Err.Error()}
		default:
			end = &messageHead{Message: err.Error()}
		}
	}
	if _, err := callHost(ctx, buildEnd, encodeMessage(end, body)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
