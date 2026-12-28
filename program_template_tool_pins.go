//go:build !ios_extension && !sidecar_http

// The check tools of this release (DESIGN-COMPUTE §41.8). An enclave's image carries each one as a single tar beside the
// daemon, outside the agents' container, and the release pins its bytes. A check gets its tool unpacked from those bytes
// for that check alone, so what was compared is what runs. A tool that isn't pinned can't be installed.
package sidecar

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
)

//go:embed programtemplates/tools.json
var templateToolFile []byte

// Where an image keeps them, by templateTool.file.
const templateToolDirectory = "/usr/lib/ur/template-tools"

// One tool. Its tar holds bin/ with each command by name, and all that these need except the tools in Needs, which are
// laid down first: a Go analyzer needs the Go toolchain.
type templateTool struct {
	Tool    string        `json:"tool"`
	Version string        `json:"version"`
	Sha256  ProgramSha256 `json:"sha256"`
	// tool@version of other rows
	Needs []string `json:"needs,omitempty"`
	// The file under the checkout that the command writes its report to, "" where it prints it.
	Report string `json:"report,omitempty"`
	// The names under which a check has a command of this tool as a tool of its own, in the same version: "go fix" is a
	// command of the pinned Go. Its pin is this tool's.
	Names []string `json:"names,omitempty"`
}

// The tool and its version, as one name.
func (self *templateTool) key() string { return self.Tool + "@" + self.Version }

// The file's name in the image: "Cosmic Ray" 8.9.0 is cosmic-ray@8.9.0.tar.
func (self *templateTool) file() string {
	return strings.ReplaceAll(strings.ToLower(self.key()), " ", "-") + ".tar"
}

// The pinned tools by tool@version, each with what it needs, and under each of its Names too.
type templateToolInventory struct {
	tools map[string]*templateTool
}

// Reads an inventory whole or not at all.
func readTemplateTools(raw []byte) (*templateToolInventory, error) {
	list := struct {
		Format   int             `json:"format"`
		Platform string          `json:"platform"`
		Tools    []*templateTool `json:"tools"`
	}{}
	if err := json.Unmarshal(raw, &list); err != nil || list.Format != 1 || list.Platform != "linux/amd64" {
		return nil, ErrProgramInvalid
	}
	inventory := &templateToolInventory{tools: map[string]*templateTool{}}
	files := map[string]bool{}
	for _, tool := range list.Tools {
		if tool == nil || tool.Tool == "" || tool.Version == "" || tool.Sha256 == (ProgramSha256{}) || !templatePath(tool.file()) ||
			path.Base(tool.file()) != tool.file() || files[tool.file()] || tool.Report != "" && !templatePath(tool.Report) {
			return nil, ErrProgramInvalid
		}
		files[tool.file()] = true
		inventory.tools[tool.key()] = tool
	}
	for _, tool := range list.Tools {
		for _, name := range tool.Names {
			key := templateToolKey(name, tool.Version)
			if name == "" || inventory.tools[key] != nil {
				return nil, ErrProgramInvalid
			}
			inventory.tools[key] = tool
		}
	}
	for _, tool := range list.Tools {
		// one level: what a needed tool needs is named too
		for _, need := range tool.Needs {
			needed := inventory.tools[need]
			if needed == nil || need == tool.key() || slices.ContainsFunc(needed.Needs, func(name string) bool { return !slices.Contains(tool.Needs, name) }) {
				return nil, ErrProgramInvalid
			}
		}
	}
	return inventory, nil
}

// This release's inventory. One that doesn't read pins nothing.
func releaseTemplateInventory() *templateToolInventory {
	inventory, err := readTemplateTools(templateToolFile)
	if err != nil {
		return &templateToolInventory{tools: map[string]*templateTool{}}
	}
	return inventory
}

// The pins as an offer carries them.
func (self *templateToolInventory) pins() map[string]ProgramSha256 {
	pins := map[string]ProgramSha256{}
	for name, tool := range self.tools {
		pins[name] = tool.Sha256
	}
	return pins
}

// A tool and what it needs, in the order they are laid down.
func (self *templateToolInventory) stack(tool string, version string) ([]*templateTool, error) {
	last := self.tools[tool+"@"+version]
	if last == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	stack := []*templateTool{}
	for _, need := range last.Needs {
		stack = append(stack, self.tools[need])
	}
	return append(stack, last), nil
}

// The tools of a release that no pin names, sorted.
func (self *templateToolInventory) missing(programs []*Program) []string {
	missing := map[string]bool{}
	for _, program := range programs {
		for _, check := range program.Template.Checks {
			if name := check.Tool + "@" + check.Version; self.tools[name] == nil {
				missing[name] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(missing))
}

// A tool's tar, read from its start into a guest or in parts by the person's device.
type templateToolSource interface {
	io.ReadSeekCloser
	io.ReaderAt
}

// Opens a tool's tar as the image holds it.
type templateToolOpener func(tool *templateTool) (templateToolSource, error)

// The tool's file from the folder of the release's tools.
func openTemplateToolFile(tool *templateTool) (templateToolSource, error) {
	root, err := os.OpenRoot(templateToolDirectory)
	if err != nil {
		return nil, ErrProgramTemplateUnavailable
	}
	defer root.Close()
	file, err := root.Open(tool.file())
	if err != nil {
		return nil, ErrProgramTemplateUnavailable
	}
	return file, nil
}

// A tool's bytes on their way into a guest: the last read fails where they aren't the pinned ones, before the guest has
// run any of them.
type templateToolReader struct {
	source  io.ReadCloser
	hash    interface{ Sum([]byte) []byte }
	content io.Reader
	pin     ProgramSha256
	left    int64
	// read to its end, and the pinned bytes
	whole bool
}

// Reads up to limit bytes of source, which have to hash to pin.
func newTemplateToolReader(source io.ReadCloser, pin ProgramSha256, limit int64) *templateToolReader {
	hash := sha256.New()
	return &templateToolReader{source: source, hash: hash, content: io.TeeReader(source, hash), pin: pin, left: limit}
}

// See io.Reader. An error for more than the limit, and at the end where the hash isn't the pinned one.
func (self *templateToolReader) Read(data []byte) (int, error) {
	n, err := self.content.Read(data)
	self.left -= int64(n)
	if self.left < 0 {
		return 0, ErrProgramInvalid
	}
	if err == io.EOF {
		if ProgramSha256(self.hash.Sum(nil)) != self.pin {
			return 0, ErrProgramInvalid
		}
		self.whole = true
	}
	return n, err
}

// See io.Closer.
func (self *templateToolReader) Close() error { return self.source.Close() }
