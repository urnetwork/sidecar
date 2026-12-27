//go:build !ios_extension && !sidecar_http

// The check tools of the enclave's own image, for the product's provider (DESIGN-COMPUTE §41.8, §41.21, §41.29). The
// release pins each tool's tar (program_template_tool_pins.go), and the enclave carries it, so a run on a git host's
// repository has the same tools as one on evs, and fetches nothing. An archive's own pin of a tool comes first.
//
// Each tool stands in a folder of its own under the checkout's tools, with what it needs beside it. A check finds its
// own tool first, then what that needs: two tools may bring a command of one name, each its own version.
package sidecar

import (
	"archive/tar"
	"context"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
)

// The format of an image's tool, which no archive can name (ProgramTemplateTool.valid).
const programTemplateToolTar = "tar"

// The platform that readTemplateTools takes, every enclave's.
const templateImagePlatform = "linux/amd64"

// The tools that this release's enclaves carry, by tool and version, as a check, a preview and the pins name them.
func imageTemplateTools(platform string) map[string]*ProgramTemplateTool {
	tools := map[string]*ProgramTemplateTool{}
	if platform != templateImagePlatform {
		return tools
	}
	inventory := releaseTemplateInventory()
	for key, tool := range inventory.tools {
		tools[key] = &ProgramTemplateTool{Tool: tool.Tool, Version: tool.Version, Platform: platform, Sha256: tool.Sha256.String(),
			Format: programTemplateToolTar, image: tool}
	}
	for _, tool := range tools {
		for _, need := range tool.image.Needs {
			// the inventory names each of them, and what they need too
			tool.needs = append(tool.needs, tools[need])
		}
	}
	return tools
}

// The tool's tar as the enclave holds it. Its last read fails where the bytes aren't the pinned ones.
func (self *programTemplateTools) imaged(tool *ProgramTemplateTool) (io.ReadCloser, error) {
	if self.openTool == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	source, err := self.openTool(tool.image)
	if err != nil {
		return nil, templateRefusal(err, "The agents' enclave has no %s %s, which this release's checks need.", tool.Tool, tool.Version)
	}
	return newTemplateToolReader(source, tool.image.Sha256, self.settings.TemplateToolMaxByteCount), nil
}

// Has the next check find the tool and what it needs. What stands already is used again: a check's commands can't have
// changed it, or the checkout got a new directory first (programTemplateNativeGuest.lay).
func (self *programTemplateTools) layImaged(ctx context.Context, sandbox *programTemplateSandbox, tool *ProgramTemplateTool) error {
	stack := append(slices.Clone(tool.needs), tool)
	folders := []string{}
	for _, each := range stack {
		folder := path.Join("tools", each.Sha256)
		folders = append(folders, folder)
		if slices.Contains(sandbox.imaged, folder) {
			continue
		}
		if err := sandbox.unpack(ctx, "", func(archive *tar.Writer) error {
			files, err := self.unpack(ctx, archive, each, folder, map[string]bool{"tools": true})
			if err == nil && !slices.ContainsFunc(slices.Collect(maps.Keys(files)), func(name string) bool { return strings.HasPrefix(name, "bin/") }) {
				err = ErrProgramInvalid
			}
			return err
		}); err != nil {
			// nothing has run of it, and nothing will
			sandbox.remove(context.WithoutCancel(ctx), folder)
			return err
		}
		sandbox.imaged = append(sandbox.imaged, folder)
	}
	sandbox.checked = folders
	return nil
}

// Where a check's own programs look for a command: its tool, what that needs, an archive's, then the container's.
func (self *programTemplateSandbox) checkSearchPath() string {
	folders := []string{}
	for _, folder := range slices.Backward(self.checked) {
		folders = append(folders, path.Join(self.root, folder, "bin"))
	}
	return strings.Join(append(folders, path.Join(self.root, "bin"), self.searchPath), ":")
}

// Where a measured agent's do: as the last check, then in every other tool that stands here.
func (self *programTemplateSandbox) roomSearchPath() string {
	folders := []string{}
	for _, folder := range slices.Backward(self.checked) {
		folders = append(folders, path.Join(self.root, folder, "bin"))
	}
	for _, folder := range slices.Backward(self.imaged) {
		if !slices.Contains(self.checked, folder) {
			folders = append(folders, path.Join(self.root, folder, "bin"))
		}
	}
	return strings.Join(append(folders, path.Join(self.root, "bin"), self.searchPath), ":")
}
