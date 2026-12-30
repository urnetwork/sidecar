//go:build !ios_extension

// Links are made from already redacted, visible words and structured call
// arguments. They travel inside the owning entry, outside the item hash,
// renderer and exports. An identity is meaningful only in its own scope.
package sidecar

import (
	"bytes"
	"encoding/json"
	"path"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// A file id is local to one ref, device, workspace or enclave.
type fileScope struct {
	where    uint32
	repoId   Id
	refId    Id
	deviceId Id
}

// A lookup key always includes the authority. Two readers can independently
// assign the same file id without one receiving the other's links.
type fileIdentity struct {
	scope fileScope
	id    Id
}

// Refuse an incomplete or unscoped link, including from an older writer.
func fileLinkIdentity(link *protocol.FileLink) (fileIdentity, bool) {
	var key fileIdentity
	if link == nil || !recordFileLinkValid(link, DefaultRecordBodySettings()) {
		return key, false
	}
	key.id = Id(link.FileId)
	key.scope.where = link.Where
	if link.Where == 1 {
		key.scope.repoId, key.scope.refId = Id(link.RepoId), Id(link.RefId)
	} else {
		key.scope.deviceId = Id(link.SidecarId)
	}
	return key, key.id != (Id{})
}

// An immutable in-reach spelling. The optional digest is already known to
// the caller. No lookup opens the named file.
type fileSpelling struct {
	key     fileIdentity
	name    string
	digest  []byte
	version uint64
}

// Exact and unambiguous bare spellings of one session's readable names.
type FileLinkIndex struct {
	paths map[string]*fileSpelling
	bare  map[string]*fileSpelling
	// how else a path of the network is written, by what it starts with (workspaceNames.remoteRoots)
	otherRoots map[string]string
}

// The file of a whole path, nil for none.
func (self *FileLinkIndex) path(name string) *fileSpelling {
	return self.paths[fileRemoteName(self.otherRoots, strings.TrimPrefix(name, "./"))]
}

// Whether a word can be a file's bare name: it has no folder, and an extension after a name.
func fileBareName(name string) bool {
	return !strings.Contains(name, "/") && path.Ext(name) != "" && path.Ext(name) != name
}

// A bare name with two matches has a nil row, even when one is at the root.
func (self *FileLinkIndex) add(scope fileScope, file *FileName, digest []byte) {
	if file.FileId == (Id{}) || !indexNameAllowed(file.Path) || file.Kind == "folder" {
		return
	}
	if self.paths == nil {
		self.paths = map[string]*fileSpelling{}
		self.bare = map[string]*fileSpelling{}
	}
	row := &fileSpelling{key: fileIdentity{scope: scope, id: file.FileId}, name: file.Path, digest: digest, version: file.Version}
	self.paths[file.Path] = row
	base := path.Base(file.Path)
	if _, exists := self.bare[base]; exists {
		self.bare[base] = nil
	} else {
		self.bare[base] = row
	}
}

// Add a path already proved beneath an attached session's folder.
func (self *FileLinkIndex) AddFolderFile(deviceId Id, file *FileName) {
	self.AddFolderFileDigest(deviceId, file, nil)
}

// Carry only a digest already held for the verified content. A device
// folder has no EVS entry version.
func (self *FileLinkIndex) AddFolderFileDigest(deviceId Id, file *FileName, digest []byte) {
	if deviceId != (Id{}) && file != nil {
		self.add(fileScope{where: 3, deviceId: deviceId}, file, slices.Clone(digest))
	}
}

// A hidden spelling may make a visible basename ambiguous. Check the
// complete verified set without retaining any suppressed path or id.
func (self *FileLinkIndex) CheckBareFolderNames(names []string) {
	for _, name := range names {
		base := path.Base(name)
		if row := self.bare[base]; row != nil && row.name != name {
			self.bare[base] = nil
		}
	}
}

// A projected portion of a node. Reasoning, system text and tool outputs
// are deliberately absent from this representation.
type fileWords struct {
	user  bool
	text  string
	tool  string
	paths []string
}

// A structured call contributes just path operands and its command.
func fileCallWords(tool string, args map[string]any) fileWords {
	words := fileWords{tool: tool}
	for _, field := range []string{"path", "file_path", "filePath", "source", "destination"} {
		if name, ok := args[field].(string); ok && name != "" {
			words.paths = append(words.paths, name)
		}
	}
	words.text, _ = args["command"].(string)
	return words
}

// A message can be a native Pi entry or a transcript line. Recognize only
// the allowlisted roles and block types, including nested tool calls.
func fileVisibleWords(item []byte) []fileWords {
	var value map[string]any
	if json.Unmarshal(item, &value) != nil {
		return nil
	}
	if message, ok := value["message"].(map[string]any); ok {
		value = message
	}
	role, _ := value["role"].(string)
	if role != "user" && role != "assistant" {
		return nil
	}
	user := role == "user"
	if text, ok := value["content"].(string); ok {
		return []fileWords{{user: user, text: text}}
	}
	out := []fileWords{}
	blocks, _ := value["content"].([]any)
	for _, raw := range blocks {
		block, _ := raw.(map[string]any)
		switch block["type"] {
		case "text", "input_text", "output_text":
			if text, ok := block["text"].(string); ok {
				out = append(out, fileWords{user: user, text: text})
			}
		case "toolCall", "tool_use":
			if user {
				continue
			}
			name, _ := block["name"].(string)
			args, ok := block["arguments"].(map[string]any)
			if !ok {
				args, _ = block["input"].(map[string]any)
			}
			out = append(out, fileCallWords(name, args))
		}
	}
	return out
}

// Tool activity is distinguished from a textual mention. Unknown tools
// leave their structured path a mention, with no invented access.
func fileToolKind(tool string) uint32 {
	switch strings.ToLower(tool) {
	case "read", "evs_read", "read_file", "cat":
		return 2
	case "write", "edit", "evs_write", "write_file", "multiedit":
		return 3
	case "create", "create_file":
		return 4
	case "rename", "move", "mv":
		return 5
	case "delete", "remove", "rm":
		return 6
	case "open":
		return 7
	case "export":
		return 8
	}
	return 1
}

// Match whole non-space tokens, retaining byte offsets into the original
// string even when multibyte text precedes the mention.
var fileMentionPattern = &lazyRegexp{expression: "[^[:space:]\"'\x60()<>\\[\\]{},;!?]+"}

// Resolve only against the immutable in-reach spellings. Do not follow
// relative traversal, accept absolute names or link ambiguous bare words.
func (self *FileLinkIndex) links(words []fileWords, agentId *Id, limit int) []*protocol.FileLink {
	if self == nil || limit <= 0 {
		return nil
	}
	settings := DefaultRecordBodySettings()
	out := []*protocol.FileLink{}
	var offset uint64
	for _, part := range words {
		add := func(written string, index int, call bool) {
			if len(out) >= limit || len(written) > settings.FileLinkPathByteCount {
				return
			}
			name, explicit := strings.CutPrefix(written, "@")
			row := self.path(name)
			if !call && !explicit && !strings.Contains(name, "/") {
				if !fileBareName(name) {
					return
				}
				row = self.bare[name]
			}
			if row == nil {
				return
			}
			link := &protocol.FileLink{Kind: 1, Who: 3, Where: row.key.scope.where, FileId: row.key.id.Bytes(), Path: row.name, Written: written, Sha256: slices.Clone(row.digest), Version: row.version}
			if call {
				if agentId == nil {
					link.Kind = fileToolKind(part.tool)
				}
			} else {
				link.Start = offset + uint64(index)
				link.Length = uint32(len(written))
			}
			if part.user {
				link.Who = 1
			} else if agentId != nil {
				link.Who, link.AgentId = 2, agentId.Bytes()
			}
			if link.Where == 1 {
				link.RepoId, link.RefId = row.key.scope.repoId.Bytes(), row.key.scope.refId.Bytes()
			} else {
				link.SidecarId = row.key.scope.deviceId.Bytes()
			}
			if recordFileLinkValid(link, settings) {
				out = append(out, link)
			}
		}
		for _, name := range part.paths {
			add(name, 0, true)
		}
		for _, at := range self.mentions(part.text, settings.FileLinkPathByteCount) {
			if len(out) >= limit {
				return out
			}
			add(strings.TrimRight(part.text[at[0]:at[1]], ".:"), at[0], false)
		}
		offset += uint64(len(part.text))
	}
	return out
}

// Where text may name a file: each token without a space, and in place of the token that a path of the network starts with
// the longest name from there on its line that is one of the index's, since those can hold a space.
func (self *FileLinkIndex) mentions(text string, byteCount int) [][]int {
	tokens := fileMentionPattern.FindAllStringIndex(text, -1)
	mentions := [][]int{}
	for i := 0; i < len(tokens); i++ {
		at := tokens[i]
		mentions = append(mentions, at)
		if !isEvsPlaceText(strings.TrimPrefix(text[at[0]:at[1]], "@")) {
			continue
		}
		last := i
		for j := i + 1; j < len(tokens) && tokens[j][1]-at[0] <= byteCount && !strings.Contains(text[at[1]:tokens[j][0]], "\n"); j++ {
			if self.path(strings.TrimPrefix(strings.TrimRight(text[at[0]:tokens[j][1]], ".:"), "@")) != nil {
				last = j
			}
		}
		if last != i {
			mentions[len(mentions)-1] = []int{at[0], tokens[last][1]}
			i = last
		}
	}
	return mentions
}

// Ingest has already redacted the line or tool call and bounded its bytes.
func (self *FileLinkIndex) LinkTranscript(body *protocol.TranscriptBody) {
	settings := DefaultRecordBodySettings()
	body.Links = nil
	for line := range bytes.Lines(body.Lines) {
		if len(body.Links) >= settings.TranscriptLinkCount {
			break
		}
		body.Links = append(body.Links, self.links(fileVisibleWords(line), nil, settings.TranscriptLinkCount-len(body.Links))...)
	}
}

// Tool output is never a source of links. A call that failed read and wrote nothing, so the paths it names are no
// activity (DESIGN-COMPUTE 39.8); what its command mentions, it mentions all the same.
func (self *FileLinkIndex) LinkToolCall(body *protocol.ToolCallBody) {
	var input map[string]any
	_ = json.Unmarshal(body.Input, &input)
	call := fileCallWords(body.ToolName, input)
	if body.ExitCode != 0 {
		call.paths = nil
	} else {
		for _, name := range body.Paths {
			if !slices.Contains(call.paths, name) {
				call.paths = append(call.paths, name)
			}
		}
	}
	body.Links = self.links([]fileWords{call}, nil, DefaultRecordBodySettings().FileLinkCount)
}
