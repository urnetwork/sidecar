//go:build !ios_extension && !sidecar_http

// The tools of an agent on a phone for the folders that the person gave (harness_given_folder.go has the rules):
//
//	folder_list    the folders, or what is in one
//	folder_read    a text file's contents, or a copy of any file in the workspace
//	folder_write   makes a file, or replaces one: of its own run at once, of anybody else by the person's yes
//	folder_delete  deletes a file, by the same rule
//
// What is in a folder is the person's own and private, and others may have written it: a run that saw a name or a byte of it
// is marked so before it gets it. Agents that work for a teammate have none of these, and neither has a scheduled program.
// An agent has them only where the person gave a folder.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"unicode/utf8"
)

const (
	HarnessToolFolderList   = "folder_list"
	HarnessToolFolderRead   = "folder_read"
	HarnessToolFolderWrite  = "folder_write"
	HarnessToolFolderDelete = "folder_delete"
)

const (
	harnessFolderListDescription = "List the folders of this phone that the person gave you, or what is in one. They are outside your " +
		"workspace, so only the folder tools reach them."
	harnessFolderReadDescription = "Read a text file in a folder that the person gave you. With to, copy the file into your workspace " +
		"instead, which any other file and a large one need."
	harnessFolderWriteDescription = "Write a file into a folder that the person gave you: content is its text, or from names a file in your " +
		"workspace. Replacing a file that you didn't make in this session waits for the person's yes."
	harnessFolderDeleteDescription = "Delete a file in a folder that the person gave you. One that you didn't make in this session waits for the person's yes."

	harnessFolderListSchema = `{"type":"object","properties":{"folder":{"type":"string","description":"The folder's name. Leave it out to list the folders"},` +
		`"path":{"type":"string","description":"A directory in it"}},"additionalProperties":false}`
	harnessFolderReadSchema = `{"type":"object","properties":{"folder":{"type":"string"},"path":{"type":"string","description":"The file's path in the folder"},` +
		`"to":{"type":"string","description":"Where in your workspace to put a copy"}},"required":["folder","path"],"additionalProperties":false}`
	harnessFolderWriteSchema = `{"type":"object","properties":{"folder":{"type":"string"},"path":{"type":"string","description":"The file's path in the folder"},` +
		`"content":{"type":"string"},"from":{"type":"string","description":"A file in your workspace"}},"required":["folder","path"],"additionalProperties":false}`
	harnessFolderDeleteSchema = `{"type":"object","properties":{"folder":{"type":"string"},"path":{"type":"string","description":"The file's path in the folder"}},` +
		`"required":["folder","path"],"additionalProperties":false}`
)

// The arguments of all four.
type harnessFolderArgs struct {
	Folder  string  `json:"folder"`
	Path    string  `json:"path"`
	To      string  `json:"to"`
	Content *string `json:"content"`
	From    string  `json:"from"`
}

// One of the four, for one Harness.
type harnessFolderTool struct {
	sidecar  *Sidecar
	settings *HarnessSettings

	name        string
	description string
	schema      string
	mode        string
	tier        string
	execute     func(self *harnessFolderTool, ctx context.Context, call *HarnessCall, args *harnessFolderArgs) (*HarnessToolResult, error)
}

// Registers an agent's four tools for the folders the person gave: list, read, write and delete.
func init() {
	for _, tool := range []*harnessFolderTool{
		{name: HarnessToolFolderList, description: harnessFolderListDescription, schema: harnessFolderListSchema,
			mode: HarnessToolParallel, tier: HarnessToolTierRead, execute: (*harnessFolderTool).list},
		{name: HarnessToolFolderRead, description: harnessFolderReadDescription, schema: harnessFolderReadSchema,
			mode: HarnessToolParallel, tier: HarnessToolTierRead, execute: (*harnessFolderTool).read},
		{name: HarnessToolFolderWrite, description: harnessFolderWriteDescription, schema: harnessFolderWriteSchema,
			mode: HarnessToolSequential, tier: HarnessToolTierWrite, execute: (*harnessFolderTool).write},
		{name: HarnessToolFolderDelete, description: harnessFolderDeleteDescription, schema: harnessFolderDeleteSchema,
			mode: HarnessToolSequential, tier: HarnessToolTierWrite, execute: (*harnessFolderTool).remove},
	} {
		RegisterHarnessTool(&HarnessToolSpec{
			Name:     tool.name,
			Profiles: []HarnessProfile{HarnessProfileLocal},
			BuiltIn:  true,
			New: func(harness *Harness) (HarnessTool, error) {
				if harness == nil || harness.settings == nil {
					return nil, errors.New("a folder tool needs the Harness's settings")
				}
				built := *tool
				built.settings = harness.settings
				if network, ok := harness.network.(*harnessSidecarNetwork); ok && network != nil {
					built.sidecar = network.sidecar
				}
				return &built, nil
			},
		})
	}
}

var _ HarnessToolAvailable = (*harnessFolderTool)(nil)

// The tool's name as the agent calls it.
func (self *harnessFolderTool) Name() string {
	return self.name
}

// What the agent is told the tool does.
func (self *harnessFolderTool) Description() string {
	return self.description
}

// The JSON schema of the tool's arguments.
func (self *harnessFolderTool) Schema() []byte {
	return []byte(self.schema)
}

// Whether the tool may run beside other tools or only alone.
func (self *harnessFolderTool) Mode() string {
	return self.mode
}

// How much the tool may change: it only reads, or it writes.
func (self *harnessFolderTool) Tier() string {
	return self.tier
}

// See HarnessToolAvailable.
func (self *harnessFolderTool) Available(ctx context.Context) bool {
	if self.sidecar == nil {
		return false
	}
	if access, _ := self.sidecar.givenFolderAccess(); access == nil {
		return false
	}
	folders, err := self.sidecar.GivenFolders()
	return err == nil && len(folders) != 0
}

// Runs the tool for an agent's call, refused outside a run or where the tool is off.
func (self *harnessFolderTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	read := &harnessFolderArgs{}
	if err := harnessToolArgs(args, read); err != nil {
		return nil, err
	}
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, ErrHarnessRunInvalid
	}
	if self.sidecar == nil {
		return nil, ErrHarnessToolOff
	}
	if call.Run().Scheduled() {
		return nil, ErrGivenFolderScheduled
	}
	name, err := givenFolderPath(read.Path)
	if err != nil {
		return nil, err
	}
	if read.Path = name; name == "" && self.name != HarnessToolFolderList {
		return nil, ErrGivenFolderPath
	}
	// the run is marked before it learns anything of what is there, and nothing is read for a teammate
	if err := call.mark(ctx, HarnessMarkPrivate); err != nil {
		return nil, err
	}
	return self.execute(self, ctx, call, read)
}

// The folder that the call names, and how long the phone has for it.
func (self *harnessFolderTool) use(ctx context.Context, args *harnessFolderArgs) (*givenFolderUse, context.Context, context.CancelFunc, error) {
	use, err := self.sidecar.givenFolderUse(strings.TrimSpace(args.Folder), Id{})
	if err != nil {
		return nil, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, use.settings.Timeout)
	return use, ctx, cancel, nil
}

// Lists the given folders, or what is in one of them.
func (self *harnessFolderTool) list(ctx context.Context, call *HarnessCall, args *harnessFolderArgs) (*HarnessToolResult, error) {
	if strings.TrimSpace(args.Folder) == "" {
		folders, err := self.sidecar.GivenFolders()
		if err != nil {
			return nil, err
		}
		lines := []string{}
		for _, folder := range folders {
			line := harnessShownName(folder.Name)
			if folder.Place != "" {
				line += " (" + folder.Place + ")"
			}
			if folder.CanWrite {
				line += ": read and write"
			} else {
				line += ": read"
			}
			lines = append(lines, line)
		}
		if len(lines) == 0 {
			return &HarnessToolResult{Text: "The person gave no folder.", Trust: HarnessToolTrusted}, nil
		}
		return &HarnessToolResult{Text: HarnessUntrustedText("folders", strings.Join(lines, "\n")), Trust: HarnessToolUntrusted}, nil
	}
	use, ctx, cancel, err := self.use(ctx, args)
	if err != nil {
		return nil, err
	}
	defer cancel()
	entries, err := use.access.List(ctx, use.folder.Bookmark, args.Path)
	if err != nil {
		return nil, err
	}
	lines, zone := []string{}, self.sidecar.TimeZone()
	for _, entry := range entries {
		if use.settings.EntryCount <= len(lines) {
			lines = append(lines, fmt.Sprintf("[%d more]", len(entries)-len(lines)))
			break
		}
		if entry.Directory {
			lines = append(lines, harnessShownName(entry.Name)+"/")
			continue
		}
		line := fmt.Sprintf("%s  %d bytes", harnessShownName(entry.Name), entry.ByteCount)
		if 0 < entry.ModifiedMs {
			line += "  " + zone.MillisText(entry.ModifiedMs)
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return &HarnessToolResult{Text: "It is empty.", Trust: HarnessToolTrusted}, nil
	}
	return &HarnessToolResult{Text: HarnessUntrustedText("folder "+use.folder.Name, strings.Join(lines, "\n")), Trust: HarnessToolUntrusted}, nil
}

// Gives a file's text to the agent, or copies any file of a given folder into the workspace.
func (self *harnessFolderTool) read(ctx context.Context, call *HarnessCall, args *harnessFolderArgs) (*HarnessToolResult, error) {
	use, ctx, cancel, err := self.use(ctx, args)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if args.To != "" {
		workspace, err := harnessCallWorkspace(ctx)
		if err != nil {
			return nil, err
		}
		data, more, err := use.read(ctx, args.Path, use.settings.FileByteCount)
		if err != nil {
			return nil, err
		}
		if more {
			return nil, fmt.Errorf("the file is larger than %s", harnessFormatSize(int(use.settings.FileByteCount)))
		}
		held, err := workspace.WriteFile(args.To, data)
		if err != nil {
			return nil, err
		}
		call.runCounts().read(use.counted(args.Path))
		// what others may have written is in the workspace now, where nothing says so when it is read
		return &HarnessToolResult{Text: fmt.Sprintf("Copied %s to %s.", harnessFormatSize(len(data)), harnessShownName(held)), Trust: HarnessToolUntrusted, writtenPath: held}, nil
	}
	data, more, err := use.read(ctx, args.Path, int64(self.settings.OutputByteCount))
	if err != nil {
		return nil, err
	}
	if more {
		// a character may be cut at the end
		for range utf8.UTFMax {
			if utf8.Valid(data) || len(data) == 0 {
				break
			}
			data = data[:len(data)-1]
		}
	}
	if !utf8.Valid(data) || strings.ContainsRune(string(data), 0) {
		return nil, errors.New("this isn't a text file. Copy it into your workspace with to")
	}
	call.runCounts().read(use.counted(args.Path))
	text := HarnessUntrustedText("folder "+use.folder.Name, string(data))
	if more {
		text += fmt.Sprintf("\n\n[These are the first %s. Copy the file into your workspace with to and read on there.]", harnessFormatSize(len(data)))
	}
	return &HarnessToolResult{Text: text, Trust: HarnessToolUntrusted}, nil
}

// Creates or replaces a file in a folder that the person gave for writing, asking them first where the session didn't make the
// file.
func (self *harnessFolderTool) write(ctx context.Context, call *HarnessCall, args *harnessFolderArgs) (*HarnessToolResult, error) {
	use, reach, cancel, err := self.use(ctx, args)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if !use.folder.CanWrite {
		return nil, ErrGivenFolderReadOnly
	}
	data := []byte(nil)
	switch {
	case (args.Content != nil) == (args.From != ""):
		return nil, errors.New("give the file's text in content, or a file of your workspace in from")
	case args.Content != nil:
		data = []byte(*args.Content)
	default:
		workspace, err := harnessCallWorkspace(ctx)
		if err != nil {
			return nil, err
		}
		if data, _, err = workspace.ReadFile(args.From, use.settings.FileByteCount); errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("there is no %s in your workspace", harnessShownName(args.From))
		} else if err != nil {
			return nil, err
		}
	}
	if use.settings.FileByteCount < int64(len(data)) {
		return nil, fmt.Errorf("a file there may have %s", harnessFormatSize(int(use.settings.FileByteCount)))
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	isSame, isOwn := false, false

	asked, err := func() (*GivenFolderChange, error) {
		self.sidecar.givenFolders.changeLock.Lock()
		defer self.sidecar.givenFolders.changeLock.Unlock()
		oldByteCount, old, err := use.hash(reach, args.Path)
		replaces := err == nil
		isSame, isOwn = replaces && old == hash, replaces && use.madeBy(call.Run().Id(), args.Path, old)
		switch {
		case errors.Is(err, ErrGivenFolderFileNone):
		case err != nil:
			return nil, err
		case isSame:
			return nil, nil
		case !isOwn:
			return &GivenFolderChange{FolderId: use.folder.Id, Folder: use.folder.Name, Place: use.folder.Place, Path: args.Path,
				OldByteCount: oldByteCount, OldSha256: old, NewByteCount: int64(len(data)), NewSha256: hash}, nil
		}
		if err := use.access.Write(reach, use.folder.Bookmark, args.Path, data, replaces); err != nil {
			return nil, err
		}
		use.keepMade(call.Run().Id(), args.Path, hash)
		return nil, nil
	}()
	if err != nil {
		return nil, err
	}
	if asked != nil {
		if err := self.ask(ctx, call, asked, data); err != nil {
			return nil, err
		}
	}
	place := harnessShownName(args.Path) + " in " + harnessShownName(use.folder.Name)
	if isSame && isOwn {
		return harnessFolderChanged("Nothing was changed: " + place + " held that already"), nil
	}
	if !isSame {
		call.runCounts().wrote(use.counted(args.Path))
	}
	if isOwn {
		return harnessFolderChanged("changed " + place + ", " + harnessCountedLines(string(data)) + " now"), nil
	}
	// whether the person had a file of that name there, or the same one, is for a run that looked and is marked so
	return harnessFolderChanged("saved " + place + ", " + harnessCountedLines(string(data))), nil
}

// The answer of a call that changed a folder, or didn't, as every change is told (harness_changed.go).
func harnessFolderChanged(text string) *HarnessToolResult {
	text = harnessOwnLines(text)
	return &HarnessToolResult{Text: text, own: []string{text}, Trust: HarnessToolTrusted}
}

// A file of the folder as a run counts it: by the folder and the name in it.
func (self *givenFolderUse) counted(name string) harnessWrittenChange {
	return harnessWrittenChange{held: "/" + self.folder.Id.String() + "/" + strings.TrimPrefix(path.Clean("/"+name), "/")}
}

// Deletes a file in a writable given folder, asking the person first where the session didn't make it.
func (self *harnessFolderTool) remove(ctx context.Context, call *HarnessCall, args *harnessFolderArgs) (*HarnessToolResult, error) {
	use, reach, cancel, err := self.use(ctx, args)
	if err != nil {
		return nil, err
	}
	defer cancel()
	if !use.folder.CanWrite {
		return nil, ErrGivenFolderReadOnly
	}
	asked, err := func() (*GivenFolderChange, error) {
		self.sidecar.givenFolders.changeLock.Lock()
		defer self.sidecar.givenFolders.changeLock.Unlock()
		oldByteCount, old, err := use.hash(reach, args.Path)
		if err != nil {
			return nil, err
		}
		if !use.madeBy(call.Run().Id(), args.Path, old) {
			return &GivenFolderChange{FolderId: use.folder.Id, Folder: use.folder.Name, Place: use.folder.Place, Path: args.Path,
				OldByteCount: oldByteCount, OldSha256: old, Deletes: true}, nil
		}
		if err := use.access.Remove(reach, use.folder.Bookmark, args.Path); err != nil {
			return nil, err
		}
		use.keepMade(call.Run().Id(), args.Path, "")
		return nil, nil
	}()
	if err != nil {
		return nil, err
	}
	if asked != nil {
		if err := self.ask(ctx, call, asked, nil); err != nil {
			return nil, err
		}
	}
	return harnessFolderChanged("deleted " + harnessShownName(args.Path) + " in " + harnessShownName(use.folder.Name)), nil
}

// Asks the person for one change, and does it under their yes alone. A yes is for one use: where the session was allowed
// the same change before, and the file is again as it was then, this is a new question.
func (self *harnessFolderTool) ask(ctx context.Context, call *HarnessCall, change *GivenFolderChange, data []byte) error {
	for ; change.Attempt < givenFolderChangeAttemptCount; change.Attempt += 1 {
		action, err := NewGivenFolderChangeAction(change)
		if err != nil {
			return err
		}
		effect := &givenFolderChangeEffect{sidecar: self.sidecar, change: change, data: data}
		outcome, err := call.Run().Authorize(ctx, &HarnessAuthorizeRequest{
			Kind: SidecarActionGivenFolderChange, Action: action, PolicyRisk: SidecarRiskHigh, AgentAskedRisk: SidecarRiskHigh, Uses: 1, Effect: effect,
		})
		switch {
		case err != nil:
			return err
		case outcome == nil:
			return ErrGivenFolderFailed
		case !effect.ran && outcome.State != ApprovalOutcomeUncertain:
			continue
		case outcome.State == ApprovalOutcomeDone:
			return nil
		case outcome.Err != nil:
			return outcome.Err
		}
		return ErrGivenFolderFailed
	}
	return fmt.Errorf("%w: this session asked for the same change too often", ErrGivenFolderFailed)
}
