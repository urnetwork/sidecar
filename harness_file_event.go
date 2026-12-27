//go:build !ios_extension && !sidecar_http

// The `file` card (§7.6, §39.13 to §39.19): what a person did with a file they opened from a session, told to that
// session's views. It names the file, its version and the agents told of a save, never the file's text.
package sidecar

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// A file opened, saved, merged, conflicting, kept as a draft, shared or exported in a session.
const HarnessEventFile HarnessEventType = "file"

// What became of the file. The first six are an editor's states too.
const (
	HarnessFileOpened   = "opened"
	HarnessFileSaved    = "saved"
	HarnessFileMerged   = "merged"
	HarnessFileCopied   = "copied"
	HarnessFileConflict = "conflict"
	HarnessFileWaiting  = "waiting"
	HarnessFileDraft    = "draft"
	HarnessFileShared   = "shared"
	HarnessFileExported = "exported"
)

// The card's members.
type HarnessFile struct {
	Action string `json:"action"`
	Path   string `json:"path"`
	// The file's name in its own place, and the place.
	Name     string `json:"name"`
	Location string `json:"location,omitempty"`
	// The version now, 0 for a file on a disk.
	Version uint64 `json:"version,omitempty"`
	Added   int    `json:"added,omitempty"`
	Removed int    `json:"removed,omitempty"`
	// Whose change a merge took in, and when they made it.
	Writer         string `json:"writer,omitempty"`
	ChangedSeconds int64  `json:"changedSeconds,omitempty"`
	// The agents told of a save, by name.
	Told []string `json:"told,omitempty"`
}

// The card's file, or nil for another type or members that do not read.
func (self *HarnessEvent) File() *HarnessFile {
	if self == nil || self.Type != HarnessEventFile {
		return nil
	}
	file := &HarnessFile{}
	for name, member := range map[string]any{"action": &file.Action, "path": &file.Path, "name": &file.Name} {
		if !self.Decode(name, member) {
			return nil
		}
	}
	// left out where empty
	for name, member := range map[string]any{"location": &file.Location, "version": &file.Version, "added": &file.Added, "removed": &file.Removed,
		"writer": &file.Writer, "changedSeconds": &file.ChangedSeconds, "told": &file.Told} {
		self.Decode(name, member)
	}
	return file
}

// The card's one line, which the person's terminal and the console show for a save as well.
func (self *HarnessFile) Line() string {
	saved := func(verb string) string {
		line := verb + " " + self.Name
		if self.Version != 0 {
			line += " · version " + strconv.FormatUint(self.Version, 10)
		}
		if counts := self.counts(); counts != "" {
			line += " · " + counts
		}
		return line
	}
	switch self.Action {
	case HarnessFileOpened:
		return "Opened " + self.Name
	case HarnessFileSaved:
		return saved("Saved")
	case HarnessFileMerged:
		if self.Writer == "" {
			return saved("Merged and saved")
		}
		merged := "Merged with " + self.Writer + "'s change"
		if self.Writer == "you" {
			merged = "Merged with your change"
		}
		if self.ChangedSeconds != 0 {
			merged += " of " + time.Unix(self.ChangedSeconds, 0).Local().Format("15:04")
		}
		return merged + " · " + saved("Saved")
	case HarnessFileCopied:
		return saved("Saved a copy,")
	case HarnessFileConflict:
		return self.Name + " changed while you edited"
	case HarnessFileWaiting:
		return "Waits for " + self.holder() + " · " + self.Name
	case HarnessFileDraft:
		return "Draft of " + self.Name + ", not saved"
	case HarnessFileShared:
		return "Shared " + self.Name
	case HarnessFileExported:
		return "Exported " + self.Name
	}
	return self.Name + " is " + self.Action
}

// What a waiting save waits for, as the person calls it: the host that holds the file, or the store of a repo's.
func (self *HarnessFile) holder() string {
	if strings.HasPrefix(self.Location, "ur://") {
		return "the store"
	}
	return strings.TrimPrefix(self.Location, "enclave:")
}

// The lines added and removed, "" where a save changed none.
func (self *HarnessFile) counts() string {
	counts := []string{}
	if self.Added != 0 {
		counts = append(counts, fmt.Sprintf("+%d", self.Added))
	}
	if self.Removed != 0 {
		counts = append(counts, fmt.Sprintf("−%d", self.Removed))
	}
	return strings.Join(counts, " ")
}

// The card of what an editor answered. A merge declined for theirs leaves the person's own change as a draft.
func (self *FileEditorResult) File() *HarnessFile {
	action := self.State
	if action == "draft_kept" {
		action = HarnessFileDraft
	}
	file := &HarnessFile{Action: action, Path: self.Path, Name: self.Name, Location: self.Location, Version: self.VersionNumber, Added: self.AddedCount,
		Removed: self.RemovedCount, Told: self.Told}
	if file.Name == "" {
		file.Name = self.Path
	}
	if action == HarnessFileMerged || action == HarnessFileConflict {
		file.Writer, file.ChangedSeconds = self.writerName(), self.ChangedSeconds
	}
	return file
}

// The event of the card, with each member that says something.
func (self *HarnessFile) event() (*HarnessEvent, error) {
	event := NewHarnessEvent(HarnessEventFile)
	for _, member := range []struct {
		name  string
		value any
		keep  bool
	}{
		{name: "action", value: self.Action, keep: true},
		{name: "path", value: self.Path, keep: true},
		{name: "name", value: self.Name, keep: true},
		{name: "location", value: self.Location, keep: self.Location != ""},
		{name: "version", value: self.Version, keep: self.Version != 0},
		{name: "added", value: self.Added, keep: self.Added != 0},
		{name: "removed", value: self.Removed, keep: self.Removed != 0},
		{name: "writer", value: self.Writer, keep: self.Writer != ""},
		{name: "changedSeconds", value: self.ChangedSeconds, keep: self.ChangedSeconds != 0},
		{name: "told", value: self.Told, keep: len(self.Told) != 0},
	} {
		if !member.keep {
			continue
		}
		if err := event.SetField(member.name, member.value); err != nil {
			return nil, err
		}
	}
	return event, nil
}

// Tells the session a file was opened from what became of it. A file opened outside a session has none to tell.
func (self *harnessAgent) emitFile(file *HarnessFile) {
	if self == nil {
		return
	}
	event, err := file.event()
	if err != nil {
		self.harness.log.Warningf("[harness]a file's card did not emit: %v", err)
		return
	}
	self.emit(event)
}

// The card in a terminal.
func renderHarnessFile(event *HarnessEvent) ([]string, error) {
	file := event.File()
	if file == nil {
		return nil, ErrHarnessEventInvalid
	}
	return []string{file.Line()}, nil
}

// Installs the card in the Harness's event registry.
func init() {
	RegisterHarnessEventType(HarnessEventFile, renderHarnessFile)
}
