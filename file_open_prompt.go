//go:build !ios_extension && !sidecar_http

// Only an attached session that previously opened this mounted file
// may receive its save summary. Never send a diff or a host path.
package sidecar

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// Typed numeric fields prevent the daemon from relaying arbitrary hook
// text. Scope and sequence remain private to the bound local daemon.
type FilePromptSave struct {
	FileId   Id     `json:"-"`
	Sequence uint64 `json:"-"`
	device   Id
	Path     string `json:"path"`
	Hour     uint8  `json:"hour"`
	Minute   uint8  `json:"minute"`
	Version  uint64 `json:"version"`
	Added    uint64 `json:"added"`
	Removed  uint64 `json:"removed"`
}

// Keep the relative path one inert token even with spaces, controls,
// escapes, markdown, quotes or bidirectional formatting in a name.
func (self *FilePromptSave) Line() string {
	if self.Hour > 23 || self.Minute > 59 || !indexNameAllowed(self.Path) || !filepath.IsLocal(filepath.FromSlash(self.Path)) || strings.ContainsAny(self.Path, "\\:") || len(self.Path) > DefaultRecordBodySettings().FileLinkPathByteCount {
		return ""
	}
	var safe strings.Builder
	for _, b := range []byte(self.Path) {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("._-/", rune(b)) {
			safe.WriteByte(b)
		} else {
			fmt.Fprintf(&safe, "%%%02X", b)
		}
	}
	return fmt.Sprintf("[sidecar] The person saved %s at %02d:%02d (version %d): +%d −%d lines. Don't undo it unless they ask.", safe.String(), self.Hour, self.Minute, self.Version, self.Added, self.Removed)
}

// Keep just one summary per mounted file. A stale or replaced file id
// cannot be selected even if the caller presents its old path.
func (self *Sidecar) noteFilePromptSave(key fileIdentity, path string, version uint64, before, after []byte) {
	now := self.clock.Now()
	save := FilePromptSave{FileId: key.id, device: key.scope.deviceId, Path: path, Hour: uint8(now.Hour()), Minute: uint8(now.Minute()), Version: version}
	changes, _, _ := gitMyers(before, after, DefaultGitDiffSettings())
	for _, change := range changes {
		save.Added += uint64(change.Count2)
		save.Removed += uint64(change.Count1)
	}
	active := self.editors()
	active.stateLock.Lock()
	defer active.stateLock.Unlock()
	active.promptSequence++
	save.Sequence = active.promptSequence
	recent := slices.DeleteFunc(active.promptSaves, func(previous FilePromptSave) bool { return previous.FileId == key.id || previous.device != save.device })
	recent = append(recent, save)
	if limit := DefaultFileEditorSettings().NoticeFileCount; len(recent) > limit {
		recent = slices.Delete(recent, 0, len(recent)-limit)
	}
	active.promptSaves = recent
}

// The next prompt is interested only in changes after a verified read
// or write, never a mere mention or an event that names a different run.
func (self *Sidecar) FilePromptSequence() uint64 {
	active := self.editors()
	active.stateLock.Lock()
	defer active.stateLock.Unlock()
	return active.promptSequence
}

// Compare live, authorized folder ids with the run's per-file cursor.
// Keep only the newest notice for each exact file (QD-2031).
func (self *Sidecar) FilePromptSaves(folder string, seen map[Id]uint64) []FilePromptSave {
	identity := self.Identity()
	if identity == nil || len(seen) == 0 {
		return nil
	}
	registry := self.folderSet()
	registry.stateLock.Lock()
	held := registry.folders[filepath.ToSlash(filepath.Clean(folder))]
	registry.stateLock.Unlock()
	if held == nil || held.deviceId != identity.SidecarId {
		return nil
	}
	if ready, _ := held.coverage(); !ready {
		return nil
	}
	active := self.editors()
	active.stateLock.Lock()
	var candidates []FilePromptSave
	for _, save := range active.promptSaves {
		last, known := seen[save.FileId]
		if !known || save.Sequence <= last || save.device != identity.SidecarId {
			continue
		}
		candidates = append(candidates, save)
	}
	active.stateLock.Unlock()
	held.names.stateLock.Lock()
	defer held.names.stateLock.Unlock()
	var saves []FilePromptSave
	for _, save := range candidates {
		row := held.names.paths[save.Path]
		if row != nil && row.file.Kind == "file" && row.file.FileId == save.FileId {
			saves = append(saves, save)
		}
	}
	return saves
}
