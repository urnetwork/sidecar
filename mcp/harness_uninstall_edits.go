//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Keep the exact insertions in shared configuration files separately from the daemon's seal.
// Only paths derived from the adapter can be written. No old user values or telemetry tokens are saved.
package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Per-scope ownership where the ordinary Codex transaction does not apply. The gateway's separate
// record restores the plain configuration first, so this record only describes the plain insertions.
type harnessInstallEdits struct {
	Seal   [sha256.Size]byte             `json:"seal_sha256"`
	Config map[string]harnessConfigOwner `json:"config"`
	Skills map[string]string             `json:"skills,omitempty"`
	// The proof of each skill's folder ur made, by its path (harness_uninstall_skill_directory.go).
	SkillDirectories map[string]harnessFileIdentity `json:"skill_directories,omitempty"`
}

// Scope names are derived from the same project directory as the seal.
func harnessInstallEditsPath(seal *HarnessSeal, state string) string {
	return filepath.Join(state, harnessSealDirectoryName, "edits", filepath.Base(seal.path(state)))
}

// Never read a link, pipe or oversized record as a list of approved insertions.
func readHarnessInstallEdits(args *HarnessInstallArgs, seal *HarnessSeal) (*harnessInstallEdits, error) {
	path := harnessInstallEditsPath(seal, args.StateDirectory)
	if err := harnessCheckSkillPath(path); err != nil {
		return nil, err
	}
	content, _, exists, err := harnessReadFile(path, args.Ingest)
	if err != nil || !exists {
		return nil, err
	}
	record := &harnessInstallEdits{}
	if err := json.Unmarshal(content, record); err != nil {
		return nil, harnessConfigError("unreadable edits for %s", seal.Harness)
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(content, canonical) {
		return nil, harnessConfigError("invalid edits for %s", seal.Harness)
	}
	return record, nil
}

// A kind that writes TOML tables of ur's own at a file's end.
type harnessTablesFile interface {
	// The tables as template writes them.
	ownTables(template *harnessTemplate) string
}

// Where ur's own tables end in a TOML file that other tables follow, such as the trust Codex keeps there of ur's hooks.
// Those change none of ur's, so what ur wrote is recorded and undone on the bytes before them. False for any other
// kind, where ur's tables are not exactly the template's, and where nothing follows them.
func harnessTablesEnd(file *harnessFile, content []byte, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings) (int, bool) {
	kind, ok := file.kind.(harnessTablesFile)
	if !ok {
		return 0, false
	}
	own := []byte(kind.ownTables(template))
	at := bytes.Index(content, own)
	end := at + len(own)
	if at < 0 || end == len(content) || bytes.Contains(content[at+1:], own) {
		return 0, false
	}
	// a key added under ur's last table would be another table's without it
	same, err := harnessApplyTemplate(file, content, template, ingest)
	return end, err == nil && bytes.Equal(same, content)
}

// Only positive insertions and whitespace replacement can be reversed. Replacing a user's value
// never gives the uninstall permission to erase that value.
func harnessRecordConfig(file *harnessFile, created bool, base, after []byte, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings) (harnessConfigOwner, bool) {
	edits, ok := harnessRecordEdits(file, base, after, template, ingest)
	if !ok {
		if end, followed := harnessTablesEnd(file, after, template, ingest); followed && bytes.HasSuffix(base, after[end:]) {
			edits, ok = harnessRecordEdits(file, base[:len(base)-len(after[end:])], after[:end], template, ingest)
		}
	}
	return harnessConfigOwner{Created: created, Before: sha256.Sum256(base), After: sha256.Sum256(after), Edits: edits}, ok
}

// The insertions that make after of base, false where the template makes something else of it or replaces a value.
func harnessRecordEdits(file *harnessFile, base, after []byte, template *harnessTemplate, ingest *sidecar.SidecarIngestSettings) ([]harnessOwnedEdit, bool) {
	var edits []harnessOwnedEdit
	reversible := true
	rendered, err := harnessApplyTemplateEdits(file, base, template, ingest, func(content []byte, edit *harnessEdit) {
		removed := content[edit.start:edit.end]
		if len(bytes.Trim(removed, " \t\r\n")) != 0 || edit.text == "" {
			reversible = false
			return
		}
		added := edit.text
		if pair := template.telemetry; pair != nil && pair.Token != "" {
			added = strings.ReplaceAll(added, pair.Token, harnessTelemetryTokenShown)
		}
		edits = append(edits, harnessOwnedEdit{Start: edit.start, Space: string(removed), Added: added})
	})
	return edits, err == nil && reversible && bytes.Equal(rendered, after)
}

// Rebuild the ordinary seal after the gateway's values and files have gone.
func (self *HarnessInstallPlan) plainSeal() (*HarnessSeal, *harnessTemplate, error) {
	if self.template.gateway == nil {
		return self.Seal, self.template, nil
	}
	plain := *self.template
	plain.gateway = nil
	seal, err := newHarnessSeal(self.args, &plain, harnessInstallAdapters[self.args.Harness])
	return seal, &plain, err
}

// Prepare before the first write. A gateway added to an ordinary recorded Codex install
// leaves that install's stronger transaction and proof in place.
func (self *HarnessInstallPlan) prepareInstallEdits() (*harnessInstallEdits, error) {
	args := self.args
	if self.usesOwnership() {
		if self.template.gateway == nil {
			return nil, nil
		}
		path := filepath.Join(args.StateDirectory, harnessSealDirectoryName, harnessDomain(args.Harness).recordName())
		if _, err := os.Lstat(path); err == nil {
			return nil, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	seal, plain, err := self.plainSeal()
	if err != nil {
		return nil, err
	}
	digest, err := harnessInstallSealDigest(seal)
	if err != nil {
		return nil, err
	}
	prior, err := readHarnessInstallEdits(args, seal)
	if err != nil {
		return nil, err
	}
	previous := plain
	withoutDefault := func(_ string, content []byte) ([]byte, error) { return content, nil }
	if prior != nil && prior.Seal != digest {
		old, err := readHarnessSeal(seal.path(args.StateDirectory), args.Ingest.HarnessConfigByteCount)
		if err == nil && old.Harness == seal.Harness && old.Home == seal.Home && old.ProjectDirectory == seal.ProjectDirectory && old.Instance == seal.Instance {
			hashes := NewHarnessConfigHashes(&HarnessConfigHashesArgs{StateDirectory: args.StateDirectory, Ingest: args.Ingest})
			if priorTemplate, err := hashes.templateOf(old); err == nil {
				priorTemplate.gateway = nil
				previous = priorTemplate
			}
			if old.Gateway != nil && old.Gateway.Default {
				withoutDefault = func(path string, content []byte) ([]byte, error) {
					return harnessWithoutGatewayDefault(old, path, content, args)
				}
			}
		}
	}
	next := &harnessInstallEdits{Seal: digest, Config: map[string]harnessConfigOwner{}, Skills: map[string]string{}}
	for _, file := range self.Files {
		if file.file == nil {
			continue
		}
		if _, ok := file.file.kind.(*harnessSkillFile); ok {
			if !file.Remove && (file.Changed() || prior != nil && prior.Skills[file.Path] == harnessWrittenSkill(file.After)) {
				next.Skills[file.Path] = harnessWrittenSkill(file.After)
			}
			continue
		}
		if !slices.ContainsFunc(seal.Files, func(entry *HarnessSealFile) bool { return entry.Path == file.Path }) {
			continue
		}
		base, created := file.Before, !file.Existed
		if prior != nil {
			if owner, ok := prior.Config[file.Path]; ok && file.Existed {
				if !file.Changed() || prior.Seal == digest && self.template.gateway != nil {
					next.Config[file.Path] = owner
					continue
				}
				before, err := withoutDefault(file.Path, file.Before)
				if err != nil {
					return nil, err
				}
				if original, err := owner.undo(file.file, before, previous, args.Ingest); err == nil {
					base, created = original, owner.Created && !bytes.Equal(original, before)
				}
			}
		}
		after := file.After
		if self.template.gateway != nil {
			after, err = harnessApplyTemplate(file.file, base, plain, args.Ingest)
			if err != nil {
				return nil, err
			}
		}
		owner, ok := harnessRecordConfig(file.file, created, base, after, plain, args.Ingest)
		if ok {
			next.Config[file.Path] = owner
		}
	}
	next.SkillDirectories, err = self.priorSkillDirectories(prior)
	return next, err
}

// content, the file at path as an install with the gateway's default left it, as that install without the default would
// have: the plain insertions are only found again in what they were made in.
func harnessWithoutGatewayDefault(seal *HarnessSeal, path string, content []byte, args *HarnessInstallArgs) ([]byte, error) {
	adapter, ok := harnessInstallAdapters[seal.Harness].(harnessGatewayDefaultAdapter)
	if !ok {
		return content, nil
	}
	replaced, err := readHarnessGatewayReplaced(args.StateDirectory, seal.Harness, args.Ingest.HarnessConfigByteCount)
	if err != nil || replaced == nil || replaced.Path != path {
		return content, err
	}
	return adapter.gatewayRestore(content, replaced, args.Ingest.HarnessConfigDepthCount)
}

// Publish only after the confirmed files were written. Do not disturb an identical record.
func (self *HarnessInstallPlan) publishInstallEdits(record *harnessInstallEdits) error {
	if record == nil {
		return nil
	}
	if len(self.skillDirectories) != 0 {
		if record.SkillDirectories == nil {
			record.SkillDirectories = map[string]harnessFileIdentity{}
		}
		maps.Copy(record.SkillDirectories, self.skillDirectories)
	}
	path := harnessInstallEditsPath(self.Seal, self.args.StateDirectory)
	content, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if int64(len(content)) > self.args.Ingest.HarnessConfigByteCount {
		return harnessConfigError("configuration edit record too large")
	}
	if err := harnessCheckSkillPath(path); err != nil {
		return err
	}
	before, _, exists, err := harnessReadFile(path, self.args.Ingest)
	if err != nil || exists && bytes.Equal(before, content) {
		return err
	}
	var check func() error
	if self.project != nil {
		check = self.project.check
	}
	return harnessWriteFileIn(nil, path, content, 0o600, true, check)
}
