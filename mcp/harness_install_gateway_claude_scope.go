//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Claude's gateway overlay belongs to the confirmed install as one whole file.
// It cannot use the shared configuration writer's retry and merge behavior.

package mcp

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"

	"github.com/urnetwork/sidecar"
)

// Keep a private copy of the preview, independent of the public diff slices.
type claudeOverlayPlan struct {
	home                  string
	limit                 int64
	user, directory, file os.FileInfo
	before                []byte
}

// The refusal every overlay check gives, naming no path the person did not choose.
func claudeOverlayChanged() error {
	return harnessConfigError("the Claude gateway file or its directory changed. Review the installation again")
}

// Open the approved home and .claude by identity. Only a confirmed first
// write may create a missing directory, with exclusive creation under home.
func (self *claudeOverlayPlan) parent(create bool) (*os.Root, error) {
	current, err := os.Lstat(self.home)
	if err != nil || !current.IsDir() || !os.SameFile(self.user, current) {
		return nil, claudeOverlayChanged()
	}
	root, err := openClaudeGatewayRoot(self.home)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(opened, self.user) {
		return nil, claudeOverlayChanged()
	}
	info, err := root.Lstat(".claude")
	if self.directory == nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, claudeOverlayChanged()
		}
		if !create {
			return nil, nil
		}
		if err := root.Mkdir(".claude", 0o700); err != nil {
			return nil, err
		}
		harnessInstallStep(ClaudeGatewaySettingsPath(self.home))
		info, err = root.Lstat(".claude")
		if err != nil || !info.IsDir() {
			return nil, claudeOverlayChanged()
		}
		self.directory = info
	}
	if err != nil || !info.IsDir() || !os.SameFile(info, self.directory) {
		return nil, claudeOverlayChanged()
	}
	parent, err := root.OpenRoot(".claude")
	if err != nil {
		return nil, err
	}
	actual, err := parent.Stat(".")
	if err != nil || !os.SameFile(actual, self.directory) {
		parent.Close()
		return nil, claudeOverlayChanged()
	}
	return parent, nil
}

// The same private regular file, mode and bytes must survive every check.
// A symlink is never a valid entry even if it points within the same home.
func (self *claudeOverlayPlan) snapshot(parent *os.Root) (os.FileInfo, []byte, error) {
	if parent == nil {
		return nil, nil, nil
	}
	info, err := parent.Lstat(claudeGatewayOverlayName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() <= 0 || info.Size() > self.limit {
		return nil, nil, claudeOverlayChanged()
	}
	data, ok := readCheckedClaudeGatewayFile(parent, claudeGatewayOverlayName, info, self.limit)
	if !ok {
		return nil, nil, claudeOverlayChanged()
	}
	return info, data, nil
}

// The overlay as it stands under home: home's and .claude's identities and the file's bytes, for every later check.
func previewClaudeOverlay(home string, ingest *sidecar.SidecarIngestSettings) (*claudeOverlayPlan, error) {
	if !filepath.IsAbs(home) || ingest == nil {
		return nil, claudeOverlayChanged()
	}
	user, err := os.Lstat(home)
	if err != nil || !user.IsDir() {
		return nil, claudeOverlayChanged()
	}
	directory, err := os.Lstat(filepath.Join(home, ".claude"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	plan := &claudeOverlayPlan{home: home, user: user, directory: directory, limit: ingest.HarnessConfigByteCount}
	parent, err := plan.parent(false)
	if err != nil {
		return nil, err
	}
	if parent != nil {
		defer parent.Close()
	}
	plan.file, plan.before, err = plan.snapshot(parent)
	if err != nil {
		return nil, err
	}
	return plan, nil
}

// Use the captured bytes for the diff, never a second unanchored read.
func (self *claudeOverlayPlan) read(path string, ingest *sidecar.SidecarIngestSettings) ([]byte, os.FileMode, bool, error) {
	if path != ClaudeGatewaySettingsPath(self.home) {
		return harnessReadFile(path, ingest)
	}
	if self.file == nil {
		return nil, 0, false, nil
	}
	return bytes.Clone(self.before), self.file.Mode().Perm(), true, nil
}

// Refuses unless home, .claude and the overlay are still the ones previewed, the file's bytes, mode and time unchanged.
func (self *claudeOverlayPlan) check() error {
	parent, err := self.parent(false)
	if err != nil {
		return err
	}
	if parent != nil {
		defer parent.Close()
	}
	info, content, err := self.snapshot(parent)
	if err != nil {
		return err
	}
	if (info == nil) != (self.file == nil) || !bytes.Equal(content, self.before) {
		return claudeOverlayChanged()
	}
	if info != nil && (!os.SameFile(self.file, info) || self.file.Mode() != info.Mode() || !self.file.ModTime().Equal(info.ModTime())) {
		return claudeOverlayChanged()
	}
	return nil
}

// Pin a newly created parent before any of the ordinary settings are written.
func (self *claudeOverlayPlan) begin() error {
	if err := self.check(); err != nil {
		return err
	}
	parent, err := self.parent(true)
	if err != nil {
		return err
	}
	defer parent.Close()
	return self.check()
}

// Writes the rendering over the previewed overlay, or creates it exclusively where none stood, checked at the rename.
func (self *claudeOverlayPlan) write(file *HarnessFilePlan, template *harnessTemplate) error {
	expected, err := claudeGatewaySettings(template)
	if err != nil {
		return err
	}
	if file.Path != ClaudeGatewaySettingsPath(self.home) || file.Existed != (self.file != nil) || !bytes.Equal(file.Before, self.before) || !bytes.Equal(file.After, expected) {
		return claudeOverlayChanged()
	}
	parent, err := self.parent(false)
	if err != nil || parent == nil {
		return claudeOverlayChanged()
	}
	defer parent.Close()
	if err := self.check(); err != nil {
		return err
	}
	if !file.Changed() {
		return nil
	}
	// A new name must still be absent at the actual publication operation.
	if err := harnessPublishFile(parent, claudeGatewayOverlayName, expected, 0o600, true, self.check, self.file == nil); err != nil {
		return err
	}
	info, data, err := self.snapshot(parent)
	if err != nil || info == nil || !bytes.Equal(data, expected) {
		return claudeOverlayChanged()
	}
	self.file, self.before = info, data
	return self.check()
}

// Removes the previewed overlay, refused where it changed since the plan.
func (self *claudeOverlayPlan) remove(file *HarnessGatewayFilePlan) error {
	if !file.Remove || !file.Existed || file.Path != ClaudeGatewaySettingsPath(self.home) || self.file == nil || !bytes.Equal(self.before, file.Before) {
		return claudeOverlayChanged()
	}
	parent, err := self.parent(false)
	if err != nil || parent == nil {
		return claudeOverlayChanged()
	}
	defer parent.Close()
	if err := self.check(); err != nil {
		return err
	}
	if err := parent.Remove(claudeGatewayOverlayName); err != nil {
		return err
	}
	self.file, self.before = nil, nil
	return self.check()
}
