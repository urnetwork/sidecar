//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The folders an install through the edits record makes for its skills (DESIGN-COMPUTE 38.14, D-SKILL-16): the record
// keeps the proof of each one ur itself made, and the uninstall takes it away once nothing is left in it.
package mcp

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// The folder that holds the skills' own folders, opened under the pinned project where there is one, and the name in it
// of path's skill. A link on the way to it is refused.
func (self *HarnessInstallPlan) openSkillsDirectory(path string) (*os.Root, string, error) {
	if err := self.checkSkillPath(path); err != nil {
		return nil, "", err
	}
	dir := filepath.Dir(path)
	if self.project == nil {
		root, err := openHarnessSkillStatusRoot(filepath.Dir(dir))
		return root, filepath.Base(dir), err
	}
	relative, err := self.project.relative(dir)
	if err != nil {
		return nil, "", err
	}
	root, err := self.project.root.OpenRoot(filepath.Dir(relative) + string(filepath.Separator) + ".")
	return root, filepath.Base(relative), err
}

// Whether path's skill still lies in the folder the record holds the proof of.
func (self *HarnessInstallPlan) sameSkillDirectory(path string, expected harnessFileIdentity) (bool, error) {
	root, name, err := self.openSkillsDirectory(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer root.Close()
	current, err := ordinarySkillDirectory(root, name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return current != nil && *current == expected, err
}

// Make the folder of a skill about to be written, and keep the proof of one that was not there. A folder found there is
// the person's, and one on a file system that tells no creation time stays with them too.
func (self *HarnessInstallPlan) makeSkillDirectory(path string) error {
	if err := self.checkSkillPath(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if self.project == nil {
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			return err
		}
		if err := os.Mkdir(dir, 0o700); errors.Is(err, os.ErrExist) {
			return nil
		} else if err != nil {
			return err
		}
	} else {
		relative, err := self.project.relative(dir)
		if err != nil {
			return err
		}
		if _, err := self.project.root.Lstat(relative); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, err := self.project.directoryForWrite(relative); err != nil {
			return err
		}
	}
	root, name, err := self.openSkillsDirectory(path)
	if err != nil {
		return err
	}
	defer root.Close()
	harnessSyncDirectory(root, ".")
	identity, err := ordinarySkillDirectory(root, name)
	if err != nil || identity == nil {
		return err
	}
	if self.skillDirectories == nil {
		self.skillDirectories = map[string]harnessFileIdentity{}
	}
	self.skillDirectories[dir] = *identity
	return nil
}

// The proofs of an earlier install that still hold, a skill's among them that this release no longer has.
func (self *HarnessInstallPlan) priorSkillDirectories(prior *harnessInstallEdits) (map[string]harnessFileIdentity, error) {
	if prior == nil || len(prior.SkillDirectories) == 0 {
		return nil, nil
	}
	args := self.args
	kept := map[string]harnessFileIdentity{}
	for _, directory := range args.Locations.skillDirectories(harnessInstallAdapters[args.Harness], args.Home, args.ProjectDirectory) {
		for _, file := range harnessUninstallSkillFiles(directory) {
			dir := filepath.Dir(file.path)
			identity, ok := prior.SkillDirectories[dir]
			if !ok {
				continue
			}
			same, err := self.sameSkillDirectory(file.path, identity)
			if err != nil {
				return nil, err
			}
			if same {
				kept[dir] = identity
			}
		}
	}
	return kept, nil
}

// The files' folders ur made in which nothing is left, by the record's proof. The paths are the adapter's, never the
// record's.
func (self *HarnessRemoval) emptySkillDirectories(files []*harnessFile) ([]*harnessFile, error) {
	var empty []*harnessFile
	for _, file := range files {
		identity, ok := self.edits.SkillDirectories[filepath.Dir(file.path)]
		if !ok {
			continue
		}
		same, err := self.files.sameSkillDirectory(file.path, identity)
		if err != nil {
			return nil, err
		}
		if !same {
			continue
		}
		root, name, err := self.files.openSkillsDirectory(file.path)
		if err != nil {
			return nil, err
		}
		entries, err := fs.ReadDir(root.FS(), name)
		root.Close()
		if err != nil {
			return nil, err
		}
		if len(entries) == 0 {
			empty = append(empty, file)
		}
	}
	return empty, nil
}

// Take away each folder ur made that its skill's removal emptied. A folder that holds anything, or is another one by
// now, stays: the removal itself refuses a folder something was put in since it was read.
func (self *HarnessRemoval) removeSkillDirectories() error {
	empty, err := self.emptySkillDirectories(self.skillFiles)
	if err != nil {
		return err
	}
	for _, file := range empty {
		root, name, err := self.files.openSkillsDirectory(file.path)
		if err != nil {
			return err
		}
		if project := self.files.project; project != nil {
			if err := project.forgetDirectory(filepath.Dir(file.path)); err != nil {
				root.Close()
				return err
			}
		}
		err = harnessRemoveInstalledFile(root, name)
		root.Close()
		if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return nil
}
