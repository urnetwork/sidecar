//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// A project install's rooted filesystem scope, from the preview's reads through the confirmed writes.

package mcp

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/urnetwork/sidecar"
)

// The project and every destination ancestor opened during the plan, with nil entries for missing directories.
type harnessInstallProject struct {
	path        string
	root        *os.Root
	info        os.FileInfo
	directories map[string]*harnessProjectDirectory
	files       map[string]*harnessProjectLink
}

// An ancestor's directory handle and its entry at the project-relative name.
type harnessProjectDirectory struct {
	root  *os.Root
	info  os.FileInfo
	entry os.FileInfo
}

// An existing link and its pinned target, nil where the link was dangling inside the project.
type harnessProjectLink struct {
	target string
	file   *os.File
	info   os.FileInfo
}

// Opens the project directory that will supply both the preview and the write.
func openHarnessInstallProject(path string) (*harnessInstallProject, error) {
	root, err := openHarnessSkillStatusRoot(path)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	return &harnessInstallProject{
		path:        path,
		root:        root,
		info:        info,
		directories: map[string]*harnessProjectDirectory{},
		files:       map[string]*harnessProjectLink{},
	}, nil
}

// Releases the project and its pinned directory and link identities.
func (self *harnessInstallProject) close() {
	if self.root == nil {
		return
	}
	for _, link := range self.files {
		if link != nil && link.file != nil {
			link.file.Close()
		}
	}
	for _, directory := range self.directories {
		if directory != nil {
			directory.root.Close()
		}
	}
	self.root.Close()
	self.root = nil
}

// Names a planned file relative to the project, so a renderer cannot direct a write to another tree.
func (self *harnessInstallProject) relative(path string) (string, error) {
	relative, err := filepath.Rel(self.path, path)
	if err != nil || !filepath.IsLocal(relative) || relative == "." {
		return "", harnessConfigError("an install file is outside the project")
	}
	return relative, nil
}

// Pins each existing ancestor and records where an ancestor did not yet exist.
func (self *harnessInstallProject) rememberDirectories(path string) error {
	if _, known := self.directories[path]; known || path == "." {
		return nil
	}
	if err := self.rememberDirectories(filepath.Dir(path)); err != nil {
		return err
	}
	entry, err := self.root.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		self.directories[path] = nil
		return nil
	}
	if err != nil {
		return err
	}
	root, err := self.root.OpenRoot(path + string(filepath.Separator) + ".")
	if err != nil {
		return err
	}
	info, err := root.Stat(".")
	if err != nil {
		root.Close()
		return err
	}
	self.directories[path] = &harnessProjectDirectory{root: root, info: info, entry: entry}
	return nil
}

// Lets go of a directory about to be removed, which the later checks would miss otherwise.
func (self *harnessInstallProject) forgetDirectory(path string) error {
	relative, err := self.relative(path)
	if err != nil {
		return err
	}
	if directory := self.directories[relative]; directory != nil {
		directory.root.Close()
	}
	delete(self.directories, relative)
	return nil
}

// Pins a link's meaning before reading its contents. A plain or absent file needs no link identity.
func (self *harnessInstallProject) rememberFile(path string) error {
	info, err := self.root.Lstat(path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && info.Mode()&os.ModeSymlink == 0) {
		self.files[path] = nil
		return nil
	}
	if err != nil {
		return err
	}
	target, err := self.root.Readlink(path)
	if err != nil {
		return err
	}
	targetInfo, err := self.root.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		self.files[path] = &harnessProjectLink{target: target}
		return nil
	}
	if err != nil {
		return err
	}
	if !targetInfo.Mode().IsRegular() {
		return harnessConfigError("not a regular file")
	}
	file, err := openHarnessSkillStatusFile(self.root, path)
	if err != nil {
		return err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(targetInfo, opened) {
		file.Close()
		return harnessConfigError("a project file's link changed during install")
	}
	self.files[path] = &harnessProjectLink{target: target, file: file, info: opened}
	return nil
}

// Checks that the approved project path and its destination directories still resolve to their original identities.
func (self *harnessInstallProject) checkDirectories() error {
	if self.root == nil {
		return os.ErrClosed
	}
	info, err := os.Stat(self.path)
	if err != nil || !os.SameFile(self.info, info) {
		return harnessConfigError("the project directory changed during install")
	}
	for path, directory := range self.directories {
		entry, err := self.root.Lstat(path)
		if directory == nil && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || directory == nil || !os.SameFile(directory.entry, entry) || directory.entry.Mode().Type() != entry.Mode().Type() {
			return harnessConfigError("a project directory changed during install")
		}
		info, err := self.root.Stat(path)
		if err != nil || !os.SameFile(directory.info, info) {
			return harnessConfigError("a project directory changed during install")
		}
	}
	return nil
}

// Checks a destination's link scope while allowing edits or replacement of an ordinary file at that name.
func (self *harnessInstallProject) fileInfo(path string) (os.FileInfo, error) {
	link := self.files[path]
	info, err := self.root.Lstat(path)
	if link == nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, harnessConfigError("a project install file is not a regular file")
		}
		return info, nil
	}
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return nil, harnessConfigError("a project file's link changed during install")
	}
	target, err := self.root.Readlink(path)
	if err != nil || target != link.target {
		return nil, harnessConfigError("a project file's link changed during install")
	}
	info, err = self.root.Stat(path)
	if link.info == nil && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || link.info == nil || !os.SameFile(link.info, info) {
		return nil, harnessConfigError("a project file's link changed during install")
	}
	return info, nil
}

// Checks every planned destination before any write and again before the seal.
func (self *harnessInstallProject) check() error {
	if err := self.checkDirectories(); err != nil {
		return err
	}
	for path := range self.files {
		if _, err := self.fileInfo(path); err != nil {
			return err
		}
	}
	return nil
}

// Reads from the project root and checks that the file opened is the one checked at its recorded name.
func (self *harnessInstallProject) readFile(path string, ingest *sidecar.SidecarIngestSettings) ([]byte, os.FileMode, bool, error) {
	relative, err := self.relative(path)
	if err != nil {
		return nil, 0, false, err
	}
	if _, known := self.files[relative]; !known {
		if err := self.rememberDirectories(filepath.Dir(relative)); err != nil {
			return nil, 0, false, err
		}
		if err := self.rememberFile(relative); err != nil {
			return nil, 0, false, err
		}
	}
	if err := self.checkDirectories(); err != nil {
		return nil, 0, false, err
	}
	return harnessReadFileWithOpen(relative, ingest, func(name string) (*os.File, error) {
		info, err := self.fileInfo(name)
		if err != nil {
			return nil, err
		}
		if info == nil {
			return nil, os.ErrNotExist
		}
		file, err := openHarnessSkillStatusFile(self.root, name)
		if err != nil {
			return nil, err
		}
		opened, err := file.Stat()
		if err != nil || !os.SameFile(info, opened) {
			file.Close()
			return nil, harnessConfigError("a project install file changed while opening it")
		}
		return file, nil
	})
}

// Makes directories that were missing in the plan, one name at a time under their pinned parent.
func (self *harnessInstallProject) directoryForWrite(path string) (*os.Root, error) {
	if path == "." {
		return self.root, nil
	}
	if directory := self.directories[path]; directory != nil {
		return directory.root, nil
	}
	parent, err := self.directoryForWrite(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	name := filepath.Base(path)
	if err := parent.Mkdir(name, 0o755); err != nil {
		return nil, err
	}
	harnessInstallStep(path)
	info, err := parent.Lstat(name)
	if err != nil || !info.IsDir() {
		return nil, harnessConfigError("a project directory changed during install")
	}
	directory, err := parent.OpenRoot(name + string(filepath.Separator) + ".")
	if err != nil {
		return nil, err
	}
	opened, err := directory.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		directory.Close()
		return nil, harnessConfigError("a project directory changed during install")
	}
	self.directories[path] = &harnessProjectDirectory{root: directory, info: opened, entry: info}
	return directory, nil
}

// Writes by a temporary rename in the pinned destination directory.
func (self *harnessInstallProject) writeFile(path string, content []byte, mode os.FileMode, private bool) error {
	relative, err := self.relative(path)
	if err != nil {
		return err
	}
	if err := self.check(); err != nil {
		return err
	}
	destination := relative
	if link := self.files[relative]; link != nil {
		// Resolve inside the pinned root. A dangling link cannot establish an approved file identity.
		if link.info == nil {
			return harnessConfigError("a project file link has no target")
		}
		base, err := filepath.EvalSymlinks(self.path)
		if err != nil {
			return err
		}
		final, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		destination, err = harnessRelativePath(base, final)
		if err != nil {
			return err
		}
		info, err := self.root.Lstat(destination)
		if err != nil || !os.SameFile(info, link.info) {
			return harnessConfigError("a project file's target changed during install")
		}
		if err := self.rememberDirectories(filepath.Dir(destination)); err != nil {
			return err
		}
	}
	parent, err := self.directoryForWrite(filepath.Dir(destination))
	if err != nil {
		return err
	}
	if err := self.check(); err != nil {
		return err
	}
	if err := harnessWriteFileIn(parent, filepath.Base(destination), content, mode, private, self.check); err != nil {
		return err
	}
	if link := self.files[relative]; link != nil {
		if link.file != nil {
			link.file.Close()
		}
		return self.rememberFile(relative)
	}
	return nil
}
