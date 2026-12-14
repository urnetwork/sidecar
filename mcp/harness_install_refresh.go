//go:build !js && !ios && !android && !sdk_mobile_bind

// Bounded file readers needed by the install and ownership checks.
package mcp

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

func openHarnessSkillStatusRoot(directory string) (*os.Root, error) {
	if !os.IsPathSeparator(directory[len(directory)-1]) {
		directory += string(filepath.Separator)
	}
	return os.OpenRoot(directory)
}

// Checks each component without following a symlink. The root also enforces containment during later opens.
func harnessSkillStatusFile(root *os.Root, relative string) os.FileInfo {
	parts := strings.Split(relative, string(filepath.Separator))
	var info os.FileInfo
	var path string
	for i, part := range parts {
		path = filepath.Join(path, part)
		component, err := root.Lstat(path)
		if err != nil || component.Mode()&os.ModeSymlink != 0 || i < len(parts)-1 && !component.IsDir() {
			return nil
		}
		info = component
	}
	return info
}

func harnessSkillStatusRead(root *os.Root, relative string, maxByteCount int64) ([]byte, bool) {
	before := harnessSkillStatusFile(root, relative)
	if before == nil || !before.Mode().IsRegular() || before.Size() > maxByteCount {
		return nil, false
	}
	return readCheckedHarnessSkillFile(root, relative, before, maxByteCount)
}

// Reads a bounded regular handle and requires the original directory entry to still identify it.
func readCheckedHarnessSkillFile(root *os.Root, relative string, before os.FileInfo, maxByteCount int64) ([]byte, bool) {
	file, err := openHarnessSkillStatusFile(root, relative)
	if err != nil {
		return nil, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) || info.Size() > maxByteCount {
		return nil, false
	}
	limit := io.LimitedReader{R: file, N: maxByteCount}
	content, err := io.ReadAll(&limit)
	if err != nil {
		return nil, false
	}
	if limit.N == 0 {
		var extra [1]byte
		if count, err := file.Read(extra[:]); count != 0 || err != io.EOF {
			return nil, false
		}
	}
	after := harnessSkillStatusFile(root, relative)
	if after == nil || !os.SameFile(info, after) || after.Size() != int64(len(content)) || !after.ModTime().Equal(info.ModTime()) {
		return nil, false
	}
	return content, true
}
