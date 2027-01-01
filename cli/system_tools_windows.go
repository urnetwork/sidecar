package cli

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

const urSystemToolSuffix = ".exe"

// Windows' own folder, which Windows names itself. None where it doesn't, and then no tool is found.
func urSystemToolFolders() []string {
	folder, err := windows.GetSystemDirectory()
	if err != nil {
		return nil
	}
	return []string{folder}
}

func urSystemToolEnvironment() []string {
	environment := []string{}
	for _, folder := range urSystemToolFolders() {
		environment = append(environment, "PATH="+folder, "SystemRoot="+filepath.Dir(folder), "windir="+filepath.Dir(folder))
	}
	return environment
}

// Only administrators can change what is in Windows' own folder.
func urSystemToolCheck(path string) error {
	_, err := os.Stat(path)
	return err
}
