//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import (
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/urnetwork/sidecar"
)

// Reconstruct only known locations. A historical release may list a skill no
// longer selected for the current tier, including a disabled service.
func harnessUninstallSkillFiles(directory string) []*harnessFile {
	names := []string{}
	for name := range sidecar.DefaultSkillSettings().WordCounts {
		names = append(names, name)
	}
	slices.Sort(names)
	var files []*harnessFile
	for _, name := range names {
		files = append(files, &harnessFile{
			path: filepath.Join(directory, harnessSkillsDirectoryName, name, harnessSkillFileName),
			kind: &harnessSkillFile{skill: name},
		})
	}
	return files
}

func uninstallSkillRecordPath(args *HarnessUninstallArgs) string {
	return harnessSkillRecordPath(&HarnessSeal{Harness: args.Harness}, args.StateDirectory)
}

// The config seal cannot grant ownership of plain skills. Match the separate
// inventory against the witnessed install and retire it only after completion.
func planCheckSkillInventory(state *os.Root, args *HarnessUninstallArgs, owner *harnessInstallOwnership, retire bool) error {
	if owner.Registration != "" {
		return nil
	}
	path := uninstallSkillRecordPath(args)
	if err := harnessCheckSkillPath(path); err != nil {
		return err
	}
	relative, err := harnessRelativePath(args.StateDirectory, path)
	if err != nil {
		return err
	}
	content, _, err := readOwnedInstallFile(state, relative, args.Ingest)
	complete := owner.Uninstalling != nil && owner.Uninstalling.Complete
	if errors.Is(err, os.ErrNotExist) && (owner.Inventory == "" || complete) {
		return nil
	}
	if err != nil || owner.Inventory == "" || harnessWrittenSkill(content) != owner.Inventory {
		return harnessConfigError("skill inventory does not match this install at %s", path)
	}
	if retire && complete {
		return harnessRemoveInstalledFile(state, relative)
	}
	return nil
}
