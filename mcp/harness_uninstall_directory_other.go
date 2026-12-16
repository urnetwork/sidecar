//go:build !darwin && !linux && !windows && !js && !ios && !android && !sdk_mobile_bind

package mcp

import "os"

func localSkillDirectoryIdentity(*os.File, os.FileInfo) (harnessFileIdentity, error) {
	return harnessFileIdentity{}, nil
}
