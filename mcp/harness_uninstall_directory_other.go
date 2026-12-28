//go:build !darwin && !linux && !windows && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import "os"

func localSkillDirectoryIdentity(*os.File, os.FileInfo) (harnessFileIdentity, error) {
	return harnessFileIdentity{}, nil
}
