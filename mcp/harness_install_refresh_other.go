//go:build !unix && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

package mcp

import "os"

func openHarnessSkillStatusFile(root *os.Root, relative string) (*os.File, error) {
	return root.Open(relative)
}
