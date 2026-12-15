//go:build !unix && !js && !ios && !android && !sdk_mobile_bind

package mcp

import "os"

func openHarnessSkillStatusFile(root *os.Root, relative string) (*os.File, error) {
	return root.Open(relative)
}
