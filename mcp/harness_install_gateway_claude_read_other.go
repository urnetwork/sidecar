//go:build !unix && !js && !ios && !android && !sdk_mobile_bind

package mcp

import "os"

// Opens relative under root for reading; this platform has no FIFO to stall the open.
func openClaudeGatewayFile(root *os.Root, relative string) (*os.File, error) {
	return root.Open(relative)
}
