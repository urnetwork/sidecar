//go:build !ios_extension && !sidecar_http && (js || (!unix && !windows))

package sidecar

import "context"

// A page has no rg over the network's files.
func harnessGrepPlace(context.Context, *harnessGrepTool, *harnessGrepArgs) (*HarnessToolResult, error) {
	return nil, errHarnessNetworkPath
}
