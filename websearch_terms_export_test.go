//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"testing"
)

// The ways a search starts, each over searcher in place of the fixtures' own: the Harness's tool in a run, as the Bot
// calls it, MCP's surface, and the daemon's web_search method, which ur calls. Each makes one search and answers why
// none was made, an ask of the daemon's as its code.
func WebSearchWaysForTest(t *testing.T, searcher WebSearchSearcher) map[string]func() (ask *DaemonWebSearchAsk, err error) {
	t.Helper()
	world := newTestWebSearchToolWorld(t)
	world.tool.searcher = searcher
	daemon := newTestDaemonWebSearchWorld(t)
	daemon.tool.searcher = searcher
	return map[string]func() (*DaemonWebSearchAsk, error){
		"the Harness's tool": func() (*DaemonWebSearchAsk, error) {
			_, err := world.tool.Execute(harnessCallContext(context.Background(), world.call()), "call-1", []byte(testWebSearchToolArgs), nil)
			return nil, err
		},
		"MCP": func() (*DaemonWebSearchAsk, error) {
			_, err := world.tool.SearchSurface(context.Background(), &WebSearchSurfaceArgs{Surface: WebSearchSurfaceMcp, Queries: []string{"synthetic keyword query"}})
			return nil, err
		},
		"ur": func() (*DaemonWebSearchAsk, error) {
			reply, err := daemon.call(testDaemonWebSearchParams(), false, nil)
			if err != nil {
				return nil, err
			}
			return reply.Ask, nil
		},
	}
}
