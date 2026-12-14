//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// ur daemon's fetch method (DESIGN-COMPUTE §15.1's ur fetch, §22.8, §16.6's taint row; R-FETCH-3, D-FETCH-2,
// D-MCP-23, I-9; Q-FETCH-5; FETCH-M13-03): what `ur fetch <url> [--json]` calls, one fetch from the terminal on its
// call's network, as an agent's fetch leaves (Sidecar.FetchPage: the policy's fetch object, the Sidecar's egress, the
// fetcher's checks, robots.txt and caps). The cli registers the method with urDaemonMethodExtensions (cli/cmd_fetch.go).
// The caller is read from the peer's pid, which it cannot set:
//
//	url     the person's own, so §22.5's listed-URL rule does not apply; no run's count is taken either
//	caller  a caller whose pid cannot be read is refused before anything is fetched, so no untrusted text reaches a
//	        process whose harness cannot be told
//	taint   before the page returns, each run whose harness process is among the caller's ancestors is tainted,
//	        fsynced (Sidecar.TaintAncestorRuns), as ur search and ur calendar taint theirs (D-MCP-23), so a harness's
//	        shell gains nothing past its own fetch tools (Q-FETCH-5); a taint that fails withholds the page. A
//	        terminal outside every harness taints none
//	output  text: the header and the text (FetchRenderTerminal), every line printable; json: the whole FetchedPage,
//	        made terminal-safe; the daemon makes the exact bytes, which ur prints as they are
//
// Params are read strictly. URLs and pages are never logged (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// The method and the output's formats: identifiers.
const (
	DaemonMethodFetch     = "fetch"
	DaemonFetchFormatText = "text"
	DaemonFetchFormatJson = "json"
)

var (
	// The params do not decode, or the call names no network's sidecar: the text names nothing they held.
	ErrDaemonFetchParams = errors.New("fetch: the params do not fit the method")
	// The caller's pid cannot be read, so whether a harness runs it cannot be told.
	ErrDaemonFetchCaller = errors.New("fetch: the caller's process cannot be read, so nothing is fetched")
	// A page the caller's runs could not be tainted for before it returns.
	ErrDaemonFetchWithheld = errors.New("fetch: the page is withheld")
)

// fetch's params: the URL and the output's form.
type DaemonFetchParams struct {
	Network string `json:"network,omitempty"`
	Url     string `json:"url"`
	// text, the default, or json.
	Format string `json:"format,omitempty"`
}

// fetch's answer: the output ur prints, exactly.
type DaemonFetchReply struct {
	Output string `json:"output"`
	// The page's status and whether a cap cut it, for a caller that reads them without parsing the output.
	Status    int  `json:"status,omitempty"`
	Truncated bool `json:"truncated,omitempty"`
}

// What the method acts through, for the call's Sidecar; each nil takes the Sidecar's own.
type DaemonFetchBackends struct {
	// One fetch as the network's policy has it: Sidecar.FetchPage.
	Fetch func(ctx context.Context, sidecar *Sidecar, rawUrl string) (*FetchedPage, error)
	// Taints, fsynced, each run of the network whose harness process is an ancestor of pid: Sidecar.TaintAncestorRuns.
	TaintAncestors func(ctx context.Context, sidecar *Sidecar, pid int) error
}

// What a fetched page prints in format: the terminal's text, or the page's JSON made terminal-safe.
func daemonFetchOutput(page *FetchedPage, format string) (string, error) {
	if format == DaemonFetchFormatJson {
		encoded, err := json.Marshal(page)
		if err != nil {
			return "", err
		}
		return string(HarnessJsonTerminalSafe(encoded)) + "\n", nil
	}
	return FetchRenderTerminal(page), nil
}

// The method over backends (see the file header). ur daemon's composition registers it.
func DaemonFetchMethods(backends *DaemonFetchBackends) []*DaemonMethod {
	if backends == nil {
		backends = &DaemonFetchBackends{}
	}
	fetch := backends.Fetch
	if fetch == nil {
		fetch = func(ctx context.Context, sidecar *Sidecar, rawUrl string) (*FetchedPage, error) {
			if sidecar == nil {
				return nil, fmt.Errorf("%w: no network's sidecar", ErrDaemonFetchParams)
			}
			return sidecar.FetchPage(ctx, rawUrl)
		}
	}
	taintAncestors := backends.TaintAncestors
	if taintAncestors == nil {
		taintAncestors = func(ctx context.Context, sidecar *Sidecar, pid int) error {
			if sidecar == nil {
				return errors.New("no network's sidecar holds the caller's runs")
			}
			return sidecar.TaintAncestorRuns(ctx, pid)
		}
	}
	return []*DaemonMethod{{
		Name:    DaemonMethodFetch,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			params := &DaemonFetchParams{}
			if err := decodeDaemonSocketParams(call, params); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrDaemonFetchParams, err)
			}
			if params.Url == "" {
				return nil, fmt.Errorf("%w: no url", ErrDaemonFetchParams)
			}
			if params.Format != "" && params.Format != DaemonFetchFormatText && params.Format != DaemonFetchFormatJson {
				return nil, fmt.Errorf("%w: format is text or json", ErrDaemonFetchParams)
			}
			// the pid the system reports for the socket's peer, never one the caller writes (§5.8)
			pid := 0
			if call.Hello != nil {
				pid = int(call.Hello.PeerPid)
			}
			if pid <= 0 {
				return nil, ErrDaemonFetchCaller
			}
			page, err := fetch(ctx, call.Sidecar, params.Url)
			if err != nil {
				return nil, err
			}
			output, err := daemonFetchOutput(page, params.Format)
			if err != nil {
				return nil, err
			}
			// taint before data (D-MCP-16, D-MCP-23): the caller's harness runs, before any of the page returns
			if err := taintAncestors(ctx, call.Sidecar, pid); err != nil {
				return nil, fmt.Errorf("%w: a run could not be tainted: %w", ErrDaemonFetchWithheld, err)
			}
			return &DaemonFetchReply{Output: output, Status: page.Status, Truncated: page.Truncated}, nil
		},
	}}
}
