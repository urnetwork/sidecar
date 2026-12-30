//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
)

// Opens possible hits of this control session's searches as reads and says which hold the query (search_verify.go):
// `ur search --verify fetch`'s method. Its row puts the content guard over the call, so a harness's shell opens what the
// agent's own file tools may open and no more, by the same refusals, marks and taint.
const DaemonMethodSearchVerify = "search.verify"

// search.verify's params: the hits, by the ids search gave on this session, and their network.
type DaemonSearchVerifyParams struct {
	SearchVerifyArgs
	Network string `json:"network,omitempty"`
}

// The method, over the search methods' own sessions, credentials and taint.
func daemonSearchVerifyMethod(backends *DaemonSearchBackends, envOf func(*DaemonCall) (*SearchTools, *SearchToolEnv, error),
	matcherOf func(*DaemonCall, *SearchToolEnv) error) *DaemonMethod {
	openDocument := backends.openDocument
	if openDocument == nil {
		openDocument = func(ctx context.Context, sidecar *Sidecar, tools *SearchTools, ref *SearchHitRef) (*searchOpenedText, error) {
			return sidecar.openSearchDocument(ctx, tools, ref)
		}
	}
	return &DaemonMethod{Name: DaemonMethodSearchVerify, Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		params := &DaemonSearchVerifyParams{}
		decoder := json.NewDecoder(bytes.NewReader(call.Params))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(params); err != nil {
			return nil, ErrSearchToolArguments
		}
		tools, env, err := envOf(call)
		if err != nil {
			return nil, err
		}
		if err := matcherOf(call, env); err != nil {
			return nil, err
		}
		return tools.Verify(ctx, env, &params.SearchVerifyArgs, func(ctx context.Context, ref *SearchHitRef) (*searchOpenedText, error) {
			return openDocument(ctx, call.Sidecar, tools, ref)
		})
	}}
}
