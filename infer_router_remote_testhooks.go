//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The remote half of the sidecar_testhooks router seam (infer_router_testhooks.go; DESIGN-COMPUTE §6.3, §6.4, §18):
// INFER's own router over a broker catalog answer, a verified compute policy and remote paths a test gives, so a test's
// model is a remote model the catalog lists as a Sidecar's router lists one. Each entry joins the newest verified policy
// (infer_catalog_remote.go), which gives it its label, its pin and its Harness mode; the checks read the test's sources;
// and a Harness call is admitted under the selection its context was built from, then sent on its kind's path. A test
// signs its policy with computetest.FakeComputePolicy's keys and verifies it through the test verifier, so only a
// verified policy picks a mode, as on a Sidecar. Only the sidecar_testhooks build has it (§22.4).

package sidecar

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// What NewInferRemoteRouterForTest builds on.
type InferRemoteRouterForTestArgs struct {
	// The local view, its engine, the clock, the log and the checks' sources, as NewInferRouterForTest takes them. A
	// remote call passes the checks only where Sources wires every remote source.
	Router *InferRouterForTestArgs
	// Required: GET compute/v1/catalog's answer, the broker's, at each fetch.
	Catalog func(ctx context.Context) (*protocol.InferCatalogAnswer, error)
	// Required: the newest verified compute policy while it is current, which the catalog's entries join; an error
	// with none. The checks read the policy from Router.Sources.Policy, which a test keeps the same.
	Policy func() (*ComputePolicy, error)
	// The paths by kind, tee or direct; a kind with none answers model_refused.
	Paths map[InferCatalogKind]InferRemotePath
	// Background catalog fetches end with it; nil takes context.Background.
	Ctx context.Context
}

// event as a shipped remote path emits it for the call it drew requestId for (§6.8): the attestation, a direct call's
// start and the usage carry that id, by which the call's record names its charge. A scripted path of another package names
// its call so.
func InferEventOfRequestForTest(event *InferEvent, requestId Id) *InferEvent {
	named := *event
	switch event.Kind {
	case InferEventStart, InferEventAttestation:
		named.requestId = requestId
	case InferEventUsage:
		usage := *event.Usage
		usage.requestId = requestId
		named.Usage = &usage
	}
	return &named
}

// The broker's catalog as a test's function gives it.
type inferCatalogFetcherForTest func(ctx context.Context) (*protocol.InferCatalogAnswer, error)

// See inferCatalogFetcher.
func (self inferCatalogFetcherForTest) FetchCatalog(ctx context.Context) (*protocol.InferCatalogAnswer, error) {
	return self(ctx)
}

// INFER's router over args, as the file header says.
func NewInferRemoteRouterForTest(args *InferRemoteRouterForTestArgs) (InferRouter, error) {
	if args == nil || args.Router == nil || args.Router.Manifest == nil || args.Catalog == nil || args.Policy == nil {
		return nil, errors.New("remote inference router for a test: a manifest, a catalog and the policy")
	}
	settings := args.Router.Settings
	if settings == nil {
		settings = DefaultInferSettings()
	}
	sources := args.Router.Sources
	if sources == nil {
		sources = &InferCheckSources{}
	}
	ctx := args.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	catalog, err := newInferRemoteCatalog(&inferRemoteCatalogArgs{
		Ctx:      ctx,
		Fetcher:  inferCatalogFetcherForTest(args.Catalog),
		Policy:   args.Policy,
		Settings: settings,
		Clock:    args.Router.Clock,
		Log:      args.Router.Log,
	})
	if err != nil {
		return nil, err
	}
	paths := &inferRemotePaths{paths: map[InferCatalogKind]InferRemotePath{}, errs: map[InferCatalogKind]error{}}
	for kind, path := range args.Paths {
		if (kind != InferCatalogKindTee && kind != InferCatalogKindDirect) || path == nil {
			return nil, fmt.Errorf("remote inference router for a test: no remote path of kind %q", kind)
		}
		paths.paths[kind] = path
	}
	router, err := newInferRouter(&inferRouterArgs{
		Settings:      settings,
		Log:           args.Router.Log,
		Manifest:      args.Router.Manifest,
		RemotePaths:   paths,
		RemoteCatalog: catalog,
		Checker:       newInferSourceChecker(settings, sources, nil),
		Clock:         args.Router.Clock,
	})
	if err != nil {
		return nil, err
	}
	router.setLocalEngine(args.Router.Engine)
	return router, nil
}
