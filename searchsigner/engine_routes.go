// The signer's routes (DESIGN-COMPUTE §14.2's Search signer row, §21.5; CSRV-M13-01): the design table of the API
// only the broker reaches, and the registry SRCH's files fill. Each route is POST on a path of the signer's own
// (api.go names the paths, the broker's SearchSignerClient calls them); an area registers the handler that serves a
// path from its own file's init through registerSearchSignerRoutes, and a design route nothing registered answers 503
// not_built behind the mTLS handshake, listed in searchSignerRouteUnbuilt, which a test holds.

package searchsigner

import (
	"fmt"
	"net/http"
	"slices"
)

// One of the signer's routes.
type searchSignerRouteDesign struct {
	path string
	// the plan task whose file registers its handler
	owner string
}

// The signer's API (api.go's header): every route POST, its body deterministic protobuf.
var searchSignerRouteDesigns = []*searchSignerRouteDesign{
	{path: SearchSignerSignPath, owner: "SRCH-M13-03"},
	{path: SearchSignerReportsPath, owner: "SRCH-M13-04"},
	{path: SearchSignerAnswersPath, owner: "SRCH-M13-04"},
	{path: SearchSignerDayPath, owner: "SRCH-M13-04"},
	{path: SearchSignerOperatorStopPath, owner: "GAMMA-M12-16"},
}

// The design routes no area has registered yet, which TestSearchSignerRoutesAreRegisteredOrUnbuilt holds to the
// registry: an area removes its line when it registers. SRCH-M13-03 and -04 serve all four (engine.go registers them).
var searchSignerRouteUnbuilt = []string{}

// What serves a route over the started signer.
type SearchSignerRouteHandler func(signer *SearchSigner) http.Handler

// The registered handlers by path. Written only from init, before any engine runs.
var searchSignerRouteHandlers = map[string]SearchSignerRouteHandler{}

// Registers handler for each of paths. Call it from the init of the area's own file. A path that is no design
// route, a nil handler, or a second registration under one path panics.
func registerSearchSignerRoutes(handler SearchSignerRouteHandler, paths ...string) {
	if handler == nil {
		panic("searchsigner: routes registered with no handler")
	}
	for _, path := range paths {
		if searchSignerRoute(path) == nil {
			panic(fmt.Sprintf("searchsigner: %q is no route of the signer's", path))
		}
		if _, taken := searchSignerRouteHandlers[path]; taken {
			panic(fmt.Sprintf("searchsigner: route %s registered twice", path))
		}
		searchSignerRouteHandlers[path] = handler
	}
}

// The design route at path, nil for none.
func searchSignerRoute(path string) *searchSignerRouteDesign {
	index := slices.IndexFunc(searchSignerRouteDesigns, func(design *searchSignerRouteDesign) bool { return design.path == path })
	if index < 0 {
		return nil
	}
	return searchSignerRouteDesigns[index]
}
