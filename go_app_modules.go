//go:build !ios_extension && !sidecar_http

package sidecar

import "context"

// A session for the module downloads of a Go app's build (DESIGN-COMPUTE.md §58.3, Q-WASM-7): the way out that the
// network's policy gives a web fetch now, with the same checks of every address, or the fetch's own refusal. The caller
// closes it. goapp's SessionModuleFetcher reads through it. The device's count of web fetches doesn't cover a build's
// downloads, which go to Go's module proxy alone.
func (self *Sidecar) OpenGoModuleSession(ctx context.Context) (FetchSession, error) {
	route, err := self.FetchRoute()
	if err != nil {
		return nil, err
	}
	return self.fetchSessionOpener(route)(ctx)
}
