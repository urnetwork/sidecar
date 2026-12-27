//go:build js && !sidecar_page && !ios_extension && !sidecar_http

package sidecar

import "context"

// The website's small core has no rooms: one provider serves every repository.
func (self *programTemplateSession) at(repository string) ProgramTemplateProvider {
	return self.provider
}

// None.
func (self *programTemplateSession) createPrice(ctx context.Context) (uint64, error) {
	return 0, nil
}
