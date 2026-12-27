//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import "context"

// Which provider serves a repository. The rooms of the person's agents' enclave (program_template_room_provider.go)
// work on the member's own repositories on evs, which are named by their id. One on a git host is the product's own
// provider's (program_template_native.go): it reads and writes through the person's connection there. What names neither
// goes there too, since that one says why.

// The provider of one repository.
func (self *programTemplateSession) at(repository string) ProgramTemplateProvider {
	if self.rooms() == nil || !self.host.native.available() {
		return self.provider
	}
	if _, err := templateRepositoryId(repository); err == nil {
		return self.provider
	}
	return self.host.native
}

// The device's rooms, nil where another source serves.
func (self *programTemplateSession) rooms() *templateRoomProvider {
	source, ok := self.provider.(interface{ templates() *templateRoomProvider })
	if !ok {
		return nil
	}
	return source.templates()
}

// What the least enclave costs an hour, for the plan of a repository on a git host while the person has none for agents;
// 0 where none can be made now. The plan waits for an enclave either way.
func (self *programTemplateSession) createPrice(ctx context.Context) uint64 {
	rooms := self.rooms()
	if rooms == nil {
		return 0
	}
	price, err := rooms.templateCreatePrice(ctx)
	if err != nil {
		return 0
	}
	return price
}
