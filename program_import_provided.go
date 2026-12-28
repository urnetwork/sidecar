//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

// Whether this device can import a skill, a pack or a file now: the source of its enclaves hosts imports, and the signed
// policy says which skills the image of a new room holds (EnclaveRoomImagePin.Imports). Before Get is offered an app
// asks this alone (EnclaveProviderAnswer), so none offers one that would be refused for want of such an image. It
// contacts no one, and says nothing of whether a provider answers.
func (self *Sidecar) ImportsProvided() bool {
	if self == nil {
		return false
	}
	provider, err := self.programImportServices()
	return err == nil && provider != nil
}
