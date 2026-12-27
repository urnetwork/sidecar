//go:build js && !sidecar_page && !ios_extension && !sidecar_http

package sidecar

// The website's small core installs no template: the parts that do are in ur.io's page Worker (program_template_room_offer.go).
func (self *Sidecar) TemplatesProvided() bool {
	return false
}
