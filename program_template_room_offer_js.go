//go:build js && !ios_extension && !sidecar_http

package sidecar

// A page's core installs no template: the parts that do aren't in it (program_template_room_offer.go).
func (self *Sidecar) TemplatesProvided() bool {
	return false
}
