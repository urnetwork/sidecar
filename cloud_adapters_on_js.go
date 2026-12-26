//go:build js && sidecar_page && !ios_extension && !sidecar_http

package sidecar

// None: a page has no connection of its own to a cloud, and its settings name the program that has (CloudSettings.Host).
func (self *Sidecar) ownCloudAdapters() map[string]CloudAdapter {
	return map[string]CloudAdapter{}
}
