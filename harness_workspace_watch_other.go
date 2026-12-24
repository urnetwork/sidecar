//go:build (js || ios || android || sdk_mobile_bind) && !ios_extension && !sidecar_http

package sidecar

// An app's own cache directory and a page's memory are written by nobody else, and their hosts install no watch.
func (self *Harness) watchedWorkspace(workspace *harnessWorkspace, err error) (*harnessWorkspace, error) {
	return workspace, err
}
