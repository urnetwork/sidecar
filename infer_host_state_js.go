//go:build js && !ios_extension && !sidecar_http

// Where the local half keeps its files on the js leg (INFER-M11-06): in no directory, since a page keeps no files on a
// disk, so it pulls and loads a local model only through a host that keeps the files itself (infer_host_worker.go);
// infer_host_state.go answers every leg with a disk.

package sidecar

// See infer_host_state.go: the js leg has no disk.
func (self *Sidecar) inferStateDirectory() (string, error) {
	return "", ErrInferNoModelDirectory
}
