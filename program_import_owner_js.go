//go:build !ios_extension && !sidecar_http && js

package sidecar

// A browser cannot own an import provider or a personal runtime.
func (self *Sidecar) ProgramPacks() (*ProgramSettings, error) {
	return nil, ErrProgramImportUnavailable
}
