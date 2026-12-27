//go:build !ios_extension && !sidecar_http && js && !sidecar_page

package sidecar

// The website's small core holds no import: ur.io's page Worker does (program_import_owner.go).
func (self *Sidecar) ProgramPacks() (*ProgramSettings, error) {
	return nil, ErrProgramImportUnavailable
}
