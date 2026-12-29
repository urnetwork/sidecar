//go:build !ios_extension && !sidecar_http

package sidecar

// A new file starts at version zero. Replacing or deleting a standing file requires the base version the model actually
// read, as on a typed call. The tool reads the place itself (evs_repo_named.go).
func urEvsFields(command string, fields map[string]any) {
	if _, named := fields["base_version"]; !named && command == "evs write" {
		fields["base_version"] = 0
	}
}
