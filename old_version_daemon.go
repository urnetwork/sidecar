//go:build !ios_extension && !sidecar_http

// The daemon's old_versions methods as the apps over ur daemon call them: their names, params and reply. What they do is
// in old_version_acts.go, and their handlers in old_version_daemon_methods.go.

package sidecar

const (
	DaemonMethodOldVersionsPlaces = "old_versions.places"
	DaemonMethodOldVersionsFiles  = "old_versions.files"
	DaemonMethodOldVersionsFolder = "old_versions.folder"
	DaemonMethodOldVersionsCheck  = "old_versions.check"
	DaemonMethodOldVersionsDelete = "old_versions.delete"
	DaemonMethodOldVersionsDrops  = "old_versions.drops"
	DaemonMethodOldVersionsStop   = "old_versions.stop"
)

// The params of places, files, folder, drops and stop, each reading what it needs.
type DaemonOldVersionsParams struct {
	Network string `json:"network,omitempty"`
	RepoId  Id     `json:"repo_id,omitzero"`
	// folder's.
	Folder string `json:"folder,omitempty"`
	// stop's.
	DropId Id `json:"drop_id,omitzero"`
}

// old_versions.check's params.
type DaemonOldVersionsCheckParams struct {
	Network string `json:"network,omitempty"`
	OldVersionsCheckArgs
}

// old_versions.delete's params.
type DaemonOldVersionsDeleteParams struct {
	Network string `json:"network,omitempty"`
	OldVersionsDeleteArgs
}

// What each answers, the field of its own name set.
type DaemonOldVersionsReply struct {
	// An OldVersionsCode* value, "" where nothing was refused. A deletion that was refused halfway has Deleted too.
	Refusal string              `json:"refusal,omitempty"`
	Places  *OldVersionsPlaces  `json:"places,omitempty"`
	Files   *OldVersionsFiles   `json:"files,omitempty"`
	Folder  []*OldVersionsEntry `json:"folder,omitempty"`
	Check   *OldVersionsCheck   `json:"check,omitempty"`
	Deleted *OldVersionsDeleted `json:"deleted,omitempty"`
	Drops   []*OldVersionsDrop  `json:"drops,omitempty"`
}
