//go:build !ios_extension && !sidecar_http

// The private network-scoped daemon methods used by the SDK and terminal.
package sidecar

const (
	ThreadDaemonWeekly         = "threads.weekly"
	ThreadDaemonAck            = "threads.ack"
	ThreadDaemonList           = "threads.list"
	ThreadDaemonWatch          = "threads.watch"
	ThreadDaemonPreview        = "threads.preview"
	ThreadDaemonApply          = "threads.apply"
	ThreadDaemonFolders        = "threads.folders"
	ThreadDaemonFolderCoverage = "threads.folderCoverage"
	ThreadDaemonFolder         = "threads.folder"
	ThreadDaemonPolicies       = "threads.policies"
	ThreadDaemonRevoke         = "threads.revoke"
)

// Network comes from the authenticated command. An apply takes only the choice and preview digest.
type ThreadDaemonParams struct {
	Weekly  *ThreadWeekly       `json:"weekly,omitempty"`
	Notice  string              `json:"notice,omitempty"`
	Network string              `json:"network,omitempty"`
	After   string              `json:"after,omitempty"`
	Choice  *ThreadChoice       `json:"choice,omitempty"`
	Digest  string              `json:"digest,omitempty"`
	Folder  string              `json:"folder,omitempty"`
	Remove  bool                `json:"remove,omitempty"`
	Policy  *ThreadFinishPolicy `json:"policy,omitempty"`
}
