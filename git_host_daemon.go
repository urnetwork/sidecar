//go:build !ios_extension && !sidecar_http

// The daemon's git host methods (git_host_daemon_methods.go) as ur git-host and a desktop app call them: their names,
// params and reply, on every compute leg and in ur.io's page, so the sdk has one form of them where no daemon is built.

package sidecar

// The methods.
const (
	DaemonMethodGitHostsShow             = "git_hosts.show"
	DaemonMethodGitHostsNameSet          = "git_hosts.name.set"
	DaemonMethodGitHostsKeySave          = "git_hosts.key.save"
	DaemonMethodGitHostsKeyRemove        = "git_hosts.key.rm"
	DaemonMethodGitHostsHostCheck        = "git_hosts.host.check"
	DaemonMethodGitHostsHostConfirm      = "git_hosts.host.confirm"
	DaemonMethodGitHostsHostRemove       = "git_hosts.host.rm"
	DaemonMethodGitHostsRepositoryAllow  = "git_hosts.repository.allow"
	DaemonMethodGitHostsRepositoryRemove = "git_hosts.repository.rm"
)

// git_hosts.show's params.
type DaemonGitHostsParams struct {
	Network string `json:"network,omitempty"`
}

// git_hosts.name.set's params.
type DaemonGitHostsNameParams struct {
	Network string `json:"network,omitempty"`
	Name    string `json:"name"`
	Email   string `json:"email"`
}

// git_hosts.key.save's params: a new key, or with Private one the person has.
type DaemonGitHostsKeySaveParams struct {
	Network string `json:"network,omitempty"`
	Name    string `json:"name,omitempty"`
	// The key it replaces on every device; left out for a further one.
	Replaces *Id `json:"replaces,omitempty"`
	// The private key's file, whole, and its passphrase, which is read once and not kept.
	Private    []byte `json:"private,omitempty"`
	Passphrase []byte `json:"passphrase,omitempty"`
}

// git_hosts.key.rm's params.
type DaemonGitHostsKeyRemoveParams struct {
	Network string `json:"network,omitempty"`
	KeyId   Id     `json:"key_id"`
}

// The params of what is about one host: as the person typed it, alone, with a port, or in a repository's address.
type DaemonGitHostsHostParams struct {
	Network string `json:"network,omitempty"`
	Host    string `json:"host"`
	// The key the person compared, for a confirmation.
	Pin *GitHostKeyPin `json:"pin,omitempty"`
	// Their yes to this device's own connection for that host. A confirmation of the same key again changes it.
	OwnConnection bool `json:"own_connection,omitempty"`
}

// The params of what is about one repository.
type DaemonGitHostsRepositoryParams struct {
	Network string `json:"network,omitempty"`
	// Its address as the person typed it, to allow it.
	Address string `json:"address,omitempty"`
	// The key that opens it; left out for the one its host's other repositories use, else the only one.
	KeyId *Id `json:"key_id,omitempty"`
	// Whether the person's agents on their cloud computers may use it too; left out for as it stands.
	CloudComputers *bool `json:"cloud_computers,omitempty"`
	// Its name (GitHostRepositoryView), to take it off the list.
	Repository string `json:"repository,omitempty"`
}

// Every method's reply: a refusal alone, or what the method did with the view as it stands after it.
type DaemonGitHostsReply struct {
	Refusal *GitHostRefusal `json:"refusal,omitempty"`
	// Nil beside something done where the view couldn't be read after it.
	View *GitHostSetupView `json:"view,omitempty"`
	// git_hosts.key.save's key.
	Key *GitHostKeyView `json:"key,omitempty"`
	// git_hosts.host.check's host.
	Check *GitHostCheck `json:"check,omitempty"`
}
