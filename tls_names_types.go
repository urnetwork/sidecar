//go:build !ios_extension && !sidecar_http

package sidecar

// The methods for the public names a person gives to ports of a computer of theirs from an app (tls_names.go): the
// daemon's on that computer, and HarnessRemoteNames's from another device of the person's.
const (
	// TlsNamesParams, TlsNames.
	TlsMethodNames = "tls.names"
	// TlsNameChoicesParams, TlsNameChoices.
	TlsMethodNameChoices = "tls.name_choices"
	// TlsNamePublishParams, TlsNamePublished.
	TlsMethodNamePublish = "tls.name_publish"
	// TlsNameKeyParams, TlsNamePublished.
	TlsMethodNameStop = "tls.name_stop"
	// TlsNameKeyParams, TlsNamePublished.
	TlsMethodNameLink = "tls.name_link"
	// TlsNameKeyParams, TlsNames.
	TlsMethodNameForget = "tls.name_forget"
)

// Where a name stands.
const (
	// Its approval waits for a person.
	TlsNameAsking = "asking"
	// A person said yes, and the certificate is on its way, which can take minutes.
	TlsNameOpening = "opening"
	TlsNameOpen    = "open"
	TlsNameEnded   = "ended"
)

// Why a name ended.
const (
	// ur restarted, which opens nothing again by itself.
	TlsNameEndRestarted = "restarted"
	TlsNameEndTime      = "time"
	// The person stopped it.
	TlsNameEndStopped = "stopped"
	// A person said no, or took the request back.
	TlsNameEndRefused = "refused"
	// Nobody answered in time.
	TlsNameEndUnanswered = "unanswered"
	// At the yes something was not as the person was shown it: another program on the port, another rule of the network's
	// or a shorter longest time. Nothing was opened.
	TlsNameEndChanged = "changed"
	// Nothing listened on the port any more at the yes.
	TlsNameEndPortClosed = "port_closed"
	// The network's rules don't let it be opened.
	TlsNameEndRules = "rules"
	// Another device or program took the name first.
	TlsNameEndTaken = "taken"
	// No certificate came.
	TlsNameEndCertificate = "certificate"
	TlsNameEndFailed      = "failed"
)

// Why a name can't be asked for as it stands. Nothing was filed.
const (
	TlsNameProblemPort       = "port"
	TlsNameProblemPortClosed = "port_closed"
	// One of ur's own ports, or an agent's page.
	TlsNameProblemPortOwn = "port_own"
	TlsNameProblemName    = "name"
	TlsNameProblemTaken   = "taken"
	TlsNameProblemRules   = "rules"
	// What the person was shown moved: the program, the audiences or the longest time.
	TlsNameProblemChanged = "changed"
	// Too many names wait or are open.
	TlsNameProblemLimit = "limit"
)

// tls.names's params, and those of every method with no more to say.
type TlsNamesParams struct {
	// The network's id; empty on a link, which is one network's.
	Network string `json:"network,omitempty"`
}

// tls.name_choices's params.
type TlsNameChoicesParams struct {
	Network string `json:"network,omitempty"`
	Port    int    `json:"port"`
	// The name the person typed, empty for a proposal.
	Name string `json:"name,omitempty"`
}

// What TlsNameChoices.LongestMs and an asked or shown ExpiresMs are for a name that stays until the person ends it.
const TlsNameNoEndMs = int64(AclMaxExpiryNone / time.Millisecond)

// What a port can be given.
type TlsNameChoices struct {
	// A TlsNameProblem* id, empty for none. With one of the port's nothing else is set.
	Problem string `json:"problem,omitempty"`
	Port    int    `json:"port"`
	// The program that listens there, untrusted text; empty for one this computer can't name.
	Service string `json:"service,omitempty"`
	// The name's first label, and the whole name.
	Name string `json:"name,omitempty"`
	Host string `json:"host,omitempty"`
	// What follows a name's first label: .<network>.<root>.
	HostSuffix string `json:"host_suffix,omitempty"`
	// Who may be let in by the network's rules, the nearest first, and the longest any of them holds: TlsNameNoEndMs where
	// a name may stay until the person ends it.
	Audiences []string `json:"audiences,omitempty"`
	LongestMs int64    `json:"longest_ms,omitempty"`
	// This computer holds no certificate yet, so its first one puts the network's name, NetworkHost, into the public
	// lists of certificates for good.
	ShowsNetwork bool   `json:"shows_network,omitempty"`
	NetworkHost  string `json:"network_host,omitempty"`
}

// tls.name_publish's params: what the person was shown and chose.
type TlsNamePublishParams struct {
	Network string `json:"network,omitempty"`
	Port    int    `json:"port"`
	// TlsNameChoices.Service as the person saw it.
	Service   string `json:"service,omitempty"`
	Name      string `json:"name"`
	Audience  string `json:"audience"`
	// How long it is to last, TlsNameNoEndMs for until the person ends it.
	ExpiresMs int64 `json:"expires_ms"`
}

// tls.name_stop's, tls.name_link's and tls.name_forget's params.
type TlsNameKeyParams struct {
	Network string `json:"network,omitempty"`
	Key     string `json:"key"`
}

// The name asked for or stopped, or by its id why there is none.
type TlsNamePublished struct {
	Problem string   `json:"problem,omitempty"`
	Name    *TlsName `json:"name,omitempty"`
}

// This computer's names, the newest first.
type TlsNames struct {
	Names []*TlsName `json:"names"`
}

// One public name of a port.
type TlsName struct {
	Key string `json:"key"`
	// The first label, the whole name and its address.
	Name string `json:"name"`
	Host string `json:"host"`
	Url  string `json:"url"`
	// The link that opens it, while it is open for whoever has the link. It is a secret, for the person's own copy: it goes
	// on no log and into nothing that is kept. Empty where it couldn't be made, and tls.name_link makes one.
	Link string `json:"link,omitempty"`
	Port int    `json:"port"`
	// As TlsNameChoices.Service.
	Service  string `json:"service,omitempty"`
	Audience string `json:"audience"`
	// When it ends, ms since the epoch; 0 for a standing name, and for one that stays until the person ends it.
	UntilMs int64 `json:"until_ms,omitempty"`
	// How long was asked for, which the same sheet offers again.
	ExpiresMs int64 `json:"expires_ms,omitempty"`
	// A TlsNameAsking to TlsNameEnded id, and for an ended one a TlsNameEnd* id.
	State string `json:"state"`
	Ended string `json:"ended,omitempty"`
	// The approval it waits for while it asks.
	ApprovalId *Id `json:"approval_id,omitempty"`
}
