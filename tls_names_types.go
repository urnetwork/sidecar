//go:build !ios_extension && !sidecar_http

package sidecar

import "time"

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
	// TlsNameKeyParams, TlsNamePublished: looks now whether the records of a name's own address are there.
	TlsMethodNameCheck = "tls.name_check"
)

// Where the own address of a name stands, a host on a domain that the network has proved (TlsNameOwn.State).
const (
	// The name itself isn't open: it asks, waits for its certificate or has ended.
	TlsNameOwnWaiting = "waiting"
	// The network's zone doesn't have the host, and nothing else is missing. A person who may change the zone adds it there,
	// from any app or with ur (NetworkDnsCustomHostAddPath); this computer can't.
	TlsNameOwnUnallowed = "unallowed"
	// The server looks whether anyone but the domain's owner could get certificates for the host, which takes about ten
	// minutes. Only in the strong mode.
	TlsNameOwnChecking = "checking"
	// The host's records are not there yet, or lead elsewhere. A person sets them where the domain's DNS is.
	TlsNameOwnRecords = "records"
	// Its certificate is on the way.
	TlsNameOwnCertificate = "certificate"
	TlsNameOwnOpen        = "open"
	// It was in the network's zone and is no more: in the strong mode the server's look failed, or the domain isn't the
	// network's any more, or a person removed it. It can be added again.
	TlsNameOwnRefused = "refused"
)

// Why an own address waits longer than it should (TlsNameOwn.Problem).
const (
	// The certificate authority's terms are others than those the person agreed to.
	TlsNameOwnProblemTerms = "terms"
	// The key of the domain's account at the certificate authority is where this computer can't read it: an Owner or Admin
	// shares it, or publishes from a computer of theirs.
	TlsNameOwnProblemAccount = "account"
	// Only an Owner's or Admin's computer can make the domain's account at the certificate authority.
	TlsNameOwnProblemAdmin = "admin"
	// CAA records of the domain keep the certificate authority from issuing for the host.
	TlsNameOwnProblemCaa = "caa"
)

// What a record of an own address is for (TlsNameRecord.Use).
const (
	// Leads visitors to the page.
	TlsNameRecordAddress = "address"
	// Lets only the domain's own account get certificates for the host. In the strong mode the server adds no host
	// without it.
	TlsNameRecordCaa = "caa"
	// The same at the domain itself, where it holds for every host under it that has none of its own.
	TlsNameRecordCaaDomain = "caa_domain"
)

// Where a name stands.
const (
	// Its approval waits for a person.
	TlsNameAsking = "asking"
	// A person said yes, and the certificate is on its way, which can take minutes.
	TlsNameOpening = "opening"
	TlsNameOpen    = "open"
	// It was open before ur or the app started again, and opens by itself once what TlsName.Waits says is over. Nobody
	// can reach it meanwhile.
	TlsNameWaiting = "waiting"
	TlsNameEnded   = "ended"
)

// Why a waiting name isn't open yet.
const (
	// This computer hasn't read the network's newest rules and plan since it started.
	TlsNameWaitsNetwork = "network"
	// Nothing listens on the port.
	TlsNameWaitsPortClosed = "port_closed"
	// Another program is on the port than the one that the person said yes to, or one that can't be told from another.
	TlsNameWaitsChanged = "changed"
	// The network's plan, or its first days, don't let it stay as long as was asked, or the plan's limit is used up:
	// TlsName.Limit has the numbers then.
	TlsNameWaitsPlan = "plan"
	// The network's rules don't let it be open now.
	TlsNameWaitsRules = "rules"
	// Another device or program has the name.
	TlsNameWaitsTaken       = "taken"
	TlsNameWaitsCertificate = "certificate"
	// Anything else. It is tried again.
	TlsNameWaitsFailed = "failed"
)

// Why a name ended.
const (
	// ur restarted while the request waited for its yes.
	TlsNameEndRestarted = "restarted"
	TlsNameEndTime      = "time"
	// The person stopped it, or took back what they had allowed, also while ur didn't run.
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
	// The plan's limit of public addresses, or a new network's: TlsName.Limit has the numbers.
	TlsNameEndLimit = "limit"
	// Its computer is a cloud computer whose internet access was turned off.
	TlsNameEndNoInternet = "no_internet"
	TlsNameEndFailed     = "failed"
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
	// The own host is none, or is a name of URnetwork's.
	TlsNameProblemOwnHost = "own_host"
	// Another name of this computer's has the own host already.
	TlsNameProblemOwnTaken = "own_taken"
	// This computer can get no certificate for an own host.
	TlsNameProblemOwnNone = "own_none"
	// The terms that the person agreed to are not the certificate authority's.
	TlsNameProblemTerms = "terms"
	// The computer is a cloud computer without internet access, which strangers can't reach either.
	TlsNameProblemNoInternet = "no_internet"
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
	// An own address for the port: a host at or under a domain that the network has proved. The name of ours that it leads
	// to is this computer's to choose then, and Name is empty.
	OwnHost   string `json:"own_host,omitempty"`
	OwnDomain string `json:"own_domain,omitempty"`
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
	// TlsNameChoicesParams.OwnHost as it will be. Name and Host are the name of ours then, which opens the page too.
	OwnHost string `json:"own_host,omitempty"`
	// With an own host: the address of the certificate authority's terms, to which the person agrees as they publish.
	// Empty where this computer knows the domain's account already.
	Terms string `json:"terms,omitempty"`
}

// tls.name_publish's params: what the person was shown and chose.
type TlsNamePublishParams struct {
	Network string `json:"network,omitempty"`
	Port    int    `json:"port"`
	// TlsNameChoices.Service as the person saw it.
	Service  string `json:"service,omitempty"`
	Name     string `json:"name"`
	Audience string `json:"audience"`
	// How long it is to last, TlsNameNoEndMs for until the person ends it.
	ExpiresMs int64 `json:"expires_ms"`
	// TlsNameChoices.OwnHost and its Terms as the person saw them, and how the host is led here: DnsCustomHostModeStrong,
	// by addresses, or DnsCustomHostModeWeak, by a CNAME.
	OwnHost   string `json:"own_host,omitempty"`
	OwnDomain string `json:"own_domain,omitempty"`
	OwnMode   string `json:"own_mode,omitempty"`
	Terms     string `json:"terms,omitempty"`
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
	// Of a waiting one a TlsNameWaits* id.
	Waits string `json:"waits,omitempty"`
	// With TlsNameEndLimit, and with TlsNameWaitsPlan where it is a limit: which one, and how much of it is used.
	Limit *QuotaRefusal `json:"limit,omitempty"`
	// The approval it waits for while it asks.
	ApprovalId *Id `json:"approval_id,omitempty"`
	// Its own address, nil for a name of ours alone. Host and Url stay those of the name of ours.
	Own *TlsNameOwn `json:"own,omitempty"`
}

// A host on a domain of the network's own that opens a name as well.
type TlsNameOwn struct {
	Host string `json:"host"`
	// The proved domain that it is at or under.
	Domain string `json:"domain"`
	// As TlsNamePublishParams.OwnMode.
	Mode string `json:"mode"`
	// A TlsNameOwn* id, and a TlsNameOwnProblem* one or empty.
	State   string `json:"state"`
	Problem string `json:"problem,omitempty"`
	// The host's address, and as TlsName.Link its link, while the state is open.
	Url  string `json:"url,omitempty"`
	Link string `json:"link,omitempty"`
	// What to set where the domain's DNS is.
	Records []*TlsNameRecord `json:"records,omitempty"`
	// When the records were last looked for, ms since the epoch; 0 for not yet.
	CheckedMs int64 `json:"checked_ms,omitempty"`
	// Of an ended name: the host, where the zone has it, leads to a page of another name or device, so whoever takes this
	// name off the list leaves the host in the zone.
	LeadsElsewhere bool `json:"leads_elsewhere,omitempty"`
}

// A DNS record that a person sets for an own address.
type TlsNameRecord struct {
	// A TlsNameRecord* id.
	Use string `json:"use"`
	// CNAME, A, AAAA or CAA, the record's name and its value, all without a final dot.
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
	// It was there at the last look.
	Found bool `json:"found,omitempty"`
}
