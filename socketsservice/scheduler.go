// §9.7's scheduler as pure functions: every input is an argument, randomness and time included, and
// nothing here reads a clock, a store or a global. sidecartest's fake store and server's Lua script
// both have to repeat a pick exactly, so the arithmetic is what a Lua double holds without rounding:
// integers, (est + 1) / weight compared by cross multiplying, and draws of 32 bits, which Lua's % takes
// exactly. Candidates are ordered here by client id, so what a store happens to return them in cannot
// move a pick.
//
// The clamp bounds est and nothing else. A pick never refuses or delays a ticket for it, so a dialer
// is held only by step 1's reported_inflight < max_streams, its bucket (§9.10) and the listener's admission (D-SOCK-5;
// meta review CC-06). Nothing here caps names, listeners or streams (owner decision 66).
//
// The store samples: a group above §9.7's 64 listeners comes here as its random 64 (ZRANDMEMBER runs
// in the script, where no draw of this file can reach it), unless the Find carries an affinity key or a
// server name, either of which reads the whole group. Affinity is a branch after the filter (affinity.go):
// with a key and a listener that opted in, rendezvous order picks; otherwise P2C stands.
//
// A server name, a custom host's or an alias's (DESIGN-DETAILS 17.2.10), routes only to a listener that
// proved it. A Find offering acme-tls/1 takes the live lease holding the highest claim for the name, the
// lowest client id on a tie, primary only, reading nothing else of a listener, since it is one handshake;
// without a server name it finds no listener, those names being certs' and DNS-01's. Any other Find never
// matches a listener whose one ALPN id is acme-tls/1, and with a server name matches only the listeners
// certified for it. A Find with neither picks exactly as before.

package socketsservice

import (
	"slices"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// The scheduler's tunables (§9.6, §9.7). SOCK-M5-03's SocketsSettings carries these, so that a ticket's
// lifetime has this one default. Every count and time here is positive: a pick has no off switch.
type SocketSchedulerSettings struct {
	// How long a ticket lives, and so how long a primary one counts in est, since an unredeemed ticket
	// expires (§9.7, D-SOCK-4). Default 30 s.
	TicketLifetime time.Duration
	// The clamp's least count, whatever max_streams is. Default 4.
	ClampFloorCount int
	// The clamp's share of max_streams, rounded down. Default 10%.
	ClampPercent int
	// What each consecutive ejection adds to how long it lasts (§9.6). Default 30 s, Envoy's.
	EjectionStep time.Duration
	// The longest an ejection lasts, and the longest its record lives, §2.8's sock-1 and sock-2 ttl,
	// which is what ends a run of them. Default 300 s, Envoy's.
	EjectionMax time.Duration
	// How much of a group may be ejected at once, and of a group how much one dialer may exclude,
	// rounded down. Default 50%.
	EjectionGroupPercent int
	// How close together reports from different networks must come to eject (§9.6). Default 30 s.
	ReporterWindow time.Duration
	// How many networks must report to eject (§9.6, D-SOCK-6). Default 2.
	ReporterNetworkCount int
	// The affinity branch's load bound, as a percent of the mean est of the listeners that opted in: a listener
	// above it is skipped for its key's next (§9.7's 1.25, https://arxiv.org/abs/1608.01350). Default 125; at least
	// 100, so the least loaded listener is never above it.
	AffinityLoadPercent int
}

// §9.6's and §9.7's values.
func DefaultSocketSchedulerSettings() *SocketSchedulerSettings {
	return &SocketSchedulerSettings{
		TicketLifetime:       30 * time.Second,
		ClampFloorCount:      4,
		ClampPercent:         10,
		EjectionStep:         30 * time.Second,
		EjectionMax:          300 * time.Second,
		EjectionGroupPercent: 50,
		ReporterWindow:       30 * time.Second,
		ReporterNetworkCount: 2,
		AffinityLoadPercent:  125,
	}
}

// What the group holds for one dialer of one listener: §9.8's per-dialer fields, §2.8's sock-2.
type SocketDialerShare struct {
	// When this dialer's primary tickets were issued, in milliseconds. Only the newest c can count,
	// so a store need keep no more than that, and it may drop any from before the listener's report.
	PrimaryIssueMillis []int64
	// This dialer's exclusion of this listener.
	Exclusion SocketEjectionState
}

// One listener of a group as the store read it for this pick (§9.5, §9.8; §2.8's sock-1). A store
// fills these with defaults applied, so a weight is 1 to 1000. A pick only reads them.
type SocketCandidate struct {
	ListenerClientId connect.Id
	// The lease's sidecar, which the service stamped from the listener's token; nil for ur/ and a lease written
	// before leases kept it. A pick naming a holder reads it (D-SOCK-17).
	SidecarId *connect.Id
	// For the ticket: a pick does not read it.
	ListenId connect.Id
	Protocol string
	Version  int
	// ALPN ids served.
	Alpns      []string
	Weight     int
	MaxStreams int
	Serving    bool
	Draining   bool
	// The listener honors affinity keys (§9.5, §9.7): only such listeners take part in the affinity branch.
	Affinity bool
	// When the lease ends, in milliseconds. At or past it the listener takes no tickets.
	LeaseExpireMillis int64
	// In-flight at the last report, and when it came, in milliseconds.
	ReportedInflight int
	ReportMillis     int64
	// This listener's ejection for all dialers.
	Ejection SocketEjectionState
	// Each dialer it holds a share or an exclusion for.
	DialerClientIdShares map[connect.Id]*SocketDialerShare
	// tls/: the custom hosts and aliases ValidateListen kept certified for this listener (17.2.10).
	CertifiedNames []string
	// tls/: the names it holds a TLS-ALPN-01 claim for, by claim sequence (17.2.10).
	AcmeNames map[string]uint64
}

// One Find's half of a pick, with what would otherwise be read from the world.
type SocketPickRequest struct {
	DialerClientId connect.Id
	// What the dialer asks for. "" and 0 ask nothing, so an application dial takes the group's
	// protocol, which is the listener's (§9.4's table). Alpns empty means none offered, and §13.7
	// dispatches that by AppMode, so it matches every listener.
	Protocol   string
	MinVersion int
	Alpns      []string
	// §9.7's affinity key, which lives for the request alone (sock-2): empty asks none, and P2C picks.
	AffinityKey []byte
	// A custom host's or an alias's server name, empty for none (17.2.10).
	ServerName string
	// evs/store's holder (D-SOCK-17): with one, only candidates whose SidecarId is it match, and the pick has no
	// backup, since another holder serves another store. nil asks none.
	HolderSidecarId *connect.Id
	NowMillis       int64
	// Two uniform draws, one per sampled candidate, which the caller makes: random ARGV to a script.
	FirstDraw  uint32
	SecondDraw uint32
}

// What a pick came to.
type SocketPickOutcome int

const (
	// A primary, and a backup when a second candidate remains.
	SocketPickFound SocketPickOutcome = iota + 1
	// Nothing live matches: Find's no_listener.
	SocketPickNoListener
	// Something does, and est alone excludes all of it: Find's busy.
	SocketPickBusy
)

// A pick. Neither candidate is a copy: each is the one the caller passed in.
type SocketPickResult struct {
	Outcome SocketPickOutcome
	Primary *SocketCandidate
	Backup  *SocketCandidate
}

// c, the most one dialer can add to a listener's est: max(4, ⌊10% of max_streams⌋) at the defaults
// (§9.7), so 25 at the default 256.
func SocketClampCount(maxStreams int, settings *SocketSchedulerSettings) int {
	return max(settings.ClampFloorCount, maxStreams*settings.ClampPercent/100)
}

// est, what the service believes is in flight: the last report, plus each dialer's primary tickets
// since then, each for as long as a ticket lives and at most c from any one dialer. A ticket of the
// report's own millisecond counts, so a stopped clock still sees a pick move est. A negative report
// reads as none.
func SocketEstimate(candidate *SocketCandidate, nowMillis int64, settings *SocketSchedulerSettings) int {
	clampCount := SocketClampCount(candidate.MaxStreams, settings)
	ticketLifetimeMillis := settings.TicketLifetime.Milliseconds()
	est := max(candidate.ReportedInflight, 0)
	for _, share := range candidate.DialerClientIdShares {
		issuedCount := 0
		for _, issueMillis := range share.PrimaryIssueMillis {
			if candidate.ReportMillis <= issueMillis && nowMillis < issueMillis+ticketLifetimeMillis {
				issuedCount += 1
			}
		}
		est += min(issuedCount, clampCount)
	}
	return est
}

// The index draw lands on when each candidate but skip takes a part of [0, total weight) as wide as its
// weight, so a draw reaches each in proportion to weight. skip -1 skips none.
func drawSocketCandidate(candidates []*SocketCandidate, draw uint32, skip int) int {
	totalWeight := int64(0)
	for index, candidate := range candidates {
		if index != skip {
			totalWeight += int64(candidate.Weight)
		}
	}
	target := int64(draw) % totalWeight
	chosenIndex := -1
	for index, candidate := range candidates {
		if index == skip {
			continue
		}
		chosenIndex = index
		if target < int64(candidate.Weight) {
			break
		}
		target -= int64(candidate.Weight)
	}
	return chosenIndex
}

// §9.7's steps 1 to 3 over what the store read: filter, sample two distinct candidates in proportion
// to weight, and take the lower (est + 1) / weight, the other being the backup. A tie goes to the first
// sampled, which weight chose. If ejections and exclusions leave nothing, they are ignored, and nothing
// else ever is. A request with an affinity key whose filtered candidates include one that opted in picks
// by rendezvous order instead (affinity.go). The arguments are unchanged, so the caller records the
// primary's ticket itself.
func PickSocketListeners(candidates []*SocketCandidate, request *SocketPickRequest, settings *SocketSchedulerSettings) *SocketPickResult {
	if slices.Contains(request.Alpns, sidecar.SocketAlpnAcme) {
		return pickSocketAcme(candidates, request)
	}
	matches := func(candidate *SocketCandidate) bool {
		if request.NowMillis >= candidate.LeaseExpireMillis || !candidate.Serving || candidate.Draining || candidate.Weight <= 0 {
			return false
		}
		if request.Protocol != "" && request.Protocol != candidate.Protocol {
			return false
		}
		if candidate.Version < request.MinVersion {
			return false
		}
		// a listener only for TLS-ALPN-01 serves no visitor
		if len(candidate.Alpns) == 1 && candidate.Alpns[0] == sidecar.SocketAlpnAcme {
			return false
		}
		if request.ServerName != "" && !slices.Contains(candidate.CertifiedNames, request.ServerName) {
			return false
		}
		if request.HolderSidecarId != nil && (candidate.SidecarId == nil || *candidate.SidecarId != *request.HolderSidecarId) {
			return false
		}
		return len(request.Alpns) == 0 || slices.ContainsFunc(request.Alpns, func(alpn string) bool {
			return slices.Contains(candidate.Alpns, alpn)
		})
	}
	shunned := func(candidate *SocketCandidate) bool {
		if candidate.Ejection.Active(request.NowMillis, settings) {
			return true
		}
		share := candidate.DialerClientIdShares[request.DialerClientId]
		return share != nil && share.Exclusion.Active(request.NowMillis, settings)
	}

	matched := false
	roomyCandidates := []*SocketCandidate{}
	pickCandidates := []*SocketCandidate{}
	for _, candidate := range candidates {
		if !matches(candidate) {
			continue
		}
		matched = true
		// the listener's own report alone: tickets are not streams, and counting them here would hold a listener with
		// many dialers to about MaxStreams new streams between two of its reports
		if candidate.ReportedInflight < candidate.MaxStreams {
			roomyCandidates = append(roomyCandidates, candidate)
			if !shunned(candidate) {
				pickCandidates = append(pickCandidates, candidate)
			}
		}
	}
	if !matched {
		return &SocketPickResult{Outcome: SocketPickNoListener}
	}
	if len(pickCandidates) == 0 {
		pickCandidates = roomyCandidates
	}
	if len(pickCandidates) == 0 {
		return &SocketPickResult{Outcome: SocketPickBusy}
	}
	if 0 < len(request.AffinityKey) {
		if result := pickSocketAffinity(pickCandidates, request, settings); result != nil {
			if request.HolderSidecarId != nil {
				result.Backup = nil
			}
			return result
		}
	}

	slices.SortFunc(pickCandidates, func(a *SocketCandidate, b *SocketCandidate) int {
		return a.ListenerClientId.Cmp(b.ListenerClientId)
	})
	firstIndex := drawSocketCandidate(pickCandidates, request.FirstDraw, -1)
	first := pickCandidates[firstIndex]
	if len(pickCandidates) == 1 || request.HolderSidecarId != nil {
		// a named holder's pick has no backup (D-SOCK-17)
		return &SocketPickResult{Outcome: SocketPickFound, Primary: first}
	}
	second := pickCandidates[drawSocketCandidate(pickCandidates, request.SecondDraw, firstIndex)]

	firstLoad := int64(SocketEstimate(first, request.NowMillis, settings) + 1)
	secondLoad := int64(SocketEstimate(second, request.NowMillis, settings) + 1)
	if secondLoad*int64(first.Weight) < firstLoad*int64(second.Weight) {
		first, second = second, first
	}
	return &SocketPickResult{Outcome: SocketPickFound, Primary: first, Backup: second}
}

// 17.2.10's ACME branch: a Find offering acme-tls/1 goes to the live lease that holds a claim for its server name,
// the highest claim and then the lowest client id, primary only. Serving, draining, weight, est, ejections and
// exclusions are not read, since the CA's validation is one handshake. No server name, or no claim for it, finds no
// listener.
func pickSocketAcme(candidates []*SocketCandidate, request *SocketPickRequest) *SocketPickResult {
	if request.ServerName == "" {
		return &SocketPickResult{Outcome: SocketPickNoListener}
	}
	var best *SocketCandidate
	bestClaimSeq := uint64(0)
	for _, candidate := range candidates {
		claimSeq, claimed := candidate.AcmeNames[request.ServerName]
		if !claimed || candidate.LeaseExpireMillis <= request.NowMillis {
			continue
		}
		if best == nil || bestClaimSeq < claimSeq || (claimSeq == bestClaimSeq && candidate.ListenerClientId.Cmp(best.ListenerClientId) < 0) {
			best, bestClaimSeq = candidate, claimSeq
		}
	}
	if best == nil {
		return &SocketPickResult{Outcome: SocketPickNoListener}
	}
	return &SocketPickResult{Outcome: SocketPickFound, Primary: best}
}
