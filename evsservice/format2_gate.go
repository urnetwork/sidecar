// Format 2's purge and drop modes as evs reads them (§19.11's format2 line, D-OPS-10; EVS2-M10-05), which EVSB-M10-01,
// -02, -03, -05 and -06 read before they delete anything. Format 2 itself has no gate: it is the format of every store,
// so a new repo's repo/ carries it (place.go) and evs takes it from every network. The host reads
// config/<env>/sidecar.yml every 60 s (ServiceHost.Gates, host_gates.go), so an engine asks on each request and each
// deletion and keeps no answer. A mode that is not exactly `on` reads observe, an absent or unparsable file's too, so
// every failure keeps content.

package evsservice

import (
	"errors"

	"github.com/urnetwork/sidecar"
)

// Format 2's modes as the engine reads them. Safe for concurrent use; no method does I/O, so each may be called on a
// request's path.
type Format2Gate interface {
	// Whether the purge deletes replaced versionless content, or only logs its candidates (D-TEST-12).
	PurgeMode() sidecar.Format2Mode
	// Whether drop jobs delete dropped history, or only run through verify (D-TEST-18).
	DropMode() sidecar.Format2Mode
}

// The modes over a host's ServiceGates, read on each call so a reread moves it within the host's interval. A nil
// host, or one that set no gates, answers closed.
type hostFormat2Gate struct {
	host *sidecar.ServiceHost
}

// The engine's gate on host: see the file header.
func NewFormat2Gate(host *sidecar.ServiceHost) Format2Gate {
	if host == nil {
		return ClosedFormat2Gate{}
	}
	return &hostFormat2Gate{host: host}
}

func (self *hostFormat2Gate) gate() sidecar.Format2Gate {
	return self.host.GatesOrClosed().Format2()
}

func (self *hostFormat2Gate) PurgeMode() sidecar.Format2Mode {
	return self.gate().Purge()
}

func (self *hostFormat2Gate) DropMode() sidecar.Format2Mode {
	return self.gate().Drop()
}

// The modes a deleting job on host reads: given, or the host's own where its composition named none, as the engine reads
// them. A host with no gates is refused, so a composition that forgot them fails to start and does not keep everything in
// silence.
func jobFormat2Gate(host *sidecar.ServiceHost, given Format2Gate) (Format2Gate, error) {
	if given != nil {
		return given, nil
	}
	if host == nil || host.Gates == nil {
		return nil, errors.New("evs needs its host's gates, which say whether the purge and the drops delete")
	}
	return NewFormat2Gate(host), nil
}

// Every mode observe: what an absent file answers.
type ClosedFormat2Gate struct{}

// Observe.
func (self ClosedFormat2Gate) PurgeMode() sidecar.Format2Mode {
	return sidecar.Format2Observe
}

// Observe.
func (self ClosedFormat2Gate) DropMode() sidecar.Format2Mode {
	return sidecar.Format2Observe
}

// The gate this engine reads: its host's, for a job in the same process that must not delete past it.
func (self *EvsEngine) Format2Gate() Format2Gate {
	return self.format2
}

// Whether this instance runs as format 2 (EvsSettings.InstanceFormat), taking format-2 values and raising repos;
// a format-1 instance refuses each as needing format 2 (format1_guard.go).
func (self *EvsEngine) format2Instance() bool {
	return sidecar.EvsRepoFormat2 <= self.settings.InstanceFormat
}
