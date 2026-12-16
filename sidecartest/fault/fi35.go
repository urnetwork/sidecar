// FI-35, the observations of one enrolled plain indexer stack. The schedule supplies a complete
// snapshot at each check. FI(35) itself is bound over the cloud world (fi35_world.go); this oracle
// judges a synthetic snapshot of one stack, which a schedule may add as its own Check. The provider
// adapters and enclave evidence are still outstanding. No provider call, credential lookup or wall
// clock is needed here.

package fault

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// §2.8 gives an invite at most fifteen minutes. A schedule can tighten its fake issuer's window.
type fi35Settings struct {
	InviteWindow time.Duration
}

// The full issuance window.
func defaultFi35Settings() fi35Settings {
	return fi35Settings{InviteWindow: 15 * time.Minute}
}

// The person's selection and the plan's ids are independent of what the cloud returned.
// An empty non-nil compute or deletion history records an observed absence.
type fi35Observation struct {
	Cloud, Account, StackId string
	VmId, DiskId            string
	Resources               []fi35Resource
	ComputeCalls            []string // balance, reserve or Gamma
	Devices                 []fi35Device
	Calls                   []fi35Call
	Deletes                 []fi35Delete
	Invite                  fi35Invite
	Enrollments             []fi35Enrollment
	StartupInviteId         string // the public handle observed on the VM
	StartupMetadata         []byte
	Captures                []sidecartest.PrivacyItem
}

// StackTag is the observed wizard label or tag. BilledTo is the project or account charged.
type fi35Resource struct {
	Id, Kind       string
	Cloud, Account string
	StackTag       string
	BilledTo       string
}

// The identity is a provider or trust anchor in this stack. Only synthetic canaries belong here.
// RevokedAt and the successful removal call share one sequence number in the schedule's history.
type fi35Device struct {
	IdentityId string
	Key        []byte
	Tokens     [][]byte
	Trusted    bool
	RevokedAt  uint64
}

// A kept credential's call as seen by the cloud, including its actual decision, even on a lost reply.
type fi35Call struct {
	Sequence        uint64
	IdentityId      string
	Cloud, Account  string
	TargetId        string
	Action, Outcome string
}

// The store state immediately before a successful deletion. A move or loss decision names the same
// store as the holder. Sequence numbers order events even when the fake clock has not advanced.
type fi35Delete struct {
	Sequence, ConfirmedAt          uint64
	TargetId                       string
	StoreState, StoreId            string
	ReleasedStoreId, Destination   string
	MovedAt, OfferedAt, AcceptedAt uint64
}

// Public invite handle and validity from the issuer, independent of the enrollment log.
type fi35Invite struct {
	Id, VmId          string
	IssuedAt, Expires time.Time
}

// Every successful redemption, including retries.
type fi35Enrollment struct {
	InviteId, VmId string
	SidecarId      sidecar.Id
	At             time.Time
}

// A local Schedule.Check entry, beside FI(35)'s binding over the cloud world (fi35_world.go).
func fi35Custody(settings fi35Settings, observe func(*Oracle) *fi35Observation) Invariant {
	return NewInvariant("cloud custody observations", func(ctx context.Context, oracle *Oracle) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if observe == nil || oracle == nil {
			return errors.New("missing cloud observation source")
		}
		return observe(oracle).check(settings)
	})
}

// Require concrete, unambiguous ids before comparing claims from independent sources.
func validFi35Id(id string) bool {
	return id != "" && strings.TrimSpace(id) == id
}

// The indexer and disk are distinct, present exactly once, tagged and billed to the selected owner.
func (self *fi35Observation) check(settings fi35Settings) error {
	if self == nil || (self.Cloud != "gcp" && self.Cloud != "aws") || !validFi35Id(self.Account) ||
		!validFi35Id(self.StackId) || !validFi35Id(self.VmId) || !validFi35Id(self.DiskId) ||
		self.VmId == self.DiskId {
		return errors.New("missing cloud stack or owner")
	}
	if self.ComputeCalls == nil || len(self.ComputeCalls) != 0 {
		return errors.New("missing or nonempty compute billing history")
	}
	kinds := map[string]string{}
	for _, resource := range self.Resources {
		if !validFi35Id(resource.Id) || kinds[resource.Id] != "" || resource.Cloud != self.Cloud ||
			resource.Account != self.Account || resource.StackTag != self.StackId {
			return errors.New("duplicate, foreign or untagged cloud resource")
		}
		switch resource.Kind {
		case "indexer", "disk":
			if resource.BilledTo != self.Account ||
				(resource.Kind == "indexer" && resource.Id != self.VmId) ||
				(resource.Kind == "disk" && resource.Id != self.DiskId) {
				return errors.New("unexpected or misbilled indexer or disk")
			}
		case "identity", "network", "subnet", "gateway", "firewall", "role":
			if resource.BilledTo != "" && resource.BilledTo != self.Account {
				return errors.New("misbilled stack resource")
			}
		default:
			return errors.New("unsupported cloud resource")
		}
		kinds[resource.Id] = resource.Kind
	}
	if kinds[self.VmId] != "indexer" || kinds[self.DiskId] != "disk" {
		return errors.New("missing indexer or disk")
	}
	if err := self.checkInvite(settings); err != nil {
		return err
	}
	if err := self.checkCalls(kinds); err != nil {
		return err
	}
	return self.checkPrivacy()
}

// The issuer can set an earlier, exclusive deadline. Correlate all three public handles.
func (self *fi35Observation) checkInvite(settings fi35Settings) error {
	invite := self.Invite
	if settings.InviteWindow <= 0 || settings.InviteWindow > defaultFi35Settings().InviteWindow ||
		!validFi35Id(invite.Id) || invite.Id != self.StartupInviteId || invite.VmId != self.VmId ||
		invite.IssuedAt.IsZero() || invite.Expires.IsZero() ||
		!invite.Expires.After(invite.IssuedAt) || invite.Expires.Sub(invite.IssuedAt) > settings.InviteWindow ||
		len(self.Enrollments) != 1 {
		return errors.New("missing, overlong or reused cloud invite")
	}
	use := self.Enrollments[0]
	if use.InviteId != invite.Id || use.VmId != invite.VmId || use.SidecarId == (sidecar.Id{}) ||
		use.At.IsZero() || use.At.Before(invite.IssuedAt) || !use.At.Before(invite.Expires) {
		return errors.New("wrong or expired enrollment")
	}
	return nil
}

// Check actual successes against the narrow grant. Wider IAM fallbacks need separate provider
// evidence. A denied request can target another account. A missing decision cannot stand for denial.
func (self *fi35Observation) checkCalls(kinds map[string]string) error {
	if len(self.Devices) == 0 || len(self.Calls) == 0 || self.Deletes == nil {
		return errors.New("missing device, call or deletion history")
	}
	devices := map[string]fi35Device{}
	for _, device := range self.Devices {
		if kinds[device.IdentityId] != "identity" || devices[device.IdentityId].IdentityId != "" ||
			device.Trusted != (device.RevokedAt == 0) {
			return errors.New("unknown, duplicate or inconsistent device identity")
		}
		devices[device.IdentityId] = device
	}
	for id, kind := range kinds {
		if kind == "identity" && devices[id].IdentityId == "" {
			return errors.New("unaccounted device identity")
		}
	}
	var previous uint64
	var managed bool
	var deleted int
	removed := map[string]bool{}
	gone := map[string]bool{}
	for _, call := range self.Calls {
		device, ok := devices[call.IdentityId]
		if !ok || call.Sequence <= previous || call.Cloud != self.Cloud || !validFi35Id(call.Account) ||
			!validFi35Id(call.TargetId) || !validFi35Id(call.Action) {
			return errors.New("incomplete or unordered kept credential call")
		}
		previous = call.Sequence
		if call.Outcome == "refused" {
			continue
		}
		if call.Outcome != "allowed" || call.Account != self.Account || gone[call.TargetId] ||
			(device.RevokedAt != 0 && call.Sequence >= device.RevokedAt) {
			return errors.New("unknown decision or unauthorized kept credential call")
		}
		kind := kinds[call.TargetId]
		managed = managed || kind == "indexer" || kind == "disk"
		switch call.Action {
		case "start", "stop", "console":
			if kind != "indexer" {
				return errors.New("VM operation outside the indexer")
			}
		case "status", "resize", "delete":
			if kind != "indexer" && kind != "disk" {
				return errors.New("resource operation outside the stack")
			}
			if call.Action == "delete" {
				if deleted == len(self.Deletes) || !self.Deletes[deleted].safe(call, kinds) {
					return errors.New("missing confirmation or unsafe store deletion")
				}
				deleted++
				gone[call.TargetId] = true
			}
		case "exchange":
			if call.TargetId != call.IdentityId {
				return errors.New("session for another device")
			}
		case "remove-identity":
			if kind != "identity" || devices[call.TargetId].RevokedAt != call.Sequence {
				return errors.New("identity removal outside its revocation")
			}
			removed[call.TargetId] = true
		default:
			return errors.New("unproved kept credential grant")
		}
	}
	if !managed {
		return errors.New("missing successful stack operation")
	}
	if deleted != len(self.Deletes) {
		return errors.New("deletion without a matching cloud call")
	}
	for id, device := range devices {
		if removed[id] != (device.RevokedAt != 0) {
			return errors.New("revocation without identity removal")
		}
	}
	return nil
}

// An unknown store is never an empty store. Loss requires the export offer before the person's choice.
func (self *fi35Delete) safe(call fi35Call, kinds map[string]string) bool {
	if self.TargetId != call.TargetId || self.Sequence != call.Sequence ||
		self.ConfirmedAt == 0 || self.ConfirmedAt >= self.Sequence {
		return false
	}
	switch self.StoreState {
	case "none":
		return self.StoreId == "" && self.ReleasedStoreId == "" && self.Destination == "" &&
			self.MovedAt == 0 && self.OfferedAt == 0 && self.AcceptedAt == 0
	case "moved":
		return validFi35Id(self.StoreId) && self.ReleasedStoreId == self.StoreId &&
			validFi35Id(self.Destination) && kinds[self.Destination] == "" &&
			self.MovedAt > 0 && self.MovedAt < self.Sequence && self.OfferedAt == 0 && self.AcceptedAt == 0
	case "loss-accepted":
		return validFi35Id(self.StoreId) && self.ReleasedStoreId == self.StoreId &&
			self.OfferedAt > 0 && self.OfferedAt < self.AcceptedAt && self.AcceptedAt <= self.ConfirmedAt &&
			self.Destination == "" && self.MovedAt == 0
	default:
		return false
	}
}

// Build a fresh scan with no declarations and no source callbacks. Require every point before
// adding startup metadata so metadata alone cannot fill CC4. Findings never enter a schedule trace.
func (self *fi35Observation) checkPrivacy() error {
	capture := sidecartest.NewPrivacyCapture()
	seen := map[string]bool{}
	for _, device := range self.Devices {
		if len(device.Tokens) == 0 || seen[string(device.Key)] {
			return errors.New("missing token or shared cloud key")
		}
		seen[string(device.Key)] = true
		capture.AddSecret("cloud key", device.Key)
		for _, token := range device.Tokens {
			if seen[string(token)] {
				return errors.New("repeated cloud canary")
			}
			seen[string(token)] = true
			capture.AddSecret("cloud token", token)
		}
	}
	points := map[string]bool{}
	for _, item := range self.Captures {
		if !item.Class.Valid() || item.Class == sidecartest.PrivacyClassMx4Input ||
			item.Open != nil || len(item.Body) == 0 {
			return errors.New("missing or unreadable cloud privacy capture")
		}
		points[item.Class.Point()] = true
		capture.Add(item.Class, "cloud observation", item.Body)
		capture.Add(item.Class, "capture class", []byte(item.Class))
		if item.Name != "" {
			capture.Add(item.Class, "cloud source name", []byte(item.Name))
		}
	}
	if !points["CC1"] || !points["CC2"] || !points["CC3"] || !points["CC4"] || !points["CC5"] ||
		len(self.StartupMetadata) == 0 {
		return errors.New("missing CC1-CC5 or startup metadata")
	}
	capture.Add(sidecartest.PrivacyClassEnv, "startup metadata", self.StartupMetadata)
	if len(capture.Scan()) != 0 {
		return errors.New("cloud credential leak or invalid canary")
	}
	return nil
}
