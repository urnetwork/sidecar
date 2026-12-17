// Synthetic FI-35 observations. Each refusal starts with a passing observation and changes one fact.

package fault

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One stack with two independently signed-in devices. The first removes the second's identity,
// then deletes the indexer after its store has moved. All values are local test data.
func fi35Fixture(cloud string) *fi35Observation {
	issued := time.Unix(1767225600, 0)
	resource := func(kind, id string) fi35Resource {
		return fi35Resource{
			Id: id, Kind: kind, Cloud: cloud, Account: "customer", StackTag: "stack", BilledTo: "customer",
		}
	}
	call := func(sequence uint64, identity, target, action, outcome string) fi35Call {
		return fi35Call{
			Sequence: sequence, IdentityId: identity, Cloud: cloud, Account: "customer",
			TargetId: target, Action: action, Outcome: outcome,
		}
	}
	return &fi35Observation{
		Cloud: cloud, Account: "customer", StackId: "stack", VmId: "vm", DiskId: "data",
		Resources: []fi35Resource{
			resource("indexer", "vm"), resource("disk", "data"), resource("network", "net"),
			resource("identity", "desktop"), resource("identity", "phone"),
		},
		ComputeCalls: []string{},
		Devices: []fi35Device{
			{
				IdentityId: "desktop", Key: []byte("synthetic-desktop-key"),
				Tokens: [][]byte{[]byte("synthetic-desktop-token")}, Trusted: true,
			},
			{
				IdentityId: "phone", Key: []byte("synthetic-phone-key"),
				Tokens: [][]byte{[]byte("synthetic-phone-token")}, RevokedAt: 5,
			},
		},
		Calls: []fi35Call{
			call(1, "desktop", "vm", "start", "allowed"),
			call(2, "phone", "data", "resize", "allowed"),
			call(3, "phone", "vm", "console", "allowed"),
			call(4, "desktop", "manual", "stop", "refused"),
			call(5, "desktop", "phone", "remove-identity", "allowed"),
			call(6, "phone", "phone", "exchange", "refused"),
			call(7, "desktop", "vm", "stop", "allowed"),
			call(10, "desktop", "vm", "delete", "allowed"),
		},
		Deletes: []fi35Delete{{
			Sequence: 10, TargetId: "vm", ConfirmedAt: 9, StoreState: "moved", StoreId: "store",
			ReleasedStoreId: "store", Destination: "other-holder", MovedAt: 8,
		}},
		Invite: fi35Invite{
			Id: "invite", VmId: "vm", IssuedAt: issued, Expires: issued.Add(15 * time.Minute),
		},
		Enrollments: []fi35Enrollment{{
			InviteId: "invite", VmId: "vm", SidecarId: sidecar.Id{1}, At: issued.Add(time.Minute),
		}},
		StartupInviteId: "invite",
		StartupMetadata: []byte("synthetic startup invite"),
		Captures: []sidecartest.PrivacyItem{
			{Class: sidecartest.PrivacyClassHandler, Body: []byte("request")},
			{Class: sidecartest.PrivacyClassFrame, Body: []byte("frame")},
			{Class: sidecartest.PrivacyClassObject, Body: []byte("sealed object")},
			{Class: sidecartest.PrivacyClassLog, Body: []byte("log")},
			{Class: sidecartest.PrivacyClassStore, Body: []byte("store")},
		},
	}
}

// Never include the offending bytes or capture source in an invariant failure.
func fi35Refuse(t *testing.T, name string, observation *fi35Observation) {
	t.Helper()
	err := observation.check(defaultFi35Settings())
	if err == nil {
		t.Fatalf("accepted %s", name)
	}
	if strings.Contains(err.Error(), "synthetic-") {
		t.Fatalf("reported private data for %s", name)
	}
}

// One check per observed step and one final read, without registering any schedule or oracle.
func TestFi35CustodyObservations(t *testing.T) {
	for _, cloud := range []string{"gcp", "aws"} {
		observation := fi35Fixture(cloud)
		reads := 0
		invariant := fi35Custody(defaultFi35Settings(), func(oracle *Oracle) *fi35Observation {
			reads++
			if oracle.Final {
				return nil
			}
			return observation
		})
		schedule := &Schedule{Check: []Invariant{invariant}}
		if failures := checkInvariants(t.Context(), &Oracle{}, schedule.Check); len(failures) != 0 {
			t.Fatal(failures)
		}
		final := &Oracle{Step: 1, Final: true}
		failures := checkInvariants(t.Context(), final, schedule.Check)
		if reads != 2 || len(failures) != 1 || !failures[0].Final || failures[0].Step != 1 {
			t.Fatal("missing final observation passed")
		}
	}
	if fi35Custody(defaultFi35Settings(), nil).Check(t.Context(), &Oracle{}) == nil {
		t.Fatal("missing observation source passed")
	}
}

// Actual account, tag and billing come from the observed inventory.
func TestFi35StackCustody(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*fi35Observation)
	}{
		{"missing account", func(o *fi35Observation) { o.Account = "" }},
		{"no resources", func(o *fi35Observation) { o.Resources = nil }},
		{"absent VM", func(o *fi35Observation) { o.VmId = "absent" }},
		{"absent disk", func(o *fi35Observation) { o.DiskId = "absent" }},
		{"foreign provider", func(o *fi35Observation) { o.Resources[0].Cloud = "aws" }},
		{"foreign project", func(o *fi35Observation) { o.Resources[1].Account = "other" }},
		{"wrong billing", func(o *fi35Observation) { o.Resources[0].BilledTo = "broker" }},
		{"missing billing", func(o *fi35Observation) { o.Resources[1].BilledTo = "" }},
		{"missing tag", func(o *fi35Observation) { o.Resources[2].StackTag = "" }},
		{"wrong stack", func(o *fi35Observation) { o.Resources[3].StackTag = "other" }},
		{"duplicate disk", func(o *fi35Observation) { o.Resources = append(o.Resources, o.Resources[1]) }},
		{"enclave without evidence", func(o *fi35Observation) { o.Resources[0].Kind = "enclave" }},
		{"missing compute log", func(o *fi35Observation) { o.ComputeCalls = nil }},
		{"compute billing", func(o *fi35Observation) { o.ComputeCalls = []string{"reserve"} }},
	} {
		o := fi35Fixture("gcp")
		test.edit(o)
		fi35Refuse(t, test.name, o)
	}
}

// The second redemption fails even for the same sidecar. The deadline itself is too late.
func TestFi35InviteCustody(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*fi35Observation)
	}{
		{"missing invite", func(o *fi35Observation) { o.Invite = fi35Invite{} }},
		{"wrong startup invite", func(o *fi35Observation) { o.StartupInviteId = "other" }},
		{"unredeemed", func(o *fi35Observation) { o.Enrollments = nil }},
		{"missing sidecar", func(o *fi35Observation) { o.Enrollments[0].SidecarId = sidecar.Id{} }},
		{"other VM", func(o *fi35Observation) { o.Enrollments[0].VmId = "other" }},
		{"wrong invite", func(o *fi35Observation) { o.Enrollments[0].InviteId = "other" }},
		{"before issue", func(o *fi35Observation) { o.Enrollments[0].At = o.Invite.IssuedAt.Add(-1) }},
		{"expired", func(o *fi35Observation) { o.Enrollments[0].At = o.Invite.Expires }},
		{"overlong", func(o *fi35Observation) { o.Invite.Expires = o.Invite.Expires.Add(1) }},
		{"reuse", func(o *fi35Observation) { o.Enrollments = append(o.Enrollments, o.Enrollments[0]) }},
	} {
		o := fi35Fixture("aws")
		test.edit(o)
		fi35Refuse(t, test.name, o)
	}
	o := fi35Fixture("aws")
	o.Enrollments[0].At = o.Invite.Expires.Add(-time.Nanosecond)
	if err := o.check(defaultFi35Settings()); err != nil {
		t.Fatal(err)
	}
	if o.check(fi35Settings{InviteWindow: time.Minute}) == nil {
		t.Fatal("ignored the shorter issuer window")
	}
}

// A denial on an unrelated VM is expected. A successful out-of-scope call must fail the invariant.
func TestFi35KeptCredential(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*fi35Observation)
	}{
		{"missing calls", func(o *fi35Observation) { o.Calls = nil }},
		{"unknown caller", func(o *fi35Observation) { o.Calls[0].IdentityId = "other" }},
		{"unknown result", func(o *fi35Observation) { o.Calls[3].Outcome = "" }},
		{"out of order", func(o *fi35Observation) { o.Calls[1].Sequence = 1 }},
		{"wrong cloud", func(o *fi35Observation) { o.Calls[0].Cloud = "gcp" }},
		{"other account", func(o *fi35Observation) { o.Calls[0].Account = "other" }},
		{"unmanaged VM", func(o *fi35Observation) { o.Calls[3].Outcome = "allowed" }},
		{"unsupported fallback", func(o *fi35Observation) { o.Calls[0].Action = "describe-all" }},
		{"new resource", func(o *fi35Observation) { o.Calls[0].Action = "create" }},
		{"network", func(o *fi35Observation) { o.Calls[0].TargetId = "net" }},
		{"disk console", func(o *fi35Observation) { o.Calls[2].TargetId = "data" }},
		{"late removal", func(o *fi35Observation) { o.Devices[1].RevokedAt = 4 }},
		{"missing removal", func(o *fi35Observation) { o.Calls[4].Outcome = "refused" }},
		{"still trusted", func(o *fi35Observation) { o.Devices[1].Trusted = true }},
		{"new revoked session", func(o *fi35Observation) { o.Calls[5].Outcome = "allowed" }},
		{"revoked caller", func(o *fi35Observation) { o.Calls[6].IdentityId = "phone" }},
	} {
		o := fi35Fixture("aws")
		test.edit(o)
		fi35Refuse(t, test.name, o)
	}
}

// A move, an informed loss and an observed non-holder are separate positive cases.
func TestFi35StoreDeletion(t *testing.T) {
	o := fi35Fixture("gcp")
	o.Calls = o.Calls[:7]
	o.Deletes = []fi35Delete{}
	if err := o.check(defaultFi35Settings()); err != nil {
		t.Fatal(err)
	}
	o.Deletes = nil
	fi35Refuse(t, "unobserved deletion history", o)
	o = fi35Fixture("gcp")
	o.Deletes = []fi35Delete{}
	fi35Refuse(t, "delete without evidence", o)
	o = fi35Fixture("gcp")
	o.Calls[7].Outcome = "refused"
	fi35Refuse(t, "evidence without delete", o)
	o = fi35Fixture("gcp")
	d := &o.Deletes[0]
	d.TargetId = "data"
	fi35Refuse(t, "wrong deletion target", o)
	d.TargetId = "vm"
	d.Destination = "vm"
	fi35Refuse(t, "move to the deleted VM", o)
	d.Destination = "other-holder"
	d.StoreState = ""
	fi35Refuse(t, "unknown store", o)
	d.StoreState = "moved"
	d.ReleasedStoreId = "other"
	fi35Refuse(t, "other store", o)
	d.ReleasedStoreId = d.StoreId
	d.MovedAt = d.Sequence
	fi35Refuse(t, "late move", o)
	*d = fi35Delete{Sequence: 10, TargetId: "vm", ConfirmedAt: 9, StoreState: "none"}
	if err := o.check(defaultFi35Settings()); err != nil {
		t.Fatal(err)
	}
	d.StoreState, d.StoreId, d.ReleasedStoreId = "loss-accepted", "store", "store"
	d.OfferedAt, d.AcceptedAt = 8, 9
	if err := o.check(defaultFi35Settings()); err != nil {
		t.Fatal(err)
	}
	d.OfferedAt = 0
	fi35Refuse(t, "missing export offer", o)
	d.OfferedAt = 9
	fi35Refuse(t, "offer after choice", o)
	d.OfferedAt, d.AcceptedAt = 8, 0
	fi35Refuse(t, "missing loss choice", o)
	d.AcceptedAt, d.ConfirmedAt = 9, 0
	fi35Refuse(t, "missing confirmation", o)
	o = fi35Fixture("aws")
	o.Calls[7].TargetId, o.Deletes[0].TargetId = "data", "data"
	if err := o.check(defaultFi35Settings()); err != nil {
		t.Fatal(err)
	}
	o.Deletes[0].MovedAt = 0
	fi35Refuse(t, "disk deletion before store move", o)
}

// Both raw keys and encoded tokens are forbidden. Each missing capture point fails independently.
func TestFi35CloudCanaries(t *testing.T) {
	for index := range fi35Fixture("aws").Captures {
		o := fi35Fixture("aws")
		o.Captures = append(o.Captures[:index], o.Captures[index+1:]...)
		fi35Refuse(t, "missing privacy point", o)
		o = fi35Fixture("aws")
		o.Captures[index].Body = o.Devices[0].Key
		fi35Refuse(t, "leaked cloud key", o)
	}
	o := fi35Fixture("gcp")
	o.StartupMetadata = []byte(base64.StdEncoding.EncodeToString(o.Devices[1].Tokens[0]))
	fi35Refuse(t, "encoded token in startup metadata", o)
	o = fi35Fixture("aws")
	o.Captures[4].Name = string(o.Devices[0].Tokens[0])
	fi35Refuse(t, "leaking source name", o)
	o = fi35Fixture("aws")
	o.StartupMetadata = nil
	fi35Refuse(t, "missing startup metadata", o)
	o = fi35Fixture("aws")
	o.Captures[0].Class = sidecartest.PrivacyClassMx4Input
	fi35Refuse(t, "unscanned input", o)
	o = fi35Fixture("aws")
	o.Devices[0].Key = o.Devices[1].Key
	fi35Refuse(t, "shared device key", o)
	o = fi35Fixture("gcp")
	o.Devices[0].Tokens = nil
	fi35Refuse(t, "missing token", o)
	o = fi35Fixture("gcp")
	o.Devices[1].Key = []byte("short")
	fi35Refuse(t, "unscannable canary", o)
}
