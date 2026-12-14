//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !js && !ios_extension && !ios && !android && !sdk_mobile_bind

// FS-129's socket clauses at T2 (fs129.go): each registered case's schedule and its twin, fixed, each on a fresh Net,
// and the join and designation clauses the same way. The case's own TestFs129 and TestFs129Forged, which call RunRow,
// wait for the row's other clauses and the review phase's exhaustive schedules, so the gate reads the row missing until
// then.

package fault

import (
	"testing"
)

func TestFs129SocketClauses(t *testing.T) {
	registration := Lookup("FS-129", "", TierT2)
	if registration == nil {
		t.Fatal("FS-129 has no T2 builder registered")
	}
	schedule := registration.Build(nil)
	if schedule.Twin == nil || schedule.Refuses == "" {
		t.Fatal("FS-129's refusal schedule names no twin")
	}
	RunTest(t, schedule, nil)
}

func TestFs129SocketClausesTwin(t *testing.T) {
	RunTest(t, twinBuilder(Lookup("FS-129", "", TierT2).Build(nil))(nil), nil)
}

func TestFs129SocketForgedHolder(t *testing.T) {
	registration := Lookup("FS-129", "forged", TierT2)
	if registration == nil {
		t.Fatal("FS-129's forged case has no T2 builder registered")
	}
	schedule := registration.Build(nil)
	if schedule.Twin == nil || !schedule.Forged {
		t.Fatal("FS-129's forged schedule is not forged or names no twin")
	}
	RunTest(t, schedule, nil)
}

func TestFs129SocketForgedHolderTwin(t *testing.T) {
	RunTest(t, twinBuilder(Lookup("FS-129", "forged", TierT2).Build(nil))(nil), nil)
}

// A join or designation clause's schedule, fixed: registered on T2 under the row's main part, a refusal naming its twin.
func fs129Clause(t *testing.T, clause string, registered *ClauseRegistration) *Schedule {
	t.Helper()
	registration := LookupClause("FS-129", clause)
	if registration == nil || registration != registered {
		t.Fatalf("FS-129 has no clause %q registered", clause)
	}
	if registration.Case != "" || len(registration.Tiers) != 1 || registration.Tiers[0] != TierT2 {
		t.Fatalf("the clause registered as %s", registration)
	}
	schedule := registration.Build(nil)
	if schedule.Twin == nil || schedule.Refuses == "" {
		t.Fatalf("%s names no twin, or refuses nothing", registration)
	}
	return schedule
}

func TestFs129StoreDesignationsRefused(t *testing.T) {
	RunTest(t, fs129Clause(t, "store designations refused", Fs129StoreDesignationsRefusedClause), nil)
}

func TestFs129StoreDesignationsRefusedTwin(t *testing.T) {
	RunTest(t, twinBuilder(fs129Clause(t, "store designations refused", Fs129StoreDesignationsRefusedClause))(nil), nil)
}

func TestFs129ForgedListingStoppedAtTheSafetyNumber(t *testing.T) {
	RunTest(t, fs129Clause(t, "forged listing stopped at the safety number", Fs129ForgedListingClause), nil)
}

func TestFs129ForgedListingStoppedAtTheSafetyNumberTwin(t *testing.T) {
	RunTest(t, twinBuilder(fs129Clause(t, "forged listing stopped at the safety number", Fs129ForgedListingClause))(nil), nil)
}

func TestFs129LocalStoreMovedNamesTheNewHolder(t *testing.T) {
	RunTest(t, fs129Clause(t, "local store moved names the new holder", Fs129StoreMovedClause), nil)
}

func TestFs129LocalStoreMovedNamesTheNewHolderTwin(t *testing.T) {
	RunTest(t, twinBuilder(fs129Clause(t, "local store moved names the new holder", Fs129StoreMovedClause))(nil), nil)
}

func TestFs129OfflineWithNoNetworkListener(t *testing.T) {
	RunTest(t, fs129Clause(t, "offline with no network listener", Fs129OfflineClause), nil)
}

func TestFs129OfflineWithNoNetworkListenerTwin(t *testing.T) {
	RunTest(t, twinBuilder(fs129Clause(t, "offline with no network listener", Fs129OfflineClause))(nil), nil)
}
