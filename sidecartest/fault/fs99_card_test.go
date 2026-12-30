//go:build sidecar_testhooks

package fault

// FS-99's cards case on T2 (fs99_cards_evs.go): the row's format-2 case under the explorer's seeds, and its mutant.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestFs99Cards(t *testing.T) {
	RunRow(t, "FS-99", "cards", nil)
}

// The daemon that erased P is removed as compromised afterwards. Its CLOSUREs count no longer, so nobody carries one on
// (evs_erase_judged.go); the other admin's device judged its ERASEs before the removal, so P stays erased there, also
// with its directory opened again, and nothing is left to do.
func TestFs99CardsErasedByADeviceRemovedAsCompromisedStayErased(t *testing.T) {
	ctx := t.Context()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	schedule, state := newFs99CardsSchedule(net, nil)
	world := state.world
	eraseCount, closureCount := 0, 0
	// how the second admin's device reads what the removed one sent
	read := func(closuresUnchecked bool) error {
		erasures, err := world.Erasures(ctx, fs99CardsSecond)
		if err != nil {
			return err
		}
		closures, err := world.CardClosures(ctx, fs99CardsSecond)
		if err != nil {
			return err
		}
		if len(erasures) == 0 || len(closures) == 0 || eraseCount != 0 && (eraseCount != len(erasures) || closureCount != len(closures)) {
			return fmt.Errorf("%d ERASEs and %d CLOSUREs, %d and %d before", len(erasures), len(closures), eraseCount, closureCount)
		}
		eraseCount, closureCount = len(erasures), len(closures)
		for _, erasure := range erasures {
			if erasure.Unchecked {
				return fmt.Errorf("the ERASE at %d, which this device judged before, is unchecked", erasure.Version)
			}
		}
		for _, closure := range closures {
			if closure.Unchecked != closuresUnchecked {
				return fmt.Errorf("the CLOSURE at %d reads unchecked %t", closure.Version, closure.Unchecked)
			}
		}
		return nil
	}
	schedule.Steps = append(schedule.Steps,
		&Step{Actor: fs99CardsSecond, Action: func(ctx context.Context, net *Net) error { return read(false) }},
		&Step{Actor: fs99CardsOwner, Action: func(ctx context.Context, net *Net) error {
			world.RemoveCompromised(fs99CardsAdmin)
			return nil
		}},
		&Step{Actor: fs99CardsSecond, Action: world.Reopen(fs99CardsSecond)},
		&Step{Actor: fs99CardsSecond, Action: func(ctx context.Context, net *Net) error {
			if _, err := world.Pass(ctx, fs99CardsSecond); err != nil {
				return fmt.Errorf("the second admin's pass after the removal: %w", err)
			}
			if err := read(true); err != nil {
				return err
			}
			erasure, err := world.Erasure(fs99CardsSecond)
			if err != nil {
				return err
			}
			if orphans, err := erasure.OrphanCardKeys(ctx, world.DirectoryId, state.revocation.RequestId); err != nil || len(orphans) != 0 {
				return fmt.Errorf("%d keys to destroy for the removed device: %v", len(orphans), err)
			}
			for _, path := range []string{state.repoPath(), state.cardPath(fs99CardsWriterA)} {
				if held, err := world.KeysHeld(ctx, net, state.noted, path); err != nil || held != 0 {
					return fmt.Errorf("%d keys of versions naming P: %v", held, err)
				}
			}
			for _, file := range world.Device(fs99CardsSecond).Client.Cards() {
				if bytes.Contains(file.Content, []byte(fs99CardsRepoTitle)) || bytes.Contains(file.Content, []byte(fs99CardsProject)) {
					return fmt.Errorf("P's name is back at %s version %d", file.Path, file.Version)
				}
			}
			if live, err := state.liveNamingP(ctx, fs99CardsSecond); err != nil || live != 0 {
				return fmt.Errorf("the cards ref's index holds %d documents naming P: %v", live, err)
			}
			return state.markerShown(fs99CardsSecond)
		}},
	)
	// the schedule's own check still holds: the removed daemon ran the request's erasure
	if result := Run(ctx, schedule, net); result.Err != nil {
		t.Fatal(result.Err)
	}
}

// The daemon dies between its CLOSURE of A's card and the ERASE, and is removed as compromised. A CLOSURE that whoever
// holds its key could have signed is no reason to destroy anything, so the other admin's pass leaves the keys of the
// chain it replaced standing. The CLOSURE is the card's standing version, so nothing of the request is left to rewrite,
// and that pass ends its erasure with a completion alone (QD-1132, QD-1137), which destroys nothing.
func TestFs99CardsClosedByADeviceRemovedAsCompromisedKeepTheirKeys(t *testing.T) {
	ctx := t.Context()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	schedule, state := newFs99CardsSchedule(net, nil)
	world := state.world
	killed := slices.IndexFunc(schedule.Steps, func(step *Step) bool { return step.Kill })
	if killed < 0 {
		t.Fatal("the schedule kills no daemon")
	}
	// up to the check that the CLOSURE stands with no ERASE
	schedule.Steps = append(slices.Clone(schedule.Steps[:killed+2]),
		&Step{Actor: fs99CardsOwner, Action: func(ctx context.Context, net *Net) error {
			world.RemoveCompromised(fs99CardsAdmin)
			state.successor = fs99CardsSecond
			return nil
		}},
		&Step{Actor: fs99CardsSecond, Action: func(ctx context.Context, net *Net) error {
			if _, err := world.Pass(ctx, fs99CardsSecond); err != nil {
				return fmt.Errorf("the second admin's pass after the removal: %w", err)
			}
			erasure, err := world.Erasure(fs99CardsSecond)
			if err != nil {
				return err
			}
			if orphans, err := erasure.OrphanCardKeys(ctx, world.DirectoryId, state.revocation.RequestId); err != nil || len(orphans) != 0 {
				return fmt.Errorf("%d keys to destroy for the removed device: %v", len(orphans), err)
			}
			if held, err := world.KeysHeld(ctx, net, state.noted, state.cardPath(fs99CardsWriterA)); err != nil || held == 0 {
				return fmt.Errorf("the replaced chain's keys went: %v", err)
			}
			return nil
		}},
	)
	if result := Run(ctx, schedule, net); result.Err != nil {
		t.Fatal(result.Err)
	}
}

// §7.8's directory rule gone: where X's tokens carry what its client asks for, evs takes its ERASE of A's card's keys,
// and the case fails at that step.
func TestFs99CardsMutantExchangeMintingXAdminFails(t *testing.T) {
	ctx := t.Context()
	net := sidecartest.NewNet(ctx, nil)
	defer net.Close()
	settings := DefaultFs99CardsSettings()
	settings.Mutant = true
	schedule := Fs99CardsOnEvsOf(net, settings)
	schedule.Id = "FS-99's cards mutant"
	result := Run(ctx, schedule, net)
	if result.Err == nil {
		t.Fatal("the mutant passed")
	}
	if !strings.Contains(result.Err.Error(), "was not refused") {
		t.Fatalf("the mutant failed elsewhere: %v", result.Err)
	}
}

// The schedule's oracle rejects committed work attributed to another request
// even after the original actions and checks have all succeeded.
func TestFs99CardsErasureAuthorityRejectsAnUnexpectedRequest(t *testing.T) {
	ctx := t.Context()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	schedule, state := newFs99CardsSchedule(net, nil)
	mismatchStep := len(schedule.Steps)
	var made, unexpected sidecar.Id
	schedule.Steps = append(schedule.Steps, &Step{Actor: "check", Action: func(_ context.Context, _ *Net) error {
		if state.revocation == nil {
			return errors.New("the revocation was not observed")
		}
		expected := *state.revocation
		made, unexpected = expected.RequestId, sidecar.NewId()
		expected.RequestId = unexpected
		state.revocation = &expected
		return nil
	}})
	result := Run(ctx, schedule, net)
	// the runner is the right one, so the request's id alone is what the invariant refuses
	mismatch := fmt.Sprintf("an ERASE of %s by %s: not the request's (%s) by its runner", made, state.world.Device(fs99CardsAdmin).SidecarId, unexpected)
	if result.FailedStep != mismatchStep || len(result.Violations) != 1 ||
		result.Violations[0].Invariant != "FI-25/erasers" ||
		!strings.Contains(result.Violations[0].Err.Error(), mismatch) {
		t.Fatalf("the request mismatch was not caught by the erasure invariant: %v", result.Err)
	}
}
