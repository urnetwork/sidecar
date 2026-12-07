//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

func TestHarnessReadsSelectedApprovalsSkill(t *testing.T) {
	const request = `{"name":"sidecar-approvals"}`
	want := testSkillReadFixture(t, "testdata/skill/sidecar-approvals.md")
	t.Run("default selection", func(t *testing.T) {
		read := testDispatchSkillRead(t, &HarnessArgs{}, HarnessProfileLocal)
		if got, err := read(request); got != nil || !errors.Is(err, ErrSkillReadUnknown) {
			t.Fatalf("the default release selection returned the approvals skill: %v", err)
		}
	})
	t.Run("explicit selection", func(t *testing.T) {
		settings := DefaultSkillSettings()
		settings.Installed = append(settings.Installed, SkillApprovalsName)
		read := testDispatchSkillRead(t, &HarnessArgs{SkillSettings: settings}, HarnessProfileLocal)
		got, err := read(request)
		if err != nil {
			t.Fatal(err)
		}
		if got.result.Text != want || got.result.Trust != HarnessToolTrusted || !got.keep {
			t.Fatal("skill_read did not return the approved release body as a trusted built-in read")
		}
	})
	t.Run("tier withholds", func(t *testing.T) {
		settings := DefaultSkillSettings()
		settings.Installed = append(settings.Installed, SkillApprovalsName)
		settings.NetworkTiers = []string{"free"}
		settings.Tiers[SkillApprovalsName] = []string{"team"}
		read := testDispatchSkillRead(t, &HarnessArgs{SkillSettings: settings}, HarnessProfileLocal)
		if got, err := read(request); got != nil || !errors.Is(err, ErrSkillReadUnknown) {
			t.Fatalf("skill_read returned the approvals skill for a withheld tier: %v", err)
		}
	})
}
