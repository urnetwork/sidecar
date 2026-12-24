//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// An enrolled device's own program list names the links a program is shared at on its page (T14), those another of the
// member's devices made included, with whom each is for; one revoked is gone at the next read. A device that has read no
// policy yet says that no one can open it there.
func TestProgramPageNamesTheLinksOfTheMembersShares(t *testing.T) {
	ctx := t.Context()
	world := newTestShareWorld(t)
	// the enrolled device's test policy is signed then, and not current before
	world.records.clock.Advance(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).Sub(world.records.clock.Now()))
	shared := world.approve(world.reviewWide())
	world.versions()

	device := world.records.device(true)
	host := sidecar.EnrolledAgentxHostForTest(t, device.sidecarId, device.key.Seed(), world.records.clock, 64*1024, "synthetic share list canary").Host
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Bind(device.tap, func() sidecar.RecordAuthView { return world.records.auth.Tip() })
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	if err := record.DrainSpool(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := host.ProgramList()
	if err != nil {
		t.Fatal(err)
	}
	page, err := list.Show(ctx, world.program.Id)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Shares) != 1 || slices.ContainsFunc(page.Unavailable, func(one sidecar.ProgramListUnavailable) bool { return one.Source == "shares" }) {
		t.Fatalf("the page's shares: %+v, unavailable %+v", page.Shares, page.Unavailable)
	}
	if share := page.Shares[0]; share.ShareId != shared.ShareId || share.ProgramId != world.program.Id || share.Host != world.host ||
		share.Audience != sidecar.ProgramShareAudienceNameAnyone || share.AudienceNow != "" || share.Created.IsZero() {
		t.Errorf("the page's share: %+v", share)
	}
	if _, err := world.shares.Unshare(ctx, shared.ShareId, true); err != nil {
		t.Fatal(err)
	}
	world.versions()
	if page, err = list.Show(ctx, world.program.Id); err != nil || len(page.Shares) != 0 {
		t.Fatalf("the page after the link was revoked: %+v, %v", page, err)
	}
}
