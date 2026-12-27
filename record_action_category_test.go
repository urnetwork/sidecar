//go:build !ios_extension && !js

// A mail category's address under kind 8, version 9 (§15.9): the builder picks it for an action naming the category's
// site or the label a rotation replaces, every parser holds its shape, a reader built before it refuses it whole, the
// card names what the approval is for, and no approval of one is an approval of a plain address or another category.

package sidecar

import (
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The address bakery of a category: a new one for site, or a rotation's after label.
func testCategoryAction(site string, label string) *protocol.CanonicalAction {
	return &protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: "bakery", CategorySite: site, FollowsLabel: label}
}

// A category's action is version 9's whoever builds it, its bytes fixed; the plain address keeps the bytes it had. A
// reader that knows versions 1 to 8 refuses the category whole.
func TestCategoryActionBuildsAtVersion9(t *testing.T) {
	before := testRecordVersionsKnown(1, canonicalActionVersionVersioning, canonicalActionVersionAccessRequest, canonicalActionVersionSealedGrant,
		canonicalActionVersionCompute, canonicalActionVersionTlsSignIn, canonicalActionVersionTlsRefile, canonicalActionVersionHarnessGrant)
	name := "b20106" + hex.EncodeToString([]byte("bakery"))
	for want, action := range map[string]*protocol.CanonicalAction{
		"08086009" + name + "e2070b" + hex.EncodeToString([]byte("bakery.test")): testCategoryAction("bakery.test", ""),
		"08086009" + name + "ea070a" + hex.EncodeToString([]byte("otter-4821")):  testCategoryAction("", "otter-4821"),
		"08086001" + name: testCategoryAction("", ""),
	} {
		stored := buildTestAction(t, action)
		if got := hex.EncodeToString(stored.Bytes); got != want || action.GetVersion() != 0 {
			t.Errorf("built %s, not %s", got, want)
		}
		parsed, err := ParseStoredCanonicalAction(stored.Bytes)
		if err != nil || !proto.Equal(parsed.Action, stored.Action) {
			t.Errorf("%s does not read back: %v", want, err)
		}
		_, err = parseStoredCanonicalAction(stored.Bytes, before)
		if category := action.GetCategorySite()+action.GetFollowsLabel() != ""; category != errors.Is(err, ErrCanonicalActionVersionUnknown) {
			t.Errorf("%s at a reader built before version 9: %v", want, err)
		}
	}
}

// What version 9 is not: no category, two at once, a group's address, a template, another kind's action, a field of
// another act, or a category's field at another version. The builder and every parser refuse it.
func TestCategoryActionRefusesAnotherShape(t *testing.T) {
	for name, action := range map[string]*protocol.CanonicalAction{
		"no category":            {Kind: uint32(SidecarActionAliasCreate), Version: 9, Alias: "bakery"},
		"a site and a label":     testCategoryAction("bakery.test", "otter-4821"),
		"no name":                {Kind: uint32(SidecarActionAliasCreate), Version: 9, CategorySite: "bakery.test"},
		"a group":                {Kind: uint32(SidecarActionAliasCreate), Version: 9, Alias: "bakery", AliasGroup: "ops", CategorySite: "bakery.test"},
		"a template":             {Kind: uint32(SidecarActionAliasCreate), Version: 9, Alias: "bakery", CategorySite: "bakery.test", Scope: true},
		"a removal":              {Kind: uint32(SidecarActionAliasDelete), Version: 9, Alias: "bakery", CategorySite: "bakery.test"},
		"a version read":         {Kind: uint32(SidecarActionAliasCreate), Version: 9, Alias: "bakery", CategorySite: "bakery.test", BaseVersion: 3},
		"a site at version 1":    {Kind: uint32(SidecarActionAliasCreate), Version: 1, Alias: "bakery", CategorySite: "bakery.test"},
		"a label at version 1":   {Kind: uint32(SidecarActionAliasCreate), Version: 1, Alias: "bakery", FollowsLabel: "otter-4821"},
		"a site on a DNS record": {Kind: uint32(SidecarActionDnsSet), Version: 1, DnsName: "www", DnsType: "A", DnsValue: "192.0.2.10", CategorySite: "bakery.test"},
	} {
		if _, err := NewCanonicalAction(action); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s: the builder answered %v", name, err)
		}
		parsed := proto.Clone(action).(*protocol.CanonicalAction)
		if parsed.GetVersion() == 0 {
			parsed.Version = 9
		}
		if _, err := ParseStoredCanonicalAction(testRecordStored(t, parsed)); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s: a parser answered %v", name, err)
		}
	}
}

// The plain address, a category of each of two sites that share their name, and two rotations are five actions, and a
// template for addresses covers no category.
func TestCategoryActionIsNoOtherAct(t *testing.T) {
	stored := []string{}
	for _, action := range []*protocol.CanonicalAction{testCategoryAction("", ""), testCategoryAction("bakery.test", ""), testCategoryAction("bakery.example", ""),
		testCategoryAction("", "otter-4821"), testCategoryAction("", "heron-0007")} {
		stored = append(stored, string(buildTestAction(t, action).Bytes))
	}
	slices.Sort(stored)
	if len(slices.Compact(stored)) != 5 {
		t.Error("two different acts have one action")
	}
	for _, name := range []string{"", "bakery"} {
		template := buildTestAction(t, &protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: name, Scope: true})
		if !ActionMatchesTemplate(template, buildTestAction(t, testCategoryAction("", ""))) {
			t.Errorf("a template for the address %q covers no address", name)
		}
		if ActionMatchesTemplate(template, buildTestAction(t, testCategoryAction("bakery.test", ""))) ||
			ActionMatchesTemplate(template, buildTestAction(t, testCategoryAction("", "otter-4821"))) {
			t.Errorf("a template for the address %q covers a category", name)
		}
	}
}

// The terminal's card names the site or the label too, and a request that a person's mail finishes by itself, which is
// for one plain address, takes no category.
func TestCategoryActionOnItsCard(t *testing.T) {
	for want, action := range map[string]*protocol.CanonicalAction{
		"category_site: bakery.test": testCategoryAction("bakery.test", ""), "follows_label: otter-4821": testCategoryAction("", "otter-4821"),
	} {
		requested := testRecordRequest(t, buildTestAction(t, action).Bytes)
		request, err := ParseStoredApprovalRequest(testRecordStored(t, requested))
		if err != nil {
			t.Fatal(err)
		}
		render := RenderApprovalRequest(request)
		if text := render.Text(); !render.Whole() || !strings.Contains(text, want) || !strings.Contains(text, "alias: bakery") {
			t.Errorf("the card lacks %q:\n%s", want, text)
		}
	}
	completion := func(action *protocol.CanonicalAction) error {
		requested := testRecordRequest(t, buildTestAction(t, action).Bytes)
		requested.Version, requested.Uses, requested.Summary, requested.RunId, requested.AgentId = approvalRequestVersion3, 1, "", nil, nil
		_, err := ParseStoredApprovalRequest(testRecordStored(t, requested))
		return err
	}
	if err := completion(testCategoryAction("", "")); err != nil {
		t.Errorf("a plain address finished by itself: %v", err)
	}
	for _, action := range []*protocol.CanonicalAction{testCategoryAction("bakery.test", ""), testCategoryAction("", "otter-4821")} {
		if err := completion(action); !errors.Is(err, ErrRecordStoredInvalid) {
			t.Errorf("a category finished by itself: %v", err)
		}
	}
}
