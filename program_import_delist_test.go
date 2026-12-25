//go:build !ios_extension && !sidecar_http && !js

// Test-only policy keys and a local fixture device exercise both sides of
// the withdrawal line and the compatibility hold on signing.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The hash names testFeaturedReview's synthetic release only.
const testFeaturedWithdrawal = `[{"name":"superpowers","commits":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],"code":"security","reason":"Unsafe script","advice":"Remove this version.","date":"2026-12-03"}]`

// Shape and semantics are checked before any device accepts the document,
// even when an otherwise valid test signature covers the bytes.
func TestProgramFeaturedWithdrawalReader(t *testing.T) {
	document := func(body string) []byte {
		return testAttestPolicyEdit(t, "  \"custody\": [", "  \"featured_delistings\": "+body+",\n  \"custody\": [")
	}
	line := testFeaturedWithdrawal
	for _, reason := range []string{"security", "ownership", "dead-repository"} {
		entry := strings.Replace(line, "security", reason, 1)
		policy, err := testAttestVerifyDocument(t, document(entry))
		if err != nil || string(policy.FeaturedDelistings) != entry {
			t.Fatalf("missing exact %s line %v", reason, err)
		}
	}
	commit := strings.Repeat("a", 40)
	for description, body := range map[string]string{
		"null":               "null",
		"wrong shape":        "{}",
		"licence":            strings.Replace(line, "security", "licence", 1),
		"duplicate":          line[:len(line)-1] + "," + line[1:],
		"empty list of pins": strings.Replace(line, `"`+commit+`"`, "", 1),
		"empty advice":       strings.Replace(line, "Remove this version.", "", 1),
		"missing reason":     strings.Replace(line, `"reason":"Unsafe script",`, "", 1),
		"wrong name":         strings.Replace(line, "superpowers", "Superpowers", 1),
		"unknown key":        strings.Replace(line, `"date"`, `"action":"stop","date"`, 1),
		"case alias":         strings.Replace(line, `"name"`, `"Name"`, 1),
		"two reasons":        strings.Replace(line, `"name"`, `"code":"security","name"`, 1),
		"wrong date":         strings.Replace(line, "2026-12-03", "2026-02-29", 1),
		"all commits":        strings.Replace(line, commit, "*", 1),
		"abbreviated":        strings.Replace(line, commit, commit[:8], 1),
		"control":            strings.Replace(line, "Unsafe script", `Unsafe\nscript`, 1),
	} {
		testAttestWantFormatRefusal(t, description, document(body))
	}
}

// A supported reader is necessary even to sign an empty array. A later
// unrelated edit preserves the exact pin and other policy lines.
func TestProgramFeaturedWithdrawalBuilder(t *testing.T) {
	for _, staging := range []bool{false, true} {
		world := newTestAttestStoreWorld(t)
		args := &ComputePolicyBuilderArgs{Staging: staging, ReleaseKeys: []ssh.PublicKey{world.keys.release.PublicKey()}, Clock: world.clock}
		guarded := NewComputePolicyBuilder(args)
		args.Settings = DefaultComputePolicyBuildSettings()
		args.Settings.FeaturedDelistingsSignable = true
		compatible := NewComputePolicyBuilder(args)
		changes := testAttestFirstChanges()
		request := &ComputePolicyBuildArgs{Changes: changes, NotAfter: testAttestNow.Add(24 * time.Hour)}
		changes.FeaturedDelistings = json.RawMessage(strings.Replace(testFeaturedWithdrawal, "security", "licence", 1))
		if _, err := compatible.Build(request); !errors.Is(err, errComputePolicyBuildFormat) {
			t.Fatalf("licence alteration met %v", err)
		}
		for _, line := range []string{"[]", testFeaturedWithdrawal} {
			changes.FeaturedDelistings = json.RawMessage(line)
			if _, err := guarded.Build(request); !errors.Is(err, errComputePolicyBuildFeaturedDelistings) {
				t.Fatalf("missing signing hold %v", err)
			}
			first, err := compatible.Build(request)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := guarded.CheckSignable(first.Document); !errors.Is(err, errComputePolicyBuildFeaturedDelistings) {
				t.Fatalf("already built bytes bypassed signing hold %v", err)
			}
			reissue := &ComputePolicyBuildArgs{Previous: first.Policy, NotAfter: request.NotAfter}
			if _, err := guarded.Build(reissue); !errors.Is(err, errComputePolicyBuildFeaturedDelistings) {
				t.Fatalf("carried line bypassed signing hold %v", err)
			}
			next, err := compatible.Build(reissue)
			if err != nil || !bytes.Equal(next.Policy.FeaturedDelistings, first.Policy.FeaturedDelistings) || !bytes.Equal(next.Policy.Support, first.Policy.Support) {
				t.Fatalf("missing policy lines %v", err)
			}
			reissue.Changes = &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{FeaturedDelistings: true}, FeaturedDelistings: changes.FeaturedDelistings}
			if _, err := compatible.Build(reissue); err == nil {
				t.Fatal("simultaneous put and removal")
			}
			reissue.Changes.FeaturedDelistings = nil
			removed, err := compatible.Build(reissue)
			if err != nil || removed.Policy.FeaturedDelistings != nil || !bytes.Equal(removed.Policy.Support, first.Policy.Support) {
				t.Fatalf("unrelated line changed on removal %v", err)
			}
		}
	}
}

// Installation and warning display consult different clocks. Stale, failed
// and malformed refreshes cannot make the card available or erase a warning.
func TestProgramFeaturedLocalWithdrawal(t *testing.T) {
	world := newTestAttestStoreWorld(t)
	store := world.open(t, 0)
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{Store: store, Verifier: store.verifier, Settings: store.settings})
	if err != nil {
		t.Fatal(err)
	}
	fixture := testFeaturedReview()
	release, err := programCanonicalJson([]featuredReview{fixture})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gate.featuredSkills(release); !errors.Is(err, ErrComputePolicyNotCurrent) {
		t.Fatalf("card without policy %v", err)
	}
	settings := DefaultComputePolicyBuildSettings()
	settings.FeaturedDelistingsSignable = true
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Settings: settings, ReleaseKeys: []ssh.PublicKey{world.keys.release.PublicKey()}, Clock: world.clock})
	offer := func(changes *ComputePolicyChangeSet) {
		t.Helper()
		built, err := builder.Build(&ComputePolicyBuildArgs{Previous: store.Newest(), Changes: changes, NotAfter: testAttestNow.Add(24 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Offer(built.Document, testAttestSign(t, world.keys.policy, ComputePolicyNamespace, built.Document)); err != nil {
			t.Fatal(err)
		}
	}
	offer(testAttestFirstChanges())
	if skills, err := gate.featuredSkills(release); err != nil || len(skills) != 1 {
		t.Fatalf("missing release card %v", err)
	}
	offer(&ComputePolicyChangeSet{FeaturedDelistings: json.RawMessage(testFeaturedWithdrawal)})
	if skills, err := gate.featuredSkills(release); err != nil || len(skills) != 0 {
		t.Fatalf("withdrawn release card %v", err)
	}
	other := fixture
	other.Pin.Commit = strings.Repeat("b", 40)
	updated, err := programCanonicalJson([]featuredReview{other})
	if err != nil {
		t.Fatal(err)
	}
	if skills, err := gate.featuredSkills(updated); err != nil || len(skills) != 1 {
		t.Fatalf("unaffected commit withdrawn %v", err)
	}
	for _, key := range [][2]string{{fixture.Pin.Name, other.Pin.Commit}, {"spec-kit", fixture.Pin.Commit}} {
		if warning, err := store.featuredWarning(key[0], key[1]); warning != nil || err != nil {
			t.Fatalf("wrong match %v", err)
		}
	}
	if _, err := store.Offer([]byte("{}"), nil); err == nil {
		t.Fatal("unverified offer accepted")
	}
	if err := store.noteVersionSeen(store.Newest().Version + 1); err != nil {
		t.Fatal(err)
	}
	if _, err := gate.featuredSkills(updated); !errors.Is(err, ErrComputePolicyNotCurrent) {
		t.Fatalf("policy already overtaken %v", err)
	}
	world.clock.Set(testAttestNow.Add(48 * time.Hour))
	if _, err := gate.featuredSkills(updated); !errors.Is(err, ErrComputePolicyNotCurrent) {
		t.Fatalf("expired policy %v", err)
	}
	warning, err := store.featuredWarning(fixture.Pin.Name, fixture.Pin.Commit)
	if err != nil || warning == nil || warning.Reason != "Unsafe script" || warning.Advice != "Remove this version." {
		t.Fatalf("warning lost %v", err)
	}
	testFeaturedLocalKeep(t, gate)
	testFeaturedLinkWithdrawal(t, gate)
}

// The fixture host at the pulled commit, with the policy a member's device reads.
type importLinkFixture struct {
	*importNoticeFixture
	commit string
}

// The pulled commit, whatever the ref.
func (self *importLinkFixture) ResolvePublicRef(ctx context.Context, repository, ref string) (string, error) {
	return self.commit, nil
}

// The fixture's archive, under the pulled commit's name.
func (self *importLinkFixture) PublicArchive(ctx context.Context, repository, commit string, limit int64) ([]byte, string, string, error) {
	return self.importFixture.PublicArchive(ctx, repository, strings.Repeat("b", 40), limit)
}

// A link to the pulled repository at a covered commit says why in its review, also under a name the repository had
// before. Another commit, another repository and a device with no policy say nothing.
func testFeaturedLinkWithdrawal(t *testing.T, gate *ComputePolicyGate) {
	t.Helper()
	entry := testFeaturedReview()
	entry.Pin.Earlier = []string{"obra/fixture-powers"}
	list, err := programCanonicalJson([]featuredReview{entry})
	if err != nil {
		t.Fatal(err)
	}
	shipped := programFeaturedRelease
	t.Cleanup(func() { programFeaturedRelease = shipped })
	programFeaturedRelease = list
	const line = "superpowers was pulled from Featured skills on 2026-12-03: Unsafe script. Remove this version."
	covered := strings.Repeat("a", 40)
	for name, link := range map[string]struct {
		source string
		commit string
		gate   *ComputePolicyGate
		shown  bool
	}{
		"covered":          {source: "obra/superpowers", commit: covered, gate: gate, shown: true},
		"spelled another":  {source: "https://github.com/Obra/Superpowers", commit: covered, gate: gate, shown: true},
		"earlier name":     {source: "obra/Fixture-Powers", commit: covered, gate: gate, shown: true},
		"other commit":     {source: "obra/superpowers", commit: strings.Repeat("c", 40), gate: gate},
		"other repository": {source: "fixtures/folding", commit: covered, gate: gate},
		"no policy":        {source: "obra/superpowers", commit: covered},
	} {
		host := &importLinkFixture{commit: link.commit, importNoticeFixture: &importNoticeFixture{
			importRunnerFixture: &importRunnerFixture{importFixture: testImportFixture(t)}, gate: link.gate}}
		review, err := DefaultProgramSettings().DetectProgramImport(t.Context(), host, host, link.source, ProgramImportOptions{Name: "my-link"})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if slices.Contains(review.Notices, line) != link.shown {
			t.Errorf("%s: notices %q", name, review.Notices)
		}
	}
}
