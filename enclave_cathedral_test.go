//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// enclave:cathedral's as-offered text, the draft the policy's authors sign (testdata/enclave/cathedral/disclosure.json):
// the policy's disclosure form, version 2 with no grace, since it widens who can read what an enclave holds (§2.8); it
// says plainly that URnetwork's account key and Cathedral can run commands inside and read all of it, that members'
// enclaves share one virtual machine, that a restart of the machine stops them all, and that an indexer's mail,
// password-reset mail among it, is readable there; and it claims nothing version 1's TEE did (QD-1632, Q-CATH-8, Q-CATH-9).
func TestEnclaveCathedralDisclosureAsOffered(t *testing.T) {
	data, err := os.ReadFile("testdata/enclave/cathedral/disclosure.json")
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	disclosure := &ComputePolicyDisclosure{}
	if err := decoder.Decode(disclosure); err != nil {
		t.Fatal(err)
	}
	if disclosure.Id != EnclaveCathedralDisclosureId || disclosure.Version != 2 || disclosure.GraceDays != 0 || len(disclosure.Locales) == 0 ||
		disclosure.Locales[0].Locale != "en" {
		t.Fatalf("the disclosure: %s v%d, grace %d", disclosure.Id, disclosure.Version, disclosure.GraceDays)
	}
	english := disclosure.Locales[0]
	if !strings.Contains(english.Summary, "URnetwork's account key and Cathedral can run commands inside") {
		t.Errorf("the summary does not say who can run commands inside: %q", english.Summary)
	}
	exposed := strings.Join(english.Exposed, "\n")
	for _, said := range []string{"no attestation of its own", "no TEE label", "same virtual machine", "restarts the machine", "password-reset mail", "machine's own address"} {
		if !strings.Contains(exposed, said) {
			t.Errorf("the text does not say %q", said)
		}
	}
	private := strings.Join(english.Private, "\n")
	for _, claim := range []string{"encrypted in memory", "checked its evidence", "never see them or its commands"} {
		if strings.Contains(private, claim) {
			t.Errorf("the text claims what a room is not: %q", claim)
		}
	}
	if EnclaveCathedralBadge != "Cathedral: URnetwork and Cathedral can run commands inside" {
		t.Errorf("the badge is not the owner's words: %q", EnclaveCathedralBadge)
	}
}
