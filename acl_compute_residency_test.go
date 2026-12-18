package sidecar

import (
	"testing"

	"google.golang.org/protobuf/proto"
)

// QD-2126. Only residence leaves the device. The owner exceptions stay
// local. The two orderings have just one signed projection.
func TestComputeBlockResidency(t *testing.T) {
	const expected = `{"allow":["EU/EEA","US"]}`
	policy := `{"compute":{"residency":{"allow":["US","EU/EEA"]},"anonymous_private":true,"anonymous_eu":true}}`
	block := testComputeBlockParsed(t, policy)
	if block.AnonymousPrivate == nil || !*block.AnonymousPrivate || block.AnonymousEu == nil || !*block.AnonymousEu {
		t.Fatal("device-only switches lost")
	}
	rows, err := CompileAcl(testComputeBlockInput(newTestComputeBlockWorld(t, policy)))
	if err != nil {
		t.Fatal(err)
	}
	other, err := CompileAcl(testComputeBlockInput(newTestComputeBlockWorld(t, `{"compute":{"residency":`+expected+`}}`)))
	if err != nil || !proto.Equal(rows.GetComputeRows(), other.GetComputeRows()) || rows.GetComputeRows().GetResidency() != expected {
		t.Fatalf("residency row %v %v", rows.GetComputeRows(), err)
	}
	if _, err := ParseComputeResidencyProjection(`{"allow":["US","EU/EEA"]}`); err == nil {
		t.Fatal("accepted a noncanonical signed row")
	}
	for _, invalid := range []string{`null`, `"EU"`, `{}`, `"world"`, `{"allow":[]}`, `{"allow":["DE"],"allow":["US"]}`, `{"allow":["DE"],"deny":["AT"]}`, `{"allow":["DE","DE"]}`, `{"deny":["ZZ"]}`, `{"allow":["eu/eea"]}`} {
		if _, err := ParseAclPolicy([]byte(`{"compute":{"residency":` + invalid + `}}`)); err == nil {
			t.Fatalf("accepted %s", invalid)
		}
	}
}
