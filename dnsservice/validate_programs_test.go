// Reserved program names cannot be claimed through a user DNS record.
package dnsservice

import "testing"

// The reservation covers ordinary and scoped zones and every owner
// rooted at the label. A malformed hash cannot fall back to a user owner.
func TestUserRecordOnProgramsLabelRefused(t *testing.T) {
	for _, zone := range []*DnsUserRecordContext{{Apex: "net.example."}, {Apex: "design.net.example.", Scope: "design"}} {
		for _, prefix := range []string{"", "*.", "_note.", "_service._tcp."} {
			for _, label := range []string{"programs-xzc4wjqf", "programs-x", "programs-xzc4wjqf2"} {
				if _, _, err := zone.userOwnerForm(prefix + label + "." + zone.Apex); err == nil {
					t.Errorf("accepted %q in %s", prefix+label, zone.Apex)
				}
			}
		}
		if _, _, err := zone.userOwnerForm("my-programs-xzc4wjqf." + zone.Apex); err != nil {
			t.Fatal("refused an unrelated owner", err)
		}
	}
}
