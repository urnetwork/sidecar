//go:build sidecar_testhooks

package mailworld

import (
	"slices"

	"github.com/urnetwork/sidecar/sidecartest"
)

// InstallConsentedMailboxReader mirrors an entitlement from the signed
// admission log into M8's fixture EVS/GKM authorization view. GKM still
// resolves the device's own delivery when it asks for the existing key.
func (self *M8World) InstallConsentedMailboxReader(device *sidecartest.AdmissionDevice) {
	self.t.Helper()
	if !self.Admission.Consented(device, self.Owner.MemberId) ||
		!slices.Contains(self.Admission.State().RepoReadersAt(self.MailboxId, self.Net.Clock().Now()), device.SidecarId) {
		self.t.Fatal("mailbox reader requires a consented device with signed read authority")
	}
	self.Install()
	self.Mail.admitReader(device.SidecarId, device.PublicKey())
}
