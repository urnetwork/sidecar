//go:build !sidecar_http && !sidecar_page && !ios_extension

// FS-136's mail clauses on the device (§20.7; D-MAIL-20, D-MAIL-21, D-SMTP-24; owner decision 816's answers 13, 14 and
// 22; STORAGE-814 T59), at the seam a device reads them through, sidecar.MailGraceOf over the limits api gives: in
// either kind's grace the hosted mail repos are read-only for the device, so ingest waits, the outbox and sent copies
// wait and the waiting deposits are shown; a chosen downgrade's take no deposit at all; a mail repo moved to a local
// store is the grace's no more; paying, which clears the grace from the limits, lifts it. evs's side, a lapse's mail
// deposits taken within the paid limit and a chosen downgrade's refused, is TestFs136EvsLapseMail's; ingest's,
// the outbox's, a send's and the receiver's are the sidecar package's TestMailGrace* tests, where their stand-ins live,
// and api's storage_full is server's TestMailStatusStorageFullInADowngradeGrace.

package fault

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestFs136MailGraceHoldsTheHostedMailRepos(t *testing.T) {
	end := time.UnixMilli(1796601600000).UTC()
	for _, c := range []struct {
		name     string
		limits   *sidecar.QuotaLimits
		hosted   bool
		readOnly bool
		chosen   bool
	}{
		{name: "paying: no grace", limits: &sidecar.QuotaLimits{}, hosted: true},
		{name: "a chosen downgrade's, hosted", limits: &sidecar.QuotaLimits{GraceKind: sidecar.StorageGraceKindChosen, GraceEndTime: &end}, hosted: true, readOnly: true, chosen: true},
		{name: "a lapse's, hosted", limits: &sidecar.QuotaLimits{GraceKind: sidecar.StorageGraceKindLapse, GraceEndTime: &end}, hosted: true, readOnly: true},
		{name: "a kind not known yet reads as a lapse", limits: &sidecar.QuotaLimits{GraceEndTime: &end}, hosted: true, readOnly: true},
		{name: "a chosen downgrade's, moved down", limits: &sidecar.QuotaLimits{GraceKind: sidecar.StorageGraceKindChosen, GraceEndTime: &end}},
		{name: "a lapse's, moved down", limits: &sidecar.QuotaLimits{GraceKind: sidecar.StorageGraceKindLapse, GraceEndTime: &end}},
	} {
		grace := sidecar.MailGraceOf(c.limits, c.hosted)
		if grace.ReadOnly() != c.readOnly || grace.Chosen() != c.chosen {
			t.Errorf("%s: %+v reads read-only %t, chosen %t", c.name, grace, grace.ReadOnly(), grace.Chosen())
		}
	}
}
