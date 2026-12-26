//go:build !ios_extension && !sidecar_http

// Whether this Sidecar's person ever agreed to support's notice, on any of their devices (DESIGN-COMPUTE §28.9). No
// message and no report goes without that agreement, so a device that finds none asks support for nothing. It stands in
// the member's own harness config (compute.disclosures, disclosure_ack.go), which each of their devices reads in the
// vault; a tagged or cloud sidecar, which reads no vault, takes the network's from its verified state.
//
// The config lies in storage, so a read of it asks the storage. The loop needs the answer at each pass, so the last one
// stands until something may have changed it:
//
//	notice    storage told this device that the vault may have moved, or a connection opened, before which a notice may
//	          have been lost (evs_hint.go's joined row)
//	own act   the person agreed to something on this device (ComputeDisclosureAcks.Notify)
//	turn      somebody turned to support on this device: the page opened, a message, a report, a wake
//	failure   the read failed, and RetryMaxInterval passed
//
// An agreement found stands for its vault, since the versions in it only rise. Used by one support client's loop alone.

package sidecar

import (
	"context"
	"time"
)

// What an answer comes from on this device now.
type supportAgreementSources struct {
	config *MemberHarnessConfig
	check  *ComputeDisclosureCheck
	// the storage client's, nil before there is one
	notices *evsNoticeCounts
}

// What an answer stands on. Equal twice only when nothing that may have changed the config came between.
type supportAgreementBasis struct {
	// zero where no vault is read, and then the answer comes from this device alone
	vaultId     Id
	notices     *evsNoticeCounts
	noticeCount uint64
	ownActs     chan struct{}
}

// One support client's answer to whether its person agreed, with what tells when the config must be read again.
type supportAgreement struct {
	// an error while this device can't say whose config it reads
	sources func() (*supportAgreementSources, error)
	clock   Clock
	// how long after a read that failed the next is made with nothing new
	retryInterval time.Duration

	// the last answer, what it stood on, and when a failed read is made again, zero for one that answered
	agreed  bool
	stood   supportAgreementBasis
	retryAt time.Time
}

// Over sidecar's disclosures and its member's config.
func newSidecarSupportAgreement(sidecar *Sidecar) *supportAgreement {
	return &supportAgreement{
		sources: func() (*supportAgreementSources, error) {
			disclosures, err := sidecar.computeDisclosures()
			if err != nil {
				return nil, err
			}
			config, err := sidecar.MemberHarnessConfig()
			if err != nil {
				return nil, err
			}
			sources := &supportAgreementSources{config: config, check: disclosures.check}
			if client := sidecar.EvsClient(); client != nil {
				sources.notices = client.notices
			}
			return sources, nil
		},
		clock:         clockOrReal(sidecar.settings.Clock),
		retryInterval: sidecar.settings.Support.RetryMaxInterval,
	}
}

// Whether an agreement stands, at any version; false while it can't be read. turned reads again whatever the last
// answer stood on.
func (self *supportAgreement) stands(ctx context.Context, turned bool) bool {
	sources, err := self.sources()
	if err != nil {
		return false
	}
	// before the read, so that a change while it reads makes the next one
	basis, err := sources.basis()
	if err != nil {
		return false
	}
	if basis.vaultId != (Id{}) && basis.vaultId == self.stood.vaultId {
		isDue := !self.retryAt.IsZero() && !self.clock.Now().Before(self.retryAt)
		if self.agreed || !turned && !isDue && basis == self.stood {
			return self.agreed
		}
	}
	ctx, cancel := context.WithTimeout(ctx, sources.check.registry.Settings().SourceReadTimeout)
	defer cancel()
	_, versions, err := sources.check.covering(ctx)
	self.agreed, self.stood, self.retryAt = err == nil && versions[SupportDisclosureId] != 0, basis, time.Time{}
	if err != nil {
		self.retryAt = self.clock.Now().Add(self.retryInterval)
	}
	return self.agreed
}

// Asks no storage.
func (self *supportAgreementSources) basis() (supportAgreementBasis, error) {
	basis := supportAgreementBasis{notices: self.notices, ownActs: self.check.acks.changedChannel()}
	place, _, err := self.config.place()
	if err != nil || place == nil {
		return basis, err
	}
	basis.vaultId = place.vaultId
	if self.notices != nil {
		basis.noticeCount = self.notices.countRepo(place.vaultId)
	}
	return basis, nil
}
