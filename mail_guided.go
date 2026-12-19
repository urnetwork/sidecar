//go:build !ios_extension

// The device's guided DMARC review. Public policy suggestions and consent
// stay separate from managed policy, key repair and the server's records.
package sidecar

import (
	"time"

	"github.com/urnetwork/sidecar/internal/mailreport"
)

// A preview names one verified customer domain. Only the device that made
// that preview can exchange its approval for a record to copy.
type GuidedMailPolicyRequest struct {
	Network string
	Domain  string
	Review  string
}

// A preview contains only the policy levels and an opaque review. A
// completed approval replaces the review with the exact TXT to copy.
// No eligible suggestion is the empty answer.
type GuidedMailPolicy struct {
	Domain        string
	Current       string
	Next          string
	Review        string
	Record        string
	policy        [32]byte
	verifiedSince int64
	aspf          string
}

// A device remembers only the binding and a digest of the evidence.
// No report, source address or unwrapped key enters the consent state.
type mailGuidedReview struct {
	binding  *MailBinding
	state    *AclState
	domain   string
	token    string
	evidence [32]byte
	began    time.Time
	expires  time.Time
	allowed  func() bool
}

// Resource bounds for an on-demand assessment. Nonpositive values withhold
// the suggestion. An over-limit response is never partial evidence.
type MailGuidedSettings struct {
	// Trusted deployment time when every serving intake preserved external
	// reports. The zero default withholds reviews even on an active network.
	CoverageSince time.Time `json:"-" yaml:"-"`
	// Maximum age of the public DNS check and lifetime of a preview.
	RecordAge      time.Duration
	ReviewLifetime time.Duration
	// Complete UTC days of evidence at one level. Never fewer than the
	// required thirty, even if a component requests a shorter window.
	Days int
	// Bound encrypted pages, each decoded response in bytes and the
	// generations a device tries when a report predates a rotation.
	Pages       int
	PageBytes   int64
	Generations int
	// Bound the record, XML and MIME work per opened report.
	RecordBytes int
	Report      *mailreport.Settings
}

// Keep the same parser ceilings as the intake. Allow a full page of
// encoded copies and the accompanying counters, with a bounded history.
func DefaultMailGuidedSettings() *MailGuidedSettings {
	return &MailGuidedSettings{
		RecordAge: 10 * time.Minute, ReviewLifetime: 5 * time.Minute,
		Days: 30, Pages: 64, PageBytes: 16 * 1024 * 1024, Generations: 32,
		RecordBytes: 255, Report: mailreport.DefaultSettings(),
	}
}
