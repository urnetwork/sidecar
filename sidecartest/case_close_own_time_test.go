package sidecartest

import (
	"context"
	"testing"
)

// Where a device writes an entry on its own time and the case has it write another of the same name, the case's is the
// one that stands where the case states it, whichever of the two came first.
func TestCaseCloseRecordTakesTheStatedEntryByItsPlace(t *testing.T) {
	verified := func(ctx context.Context) error { return nil }
	own := &CaseRecordEntry{Kind: "approval", Key: "by phone", MayKind: "approval of itself", Of: "phone", Verify: verified}
	run := &CaseRecordEntry{Kind: "run", Key: "1", Verify: verified}
	end := &CaseRecordEntry{Kind: "end", Key: "1", Verify: verified}
	for _, check := range []struct {
		name    string
		entries []*CaseRecordEntry
		wants   []string
	}{
		{"its own before the run", []*CaseRecordEntry{own, run, own, end}, nil},
		{"its own beside the stated one", []*CaseRecordEntry{run, own, own, end}, nil},
		{"its own at the end", []*CaseRecordEntry{run, own, end, own}, nil},
		{"none of its own", []*CaseRecordEntry{run, own, end}, nil},
		{"the stated one never came", []*CaseRecordEntry{own, run, end}, []string{"holds [approval by phone, run 1, end 1], want [run 1, approval by phone, end 1]"}},
		{"two of its own, neither in its place", []*CaseRecordEntry{own, run, end, own}, []string{"holds [run 1, end 1, approval by phone], want [run 1, approval by phone, end 1]"}},
		{"three of its own", []*CaseRecordEntry{own, own, run, own, end}, []string{"holds [approval by phone, run 1, approval by phone, end 1], want [run 1, approval by phone, end 1]"}},
	} {
		recorder := caseCloseOf(t, caseTestSettings(), CaseCheckRecord, func(caseClose *CaseClose) {
			record := caseClose.Records().Add("vault", func(ctx context.Context) ([]*CaseRecordEntry, error) { return check.entries, nil })
			record.Holds("run", "1")
			record.Holds("approval", "by phone")
			record.Holds("end", "1")
			record.MayHold("approval of itself", "a device approves itself once it is seated")
			caseClose.TurnOn(CaseCheckRecord)
		})
		requireCaseErrors(t, check.name, recorder, check.wants...)
	}
}
