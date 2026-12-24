// A suspended network's hosted storage, its deletion's clock and warnings (DESIGN-SECOND-PASS.md §48.11's "When the
// balance runs out", D-TIER-25, Q-TIER-22, CO-129: "Read-only, delete after 30 days"; tier-storage-suspend-warnings).
// At §9.9's suspension a network's hosted store goes read-only (server's over-limit list, tier-storage-charge), and its
// deletion is counted from the suspension, compute_account's state_time, or from when a person could first bring the
// store home, StorageMoveHomeTime, where that is later:
//
//	stays        while nobody can bring a hosted store home (StorageMoveHomeTime zero, the default; owner decisions 1188
//	             and 1203), it stays read-only for as long as the suspension lasts: no day, no warning, no deletion
//	the day      the suspension plus StorageSuspendDeleteAfter (30 days), and never before the shortest warning has
//	             had its whole lead: StorageSuspendWarningLeadDays' shortest (1 day) after it went out, or after now
//	             while it has not (ComputeStorageDeleteTime). A top-up at any point moves the account out of suspension,
//	             which forgets the warnings (model's ComputeAccountStateSetInTx), and deletes nothing
//	warnings     at 14, 7 and 1 days before the day, by mail to the network's Owners and Billing admins and on its
//	             devices: each hour, after compute_storage's charges, every sampled network whose account is suspended
//	             is owed the shortest lead whose time has come and that no warning of its suspension has covered
//	             (ComputeStorageSuspendWarnRun), so a lead a stopped job passed over is never sent late. In one
//	             transaction under the network's fence, the account read again and locked: the storage_delete notice
//	             owed to its billing contacts on the host's outbox, keyed by the suspension and the lead, so a rerun owes
//	             it once, and the lead and its time recorded on the account; once committed, every member device is
//	             hinted on the compute topic, on which it reads the balance route, whose storage_delete_time answers the
//	             day while the account is suspended (compute_balance.go), and asks its Owner or Billing admin to add
//	             credit or move the data to local islands with owner decision 816's wizard
//
// Only hosted content is due for deletion. The log and config repo stay (QD-1898).

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// One warning owed.
type ComputeStorageWarning struct {
	NetworkId operator.Id
	// The suspension it is for: the account's state_time.
	StateTime time.Time
	// The lead it covers, of StorageSuspendWarningLeadDays, and the whole days it gives before DeleteTime.
	LeadDays int
	DaysLeft int
	// The earliest the hosted storage may be deleted, as the warning says it.
	DeleteTime      time.Time
	StoredByteCount int64
}

// The settings' warning leads, each of zero days or more, without repeats, the longest first.
func computeStorageWarningLeads(settings *model.ComputeLedgerSettings) []int {
	leads := []int{}
	for _, lead := range settings.StorageSuspendWarningLeadDays {
		if 0 <= lead && !slices.Contains(leads, lead) {
			leads = append(leads, lead)
		}
	}
	slices.Sort(leads)
	slices.Reverse(leads)
	return leads
}

// Convert the configured lead in days to a duration.
func computeStorageLeadTime(lead int) time.Duration {
	return time.Duration(lead) * 24 * time.Hour
}

// When the days to suspended's deletion begin: its suspension, or StorageMoveHomeTime where that is later; false while
// nobody can bring a hosted store home, so none is deleted (the file header's stays row).
func computeStorageDeleteStart(settings *model.ComputeLedgerSettings, suspended *model.ComputeStorageSuspended) (time.Time, bool) {
	if settings.StorageMoveHomeTime.IsZero() {
		return time.Time{}, false
	}
	if suspended.StateTime.Before(settings.StorageMoveHomeTime) {
		return settings.StorageMoveHomeTime, true
	}
	return suspended.StateTime, true
}

// Whether suspended's warnings since start, computeStorageDeleteStart's, have covered lead: the shortest sent is lead or
// shorter.
func computeStorageLeadSent(suspended *model.ComputeStorageSuspended, start time.Time, lead int) bool {
	return suspended.WarnedLeadDays != nil && *suspended.WarnedLeadDays <= lead &&
		(suspended.WarnedTime == nil || !suspended.WarnedTime.Before(start))
}

// The earliest a suspended network's hosted storage may be deleted at now (see the file header): its start plus
// StorageSuspendDeleteAfter, and never before the shortest lead's warning has had its whole lead, from when it went out
// or, while it has not, from now. Zero for a store that stays.
func ComputeStorageDeleteTime(settings *model.ComputeLedgerSettings, suspended *model.ComputeStorageSuspended, now time.Time) time.Time {
	start, ok := computeStorageDeleteStart(settings, suspended)
	if !ok {
		return time.Time{}
	}
	deleteTime := start.Add(settings.StorageSuspendDeleteAfter)
	leads := computeStorageWarningLeads(settings)
	if len(leads) == 0 {
		return deleteTime
	}
	shortest := leads[len(leads)-1]
	warned := now
	if computeStorageLeadSent(suspended, start, shortest) && suspended.WarnedTime != nil {
		warned = *suspended.WarnedTime
	}
	if earliest := warned.Add(computeStorageLeadTime(shortest)); deleteTime.Before(earliest) {
		return earliest
	}
	return deleteTime
}

// Check both the suspension deadline and the receipt for the final warning.
// A predicted date shown before the notice went out never proves deletion is due. False for a store that stays.
func ComputeStorageDeleteDue(settings *model.ComputeLedgerSettings, suspended *model.ComputeStorageSuspended, now time.Time) bool {
	if settings == nil || settings.StorageSuspendDeleteAfter <= 0 || suspended == nil || suspended.StateTime.IsZero() ||
		suspended.WarnedLeadDays == nil || suspended.WarnedTime == nil || suspended.WarnedTime.Before(suspended.StateTime) ||
		now.Before(*suspended.WarnedTime) {
		return false
	}
	start, ok := computeStorageDeleteStart(settings, suspended)
	if !ok {
		return false
	}
	leads := computeStorageWarningLeads(settings)
	if len(leads) == 0 {
		return false
	}
	shortest := leads[len(leads)-1]
	if shortest <= 0 || shortest != *suspended.WarnedLeadDays || computeStorageLeadTime(shortest) <= 0 ||
		suspended.WarnedTime.Before(start.Add(settings.StorageSuspendDeleteAfter).Add(-computeStorageLeadTime(shortest))) {
		return false
	}
	return !now.Before(ComputeStorageDeleteTime(settings, suspended, now))
}

// The lead owed at now: the shortest whose time before the suspension's day has come, that no warning of the
// suspension has covered; false where none is, and for a store that stays.
func computeStorageDueLead(settings *model.ComputeLedgerSettings, suspended *model.ComputeStorageSuspended, now time.Time) (int, bool) {
	start, ok := computeStorageDeleteStart(settings, suspended)
	if !ok {
		return 0, false
	}
	day := start.Add(settings.StorageSuspendDeleteAfter)
	due, ok := 0, false
	for _, lead := range computeStorageWarningLeads(settings) {
		if computeStorageLeadSent(suspended, start, lead) || now.Before(day.Add(-computeStorageLeadTime(lead))) {
			continue
		}
		due, ok = lead, true
	}
	return due, ok
}

// The whole days from now to deleteTime, rounded up, at least 1.
func computeStorageDaysLeft(deleteTime time.Time, now time.Time) int {
	left := deleteTime.Sub(now)
	days := int(left / (24 * time.Hour))
	if left%(24*time.Hour) != 0 {
		days += 1
	}
	return max(days, 1)
}

// Refuse invalid time and page bounds before scheduling notices.
func computeStorageSuspendSettingsCheck(settings *model.ComputeLedgerSettings) error {
	if settings.StorageSuspendDeleteAfter <= 0 || settings.StorageSamplePageSize <= 0 {
		return fmt.Errorf("%w: a deletion %v after suspension and a sample page of %d", ErrComputeLedgerArgs, settings.StorageSuspendDeleteAfter, settings.StorageSamplePageSize)
	}
	return nil
}

// Owes networkId's due warning at the Env's clock, for its storedByteCount logical stored bytes (see the file header):
// nil where its account is not suspended or no lead is due.
func ComputeStorageSuspendWarn(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, networkId operator.Id, storedByteCount int64) (*ComputeStorageWarning, error) {
	var zero operator.Id
	if networkId == zero || storedByteCount < 0 {
		return nil, fmt.Errorf("%w: a storage warning names its network and its bytes", ErrComputeLedgerArgs)
	}
	if err := computeStorageSuspendSettingsCheck(settings); err != nil {
		return nil, err
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	var warning *ComputeStorageWarning
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		warning = nil
		if err := model.ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
			return err
		}
		suspended, err := model.ComputeStorageSuspendedInTx(env, ctx, tx, networkId, true)
		if err != nil || suspended == nil {
			return err
		}
		lead, due := computeStorageDueLead(settings, suspended, now)
		if !due {
			return nil
		}
		if err := model.ComputeStorageWarnedSetInTx(env, ctx, tx, networkId, suspended.StateTime, lead, now); err != nil {
			return err
		}
		// a lead was due, so the store has its start
		start, _ := computeStorageDeleteStart(settings, suspended)
		warned := *suspended
		warned.WarnedLeadDays, warned.WarnedTime = &lead, &now
		deleteTime := ComputeStorageDeleteTime(settings, &warned, now)
		warning = &ComputeStorageWarning{
			NetworkId: networkId, StateTime: suspended.StateTime, LeadDays: lead,
			DaysLeft: computeStorageDaysLeft(deleteTime, now), DeleteTime: deleteTime, StoredByteCount: storedByteCount,
		}
		return computeNoticeInTx(env, ctx, tx, &ComputeNotice{
			NetworkId: networkId, Kind: ComputeNoticeStorageDelete, Key: computeStorageWarningKey(networkId, start, lead),
			LeadDays: warning.DaysLeft, DeleteTime: &warning.DeleteTime, StoredByteCount: storedByteCount,
		})
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	if warning != nil {
		computeHintDevices(env, ctx, networkId)
	}
	return warning, nil
}

// A warning's notice key: the network, when its suspension's days began and the lead, so a rerun owes it once.
func computeStorageWarningKey(networkId operator.Id, start time.Time, lead int) string {
	return "storage_delete/" + networkId.String() + "/" + strconv.FormatInt(start.UnixMilli(), 10) + "/" + strconv.Itoa(lead)
}

// What one run of the warnings did.
type ComputeStorageSuspendWarnResult struct {
	// The sampled networks whose account is suspended, and those owed a warning this run.
	SuspendedCount int
	WarnedCount    int
}

// The warnings owed among samples, compute_storage's sample of the hour, at the Env's clock (see the file header):
// StorageSamplePageSize networks at a time, the suspended among them read, and each with a lead due warned in its own
// transaction. A network whose warning fails is left for the next run, and the run goes on.
func ComputeStorageSuspendWarnRun(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, samples []*ComputeStorageSample) (*ComputeStorageSuspendWarnResult, error) {
	if err := computeStorageSuspendSettingsCheck(settings); err != nil {
		return nil, err
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	return computeStorageSuspendWarnRun(ctx, settings, samples, clock.Now(), func(networkIds []operator.Id) ([]*model.ComputeStorageSuspended, error) {
		return model.ComputeStorageSuspendedOf(env, ctx, networkIds)
	}, func(sample *ComputeStorageSample) (*ComputeStorageWarning, error) {
		return ComputeStorageSuspendWarn(env, ctx, settings, sample.NetworkId, sample.StoredByteCount)
	})
}

// ComputeStorageSuspendWarnRun's run at now, the suspended read through read and each warning owed through warn.
func computeStorageSuspendWarnRun(
	ctx context.Context,
	settings *model.ComputeLedgerSettings,
	samples []*ComputeStorageSample,
	now time.Time,
	read func([]operator.Id) ([]*model.ComputeStorageSuspended, error),
	warn func(*ComputeStorageSample) (*ComputeStorageWarning, error),
) (*ComputeStorageSuspendWarnResult, error) {
	result := &ComputeStorageSuspendWarnResult{}
	var warnErrors []error
	for start := 0; start < len(samples); start += settings.StorageSamplePageSize {
		if err := ctx.Err(); err != nil {
			return result, errors.Join(append(warnErrors, err)...)
		}
		page := samples[start:min(start+settings.StorageSamplePageSize, len(samples))]
		pageSamples := map[operator.Id]*ComputeStorageSample{}
		networkIds := make([]operator.Id, 0, len(page))
		for _, sample := range page {
			if _, ok := pageSamples[sample.NetworkId]; !ok {
				networkIds = append(networkIds, sample.NetworkId)
			}
			pageSamples[sample.NetworkId] = sample
		}
		suspendedRows, err := read(networkIds)
		if err != nil {
			return result, errors.Join(append(warnErrors, err)...)
		}
		for _, suspended := range suspendedRows {
			sample := pageSamples[suspended.NetworkId]
			if sample == nil {
				continue
			}
			result.SuspendedCount += 1
			if _, due := computeStorageDueLead(settings, suspended, now); !due {
				continue
			}
			warning, err := warn(sample)
			if err != nil {
				warnErrors = append(warnErrors, fmt.Errorf("compute storage warning: %s: %w", sample.NetworkId, err))
				continue
			}
			if warning != nil {
				result.WarnedCount += 1
			}
		}
	}
	return result, errors.Join(warnErrors...)
}
