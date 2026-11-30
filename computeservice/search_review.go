// ComputeSearchVolumeReview, web search's monitoring by volume (DESIGN-COMPUTE §21.10, §17, D-CABUSE-1, compute-10;
// SRCH-M13-09), daily. URnetwork monitors search by volume and rate, never by content, which it never sees: a new
// network spending its search cap day after day soon after a first card purchase is the shape of a stolen card cashed
// out through searches (CO-29, §10.8), and is flagged to §17's review.
//
//	who      each network whose oldest unreversed paid lot is within VolumeReviewWindow, 14 days, oldest first, at most
//	         VolumeReviewBatchMaxCount a run
//	when     it reached its search cap on each of its last VolumeReviewDayCount, 3, complete UTC days, every one of them
//	         on or after the day of its first paid lot: a day's searches from compute_charge_day's kind-6 rows at or
//	         above the cap that held as the day began (§9.11: SearchCapNew until SearchCapAge after the first paid lot,
//	         SearchCapEstablished after, or the review's override)
//	flag     the run answers each flagged network, and counts each into urnetwork_compute_alarms_total
//	         {kind="search_volume_review"}, which names no network (§14.7): CSRV's monitor carries the count to §17's
//	         review, and the caller the list. No line names a network
//
// §21.10 gives no numbers: 3 days within 14 are the plan's, settings defaults (reported). The run reads compute-10's
// and compute-3's rows alone, never a query, a payee or a result. Safe for concurrent use.

package computeservice

import (
	"context"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// The alarm a flagged network counts into.
const ComputeAlarmSearchVolumeReview = "search_volume_review"

// A network new enough to review: its oldest unreversed paid lot, and the search cap override a review set, if any.
type ComputeSearchNewNetwork struct {
	NetworkId     sidecar.Id
	FirstPaidTime time.Time
	CapOverride   *int64
}

// The review's reads, over the Env or a test's.
type computeSearchVolumeStore interface {
	// The networks whose oldest unreversed paid lot is at or after since, oldest first, at most limit.
	NewNetworks(ctx context.Context, since time.Time, limit int) ([]*ComputeSearchNewNetwork, error)
	// networkId's searches each UTC day from from to before to, by the day's start.
	DaySearches(ctx context.Context, networkId sidecar.Id, from time.Time, to time.Time) (map[time.Time]int64, error)
}

// BAL's rows over the Env: compute_lot, compute_account's override and compute_charge_day's kind-6 searches.
type envComputeSearchVolumeStore struct {
	env operator.Env
}

// See computeSearchVolumeStore.
func (self *envComputeSearchVolumeStore) NewNetworks(ctx context.Context, since time.Time, limit int) ([]*ComputeSearchNewNetwork, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	networks := []*ComputeSearchNewNetwork{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		networks = networks[:0]
		rows, err := conn.Query(ctx, `
			SELECT lot.network_id, lot.first_paid_time, account.search_cap_override
			FROM (
				SELECT network_id, min(create_time) AS first_paid_time
				FROM compute_lot
				WHERE kind IN ($1, $2) AND reversed_time IS NULL
				GROUP BY network_id
			) lot
			LEFT JOIN compute_account account ON account.network_id = lot.network_id
			WHERE $3 <= lot.first_paid_time
			ORDER BY lot.first_paid_time, lot.network_id
			LIMIT $4
		`, int16(model.ComputeLotKindPurchase), int16(model.ComputeLotKindSubscription), since.UTC(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			network := &ComputeSearchNewNetwork{}
			if err := rows.Scan(&network.NetworkId, &network.FirstPaidTime, &network.CapOverride); err != nil {
				return err
			}
			network.FirstPaidTime = network.FirstPaidTime.UTC()
			networks = append(networks, network)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return networks, nil
}

// See computeSearchVolumeStore.
func (self *envComputeSearchVolumeStore) DaySearches(ctx context.Context, networkId sidecar.Id, from time.Time, to time.Time) (map[time.Time]int64, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	days := map[time.Time]int64{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		clear(days)
		rows, err := conn.Query(ctx, `
			SELECT day, COALESCE(sum(searches), 0)::bigint
			FROM compute_charge_day
			WHERE network_id = $1 AND kind = $2 AND $3::date <= day AND day < $4::date
			GROUP BY day
		`, networkId, int16(model.ComputeChargeKindWebSearch), from.UTC().Format(time.DateOnly), to.UTC().Format(time.DateOnly))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var day time.Time
			var searches int64
			if err := rows.Scan(&day, &searches); err != nil {
				return err
			}
			days[time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC)] = searches
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return days, nil
}

// What the review runs on.
type ComputeSearchVolumeReviewArgs struct {
	// The process's Env, whose Postgres links MG-C1. nil: operator's global one.
	Env operator.Env
	// nil: DefaultComputeSearchSettings.
	Settings *ComputeSearchSettings
	// The ledger's, whose search caps (SearchCapNew, SearchCapEstablished, SearchCapAge) a day is held to. nil:
	// model.DefaultComputeLedgerSettings.
	LedgerSettings *model.ComputeLedgerSettings
	// nil: the wall clock.
	Clock sidecar.Clock
	// Where the flags count. nil: the Env's metrics, and none where it gives none.
	Metrics sidecar.Metrics

	// A test's reads, in place of the Env's.
	testStore computeSearchVolumeStore
}

// The review. See the file header.
type ComputeSearchVolumeReview struct {
	store          computeSearchVolumeStore
	settings       *ComputeSearchSettings
	ledgerSettings *model.ComputeLedgerSettings
	clock          sidecar.Clock
	alarms         sidecar.MetricsCounter
}

// The review over args: settings that do not validate, or caps that do not, refuse it.
func NewComputeSearchVolumeReview(args *ComputeSearchVolumeReviewArgs) (*ComputeSearchVolumeReview, error) {
	if args == nil {
		args = &ComputeSearchVolumeReviewArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputeSearchSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	ledgerSettings := args.LedgerSettings
	if ledgerSettings == nil {
		ledgerSettings = model.DefaultComputeLedgerSettings()
	}
	if ledgerSettings.SearchCapNew <= 0 || ledgerSettings.SearchCapEstablished <= 0 || ledgerSettings.SearchCapAge <= 0 {
		return nil, errors.New("compute search: the volume review needs the search caps")
	}
	env := args.Env
	if env == nil {
		env = operator.GlobalEnv()
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	var store computeSearchVolumeStore = &envComputeSearchVolumeStore{env: env}
	if args.testStore != nil {
		store = args.testStore
	}
	self := &ComputeSearchVolumeReview{store: store, settings: settings, ledgerSettings: ledgerSettings, clock: clock}
	metrics := args.Metrics
	if metrics == nil {
		if envMetrics, err := env.Metrics(); err == nil {
			metrics = envMetrics
		}
	}
	if metrics != nil {
		self.alarms = metrics.Counter("urnetwork_compute_alarms_total", "compute faults that alarm, by kind", "kind")
	}
	return self, nil
}

// One flagged network and the days that flagged it.
type ComputeSearchVolumeFlag struct {
	NetworkId     sidecar.Id
	FirstPaidTime time.Time
	// The reviewed days' starts, oldest first, each with its searches and the cap it reached.
	Days     []time.Time
	Searches []int64
	Caps     []int64
}

// The cap that held as day began, for a network first paid at firstPaid with override.
func (self *ComputeSearchVolumeReview) capAt(day time.Time, firstPaid time.Time, override *int64) int64 {
	if override != nil {
		return *override
	}
	if day.Before(firstPaid.Add(self.ledgerSettings.SearchCapAge)) {
		return self.ledgerSettings.SearchCapNew
	}
	return self.ledgerSettings.SearchCapEstablished
}

// One run (see the file header): the networks it flags.
func (self *ComputeSearchVolumeReview) Run(ctx context.Context) ([]*ComputeSearchVolumeFlag, error) {
	now := self.clock.Now().UTC()
	today := now.Truncate(computeSearchDay)
	first := today.Add(-time.Duration(self.settings.VolumeReviewDayCount) * computeSearchDay)
	networks, err := self.store.NewNetworks(ctx, now.Add(-self.settings.VolumeReviewWindow), self.settings.VolumeReviewBatchMaxCount)
	if err != nil {
		return nil, err
	}
	flags := []*ComputeSearchVolumeFlag{}
	for _, network := range networks {
		if first.Before(network.FirstPaidTime.Truncate(computeSearchDay)) {
			// its last days are not all on or after its first paid lot's day
			continue
		}
		searches, err := self.store.DaySearches(ctx, network.NetworkId, first, today)
		if err != nil {
			return flags, err
		}
		flag := &ComputeSearchVolumeFlag{NetworkId: network.NetworkId, FirstPaidTime: network.FirstPaidTime}
		reached := true
		for day := first; day.Before(today); day = day.Add(computeSearchDay) {
			dayCap := self.capAt(day, network.FirstPaidTime, network.CapOverride)
			if searches[day] < dayCap {
				reached = false
				break
			}
			flag.Days = append(flag.Days, day)
			flag.Searches = append(flag.Searches, searches[day])
			flag.Caps = append(flag.Caps, dayCap)
		}
		if !reached {
			continue
		}
		flags = append(flags, flag)
		if self.alarms != nil {
			self.alarms.Add(1, ComputeAlarmSearchVolumeReview)
		}
	}
	return flags, nil
}
