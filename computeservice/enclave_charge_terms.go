// What an accepted incarnation is charged under (DESIGN-COMPUTE.md §9.6, §11.6, §14.4): the sponsor's member, the
// catalog's version, the stored read of the seller's price and the seller's own hourly price. The broker reads them once,
// at the offer it accepts, and they stand on the incarnation's row beside its approved price, written with it in one
// statement. So the first hold, the settlement of every interval and the accounting past the room's removal name the same
// source, whatever the catalog, the price or the network's members became since. A row with none, one a build before this
// accepted, holds and charges nothing here.

package computeservice

import (
	"context"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
)

// See the file header. Every field is required but a catalog version, 0 where none was published.
type EnclaveChargeTerms struct {
	// The member whose device launched the incarnation, whom its charges name.
	MemberId       sidecar.Id
	CatalogVersion int64
	// The hour of the seller's stored read the price came from, in milliseconds since the epoch.
	PriceRead int64
	// What the seller charges URnetwork an hour.
	CostPerHourNanoUsd int64
}

func (self *EnclaveChargeTerms) valid() bool {
	return self != nil && self.MemberId != (sidecar.Id{}) && 0 <= self.CatalogVersion && 0 < self.PriceRead && 0 < self.CostPerHourNanoUsd
}

// The rows' charge terms, for the compute block's first holds and the taskworker's interval meter.
type EnclaveChargeRows struct {
	env operator.Env
}

func NewEnclaveChargeRows(env operator.Env) (*EnclaveChargeRows, error) {
	if env == nil {
		return nil, ErrEnclaveInvalid
	}
	return &EnclaveChargeRows{env: env}, nil
}

// One incarnation's row as its charge reads it.
type enclaveChargeRow struct {
	source     controller.ComputeEnclaveChargeSource
	hourly     int64
	cost       int64
	createTime time.Time
}

// What the running enclaves cost URnetwork an hour at each seller, from the terms their charges name
// (ComputeTreasuryEnclaveRates; §10.4), where this binary links the enclaves' rows. A row an earlier build accepted names
// no cost, is charged nothing and counts nothing here.
type EnclaveProviderRates struct{}

// See ComputeTreasuryEnclaveRates.
func (self EnclaveProviderRates) ProviderHourlyNanoUsd(env operator.Env, ctx context.Context) (map[ComputeProviderId]int64, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	var providerIdHourlyNanoUsds map[ComputeProviderId]int64
	err = db.Db(ctx, func(conn operator.DbConn) error {
		providerIdHourlyNanoUsds = map[ComputeProviderId]int64{}
		rows, err := conn.Query(ctx, `
			SELECT provider, LEAST(SUM(charge_cost_per_hour_nano_usd), 9223372036854775807)::bigint
			FROM compute_enclave
			WHERE state = $1 AND charge_cost_per_hour_nano_usd IS NOT NULL
			GROUP BY provider
		`, int16(enclaveRunning))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var code int16
			var hourlyNanoUsd int64
			if err := rows.Scan(&code, &hourlyNanoUsd); err != nil {
				return err
			}
			if id, known := ComputeProviderIdOf(ComputeProviderCode(code)); known {
				providerIdHourlyNanoUsds[id] = hourlyNanoUsd
			}
		}
		return rows.Err()
	}, operator.DbReadOnly, operator.DbRetryNone)
	if err != nil {
		return nil, fmt.Errorf("read the running enclaves' rates: %w", err)
	}
	return providerIdHourlyNanoUsds, nil
}

func (self *EnclaveChargeRows) read(ctx context.Context, ref EnclaveIncarnation) (*enclaveChargeRow, error) {
	if !ref.valid() {
		return nil, ErrEnclaveInvalid
	}
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	var row *enclaveChargeRow
	err = db.Db(ctx, func(conn operator.DbConn) error {
		row = nil
		rows, err := conn.Query(ctx, `
			SELECT sponsor_sidecar_id, shape, provider, price_per_hour_nano_usd, create_time,
				charge_member_id, charge_catalog_version, charge_price_read, charge_cost_per_hour_nano_usd
			FROM compute_enclave WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3
		`, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId)
		if err != nil {
			return err
		}
		defer rows.Close()
		if rows.Next() {
			var member *operator.Id
			var catalogVersion, priceRead, cost *int64
			read := &enclaveChargeRow{source: controller.ComputeEnclaveChargeSource{
				NetworkId: ref.NetworkId, EnclaveId: ref.EnclaveId, Incarnation: int64(ref.Incarnation),
			}}
			if err := rows.Scan(&read.source.SidecarId, &read.source.CatalogId, &read.source.Provider, &read.hourly, &read.createTime,
				&member, &catalogVersion, &priceRead, &cost); err != nil {
				return err
			}
			if member == nil || catalogVersion == nil || priceRead == nil || cost == nil {
				return ErrEnclaveConflict
			}
			read.source.MemberId, read.source.CatalogVersion, read.source.PriceRead, read.cost = member, catalogVersion, priceRead, *cost
			row = read
		}
		return rows.Err()
	}, operator.DbReadOnly, operator.DbRetryNone)
	if err == nil && row == nil {
		err = ErrEnclaveNotFound
	}
	return row, err
}

// See EnclaveFirstIntervalAttribution.
func (self *EnclaveChargeRows) Attribution(ctx context.Context, ref EnclaveIncarnation, at time.Time) (controller.ComputeEnclaveChargeSource, error) {
	row, err := self.read(ctx, ref)
	if err != nil {
		return controller.ComputeEnclaveChargeSource{}, err
	}
	if !row.createTime.Equal(at) {
		return controller.ComputeEnclaveChargeSource{}, ErrEnclaveConflict
	}
	return row.source, nil
}

// See EnclaveIntervalMeterArgs.PinnedRates: the approved price and the seller's, both of the launch, for exactly the
// source this row names.
func (self *EnclaveChargeRows) PinnedRates(ctx context.Context, source controller.ComputeEnclaveChargeSource, at time.Time) (int64, int64, error) {
	if source.Incarnation <= 0 || source.MemberId == nil || source.CatalogVersion == nil || source.PriceRead == nil {
		return 0, 0, ErrEnclaveInvalid
	}
	row, err := self.read(ctx, EnclaveIncarnation{NetworkId: source.NetworkId, EnclaveId: source.EnclaveId, Incarnation: uint64(source.Incarnation)})
	if err != nil {
		return 0, 0, err
	}
	pinned := row.source
	if !row.createTime.Equal(at) || source.SidecarId != pinned.SidecarId || source.CatalogId != pinned.CatalogId || source.Provider != pinned.Provider ||
		*source.MemberId != *pinned.MemberId || *source.CatalogVersion != *pinned.CatalogVersion || *source.PriceRead != *pinned.PriceRead {
		return 0, 0, ErrEnclaveConflict
	}
	return row.hourly, row.cost, nil
}
