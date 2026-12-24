// What an incarnation's charges are made by, and the chip it was started on (DESIGN-COMPUTE §9.4, §9.7, §11.7): written
// once, in the transaction that accepts the incarnation, and read by every hold, transfer and charge of it afterwards. A
// member who leaves, a newer catalog and a pruned price read therefore move no charge, however long the enclave runs.
package computeservice

import (
	"context"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
)

// See the file header.
type EnclaveTerms struct {
	// The member the charges count to, the sponsor.
	MemberId sidecar.Id
	// The catalog version that was the newest at the start.
	CatalogVersion int64
	// When the price it runs at was read from the provider, unix milliseconds.
	PriceRead int64
	// What the provider charges URnetwork an hour, in nano-USD.
	CostPerHourNanoUsd int64
	// The host's chip, which the policy named at the start.
	ChipId string
}

func (self *EnclaveTerms) valid() bool {
	return self.MemberId != (sidecar.Id{}) && 0 < self.CatalogVersion && 0 < self.PriceRead && 0 < self.CostPerHourNanoUsd && self.ChipId != ""
}

// Writes record's terms onto the row just inserted; nothing where it has none.
func enclaveInsertTerms(ctx context.Context, tx operator.DbTx, record *EnclaveRecord) error {
	terms := record.terms
	if terms == nil {
		return nil
	}
	updated, err := tx.Exec(ctx, `
		UPDATE compute_enclave SET member_id = $1, catalog_version = $2, price_read = $3, cost_per_hour_nano_usd = $4, chip_id = $5
		WHERE enclave_id = $6 AND incarnation = $7 AND network_id = $8 AND member_id IS NULL
	`, terms.MemberId, terms.CatalogVersion, terms.PriceRead, terms.CostPerHourNanoUsd, terms.ChipId,
		record.Ref.EnclaveId, int64(record.Ref.Incarnation), record.Ref.NetworkId)
	if err != nil {
		return err
	}
	if updated.RowsAffected != 1 {
		return ErrEnclaveConflict
	}
	return nil
}

// The terms ref was started under, nil for an incarnation that has none.
func (self *EnclaveStore) Terms(ctx context.Context, ref EnclaveIncarnation) (*EnclaveTerms, error) {
	if !ref.valid() {
		return nil, ErrEnclaveInvalid
	}
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	var terms *EnclaveTerms
	err = db.Db(ctx, func(conn operator.DbConn) error {
		terms = nil
		rows, err := conn.Query(ctx, `SELECT member_id, catalog_version, price_read, cost_per_hour_nano_usd, chip_id
			FROM compute_enclave WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3`,
			ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return err
			}
			return ErrEnclaveNotFound
		}
		var memberId *sidecar.Id
		var catalogVersion, priceRead, cost *int64
		var chipId *string
		if err := rows.Scan(&memberId, &catalogVersion, &priceRead, &cost, &chipId); err != nil {
			return err
		}
		if memberId != nil {
			if catalogVersion == nil || priceRead == nil || cost == nil || chipId == nil {
				return ErrEnclaveInvalid
			}
			terms = &EnclaveTerms{MemberId: *memberId, CatalogVersion: *catalogVersion, PriceRead: *priceRead, CostPerHourNanoUsd: *cost, ChipId: *chipId}
			if !terms.valid() {
				return ErrEnclaveInvalid
			}
		}
		return rows.Err()
	}, operator.DbReadOnly, operator.DbRetryNone)
	return terms, err
}

// EnclaveFirstIntervalAttribution over the stored row: the same answer for one incarnation at every replay.
func (self *EnclaveStore) Attribution(ctx context.Context, ref EnclaveIncarnation, at time.Time) (controller.ComputeEnclaveChargeSource, error) {
	source := controller.ComputeEnclaveChargeSource{}
	record, err := self.Read(ctx, ref)
	if err != nil {
		return source, err
	}
	terms, err := self.Terms(ctx, ref)
	if err != nil {
		return source, err
	}
	provider, known := ComputeProviderCodeOf(record.Provider)
	if terms == nil || !known || !record.CreatedTime.Equal(at) {
		return source, ErrEnclaveConflict
	}
	return controller.ComputeEnclaveChargeSource{
		NetworkId: ref.NetworkId, EnclaveId: ref.EnclaveId, Incarnation: int64(ref.Incarnation), SidecarId: record.SponsorSidecarId,
		MemberId: &terms.MemberId, CatalogId: record.ShapeId, CatalogVersion: &terms.CatalogVersion, Provider: int16(provider),
		PriceRead: &terms.PriceRead,
	}, nil
}

// EnclaveIntervalMeterArgs.PinnedRates over the stored row: the person's hourly price and the provider's, as the
// incarnation started under them.
func (self *EnclaveStore) pinnedRates(ctx context.Context, source controller.ComputeEnclaveChargeSource, at time.Time) (int64, int64, error) {
	ref := EnclaveIncarnation{NetworkId: source.NetworkId, EnclaveId: source.EnclaveId, Incarnation: uint64(source.Incarnation)}
	pinned, err := self.Attribution(ctx, ref, at)
	if err != nil {
		return 0, 0, err
	}
	if source.MemberId == nil || source.CatalogVersion == nil || source.PriceRead == nil || *source.MemberId != *pinned.MemberId ||
		*source.CatalogVersion != *pinned.CatalogVersion || *source.PriceRead != *pinned.PriceRead || source.CatalogId != pinned.CatalogId {
		return 0, 0, ErrEnclaveConflict
	}
	record, err := self.Read(ctx, ref)
	if err != nil {
		return 0, 0, err
	}
	terms, err := self.Terms(ctx, ref)
	if err != nil {
		return 0, 0, err
	}
	return record.PricePerHourNanoUsd, terms.CostPerHourNanoUsd, nil
}
