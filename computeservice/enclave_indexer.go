// The rules of the network's indexer enclave that no other room has (DESIGN-COMPUTE §11.10):
//
//   - One at a time. Another enclave of the role starts only once the first one's room is gone. An enclave's own next
//     incarnation is no second one.
//   - Its keeper's start, which no person approves. It is taken only where the enclave's first start was approved, only
//     after the seller lost the room or the balance stopped it and has recovered, never after a person's stop, and at
//     most EnclaveOrchestratorSettings.IndexerKeeperStartMaxCount times in the window before it. The network's Owners
//     and Admins are told of each, with the device that started it.
//   - Its enrollment key (ClaimIndexerInvite), which carries the enclave's tags. The host makes at most one for an
//     incarnation, in the transaction that claims the incarnation's row here.
//
// Every admission of a network is made under its one compute fence, so a check here also holds against a call beside it.
package computeservice

import (
	"context"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// Refuses ref's start while another indexer enclave of its network has a room, or may have one.
func enclaveCheckOneIndexer(ctx context.Context, tx operator.DbTx, ref EnclaveIncarnation) error {
	rows, err := tx.Query(ctx, `
		SELECT 1 FROM compute_enclave
		WHERE network_id = $1 AND enclave_id <> $2 AND role = $3 AND (
			state BETWEEN $4 AND $5 OR state IN ($6, $7)
			OR state IN ($8, $9) AND NOT vm_gone
		)
		LIMIT 1
	`, ref.NetworkId, ref.EnclaveId, int16(protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER), int16(enclaveRequested),
		int16(enclaveRunning), int16(enclaveStopping), int16(enclaveDeleting), int16(enclaveStopped), int16(enclaveFailed))
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return ErrEnclaveLimit
	}
	return rows.Err()
}

// Checks what a keeper's start of ref, asked for at the time given, needs beside the end of the incarnation cause, which
// it is made for (checkKeeperEnd), and the profile of the one before it (enclaveCheckStart). A person's stop of either, or
// of one between them, ends the keeper's part.
func enclaveCheckIndexerKeeper(ctx context.Context, tx operator.DbTx, ref EnclaveIncarnation, cause uint64, at time.Time, limits enclaveLaunchLimits) error {
	rows, err := tx.Query(ctx, `
		SELECT
			EXISTS (SELECT 1 FROM compute_enclave
				WHERE enclave_id = $1 AND network_id = $2 AND incarnation = 1 AND role = $4 AND approval_id IS NOT NULL),
			EXISTS (SELECT 1 FROM compute_enclave
				WHERE enclave_id = $1 AND network_id = $2 AND incarnation = $3 AND role = $4)
			AND NOT EXISTS (SELECT 1 FROM compute_enclave
				WHERE enclave_id = $1 AND network_id = $2 AND incarnation BETWEEN $7 AND $3 AND stop_asked),
			(SELECT count(*) FROM compute_enclave
				WHERE enclave_id = $1 AND network_id = $2 AND incarnation <> $5 AND keeper_start AND create_time > $6)
	`, ref.EnclaveId, ref.NetworkId, int64(ref.Incarnation-1), int16(protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER),
		int64(ref.Incarnation), at.Add(-limits.indexerKeeperStartWindow), int64(cause))
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		return errors.Join(ErrEnclaveInvalid, rows.Err())
	}
	var approved, wanted bool
	var startCount int64
	if err := rows.Scan(&approved, &wanted, &startCount); err != nil {
		return err
	}
	if !approved || !wanted {
		return ErrEnclaveConflict
	}
	if int64(limits.indexerKeeperStartMaxCount) <= startCount {
		return ErrEnclaveKeeperLimit
	}
	return rows.Err()
}

// The device that asks for the enrollment key of an incarnation it started, and the key the host is about to write.
type IndexerInvite struct {
	Ref              EnclaveIncarnation
	SponsorSidecarId sidecar.Id
	AuthKeyId        sidecar.Id
	// Whether the network's log admits the incarnation, which the host judges: more strictly for a keeper's start, which no
	// person approved. Asked once every check here passed and before the claim, which a refusal must not use up.
	Admitted func(keeperStart bool) bool
}

// Claims invite's incarnation for its one key in tx, the transaction that writes the key; false where there is no such
// incarnation, for whatever reason. earlier are the keys made for the enclave's incarnations before it, which the host
// ends with this one's. nil settings take the defaults.
//
// The row stands for the person's own act: the incarnation's approval, which the broker verified before it wrote the
// row (enclaveAuthorizeLaunch), or for a keeper's start the approval of the enclave's first incarnation, with
// everything the broker held that start to but the image, which the row doesn't name. A person's start without an
// approval gets no key.
func ClaimIndexerInvite(env operator.Env, ctx context.Context, tx operator.DbTx, settings *EnclaveOrchestratorSettings, ledger *model.ComputeLedgerSettings, invite *IndexerInvite) (earlier []sidecar.Id, claimed bool, err error) {
	ref := invite.Ref
	if !ref.valid() || invite.SponsorSidecarId == (sidecar.Id{}) || invite.AuthKeyId == (sidecar.Id{}) || invite.Admitted == nil {
		return nil, false, nil
	}
	if settings == nil {
		settings = DefaultEnclaveOrchestratorSettings()
	}
	if ledger == nil {
		ledger = model.DefaultComputeLedgerSettings()
	}
	// the enclave's rows in the order the broker locks them, so nothing of it changes before the key is written
	keeperStart, free, earlier, err := lockIndexerInvite(ctx, tx, ref)
	if err != nil || !free {
		return nil, false, err
	}
	read := func(incarnation uint64) (*EnclaveRecord, error) {
		return enclaveRecordQuery(ctx, tx, `SELECT `+enclaveRecordColumns+` FROM compute_enclave
			WHERE enclave_id = $1 AND incarnation = $2 AND network_id = $3`, ref.EnclaveId, int64(incarnation), ref.NetworkId)
	}
	record, err := read(ref.Incarnation)
	if err != nil || record == nil {
		return nil, false, err
	}
	if record.Role != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER || record.State != enclaveAttesting || record.VmGone ||
		!record.RemovedTime.IsZero() || record.SponsorSidecarId != invite.SponsorSidecarId {
		return nil, false, nil
	}
	if keeperStart == (record.Authorization != nil) {
		return nil, false, nil
	}
	if keeperStart {
		if ref.Incarnation < 2 {
			return nil, false, nil
		}
		previous, err := read(ref.Incarnation - 1)
		if err != nil || previous == nil {
			return nil, false, err
		}
		if previous.Role != record.Role || previous.ShapeId != record.ShapeId || previous.Provider != record.Provider ||
			previous.Egress != record.Egress {
			return nil, false, nil
		}
		store := &EnclaveStore{env: env, balanceSettings: ledger}
		cause, err := store.checkKeeperEnd(ctx, tx, previous.Ref)
		if err == nil {
			err = enclaveCheckIndexerKeeper(ctx, tx, ref, cause.Ref.Incarnation, record.CreatedTime, enclaveLaunchLimits{
				indexerKeeperStartMaxCount: settings.IndexerKeeperStartMaxCount, indexerKeeperStartWindow: settings.IndexerKeeperStartWindow,
			})
		}
		if errors.Is(err, ErrEnclaveConflict) || errors.Is(err, ErrEnclaveKeeperLimit) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
	}
	if !invite.Admitted(keeperStart) {
		return nil, false, nil
	}
	updated, err := tx.Exec(ctx, `
		UPDATE compute_enclave SET auth_key_id = $1
		WHERE enclave_id = $2 AND incarnation = $3 AND network_id = $4 AND auth_key_id IS NULL
	`, invite.AuthKeyId, ref.EnclaveId, int64(ref.Incarnation), ref.NetworkId)
	if err != nil || updated.RowsAffected != 1 {
		return nil, false, err
	}
	return earlier, true, nil
}

// Locks every incarnation of ref's enclave: whether ref is its keeper's start, whether it is there and has no key yet, and
// the keys of the incarnations before it.
func lockIndexerInvite(ctx context.Context, tx operator.DbTx, ref EnclaveIncarnation) (keeperStart bool, free bool, earlier []sidecar.Id, err error) {
	rows, err := tx.Query(ctx, `
		SELECT incarnation, keeper_start, auth_key_id FROM compute_enclave
		WHERE enclave_id = $1 AND network_id = $2
		ORDER BY incarnation FOR UPDATE
	`, ref.EnclaveId, ref.NetworkId)
	if err != nil {
		return false, false, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var incarnation int64
		var keeper bool
		var authKeyId *sidecar.Id
		if err := rows.Scan(&incarnation, &keeper, &authKeyId); err != nil {
			return false, false, nil, err
		}
		switch {
		case uint64(incarnation) == ref.Incarnation:
			keeperStart, free = keeper, authKeyId == nil
		case uint64(incarnation) < ref.Incarnation && authKeyId != nil:
			earlier = append(earlier, *authKeyId)
		}
	}
	return keeperStart, free, earlier, rows.Err()
}
