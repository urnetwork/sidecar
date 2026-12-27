//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Where the network's storage in an enclave stands, for each app and ur: whether it is closed, and what the person can do
// about it from this device. A device that isn't an Owner's, or that never read the computer's record, is told that it is
// closed and that another device opens it.
package sidecar

import (
	"context"
	"time"
)

const (
	// How long the storage's computer is silent before it is looked at in the cloud, since a short break of the line closes
	// nothing.
	enclaveStoreSilentTime = time.Minute
	// How long the cloud's answer about it counts.
	enclaveStoreLookedLifetime = 30 * time.Second
)

// The network's storage where an enclave of the person's holds it.
type EnclaveStoreStatus struct {
	// An enclave holds the storage. Nothing else is said where none does.
	Held bool `json:"held"`
	// Its computer in the person's cloud, nil where this device doesn't know it.
	StackId *Id    `json:"stack_id,omitempty"`
	Cloud   string `json:"cloud,omitempty"`
	// The storage is closed: its computer was restarted or is stopped, and opens it once a device of the Owner's says so.
	Locked bool `json:"locked,omitempty"`
	// Its computer doesn't answer, and this device can't tell why.
	Silent bool `json:"silent,omitempty"`
	// Whether this device can open it (UnlockEnclaveStore).
	Opens bool `json:"opens,omitempty"`
	// A start that opens it is under way here, and what it waits for: CloudCreateResult.Pending's values.
	Running bool              `json:"running,omitempty"`
	Pending string            `json:"pending,omitempty"`
	SignIn  *CloudSignInStart `json:"sign_in,omitempty"`
	// What ended the last start here.
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	// Until when it can open the storage, ms since the epoch (EnclaveStoreEnd): it doesn't past that without a newer image.
	// Whether opening it brings it to one. Where it doesn't, the storage has to be moved out by then, or it is lost for good.
	EndsMs int64 `json:"ends_ms,omitempty"`
	Renews bool  `json:"renews,omitempty"`
	// The person is to be told of EndsMs from now on, whatever else is said here. Only on a device that can do something
	// about it: an Owner's, which moves the storage, and which knows the computer, and so whether anything renews it.
	EndsSoon bool `json:"ends_soon,omitempty"`
	// It is over: the storage is closed, and no start of its image is allowed any more.
	Ended bool `json:"ended,omitempty"`
}

// What the cloud last said of the storage's computer.
type enclaveStoreLooked struct {
	sidecarId Id
	at        time.Time
	runs      bool
	err       error
}

// Where the network's storage in an enclave stands. It asks the cloud only where the computer has been silent for a while,
// and no more often than its answer counts.
func (self *CloudWizard) EnclaveStore(ctx context.Context) (*EnclaveStoreStatus, error) {
	device := self.args.Sidecar
	if device == nil {
		return &EnclaveStoreStatus{}, nil
	}
	state, err := device.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	indexer, named := state.StoreIndexer()
	if !named {
		return &EnclaveStoreStatus{}, nil
	}
	row := state.SidecarRow(indexer.SidecarId)
	if _, isEnclave := ConfigRowEnclaveAdmission(row); !isEnclave {
		return &EnclaveStoreStatus{}, nil
	}
	status := &EnclaveStoreStatus{Held: true, EndsMs: row.GetNotAfter()}
	_, silentFor := device.silentNetworkStore()
	silent := silentFor != nil && enclaveStoreSilentTime <= *silentFor
	record, _, err := device.enclaveHolder().kept()
	if err != nil {
		device.log.Warningf("[enclave]the copy of the storage's computer does not read: %s", err)
	}
	unread := device.enclaveHolder().openedUnread(state, record)
	if !unread && !enclaveHolds(state, record) {
		status.Silent = silent
		return status, nil
	}
	status.StackId, status.Cloud = &record.StackId, record.Cloud
	now, end, opens := self.args.Now(), self.storeEnd(row, record), self.checkOpensStore() == nil
	status.EndsMs, status.Renews, status.EndsSoon = end.AtMs, end.Renews, opens && end.soon(now)
	defer func() {
		// past its image's end a running one goes on until its admission's, but no longer starts again
		isOver := func(endsMs int64) bool { return endsMs != 0 && endsMs <= now.UnixMilli() }
		status.Ended = !end.Renews && isOver(end.imageEndsMs) && (isOver(row.GetNotAfter()) || status.Locked && !status.Running)
	}()
	adapter, _, err := self.adapter(record.Cloud)
	if err != nil {
		status.Silent, status.Code, status.Message = silent, CloudCodeNotOffered, err.Error()
		return status, nil
	}
	status.Opens = opens

	progress, signIn := self.createProgress(record.StackId)
	reopens := self.reopensStore(record)
	// a start under way closes the storage once the computer starts again, and a move to a newer image as the disk moves
	closed := reopens && (silent || progress.pending == CloudPendingUnlock ||
		!record.updating() && cloudStepIndex(CloudStepCreate) <= cloudStepIndex(record.Step))
	switch {
	case progress.running:
		status.Locked, status.Running = closed, true
	case reopens:
		status.Locked, status.Pending, status.SignIn = closed, progress.pending, signIn
		status.Code, status.Message = progress.code, progress.message
		if closed && status.Pending == "" && status.Code == "" {
			// it was cut off with its app, and goes on with the next yes
			status.Pending = CloudPendingUnlock
		}
	case silent || unread:
		looked := self.lookAtStore(ctx, record, adapter)
		if looked.err != nil {
			status.Silent = true
			status.Code, status.Message = cloudProgressError(looked.err)
			break
		}
		// one that runs and that this device hasn't been at since it opened is found by the storage's own pass
		status.Locked, status.Silent, status.Running = !looked.runs || unread, looked.runs && !unread, looked.runs && unread
		status.Code, status.Message = progress.code, progress.message
	}
	return status, nil
}

// What the cloud says of record's computer now, or said shortly before.
func (self *CloudWizard) lookAtStore(ctx context.Context, record *CloudStackRecord, adapter CloudAdapter) *enclaveStoreLooked {
	now := self.args.Now()
	looked := func() *enclaveStoreLooked {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.storeLooked
	}()
	if looked != nil && record.SidecarId != nil && looked.sidecarId == *record.SidecarId && now.Before(looked.at.Add(enclaveStoreLookedLifetime)) {
		return looked
	}
	looked = &enclaveStoreLooked{at: now}
	if record.SidecarId != nil {
		looked.sidecarId = *record.SidecarId
	}
	looked.runs, looked.err = self.enclaveRunsNow(ctx, record, adapter)
	if ctx.Err() != nil {
		return looked
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.storeLooked = looked
	return looked
}
