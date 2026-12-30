//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Until when an enclave can open the network's storage on its disk (owner decision 1633): one answer for the page that
// moves the storage there, the line on each of the person's devices, and ur.
//
//	the day   what runs on the enclave is allowed until then: its admission's end, or its image's in the newest policy where
//	          that comes first, since a fixed image ends the ones before it. The disk opens after no restart from then on
//	renewed   on Google Cloud a running enclave goes over to a newer image with a yes of the person's, before that day or
//	          after, so its storage is never lost by it
//	lost      on AWS nothing brings one to a newer image. The storage has to be moved out by then, and each of the person's
//	          devices says so from enclaveStoreMoveOutTime ahead until it is out. The day is told as a date, so it is the one
//	          that is over before the real end wherever the person is, and what they move on that day has the time to go
//	rented    a computer rented through us holds no network's storage, so none of this is said of one: it has no disk that
//	          lasts, and CheckEnclaveCloudAdmission opens none to a start that a broker made
package sidecar

import (
	"context"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// How long ahead the person is asked to bring an enclave to a newer image.
	enclaveStoreRenewTime = 7 * 24 * time.Hour
	// How long ahead, where nothing renews it, they are told to move the storage out. A fixed image gives the one before it
	// as long.
	enclaveStoreMoveOutTime = 30 * 24 * time.Hour
	// How long before the real end the day is where nothing renews it.
	enclaveStoreMoveOutSpare = 24 * time.Hour
)

// Sets how the end of an enclave's right to open the storage is worked out: from its admission in the log and its stack's record.
func init() {
	EnclaveStoreEndOf = readEnclaveStoreEnd
}

// The end of sidecarId's right to open the storage, nil for a device that is no enclave, or one with no record of its stack here.
func readEnclaveStoreEnd(ctx context.Context, sidecar *Sidecar, sidecarId Id) (*EnclaveStoreEnd, error) {
	state, err := sidecar.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	row := state.SidecarRow(sidecarId)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !ok {
		return nil, nil
	}
	record, err := sidecar.enclaveHolder().recordOf(ctx, admission.EnclaveTagId)
	if err != nil || record == nil {
		return nil, err
	}
	wizard, err := sidecar.enclaveStoreWizard()
	if err != nil {
		return nil, err
	}
	return wizard.storeEnd(row, record), nil
}

// Whether cloud brings a running enclave to a newer image: its adapter is a CloudVmMover then.
func cloudRenewsEnclaves(cloud string) bool {
	return cloud == CloudGcp
}

// Whether the person is to be told at now.
func (self *EnclaveStoreEnd) soon(now time.Time) bool {
	ahead := enclaveStoreMoveOutTime
	if self.Renews {
		ahead = enclaveStoreRenewTime
	}
	return self.AtMs != 0 && !now.Add(ahead).Before(time.UnixMilli(self.AtMs))
}

// The end of record's enclave, one of whose starts row admits.
func (self *CloudWizard) storeEnd(row *bridge.SidecarRow, record *CloudStackRecord) *EnclaveStoreEnd {
	end := self.storeRealEnd(row, record)
	if !end.Renews && end.AtMs != 0 {
		end.AtMs -= enclaveStoreMoveOutSpare.Milliseconds()
	}
	return end
}

// Until when a rented computer can open the storage: the earlier of its admission's end and its image's.
func (self *CloudWizard) storeRealEnd(row *bridge.SidecarRow, record *CloudStackRecord) *EnclaveStoreEnd {
	end := &EnclaveStoreEnd{AtMs: row.GetNotAfter(), Renews: cloudRenewsEnclaves(record.Cloud)}
	if self.args.Enclaves == nil {
		return end
	}
	imageEndsMs, err := self.args.Enclaves.imageEndsMs(record.Cloud, cloudEnclaveCpu(record), record.Bootstrap)
	if err != nil {
		self.args.Sidecar.log.Infof("[enclave]when the image of the storage's computer ends is not known: %s", err)
		return end
	}
	end.imageEndsMs = imageEndsMs
	if end.AtMs == 0 || imageEndsMs < end.AtMs {
		end.AtMs = imageEndsMs
	}
	return end
}

// When the newest policy no longer allows the image that bootstrap names on a machine of cpu in cloud, now where it
// doesn't allow it any more.
func (self *CloudEnclaveProvider) imageEndsMs(cloud string, cpu string, bootstrap []byte) (int64, error) {
	booted, err := ParseEnclaveBootstrap(bootstrap, self.settings.Formats)
	if err != nil {
		return 0, err
	}
	policy, err := self.args.Policy()
	if err != nil {
		return 0, err
	}
	now := self.clock.Now()
	rules, err := NewEnclaveProviderRules(policy, cloud, now)
	if err != nil {
		return 0, err
	}
	endsMs := now.UnixMilli()
	for _, image := range rules.ImagesFor(cpu) {
		if !image.namedBy(booted) {
			continue
		}
		for _, profileId := range image.ProfileIds {
			if profile := rules.Entry.Profile(profileId); profile != nil && (cpu == "" || profile.Cpu == cpu) {
				endsMs = max(endsMs, profile.ExpiresMs)
			}
		}
	}
	return endsMs, nil
}
