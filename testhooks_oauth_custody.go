//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// Drives a synthetic secret file through the regular device seal keeper.

package sidecar

// Uses this device's sealer and EVS store. The supplied file kind is local to
// the returned keeper, which the fixture advances with explicit SyncRepo calls.
func (self *Sidecar) NewDeviceSealFixtureKeeper(kind *DeviceSealRecordKind) (*DeviceSealKeeper, error) {
	keeper, err := self.DeviceSealKeeper()
	if err != nil {
		return nil, err
	}
	return newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: keeper.sealer, Store: keeper.store, Kinds: []*DeviceSealRecordKind{kind},
		Settings: keeper.settings, Clock: keeper.clock, Log: keeper.log,
	})
}
