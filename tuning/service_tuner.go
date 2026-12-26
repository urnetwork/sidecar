//go:build !ios_extension && !sidecar_http && !js

package tuning

import (
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench"
)

// target's tunings, run by this program in folder.
func (self *Service) open(target *sidecar.Sidecar, folder string) (tunings, error) {
	tasks, err := bench.Tuning()
	if err != nil {
		return nil, err
	}
	tuner, err := NewTuner(&TunerArgs{Models: modelsOf(target), Store: target.LocalStore(), WatchWait: self.args.WatchWait, Folder: folder,
		Tasks: tasks, Version: self.args.Version, Slot: &self.slot})
	if err != nil {
		return nil, err
	}
	// a daemon's never pause so
	go tuner.goOnAway()
	return tuner, nil
}
