//go:build !ios_extension && !sidecar_http && js && sidecar_page

package tuning

import (
	"github.com/urnetwork/sidecar"
)

// target's tunings, which a program of their own has (program.go).
func (self *Service) open(target *sidecar.Sidecar, folder string) (tunings, error) {
	if self.args.Program == nil {
		return nil, ErrProgramGone
	}
	store, err := openStore(target.LocalStore())
	if err != nil {
		return nil, err
	}
	return newProgramTunings(&programTuningsArgs{Models: modelsOf(target), Store: store, Open: self.args.Program, Version: self.args.Version,
		WatchWait: self.args.WatchWait, IdleTimeout: programIdleTimeout, Clock: sidecar.RealClock{}}), nil
}
