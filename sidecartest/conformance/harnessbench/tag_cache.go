//go:build !ios_extension && !sidecar_http

// Prepare the three projection bands from modeled successful calls before freezing the release.
package harnessbench

import (
	"errors"
	"slices"

	"github.com/urnetwork/sidecar"
)

// A release author supplies one reviewed model pin per member. An observed
// zero is evidence, so it must be distinguished from a missing class split.
type TagCacheProfile struct {
	Change   *sidecar.ComputePolicyModelChange
	Strength string
	Measured bool
}

// Split a draft's fresh input only. Never reinterpret an observed miss or write.
func (self TagCacheProfile) project(task sidecar.PickerTask, classes *sidecar.PickerClasses) error {
	if self.Change == nil || self.Measured || classes.Read != 0 || classes.Write != 0 {
		return nil
	}
	if self.Strength != "weak" && self.Strength != "strong" {
		return errors.New("missing projection strength")
	}
	split, err := ProjectCacheInput(self.Change, string(task), self.Strength, CacheInput{Fresh: classes.Fresh})
	if err != nil {
		return err
	}
	classes.Fresh = split.Fresh
	classes.Read = split.Read
	return nil
}

// Apply bench hit rates to the worker and mentor separately. Give the kept
// part of a call the same rate before attribution. A check or discarded
// attempt still costs its full input. Neither an observed run nor an already
// frozen projection is changed as a side effect.
func (self RecordedRun) ProjectTagEstimate(task sidecar.PickerTask, successPpm int64, worker TagCacheProfile, mentor TagCacheProfile) (sidecar.PickerEstimate, error) {
	if !self.Passed || task.Label() == "" || successPpm < 0 || successPpm > 1_000_000 {
		return sidecar.PickerEstimate{}, errors.New("invalid draft projection")
	}
	if _, err := self.Attribute(); err != nil {
		return sidecar.PickerEstimate{}, err
	}
	self.Calls = slices.Clone(self.Calls)
	for index := range self.Calls {
		call := &self.Calls[index]
		profile := worker
		if call.Mentor {
			profile = mentor
		}
		tokens := &call.Usage.Tokens
		if tokens.Read != 0 || tokens.Write != 0 {
			continue
		}
		kept := sidecar.PickerClasses{Fresh: tokens.Fresh - call.Excess.Fresh}
		if err := profile.project(task, tokens); err != nil {
			return sidecar.PickerEstimate{}, err
		}
		if err := profile.project(task, &kept); err != nil {
			return sidecar.PickerEstimate{}, err
		}
		call.Excess.Fresh = tokens.Fresh - kept.Fresh
		call.Excess.Read = tokens.Read - kept.Read
	}
	counts, err := self.Attribute()
	if err != nil {
		return sidecar.PickerEstimate{}, err
	}
	return sidecar.PickerEstimate{SuccessPpm: successPpm, Counts: counts}, nil
}
