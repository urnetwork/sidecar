//go:build !ios_extension && !sidecar_http

// The picker as a surface without an app of its own reads and sets it
// (DESIGN-COMPUTE §40.16): ur.io's page Worker, from the release and the policy
// it verified, and another of the person's devices, attached to this one.
package sidecar

import "context"

// One type of work's rows, tags and saved pick, as this device and its person's
// settings allow them. An empty task is Chat, as everywhere else.
func (self *Sidecar) InferTaskPicker(ctx context.Context, task string, showAll bool) (*InferPicker, error) {
	if task == "" {
		task = string(PickerChat)
	}
	if PickerTask(task).Label() == "" {
		return nil, ErrModelsKeyInvalid
	}
	listing, err := self.InferModels(ctx, &InferModelsFilter{Task: task, All: showAll}, nil)
	if err != nil {
		return nil, err
	}
	if listing.Picker == nil {
		return nil, ErrInferPickRequired
	}
	return listing.Picker, nil
}

// Saves the person's pick for one type of work in their vault, where their apps
// keep it. An empty combination forgets the pick. The caller vouches that the
// person made it. A row whose second model asks for its disclosure to be read is
// refused: only an app's own act acknowledges one.
func (self *Sidecar) SetInferTaskPick(ctx context.Context, task string, combination string) error {
	_, err := self.InferSetModels(ctx, &InferModelsChange{Picks: map[string]string{task: combination}})
	return err
}
