// Suspend the first prompt until the user has a valid choice for this task.
package cli

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// Only a missing task default can redirect a new session to the picker.
// An explicitly requested model or existing session keeps its original error.
func urHarnessConsoleNeedsPick(params *sidecar.HarnessAgentParams, err error) bool {
	if params.Agent != "" || params.Model != "" {
		return false
	}
	var rpc *sidecar.DaemonRpcError
	if !errors.As(err, &rpc) {
		return errors.Is(err, sidecar.ErrInferPickRequired)
	}
	message := sidecar.ErrInferPickRequired.Error()
	return rpc.Message == message || strings.HasPrefix(rpc.Message, message+": ")
}

// A session that can't start because the person has no model at all: why, and the ways to one, as ur models has them.
type urNoModelError struct {
	state *sidecar.InferNoModel
}

// See error.
func (self *urNoModelError) Error() string {
	return "there is no model to start with\n" + strings.TrimSpace(strings.Join(urNoModelLines(self.state), "\n"))
}

// err, or an *urNoModelError in its place where a new session only waits for a model and the person has none to pick. A
// list that doesn't read leaves err as it is.
func (self *urCli) orNoModel(ctx context.Context, params *sidecar.HarnessAgentParams, err error) error {
	if err == nil || !urHarnessConsoleNeedsPick(params, err) {
		return err
	}
	listing := &sidecar.InferModelsListing{}
	if self.callDaemon(ctx, sidecar.DaemonMethodModelsList, &sidecar.DaemonModelsListParams{Network: params.Network}, false, listing) != nil || listing.NoModel == nil {
		return err
	}
	return &urNoModelError{state: listing.NoModel}
}

// A session cannot open until the host has a choice. This decoder has neither a
// draft nor a prompt destination. Remaining input in the same read is discarded
// on save, so the next session needs a fresh gesture to submit work.
func (self *urCli) pickBeforeRun(ctx context.Context, terminal *urHarnessConsoleTerminal, size *urHarnessConsoleSize, chunks <-chan []byte, network string, task sidecar.PickerTask, escapeTimeout time.Duration) (sidecar.PickerTask, error) {
	decoder := newUrHarnessConsoleDecoder(0)
	defer decoder.close()
	pill := urHarnessConsoleChoiceId{subject: "startup", choice: "Model"}
	input := &urHarnessConsoleInputView{lifetime: decoder.lifetime, focus: urHarnessFocusTakeover, activePill: pill, pills: []urHarnessConsoleChoice{{id: pill}}}
	open := input.request(urHarnessIntentOpenPill)
	open.target = pill
	if err := input.pickerIntent(ctx, self, network, task, open); err != nil {
		return "", err
	}
	var saved sidecar.PickerTask
	var failure error
	receive := func(event *urHarnessConsoleInputEvent) {
		switch event.key {
		case urHarnessKeyEscape, urHarnessKeyDetach:
			decoder.close()
		case urHarnessKeyLeft, urHarnessKeyRight, urHarnessKeyUp, urHarnessKeyDown, urHarnessKeyEnter:
			if size.columns < 2 || size.rows < 3 {
				return
			}
			current := input.frame.picker
			intent := input.apply(event)
			if intent.kind != urHarnessIntentChoose {
				return
			}
			failure = input.pickerIntent(ctx, self, network, task, intent)
			if failure != nil {
				decoder.close()
			} else if input.focus == urHarnessFocusPrompt {
				saved = current.view.Task
				decoder.close()
			}
		}
	}
	resizes := terminal.resizes
	var escape <-chan time.Time
	var decision *urHarnessConsoleEscapeDecision
	for !decoder.lifetime.closed {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if size.columns > 0 && size.rows > 0 {
			frame := input.pickerLayout(*size)
			if input.frame.picker.confirm == "" {
				frame.rows[0] = urHarnessConsoleClip(sidecar.ErrInferPickRequired.Error()+" · "+frame.rows[0], max(1, size.columns-1))
			}
			if err := terminal.write(frame.screen()); err != nil {
				return "", err
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case _, ok := <-resizes:
			if !ok {
				resizes = nil
				continue
			}
			next, err := terminal.size()
			if err != nil {
				return "", err
			}
			*size = next
		case chunk, ok := <-chunks:
			if !ok {
				return "", nil
			}
			decoder.feed(chunk, receive)
			if decoder.escape != decision {
				decision = decoder.escape
				escape = nil
				if decision != nil {
					escape = time.After(escapeTimeout)
				}
			}
		case <-escape:
			decoder.expireEscape(decision, receive)
			decision = nil
			escape = nil
		}
	}
	return saved, failure
}
