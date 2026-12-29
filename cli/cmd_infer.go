// ur infer (DESIGN-COMPUTE §6.4, §15.1; R-INFER-1, R-INFER-6, D-INFER-7; INFER-M11-08): one prompt to a model through
// the daemon's router, its answer streamed as terminal text, over the daemon's infer.run (the root's infer_daemon.go):
//
//	ur infer --model=<name> [--reasoning=<effort>] [--file=<path>] [--network=<net>] <prompt>
//
// --file's text, or stdin's for "-", follows the prompt after an empty line, so a private text never stands in ur's
// arguments, where other programs of the computer can read it. One that is empty, not UTF-8 or past a daemon request
// is refused before anything is sent. Stdin is read for "-" alone. What ur says of a failure then holds nothing the
// engine or a provider wrote, which may quote the text: an agent that keeps a text from its own provider reads it.
//
// The call runs in a run the daemon opens for the command and is recorded there as a model_call through InferModelCall,
// so R-INFER-6 holds outside the Harness too; a daemon that cannot keep the record runs nothing. Before a first call to
// a model labeled none whose disclosure is not acknowledged the router answers disclosure_required: with a terminal, the
// disclosure's whole text prints on /dev/tty and the person's answer is taken as ur disclosures ack takes it, through
// CTRUST's acknowledgment (urHarnessDisclosureEntry, which ur harness's dialog uses too), and the prompt asked again;
// without a terminal, or in a build CTRUST's texts are not in yet, the command answers disclosure_required with its fix.
// Every delta passes HarnessSanitize before it reaches the terminal, and a refusal prints its code and the router's own
// words, never a provider's. A call that fails after part of its answer leaves that part on stdout and exits 1. What is
// true of the GPUs of the machine that answered (AttestGpuNotes) follows on stderr, in the words that the model lists have
// beside the model.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur infer's form.
const urInferUsage = "  ur infer --model=<name> [--reasoning=<effort>] [--file=<path>] [--network=<net>] <prompt>"

// ur infer --help's examples.
const urInferExamples = "  ur infer --model=<name> \"Say hello\"                       one prompt\n" +
	"  ur infer --model=<name> --file=notes.txt \"Sum this up\"  the prompt, then the file's text, as one message\n" +
	"  ur infer --model=<name> --file=- \"Sum this up\"          the same with what standard input holds"

// The bytes of a daemon request that are not the call's params: its method, its id and its other fields, with room.
const urInferEnvelopeByteCount = 1024

var (
	errUrInferNoText   = errors.New("the file has no text: nothing was sent")
	errUrInferTextLong = errors.New("the text is too long for one call: nothing was sent")
)

// What the person types to acknowledge a disclosure, as ur harness's dialog takes it.
const urInferAcknowledgeAnswer = "i understand"

func init() {
	registerUrCommand(&urCommand{
		name:     "infer",
		usage:    urInferUsage,
		examples: urInferExamples,
		summary:  "one prompt to a model, its answer as terminal text, recorded as a model_call",
		run:      runUrInfer,
	})
}

// The router's refusal or the call's failure, as ur prints it: the code and the router's words.
type urInferError struct {
	refusal *sidecar.InferError
	// The call carried a file's text, which the message of an engine or a provider may quote: only the router's own
	// refusals print theirs.
	withFile bool
}

func (self *urInferError) Error() string {
	if self.withFile {
		switch self.refusal.Code {
		case sidecar.InferErrorModelRefused, sidecar.InferErrorDisclosureRequired, sidecar.InferErrorInsufficientQuota,
			sidecar.InferErrorPaused, sidecar.InferErrorEgressUnavailable, sidecar.InferErrorServiceModel, sidecar.InferErrorTeeUnverified:
			// refused by this computer's own checks or by URnetwork, before a model had the text
		case sidecar.InferErrorContextLength:
			return string(self.refusal.Code) + ": the text is too long for this model"
		default:
			return string(self.refusal.Code) + ": the model gave no whole answer"
		}
	}
	return string(self.refusal.Code) + ": " + sidecar.HarnessSanitizeLine(self.refusal.Message)
}

// ur infer: the prompt once, and again after the person acknowledges the disclosure it waited for.
func runUrInfer(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonInferRunParams{}
	params.Network, _ = options.String("--network")
	params.Model, _ = options.String("--model")
	params.Reasoning, _ = options.String("--reasoning")
	params.Prompt, _ = options.String("<prompt>")
	if params.Model == "" || strings.TrimSpace(params.Prompt) == "" {
		return errors.New("ur infer takes a model and a prompt")
	}
	path, withFile := urOptionString(options, "--file"), options["--file"] != nil
	if withFile {
		if err := urInferAddFile(cli, params, path); err != nil {
			return err
		}
	}
	reply, err := urInferOnce(ctx, cli, params)
	if err != nil {
		return err
	}
	if reply.Error != nil && reply.Error.Code == sidecar.InferErrorDisclosureRequired {
		acknowledged, err := urInferAcknowledge(ctx, cli, params.Network, reply.Error)
		if err != nil {
			return err
		}
		if !acknowledged {
			return &urInferError{refusal: reply.Error, withFile: withFile}
		}
		if reply, err = urInferOnce(ctx, cli, params); err != nil {
			return err
		}
	}
	if notes := sidecar.HarnessSanitizeLine(sidecar.AttestGpuNotesText(reply.GpuNotes)); notes != "" {
		fmt.Fprintf(cli.stderr, "ur: %s\n", notes)
	}
	if !reply.Recorded && reply.Error == nil {
		fmt.Fprintf(cli.stderr, "ur: the call ran but its model_call was not recorded: %s\n", sidecar.HarnessSanitizeLine(reply.RecordError))
	}
	if reply.Error != nil {
		return &urInferError{refusal: reply.Error, withFile: withFile}
	}
	return nil
}

// Puts path's text, "-" naming stdin, after params' prompt.
func urInferAddFile(cli *urCli, params *sidecar.DaemonInferRunParams, path string) error {
	if path == "" {
		return errors.New("--file names no file")
	}
	maxByteCount := sidecar.DefaultSidecarSettings().LocalSettings.RequestByteCount - urInferEnvelopeByteCount
	text, err := readUrTextInput(cli, path, maxByteCount, errUrInferTextLong)
	if err != nil {
		return err
	}
	if strings.TrimSpace(text) == "" {
		return errUrInferNoText
	}
	params.Prompt += "\n\n" + text
	encoded, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if maxByteCount < int64(len(encoded)) {
		return errUrInferTextLong
	}
	return nil
}

// One infer.run, its text streamed to stdout as it comes, a newline after it.
func urInferOnce(ctx context.Context, cli *urCli, params *sidecar.DaemonInferRunParams) (*sidecar.DaemonInferRunReply, error) {
	reply := &sidecar.DaemonInferRunReply{}
	wrote := false
	err := urCallDaemonFollowing(ctx, cli, sidecar.DaemonMethodInferRun, params, false, reply, func(method string, raw json.RawMessage) {
		if method != sidecar.DaemonNotifyInferEvent {
			return
		}
		event := &sidecar.InferEvent{}
		if json.Unmarshal(raw, event) != nil || event.Kind != sidecar.InferEventText {
			return
		}
		cli.printf("%s", sidecar.HarnessSanitize(event.Text))
		wrote = true
	})
	if wrote {
		cli.printf("\n")
	}
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// The person's acknowledgment of the disclosure refusal names, on /dev/tty: its whole text, then their answer, taken
// through CTRUST's acknowledgment. false where they declined, where there is no terminal, or where this build holds no
// disclosure texts; an error where the acknowledgment did not land.
func urInferAcknowledge(ctx context.Context, cli *urCli, network string, refusal *sidecar.InferError) (bool, error) {
	if refusal.DisclosureId == sidecar.ComputeDisclosureIdModelTiers {
		// one page for every model: at Not now, and without a terminal, the caller's refusal says so once
		err := urAcceptModelTiers(ctx, cli, network)
		if errors.Is(err, errUrModelTiersNotNow) || err != nil && strings.HasPrefix(err.Error(), sidecar.ComputeDisclosureCodeRequired+":") {
			return false, nil
		}
		return err == nil, err
	}
	tty, err := cli.openTty()
	if err != nil {
		return false, nil
	}
	defer tty.Close()
	if urHarnessDisclosureEntry == nil {
		fmt.Fprintf(tty, "%s waits for its disclosure %s, whose text this ur does not hold yet, so it cannot be acknowledged here\n",
			sidecar.HarnessSanitizeLine(refusal.Model), sidecar.HarnessSanitizeLine(refusal.DisclosureId))
		return false, nil
	}
	texts, acker := urHarnessDisclosureEntry(cli, network)
	if texts == nil || acker == nil {
		return false, nil
	}
	text, err := texts.Text(ctx, refusal.DisclosureId, refusal.DisclosureVersion)
	if err != nil {
		return false, fmt.Errorf("the disclosure %s's text does not read: %w", sidecar.HarnessSanitizeLine(refusal.DisclosureId), err)
	}
	fmt.Fprintln(tty, sidecar.HarnessSanitize(text))
	fmt.Fprintf(tty, "Type \"I understand\" to acknowledge %s, or anything else to decline: ", sidecar.HarnessSanitizeLine(refusal.DisclosureId))
	answer, err := tty.readLine()
	if err != nil {
		return false, err
	}
	if strings.ToLower(strings.TrimSpace(answer)) != urInferAcknowledgeAnswer {
		return false, nil
	}
	if err := acker.Ack(ctx, refusal.DisclosureId, refusal.DisclosureVersion); err != nil {
		return false, fmt.Errorf("the acknowledgment did not land: %w", err)
	}
	return true, nil
}
