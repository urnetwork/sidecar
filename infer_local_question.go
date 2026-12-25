//go:build !ios_extension && !sidecar_http

// One question to a model on this device and to no other (DESIGN-COMPUTE §6.5), for work that may never send what it
// asks about anywhere: a rule of the person's in Burner (DESIGN §15.9) asks about their mail.
//
//   - The model is resolved from the local entries alone, and the call is admitted only under that resolution, so a
//     catalog that changed in between refuses the question and never routes it to a provider.
//   - The question yields (InferRequest.yields): it runs only while no call wants the engine, for any model, and the
//     next call ends it (infer_question_line.go). A person never waits for a rule.
//   - It carries no tool, no run and no agent, and pulls no model: one that is not on the device whole is not ready.
//   - A refused, cancelled or failed call is an error and never an answer, so its caller can ask again later.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Why no model on this device answers a question.
var (
	// This device runs no model.
	ErrInferLocalNone = errors.New("no model runs on this device")
	// It can run one, and the model's file is not here whole.
	ErrInferLocalNotWhole = errors.New("no model of this device's is here whole")
	// What it can run was not read this time.
	ErrInferLocalUnread = errors.New("the models of this device were not read")
)

// Whether err says that the model could not take the question now, or that another one is running, and nothing against
// asking it again soon.
func inferLocalBusy(err error) bool {
	inferError := &InferError{}
	return errors.As(err, &inferError) && (inferError.Code == InferErrorCanceled || inferError.Code == InferErrorCapacity)
}

// err, an engine's that doesn't say what this device runs, as why no model answers: a missing engine, or a system that
// runs none, stays so, and only the rest may be asked again.
func inferLocalUnreadOf(err error) error {
	if inferLocalNoneOf(err) == InferLocalNoneUnread {
		return fmt.Errorf("%w: %w", ErrInferLocalUnread, err)
	}
	return fmt.Errorf("%w: %w", ErrInferLocalNone, err)
}

// file's state in models, for an engine's localFileState: absent with no models, whole where models can't say.
func inferLocalFileStateOf(models InferModelFiles, file *InferManifestModelFile) InferPullFileState {
	if models == nil {
		return InferPullFileAbsent
	}
	if pull, ok := models.(interface {
		FileState(file *InferManifestModelFile) InferPullFileState
	}); ok {
		return pull.FileState(file)
	}
	return InferPullFileWhole
}

// See inferQuestionEngine.
func (self *InferEngineProcess) questionLine() (*inferQuestionLine, *InferSettings, Clock) {
	return &self.questions, self.settings, self.clock
}

// See inferQuestionEngine.
func (self *inferHostEngine) questionLine() (*inferQuestionLine, *InferSettings, Clock) {
	return &self.questions, self.settings, self.clock
}

// See inferQuestionEngine.
func (self *InferEngineProcess) localFileState(ctx context.Context, entry *InferCatalogEntry) (InferPullFileState, error) {
	capabilities, err := self.Capabilities(ctx)
	if err != nil {
		return "", err
	}
	modelFile, _, err := inferLocalModelFile(entry, capabilities)
	if err != nil {
		return "", err
	}
	return inferLocalFileStateOf(self.modelFiles, modelFile), nil
}

// See inferQuestionEngine.
func (self *inferHostEngine) localFileState(ctx context.Context, entry *InferCatalogEntry) (InferPullFileState, error) {
	capabilities, err := self.hostCapabilities()
	if err != nil {
		return "", err
	}
	modelFile, _, err := inferLocalModelFile(entry, &capabilities.InferDeviceCapabilities)
	if err != nil {
		return "", err
	}
	return inferLocalFileStateOf(self.models, modelFile), nil
}

// The model on this device that a question is asked, its file here whole: the one the last call ran on, which the engine
// may still hold, so the question unloads no model that somebody uses, else the one recommended for the device, else
// the first other local one. ErrInferLocalNone, ErrInferLocalNotWhole or ErrInferLocalUnread where there is none.
func (self *inferRouter) localQuestionModel(ctx context.Context) (*InferCatalogResolution, error) {
	engine, ok := self.engine().(inferQuestionEngine)
	if !ok {
		return nil, ErrInferLocalNone
	}
	// a name of the local provider's, so no broker is asked for its catalog
	catalog, err := self.catalogForModel(ctx, computeLocalProvider+"-")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInferLocalUnread, err)
	}
	names := []string{}
	line, _, _ := engine.questionLine()
	if name := line.lastModel(); name != "" {
		names = append(names, name)
	}
	if name, _ := catalog.Recommended(); name != "" && !slices.Contains(names, name) {
		names = append(names, name)
	}
	for _, entry := range catalog.Entries() {
		if entry.Kind == InferCatalogKindLocal && entry.Unavailable == "" {
			names = append(names, entry.Provider+"-"+entry.Model)
		}
	}
	reason := ErrInferLocalNone
	if catalog.LocalNone() == InferLocalNoneUnread {
		reason = fmt.Errorf("%w: %s", ErrInferLocalUnread, catalog.LocalUnavailable())
	}
	for _, name := range names {
		resolution, err := catalog.Resolve(name, inferRequestEffortNone)
		if err != nil || resolution.Entry.Kind != InferCatalogKindLocal {
			continue
		}
		state, err := engine.localFileState(ctx, resolution.Entry)
		switch {
		case err != nil && !errors.Is(reason, ErrInferLocalNotWhole):
			reason = inferLocalUnreadOf(err)
		case err != nil:
		case state == InferPullFileWhole:
			return resolution, nil
		default:
			reason = ErrInferLocalNotWhole
		}
	}
	return nil, reason
}

// Asks model text under instruction, for an answer of at most maxOutput tokens. An error is no answer.
func (self *inferRouter) askLocalQuestion(ctx context.Context, model *InferCatalogResolution, instruction, text string, maxOutput int) (string, error) {
	if model == nil || model.Entry == nil || model.Entry.Kind != InferCatalogKindLocal {
		return "", ErrInferLocalNone
	}
	message := func(role InferRole, text string) *InferMessage {
		return &InferMessage{Role: role, Parts: []*InferPart{{Kind: InferPartText, Text: text}}}
	}
	temperature := 0.0
	request := &InferRequest{
		Model: model.Name, ToolChoice: "none", MaxOutput: maxOutput, Sampling: &InferSampling{Temperature: &temperature},
		Messages: []*InferMessage{message(InferRoleSystem, instruction), message(InferRoleUser, text)},
		yields:   true, cacheOneShot: true,
	}
	// an early return ends the call with it
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events, err := self.infer(ctx, request, model)
	if err != nil {
		return "", err
	}
	answer := strings.Builder{}
	for event := range events {
		switch event.Kind {
		case InferEventText:
			answer.WriteString(event.Text)
		case InferEventError:
			if event.Error == nil {
				return "", newInferError(InferErrorEngineFailed, "the model failed")
			}
			return "", event.Error
		case InferEventEnd:
			return answer.String(), nil
		}
	}
	return "", newInferError(InferErrorCanceled, "the question ended without an answer")
}

// The model on this device that a question of this Sidecar's is asked (inferRouter.localQuestionModel).
func (self *Sidecar) inferLocalQuestionModel(ctx context.Context) (*InferCatalogResolution, error) {
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInferLocalNone, err)
	}
	return infer.router.localQuestionModel(ctx)
}

// Asks a model on this device (inferRouter.askLocalQuestion).
func (self *Sidecar) askInferLocalQuestion(ctx context.Context, model *InferCatalogResolution, instruction, text string, maxOutput int) (string, error) {
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInferLocalNone, err)
	}
	return infer.router.askLocalQuestion(ctx, model, instruction, text, maxOutput)
}
