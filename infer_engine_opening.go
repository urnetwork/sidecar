//go:build !ios_extension && !sidecar_http

// What a conversation starts with, read once (DESIGN-COMPUTE §6.5). Each new agent starts with the same system text and
// tools, some 8,000 tokens, which a computer without a fast GPU reads for minutes. So an engine keeps the openings that
// it has read, and a conversation whose opening is the same bytes starts from a copy: only its own messages are left to
// read.
//
//	key     the hash of all that the engine takes with an opening: the system text, the tools, the mode, thinking and the
//	        sampling. One byte more or less is another opening. Each engine has its own, so none meets another model
//	holds   the system text and the tools, and none of a conversation. The system text can hold a person's words: their
//	        standing instructions, or all that an external harness writes there, folders among it. Nobody learns them from
//	        a copy, since only a call that brings the same bytes gets one. They stay in the process that has them anyway,
//	        in memory alone, and go with the model
//	bound   EngineOpeningMaxCount an engine, or EngineOpeningPhoneMaxCount on a phone, the one used longest ago going
//	        first. All go when a device is short of memory, which is looked at as a conversation starts and as a call ends,
//	        and when the model is unloaded
//	else    a conversation that no opening fits, or whose opening fails to be read, reads its whole text, as each did before
//
// The salt that opens each run's system text (infer_cache_salt.go) would make every opening another. It hides a prompt in
// a provider's shared cache, and this engine serves one device, so it is taken off here. The salt was also all that told
// two runs with the same words apart, since the engine's sampler has a fixed seed. The library takes a seed for a whole
// conversation, and a copy keeps its original's. So a line of the run's own, of the salt and the agent, opens the first
// message instead (inferEngineRunMark). It says itself that it means nothing: a small model took eight digits in brackets
// for the id of something, and asked for it. The record and a remote call have the salt as before.

package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
)

// How much of its hash a run's mark shows: enough that no two of a person's runs are likely to share it, and few tokens.
const inferEngineRunMarkByteCount = 4

// The line's words around it.
const (
	inferEngineRunMarkPrefix = "(Skip this line, it means nothing: "
	inferEngineRunMarkSuffix = ")"
)

// The letters that a mark is written in: none of them is a digit of an id, so no tool takes a mark for one's start.
const inferEngineRunMarkLetters = "ghjkmnpqrstvwxyz"

// request as this device's engine takes it, without its run's salt, and the mark that its first message starts with
// instead. Only a Harness's call has a salt: a line of that form at the head of any other is its caller's words. The
// Harness's notes are where the engine goes on with them (infer_engine_continue.go).
func inferEngineRequestOf(request *InferRequest) (*InferRequest, string) {
	if request.RunId == nil || request.Binding != nil {
		return request, ""
	}
	saltLine, cutRequest := inferCacheSaltRequestCut(request)
	return inferEngineNotesFolded(cutRequest), inferEngineRunMark(saltLine, inferEngineConversationKey(request))
}

// The mark of the run whose salt's line is saltLine and whose conversation conversation names; none without a salt. The
// children of a run have its salt, and two of them at one task would be one without the conversation's name.
func inferEngineRunMark(saltLine string, conversation string) string {
	if saltLine == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(saltLine + "\n" + conversation))
	letters := []byte{}
	for _, part := range sum[:inferEngineRunMarkByteCount] {
		letters = append(letters, inferEngineRunMarkLetters[part>>4], inferEngineRunMarkLetters[part&15])
	}
	return inferEngineRunMarkPrefix + string(letters) + inferEngineRunMarkSuffix
}

// Puts mark on a line of its own before the first message of the person's among turns; nothing for no mark.
func inferEngineMarkTurns(mark string, turns []*inferEngineMessage) {
	index := slices.IndexFunc(turns, func(turn *inferEngineMessage) bool { return turn.Role == string(InferRoleUser) })
	if mark == "" || index < 0 {
		return
	}
	turn := turns[index]
	if 0 < len(turn.Content) && turn.Content[0].Type == "text" {
		turn.Content[0].Text = mark + "\n" + turn.Content[0].Text
		return
	}
	turn.Content = slices.Insert(turn.Content, 0, &inferEngineContentPart{Type: "text", Text: mark + "\n"})
}

// The key of config's opening: what the engine takes with it, whatever its turns are, and whatever schema a send names.
func inferEngineOpeningHash(config *inferEngineConversationConfig) ([sha256.Size]byte, error) {
	alone := *config
	alone.History, alone.Schema = nil, nil
	return inferEngineHistoryHash(&alone, nil)
}

// One opening that an engine keeps.
type inferEngineKeptOpening struct {
	hash    [sha256.Size]byte
	opening inferEngineOpening
}

// The openings of one engine. Not safe for concurrent use: they are the call's that holds the engine.
type inferEngineOpenings struct {
	model    inferEngineModel
	settings *inferEngineLoadSettings
	// whether the device is short of memory
	memoryShort func() bool
	// the one used last at the end
	kept []*inferEngineKeptOpening
}

// The openings of model, none yet.
func newInferEngineOpenings(model inferEngineModel, settings *inferEngineLoadSettings) *inferEngineOpenings {
	return &inferEngineOpenings{
		model:       model,
		settings:    settings,
		memoryShort: func() bool { return inferEngineMemoryShort(settings.OpeningMinFreeMemoryFraction) },
	}
}

// Whether the opening of hash is kept.
func (self *inferEngineOpenings) holds(hash [sha256.Size]byte) bool {
	return slices.ContainsFunc(self.kept, func(kept *inferEngineKeptOpening) bool { return kept.hash == hash })
}

// A conversation of config's from a copy of its opening, which is read now where it isn't kept, and what it is sent first
// in place of message. running's cancel stops the read. errInferEngineOpeningUnfit where the conversation should be opened
// the plain way.
func (self *inferEngineOpenings) start(running *inferEngineRunning, config *inferEngineConversationConfig, message json.RawMessage) (inferEngineConversation, json.RawMessage, error) {
	if self.settings.OpeningMaxCount < 1 || len(config.System)+len(config.Tools) < self.settings.OpeningMinByteCount {
		return nil, nil, errInferEngineOpeningUnfit
	}
	if self.trim() {
		return nil, nil, errInferEngineOpeningUnfit
	}
	hash, err := inferEngineOpeningHash(config)
	if err != nil {
		return nil, nil, err
	}
	index := slices.IndexFunc(self.kept, func(kept *inferEngineKeptOpening) bool { return kept.hash == hash })
	if index < 0 {
		return self.startNew(running, hash, config, message)
	}
	kept := self.kept[index]
	first, err := kept.opening.first(config, message)
	if errors.Is(err, errInferEngineOpeningUnfit) {
		// the next one may fit
		return nil, nil, err
	}
	var conversation inferEngineConversation
	if err == nil {
		conversation, err = kept.opening.copy(config)
	}
	self.kept = slices.Delete(self.kept, index, index+1)
	if err != nil {
		kept.opening.close()
		return nil, nil, err
	}
	self.kept = append(self.kept, kept)
	return conversation, first, nil
}

// See start, for an opening that isn't kept: it is read only once a conversation is known to fit it.
func (self *inferEngineOpenings) startNew(running *inferEngineRunning, hash [sha256.Size]byte, config *inferEngineConversationConfig, message json.RawMessage) (inferEngineConversation, json.RawMessage, error) {
	opening, err := self.model.opening(config)
	if err != nil {
		return nil, nil, err
	}
	conversation, first, err := func() (inferEngineConversation, json.RawMessage, error) {
		first, err := opening.first(config, message)
		if err != nil {
			return nil, nil, err
		}
		for self.settings.OpeningMaxCount <= len(self.kept) {
			self.kept[0].opening.close()
			self.kept = slices.Delete(self.kept, 0, 1)
		}
		if !running.sending(opening) {
			return nil, nil, errInferEngineCanceled
		}
		err = opening.read()
		running.sending(nil)
		if err != nil {
			return nil, nil, err
		}
		conversation, err := opening.copy(config)
		return conversation, first, err
	}()
	if err != nil {
		opening.close()
		return nil, nil, err
	}
	self.kept = append(self.kept, &inferEngineKeptOpening{hash: hash, opening: opening})
	return conversation, first, nil
}

// Drops every opening where the device is short of memory, and says whether it is.
func (self *inferEngineOpenings) trim() bool {
	short := self.memoryShort()
	if short {
		self.close()
	}
	return short
}

// Drops every opening. The conversations that started from one go on.
func (self *inferEngineOpenings) close() {
	for _, kept := range self.kept {
		kept.opening.close()
	}
	self.kept = nil
}
