//go:build !ios_extension && !sidecar_http

// The cards a watch keeps from one pass to the next, and a client from one child's registration to the next and from one
// status it writes to the next (DESIGN-COMPUTE §20.4, §20.5, §20.6, §20.7).
//
// A watch passes over the cards of every agent it serves at each change of a repo it leases, and each new agent's card is
// such a change. Reading every card anew at each pass made a run of 500 helpers read its cards some hundred thousand
// times, from evs and through every check, for the one card a pass that had changed. A status write reads its agent's
// card alone, and each of the run's writes moves the repo: with none kept, a card's read went through every push since
// that card's last, hundreds for each helper.
//
//	kept     what evs gave for a card's path and the reader verified: its history and its versions' bytes, never what
//	         became of them. Who may write a card and what has expired are judged at each pass, at that pass's state
//	         (agentsReaderCheck), as for a card just read
//	moved    a pass begins at the ref's verified head and lets go of each card the pushes since the last pass's head
//	         touched, read from evs's log and chained from the one head to the other, so evs can leave none out
//	         (evs_touched.go). Where the device cannot tell, it lets go of all of them and reads them
//	statuses a status write reads the status file it writes over from the file's own last read, and so went through the
//	         pushes of all the other agents since. The pass after a write names the file it wrote in its read of the
//	         head. As long as no later pass's walk shows a push that touched the file, its read record is raised to
//	         that pass's head when its agent writes again (EvsRepo.raiseUntouched). Any other file is read as before
//	bound    SkillSettings.CardKeptByteCount, and the cards the last pass read: a card past either is read at each pass.
//	         A status write is a pass that reads one card of many, so its client keeps the others too, until one it reads
//	         needs their room. Of status files, no more than the device keeps read records (EvsSettings.HeadReadRecordCount)

package sidecar

import (
	"bytes"
	"context"
	"io"
	"maps"
	"slices"
)

// One watch's kept cards, of its passes' goroutine alone, or a client's own under its parentCardsToken or its
// statusCardsToken.
type agentCardsKept struct {
	client *AgentsClient
	// a card that a pass did not read stays, until it moves or its room is needed
	lasting bool
	// the head of the agents repo's main ref the last pass began at, nil for one that nothing leads on from
	mark      *evsHeadMark
	answers   map[agentCardQuestion]*agentCardAnswer
	byteCount int64
	// each status file that no push up to mark touched since this device read it, with the head its read record stands at
	statuses map[string]*evsHeadMark
	// the status files written since the last pass
	written []string
	// EvsPinStore.reseedCount of the ref before the last pass read its head
	reseedCount uint64
}

// A card's path and one version of it, or at version 0 its history: from its newest version, or below the one a walk
// stands at (agents_walk.go).
type agentCardQuestion struct {
	path    string
	version uint64
	// the ref version of the version that the history goes on below, 0 for one from the path's newest
	below uint64
}

// What evs gave for it.
type agentCardAnswer struct {
	history *EvsHistory
	info    *EvsFileInfo
	data    []byte
	// whether the pass under way read it
	asked bool
}

// About what an answer takes in memory: its bytes, and a row's fields for each version.
func (self *agentCardAnswer) byteCount() int64 {
	const rowByteCount = 256
	rows := 1
	if self.history != nil {
		rows += len(self.history.Versions)
	}
	return int64(len(self.data)) + rowByteCount*int64(rows)
}

// None kept yet.
func newAgentCardsKept(client *AgentsClient) *agentCardsKept {
	return &agentCardsKept{client: client, answers: map[agentCardQuestion]*agentCardAnswer{}, statuses: map[string]*evsHeadMark{}}
}

// AgentsClient.cardReader for one pass of the watch, which reads only the cards that moved since its last. The pass
// begins at its first card, so one that reads none asks for nothing.
func (self *agentCardsKept) cardReader(ctx context.Context, place *agentsPlace) func(name AgentName) (*AgentCardRead, error) {
	repo, ok := place.agentsRepo.(*EvsRepo)
	if !ok {
		return self.client.cardReader(ctx, place)
	}
	begun := false
	return agentCardsOnce(func(name AgentName) (*AgentCardRead, error) {
		if !begun {
			begun = true
			self.begin(ctx, repo)
		}
		return self.client.readCardFrom(ctx, place, &agentCardsKeptRepo{EvsRepo: repo, kept: self}, name)
	})
}

// Lets go of what moved since the last pass, and of what that pass did not read unless the cards are lasting.
func (self *agentCardsKept) begin(ctx context.Context, repo *EvsRepo) {
	written := self.written
	self.written = nil
	var mark *evsHeadMark
	if refId, err := repo.resolveRefId(ctx, nil, nil); err == nil {
		self.reseedCount = repo.client.pins.reseedCount(repo.repoId, refId)
		var head *EvsVerifiedHead
		if head, written, err = agentCardsReadHead(ctx, repo, refId, written); err == nil {
			mark = repo.headMarkAt(refId, head.Version, head.Chain)
		}
	}
	touched := repo.touchedSince(ctx, self.mark, mark, nil)
	self.mark = mark
	maps.DeleteFunc(self.statuses, func(path string, _ *evsHeadMark) bool { return touched.touches(path) })
	for _, path := range written {
		if mark != nil && len(self.statuses) < repo.client.settings.HeadReadRecordCount {
			self.statuses[path] = mark
		}
	}
	moved := map[string]bool{}
	maps.DeleteFunc(self.answers, func(question agentCardQuestion, answer *agentCardAnswer) bool {
		if _, ok := moved[question.path]; !ok {
			moved[question.path] = touched.touches(question.path)
		}
		if (answer.asked || self.lasting) && !moved[question.path] {
			answer.asked = false
			return false
		}
		self.byteCount -= answer.byteCount()
		return true
	})
}

// The ref's verified head, read with the files at paths, whose read records then stand at it, and those files. One that
// can't be read is its next writer's to refuse, and the head is read alone.
func agentCardsReadHead(ctx context.Context, repo *EvsRepo, refId Id, paths []string) (*EvsVerifiedHead, []string, error) {
	if len(paths) != 0 {
		if result, err := repo.read(ctx, refId, paths, 0, false); err == nil {
			result.objects.close()
			return result.head, paths, nil
		}
	}
	head, err := repo.readHeadSummary(ctx, refId, false)
	return head, nil, err
}

// Has the write of the status file at path, for which the pass under way read the card, look only at the pushes after
// the pass's head, where no push before it touched the file since this device read it.
func (self *agentCardsKept) raiseStatus(place *agentsPlace, path string) {
	repo, ok := place.agentsRepo.(*EvsRepo)
	read := self.statuses[path]
	if !ok || read == nil {
		return
	}
	if !repo.raiseUntouched(path, read, self.mark, self.reseedCount) {
		delete(self.statuses, path)
		return
	}
	self.statuses[path] = self.mark
}

// Has the next pass read the status file at path, which this device wrote, with the head.
func (self *agentCardsKept) statusWritten(path string) {
	if len(self.written) < DefaultEvsFormatSettings().ReadMaxPathCount && !slices.Contains(self.written, path) {
		self.written = append(self.written, path)
	}
}

// The answer kept for question, nil for none.
func (self *agentCardsKept) answer(question agentCardQuestion) *agentCardAnswer {
	answer := self.answers[question]
	if answer != nil {
		answer.asked = true
	}
	return answer
}

// Keeps answer, read by the pass under way, where the pass knows its head and the bound leaves room.
func (self *agentCardsKept) keep(question agentCardQuestion, answer *agentCardAnswer) {
	if self.mark == nil || self.answers[question] != nil {
		return
	}
	full := func() bool { return self.client.settings.CardKeptByteCount < self.byteCount+answer.byteCount() }
	if full() && self.lasting {
		// the cards that this pass has not read make room
		maps.DeleteFunc(self.answers, func(_ agentCardQuestion, held *agentCardAnswer) bool {
			if !held.asked {
				self.byteCount -= held.byteCount()
			}
			return !held.asked
		})
	}
	if full() {
		return
	}
	answer.asked = true
	self.answers[question] = answer
	self.byteCount += answer.byteCount()
}

// The agents repo as the card reader of such a pass reads it.
type agentCardsKeptRepo struct {
	*EvsRepo
	kept *agentCardsKept
}

// EvsRepo.History of a card's path, or of its versions below args.After, or the one kept. One that evs neither gave whole
// nor cut at the count asked for is asked for again at each pass.
func (self *agentCardsKeptRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	question := agentCardQuestion{path: args.Path}
	if args.After != nil && args.After.More() {
		question.below = args.After.next.newer.CommitVersion
	}
	if answer := self.kept.answer(question); answer != nil {
		return answer.history, nil
	}
	history, err := self.EvsRepo.History(ctx, args)
	if err == nil && (history.Whole || history.More()) && !history.Held {
		self.kept.keep(question, &agentCardAnswer{history: history})
	}
	return history, err
}

// EvsRepo.ReadHead of one version of a card, or the bytes kept.
func (self *agentCardsKeptRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	question := agentCardQuestion{path: args.Path, version: args.Version}
	if answer := self.kept.answer(question); answer != nil {
		if _, err := out.Write(answer.data); err != nil {
			return nil, err
		}
		return answer.info, nil
	}
	// out bounds what a card may take, so the copy is never larger than that
	var data bytes.Buffer
	info, err := self.EvsRepo.ReadHead(ctx, args, io.MultiWriter(out, &data))
	if err == nil && args.Version != 0 && !info.Held && info.Offline == nil && info.Drop == nil {
		self.kept.keep(question, &agentCardAnswer{info: info, data: data.Bytes()})
	}
	return info, err
}
