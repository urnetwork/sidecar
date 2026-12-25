//go:build !smtpproof_part

package smtpproof

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The planner in proverRun (DESIGN-DETAILS 3.2.4, 3.2.6). A send's parts follow its size, planned as the
// connection goes, since replies decide the next step:
//
//	after the handshake       part 1 (key): EHLO
//	after the EHLO reply      part 2 (env): the EHLO reply's records; envelope group 1
//	after group j's replies   while commands remain, an env part: those replies; group j+1
//	after the last group's    every message record sealed in order, every scan state computed and every
//	replies                   blind drawn; the msg part covers the replies when it can hold them, else
//	                          env parts that open no client record cover them first; then msg, hdr and
//	                          body parts, proven up to ProveConcurrency at once and submitted in index order
//	a late server record      an env part that opens no client record, submitted next, covers it
//
// Every choice that shapes a part is a function of public values, the lengths the edge sees and the reply
// counts the parts name, so the part structure tells the edge nothing it does not see already (3.3, K3).
// The one exception is where a run of server records is cut between parts that open no client record: at a
// record's end that is also a reply's end, which the edge learns of an MX that spread one group's replies
// over records too many for one part.

// The most commands a group holds: the smaller of the settings' bound and the job's, where each is set.
func envelopeGroupMax(settingsMax int, jobMax int) int {
	switch {
	case settingsMax <= 0:
		return max(jobMax, 0)
	case jobMax <= 0:
		return settingsMax
	}
	return min(settingsMax, jobMax)
}

// Where a run of server records may end a part: for each count of the run's first records, the whole
// replies they hold when they end at a reply's end, else -1. A part covers whole replies (Z8), and the run
// starts at a reply's start, where the part before ended. A ticket holds no reply.
func replyCuts(version uint16, plaintexts [][]byte) []int {
	cuts := make([]int, len(plaintexts)+1)
	for count := 1; count <= len(plaintexts); count += 1 {
		cuts[count] = -1
		stream, err := serverContents(version, plaintexts[:count])
		if err != nil {
			continue
		}
		if replies, ok := wholeReplyCount(stream); ok {
			cuts[count] = replies
		}
	}
	return cuts
}

// The replies a stream holds, and whether it ends where a reply does.
func wholeReplyCount(stream []byte) (int, bool) {
	replies := 0
	offset := 0
	for offset < len(stream) {
		end := -1
		for i := offset; i+1 < len(stream); i += 1 {
			if stream[i] == '\r' && stream[i+1] == '\n' {
				end = i
				break
			}
		}
		if end < 0 {
			return replies, false
		}
		line := stream[offset:end]
		offset = end + len(literalCrlf)
		if len(line) <= 3 || line[3] != '-' {
			replies += 1
		} else if offset == len(stream) {
			return replies, false
		}
	}
	return replies, true
}

// The envelope in groups (DESIGN-DETAILS 3.2.4), from part 2 on. Each part covers the replies to the group
// before and opens the next; part 2 covers the EHLO reply. Where the MX offers PIPELINING a group goes at
// once, otherwise command by command under its part. A result ends the send here: a refused command, or a
// group's replies no part can hold.
func (self *proverRun) sendEnvelope(ctx context.Context, commands []string, pipelining bool) (*sidecar.SmtpProofResult, error) {
	groupMax := envelopeGroupMax(self.settings.EnvelopeGroupMaxCount, self.job.EnvelopeGroupMaxCount)
	// part 2 covers the EHLO reply, one reply
	replyCount := uint32(1)
	for sent := 0; sent < len(commands); {
		size := partEnvelopeGroupSize(self.settings.Proof, len(commands)-sent, groupMax)
		if size <= 0 {
			return nil, fmt.Errorf("smtpproof: envelope command %d fits no env part", sent)
		}
		part := &proverPart{replyCount: replyCount}
		for _, command := range commands[sent : sent+size] {
			record, err := self.seal([]byte(command))
			if err != nil {
				return nil, err
			}
			part.sealed = append(part.sealed, record)
			part.plaintexts = append(part.plaintexts, self.opened(record, command))
		}
		through := uint64(len(self.records))
		// part 2 proves the EHLO reply alone and opens MAIL (3.2.5 step 9), so a reply no part can hold
		// ends the send before MAIL; a later part may leave the replies to parts before it
		if self.nextPart != 2 {
			result, err := self.coverBefore(ctx, part, through)
			if result != nil || err != nil {
				return result, err
			}
		}
		if err := self.prove(ctx, part, through); err != nil {
			return nil, err
		}
		refused, err := self.sendGroup(ctx, part.sealed, pipelining, sent, len(commands))
		if err != nil {
			return nil, err
		}
		if refused != nil {
			return &sidecar.SmtpProofResult{Mode: self.mode, RefusedCode: refused.code}, nil
		}
		sent += size
		replyCount = uint32(size)
	}
	// the message's first part, or env parts before it, cover the last group's replies
	self.envelopeReplyCount = replyCount
	self.envelopeEnd = uint64(len(self.records))
	return nil, nil
}

// Writes a group's records and reads its replies, and returns the first that refuses. Without PIPELINING
// each command waits for the reply before it, and a refusal sends no more (§14.4). first is the group's
// first command's place among count commands, MAIL being 0.
func (self *proverRun) sendGroup(ctx context.Context, records []*tlsSealedRecord, pipelining bool, first int, count int) (*smtpReply, error) {
	// only DATA's reply is 354, and DATA ends the envelope in DATA mode; a test's adversary goes on past a
	// refusal
	refuses := func(command int, reply *smtpReply) bool {
		if adversary := self.settings.testAdversary; adversary != nil && adversary.ignoreRefusals {
			return false
		}
		return smtpReplyRefuses(reply, self.mode == partModeData && command == count-1)
	}
	if !pipelining {
		for i, record := range records {
			if err := self.client.writeSealed(record); err != nil {
				return nil, err
			}
			replies, err := self.awaitReplies(ctx, 1)
			if err != nil {
				return nil, err
			}
			self.noteReply(first+i, replies[0])
			if refuses(first+i, replies[0]) {
				return replies[0], nil
			}
		}
		return nil, nil
	}
	for _, record := range records {
		if err := self.client.writeSealed(record); err != nil {
			return nil, err
		}
	}
	replies, err := self.awaitReplies(ctx, len(records))
	if err != nil {
		return nil, err
	}
	var refused *smtpReply
	for i, reply := range replies {
		self.noteReply(first+i, reply)
		if refused == nil && refuses(first+i, reply) {
			refused = reply
		}
	}
	return refused, nil
}

// Keeps a reply's code for the result: every reply inside TLS in order, and each RCPT's beside its
// recipient. command is the envelope command's place, MAIL being 0, or -1 for a reply to none of them.
func (self *proverRun) noteReply(command int, reply *smtpReply) {
	code, err := strconv.ParseUint(reply.code, 10, 32)
	if err != nil {
		code = 0
	}
	self.replyCodes = append(self.replyCodes, uint32(code))
	// Only a leading enhanced status of the corresponding reply class
	// wakes the local check. The rest of a line can contain an address.
	for i, line := range reply.lines {
		status, _, _ := strings.Cut(line, " ")
		if i >= len(reply.lineCodes) || len(reply.lineCodes[i]) != 3 || len(status) == 0 || status[0] != reply.lineCodes[i][0] {
			continue
		}
		switch status {
		case "5.7.26", "4.7.27", "5.7.27", "5.7.515":
			self.checkMailRecords = true
		}
	}
	recipientCount := len(self.job.RecipientLocals)
	if 1 <= command && command <= recipientCount {
		if self.recipientReplyCodes == nil {
			self.recipientReplyCodes = make([]uint32, recipientCount)
		}
		self.recipientReplyCodes[command-1] = uint32(code)
	}
}

// Leaves part to cover the server records from the last covered to through: when part can hold them
// all, part covers them; else env parts that open no client record cover them first, and part covers none
// and names no reply (DESIGN-DETAILS 3.2.4). EnvelopeRetry when a record fits no part, which ends the send
// before any message record (3.5).
func (self *proverRun) coverBefore(ctx context.Context, part *proverPart, through uint64) (*sidecar.SmtpProofResult, error) {
	statement, _ := self.statementOf(part, self.gateState(), through)
	if self.partFits(statement) == nil {
		return nil, nil
	}
	covered, err := self.coverServerRecords(ctx, through)
	if err != nil {
		return nil, err
	}
	if !covered {
		return &sidecar.SmtpProofResult{Mode: self.mode, EnvelopeRetry: true}, nil
	}
	part.replyCount = 0
	return nil, nil
}

// Covers the server records up to through by env parts that open no client record, each the longest run
// that ends at a reply's end and that a part can hold. False when a run of one record fits no part.
func (self *proverRun) coverServerRecords(ctx context.Context, through uint64) (bool, error) {
	for self.covered < through {
		start := self.covered
		plaintexts := make([][]byte, 0, through-start)
		for _, record := range self.records[start:through] {
			plaintexts = append(plaintexts, record.plaintext)
		}
		cuts := replyCuts(self.result.version, plaintexts)
		var best *proverPart
		bestEnd := start
		for count := 1; count <= len(plaintexts); count += 1 {
			if cuts[count] < 0 {
				continue
			}
			candidate := &proverPart{replyCount: uint32(cuts[count])}
			statement, _ := self.statementOf(candidate, self.gateState(), start+uint64(count))
			if self.partFits(statement) != nil {
				// a longer run only costs more
				break
			}
			best = candidate
			bestEnd = start + uint64(count)
		}
		if best == nil {
			return false, nil
		}
		if err := self.prove(ctx, best, bestEnd); err != nil {
			return false, err
		}
	}
	return true, nil
}

// The message (DESIGN-DETAILS 3.2.6): its records sealed in order, the last group's replies covered, then
// the msg, hdr and body parts proven up to ProveConcurrency at once and submitted in index order, each
// part's records written once its own answer is OK. A server record read meanwhile is covered by an env
// part that opens no client record, submitted next, and a reply then is the MX ending the send.
func (self *proverRun) sendMessage(ctx context.Context, headerBlock []byte, body sidecar.BlobSource) (*sidecar.SmtpProofResult, error) {
	parts, quitRecord, err := self.sealMessage(headerBlock, body)
	if err != nil {
		return nil, err
	}
	message := parts[0]
	message.replyCount = self.envelopeReplyCount
	result, err := self.coverBefore(ctx, message, self.envelopeEnd)
	if result != nil || err != nil {
		return result, err
	}

	plannedParts, stop := self.planParts(ctx, parts, self.envelopeEnd)
	defer func() {
		stop()
	}()
	for i := range parts {
		if 0 < i {
			if result, err := self.takeLateRecords(ctx); result != nil || err != nil {
				return result, err
			}
			if plannedParts[i].statement.index != self.nextPart {
				// an env part went in between, and a proof holds for the index and the counts of its own statement
				// alone, so the parts still to go are planned and proven again
				stop()
				var laterParts []*proverPlannedPart
				laterParts, stop = self.planParts(ctx, parts[i:], self.covered)
				plannedParts = append(plannedParts[:i:i], laterParts...)
			}
		}
		planned := plannedParts[i]
		select {
		case <-planned.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if planned.err != nil {
			return nil, planned.err
		}
		planned.wire.Proof = planned.proof
		if err := self.submit(ctx, planned.spec, planned.wire); err != nil {
			return nil, err
		}
		self.messageStarted = true
		if i == len(parts)-1 && (planned.spec.body == nil || planned.spec.body.source.Size() == 0) {
			if err := self.offer(ctx); err != nil {
				return nil, err
			}
		}
		for _, record := range planned.spec.writes {
			if err := self.client.writeSealed(record); err != nil {
				return nil, err
			}
		}
		if planned.spec.body != nil {
			if result, err := self.writeBody(ctx, planned.spec.body); result != nil || err != nil {
				return result, err
			}
		}
	}
	return self.finish(ctx, self.mode, quitRecord)
}

// The message's parts from the gate's state as it stands, each with its statement as the gate will hold it when the
// parts go in one after another, and its proof on its way, up to ProveConcurrency at once in order. The first covers
// the server records up to serverRecordCount and no later one covers any. stop ends the proofs still being made and
// returns once none runs, so what a proof takes of a phone's memory is free again.
func (self *proverRun) planParts(ctx context.Context, parts []*proverPart, serverRecordCount uint64) (plannedParts []*proverPlannedPart, stop func()) {
	state := self.gateState()
	for _, part := range parts {
		statement, wire := self.statementOf(part, state, serverRecordCount)
		plannedParts = append(plannedParts, &proverPlannedPart{
			spec:      part,
			statement: statement,
			wire:      wire,
			witness:   self.witnessOf(part, statement),
			done:      make(chan struct{}),
		})
		state.index += 1
		state.covered = serverRecordCount
		state.repliesProven += part.replyCount
		if part.headerRecordCount != 0 {
			state.headerRecordCount = part.headerRecordCount
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	slots := make(chan struct{}, max(self.settings.ProveConcurrency, 1))
	go func() {
		for i, planned := range plannedParts {
			select {
			case slots <- struct{}{}:
			case <-runCtx.Done():
				for _, unstarted := range plannedParts[i:] {
					unstarted.err = runCtx.Err()
					close(unstarted.done)
				}
				return
			}
			go func() {
				defer func() {
					<-slots
				}()
				defer close(planned.done)
				planned.proof, planned.err = self.proveStatement(runCtx, planned.statement, planned.witness)
			}()
		}
	}()
	return plannedParts, func() {
		cancel()
		for _, planned := range plannedParts {
			<-planned.done
		}
	}
}

// A message part on its way: what the gate will hold it to, and its proof once made.
type proverPlannedPart struct {
	spec      *proverPart
	statement *partStatement
	wire      *sidecar.SmtpProofPart
	witness   *partWitness
	// Closed once the proof is made or failed.
	done  chan struct{}
	proof []byte
	err   error
}

// The message's records in sequence order and the parts that open them. BDAT: BDAT's command and header
// record 1 in the msg part, each later header record in a hdr part, the body cut at the record bound and
// streamed unopened after the last header record, and QUIT opened by the part of the last header record.
// DATA: header record 1 in the msg part, a hdr part each later one, a body part each body record cut at
// partBodyRecordBytes, the last opening the end mark and QUIT; an empty body's last part opens those
// alone. Every carry is drawn here, in order. QUIT is returned beside the parts: it goes once the message's
// reply is read.
func (self *proverRun) sealMessage(headerBlock []byte, body sidecar.BlobSource) ([]*proverPart, *tlsSealedRecord, error) {
	var commandRecord *tlsSealedRecord
	command := literalBdatPrefix + strconv.FormatUint(self.preamble.messageByteCount, 10) + literalBdatSuffix
	if self.mode == partModeBdat {
		record, err := self.seal([]byte(command))
		if err != nil {
			return nil, nil, err
		}
		commandRecord = record
	}
	contents, carries, err := self.headerRecords(headerBlock)
	if err != nil {
		return nil, nil, err
	}
	headerRecords := make([]*tlsSealedRecord, 0, len(contents))
	for _, content := range contents {
		record, err := self.seal(content)
		if err != nil {
			return nil, nil, err
		}
		headerRecords = append(headerRecords, record)
	}
	k := len(headerRecords)
	var parts []*proverPart
	for i, record := range headerRecords {
		part := &proverPart{
			sealed:            []*tlsSealedRecord{record},
			plaintexts:        [][]byte{self.opened(record, string(contents[i]))},
			carryOut:          carries[i].commitment,
			carryOutHashBlind: carries[i].hashBlind,
			wireCarry:         true,
		}
		if i == 0 {
			part.headerRecordCount = uint32(k)
			if commandRecord != nil {
				part.sealed = append([]*tlsSealedRecord{commandRecord}, part.sealed...)
				part.plaintexts = append([][]byte{self.opened(commandRecord, command)}, part.plaintexts...)
			}
		} else {
			part.carryIn = carries[i-1].commitment
			part.carryInState = carries[i-1].state
			part.carryInHashBlind = carries[i-1].hashBlind
		}
		part.writes = part.sealed
		parts = append(parts, part)
	}

	if self.mode == partModeBdat {
		recordBytes := self.settings.Proof.RecordContentMaxByteCount
		if recordBytes <= 0 {
			return nil, nil, errors.New("smtpproof: no record bound to cut the body at")
		}
		// the body's records keep their sequence numbers, and QUIT, which the last header part opens, is sealed past
		// them now; each body record is sealed as it goes out, so the body is never held sealed whole (owner decision
		// 815)
		recordCount := (body.Size() + int64(recordBytes) - 1) / int64(recordBytes)
		bodyStream := &proverBodyStream{source: body, recordBytes: recordBytes, firstSeq: self.client.reserveApplication(uint64(recordCount))}
		quitRecord, err := self.seal([]byte(literalQuit))
		if err != nil {
			return nil, nil, err
		}
		// the body streams unopened under the last part, and QUIT waits for the chunk's reply
		last := parts[k-1]
		last.writes = append([]*tlsSealedRecord{}, last.sealed...)
		last.body = bodyStream
		last.sealed = append(last.sealed, quitRecord)
		last.plaintexts = append(last.plaintexts, self.opened(quitRecord, literalQuit))
		last.last = true
		return parts, quitRecord, nil
	}

	recordBytes := partBodyRecordBytes(self.settings)
	if recordBytes <= 0 {
		return nil, nil, errors.New("smtpproof: no bound to cut a DATA body's records at")
	}
	// DATA's body, each record of which a part opens: within the DATA cap, which the send held it to before MAIL
	var bodyContents [][]byte
	for offset := int64(0); offset < body.Size(); offset += int64(recordBytes) {
		content := make([]byte, min(int64(recordBytes), body.Size()-offset))
		if read, err := body.ReadAt(content, offset); read != len(content) {
			if err == nil || errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, nil, err
		}
		bodyContents = append(bodyContents, content)
	}
	// the body scans from the start again: the gate's carry after the header block's last record
	carry := self.startCarry(commitHashDomainBody)
	for i := 0; i < len(bodyContents) || i == 0; i += 1 {
		last := len(bodyContents) <= i+1
		part := &proverPart{carryIn: carry.commitment, carryInState: carry.state, carryInHashBlind: carry.hashBlind}
		if i < len(bodyContents) {
			record, err := self.seal(bodyContents[i])
			if err != nil {
				return nil, nil, err
			}
			state, err := scanBodyRecord(bodyContents[i], carry.state, last)
			if err != nil {
				// the relation refuses this body; the part that opens it says so
				state = 0
			}
			next, err := self.newCarry(commitHashDomainBody, state)
			if err != nil {
				return nil, nil, err
			}
			part.sealed = []*tlsSealedRecord{record}
			part.plaintexts = [][]byte{self.opened(record, string(bodyContents[i]))}
			part.carryOut = next.commitment
			part.carryOutHashBlind = next.hashBlind
			part.wireCarry = true
			carry = next
		} else {
			// an empty body's last part leaves the start state as it was, and carries none
			part.carryOut = carry.commitment
			part.carryOutHashBlind = carry.hashBlind
		}
		part.writes = part.sealed
		if last {
			endRecord, err := self.seal([]byte(literalEndMark))
			if err != nil {
				return nil, nil, err
			}
			quitRecord, err := self.seal([]byte(literalQuit))
			if err != nil {
				return nil, nil, err
			}
			part.writes = append(append([]*tlsSealedRecord{}, part.sealed...), endRecord)
			part.sealed = append(part.sealed, endRecord, quitRecord)
			part.plaintexts = append(part.plaintexts, self.opened(endRecord, literalEndMark), self.opened(quitRecord, literalQuit))
			part.last = true
			parts = append(parts, part)
			return parts, quitRecord, nil
		}
		parts = append(parts, part)
	}
	return nil, nil, errors.New("smtpproof: a DATA send with no last part")
}

// A BDAT body as the last header part's records go out after it (sealMessage): unopened, cut at recordBytes, each
// record sealed at its reserved sequence number from firstSeq as it is written, the body read forward once.
type proverBodyStream struct {
	source      sidecar.BlobSource
	recordBytes int
	firstSeq    uint64
}

// What the MX sent while the message is on its way: a reply ends the send with its code, one still coming in awaited to
// its end, and anything else is covered at once.
func (self *proverRun) takeLateRecords(ctx context.Context) (*sidecar.SmtpProofResult, error) {
	reply, err := self.drainServerRecords()
	if err != nil {
		return nil, err
	}
	if reply == nil && 0 < len(self.stream) {
		replies, err := self.awaitReplies(ctx, 1)
		if err != nil {
			return nil, err
		}
		reply = replies[0]
	}
	if reply != nil {
		self.noteReply(-1, reply)
		return &sidecar.SmtpProofResult{Mode: self.mode, RefusedCode: reply.code}, nil
	}
	return nil, self.proveLateRecords(ctx)
}

// Seals and writes body's records in order, a record at a time, the last once the message is offered. The edge holds
// every record behind one of the MX's that no part covers, and holds only so many, so what came is taken before each. A
// result is the MX ending the send.
func (self *proverRun) writeBody(ctx context.Context, body *proverBodyStream) (*sidecar.SmtpProofResult, error) {
	reader := sidecar.NewBlobReader(body.source)
	defer reader.Close()
	content := make([]byte, body.recordBytes)
	remaining := body.source.Size()
	for seq := body.firstSeq; ; seq += 1 {
		if 0 < remaining {
			// past the last record the reply is the message's own (finish)
			if result, err := self.takeLateRecords(ctx); result != nil || err != nil {
				return result, err
			}
		}
		read, err := io.ReadFull(reader, content)
		if read == 0 && (err == io.EOF || err == io.ErrUnexpectedEOF) {
			return nil, nil
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			return nil, err
		}
		record, sealErr := self.sealAt(seq, content[:read])
		if sealErr != nil {
			return nil, sealErr
		}
		if remaining -= int64(read); remaining <= 0 {
			if offerErr := self.offer(ctx); offerErr != nil {
				return nil, offerErr
			}
		}
		if writeErr := self.client.writeSealed(record); writeErr != nil {
			return nil, writeErr
		}
		if err == io.ErrUnexpectedEOF {
			return nil, nil
		}
	}
}
