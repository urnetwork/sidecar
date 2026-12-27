// proofprocess checks one part of a send's proof in a process of its own (§14.7; owner decision 1214). Checking costs
// about what proving did, seconds of a core, over octets a stranger chose, so it runs outside the edge's own process,
// which holds every connection:
//
//	parent  Checker.Check starts the check's program with no environment, no file but its three pipes and a
//	        signal that ends it with its parent, writes it the statement and the proof, and reads one octet back
//	child   Main puts the limits the parent named on itself before it reads an octet of either (processor time,
//	        memory, no core file, no file written, few descriptors), makes itself the first process the kernel ends
//	        when memory runs out, runs the check and answers
//
// A check that answers says whether the proof holds. Anything else, a crash, a limit, a program that can't start, says
// nothing of the proof: it is sidecar.ErrSmtpPartUnchecked, which holds the mail and is no cut (§14.7), so a fault of
// the edge's never counts against a sender. A proof that makes the checker crash is held the same way, and the day's
// octets it cost were charged before.
//
// The program should hold no file capability and be no larger than the check: server's smtpedge image carries one
// beside the edge's own. Both ends of the pipe are this package, so its form has one writer and one reader, and it is
// never a wire: a parent and a child are always of one build.
//
// Limits and the parent's signal are Linux's, where the edge runs; elsewhere Check answers unchecked.
//
// Nothing here logs, and no error quotes a statement or a proof (D-SMTP-10). Safe for concurrent use; how many checks
// run at once is the engine's to bound (smtpedgeservice's proof_turns.go).

package proofprocess

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/urnetwork/sidecar"
)

// The check found the proof false, or no proof at all.
var ErrProofRefused = errors.New("the proof does not hold")

// How checks run. Start from DefaultSettings and set Path.
type Settings struct {
	// The check's program, whose main hands its check to Main, and its arguments.
	Path string
	Args []string
	// Processor time a check may take: CpuTimeout, and CpuProofByteTimeout for each octet of the proof. Default 5 s
	// and 5 µs, about twice what one core of a 2013 Xeon takes: up to 5 µs a bit of witness, two octets of proof.
	CpuTimeout          time.Duration
	CpuProofByteTimeout time.Duration
	// How many times its processor time a check may take by the clock, on a machine that is busy. Default 3.
	WallTimeoutMultiple int
	// The most octets of memory a check may hold. Default 256 MiB: a check streams its proof, and needs 48 MiB and its
	// circuit's own working set.
	MemoryMaxByteCount int64
	// The largest statement and proof written to a check. Default 1 MiB and 64 MiB.
	StatementMaxByteCount int
	ProofMaxByteCount     int64
	// How long the child's pipes may stay open once it has ended. Default 1 s.
	CloseTimeout time.Duration
}

func DefaultSettings() *Settings {
	return &Settings{
		CpuTimeout:            5 * time.Second,
		CpuProofByteTimeout:   5 * time.Microsecond,
		WallTimeoutMultiple:   3,
		MemoryMaxByteCount:    256 * 1024 * 1024,
		StatementMaxByteCount: 1024 * 1024,
		ProofMaxByteCount:     64 * 1024 * 1024,
		CloseTimeout:          time.Second,
	}
}

// Runs each check in a process of its own.
type Checker struct {
	settings Settings
}

func NewChecker(settings *Settings) *Checker {
	return &Checker{settings: *settings}
}

// What goes ahead of a statement and its proof on the child's input: u32be version, u32be seconds of processor time,
// u64be octets of memory, u32be statement octets, u64be proof octets.
const (
	headerVersion   = 1
	headerByteCount = 28
)

type header struct {
	cpuSeconds         uint32
	memoryByteCount    uint64
	statementByteCount uint32
	proofByteCount     uint64
}

func (self *header) encode() []byte {
	encoded := binary.BigEndian.AppendUint32(nil, headerVersion)
	encoded = binary.BigEndian.AppendUint32(encoded, self.cpuSeconds)
	encoded = binary.BigEndian.AppendUint64(encoded, self.memoryByteCount)
	encoded = binary.BigEndian.AppendUint32(encoded, self.statementByteCount)
	return binary.BigEndian.AppendUint64(encoded, self.proofByteCount)
}

func readHeader(input io.Reader) (*header, error) {
	encoded := make([]byte, headerByteCount)
	if _, err := io.ReadFull(input, encoded); err != nil {
		return nil, err
	}
	if version := binary.BigEndian.Uint32(encoded); version != headerVersion {
		return nil, fmt.Errorf("a check of version %d", version)
	}
	return &header{
		cpuSeconds:         binary.BigEndian.Uint32(encoded[4:]),
		memoryByteCount:    binary.BigEndian.Uint64(encoded[8:]),
		statementByteCount: binary.BigEndian.Uint32(encoded[16:]),
		proofByteCount:     binary.BigEndian.Uint64(encoded[20:]),
	}, nil
}

// A check's one octet of answer.
const (
	answerHolds   = 'y'
	answerRefused = 'n'
)

// Whether proof proves statement: nil when it does, ErrProofRefused when it
// does not, ctx's error once ctx has ended, which ends the process, and else sidecar.ErrSmtpPartUnchecked.
func (self *Checker) Check(ctx context.Context, statement []byte, proof []byte) error {
	if self.settings.StatementMaxByteCount < len(statement) || self.settings.ProofMaxByteCount < int64(len(proof)) {
		return fmt.Errorf("%w: a check past its bounds", sidecar.ErrSmtpPartUnchecked)
	}
	cpuTimeout := self.settings.CpuTimeout + time.Duration(len(proof))*self.settings.CpuProofByteTimeout
	head := &header{
		// whole seconds, rounded up: the kernel counts in them
		cpuSeconds:         uint32((cpuTimeout + time.Second - 1) / time.Second),
		memoryByteCount:    uint64(self.settings.MemoryMaxByteCount),
		statementByteCount: uint32(len(statement)),
		proofByteCount:     uint64(len(proof)),
	}
	checkCtx, cancel := context.WithTimeout(ctx, cpuTimeout*time.Duration(self.settings.WallTimeoutMultiple))
	defer cancel()
	answer, err := self.run(checkCtx, head, statement, proof)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("%w: %v", sidecar.ErrSmtpPartUnchecked, err)
	}
	switch {
	case len(answer) == 1 && answer[0] == answerHolds:
		return nil
	case len(answer) == 1 && answer[0] == answerRefused:
		return ErrProofRefused
	}
	return fmt.Errorf("%w: the check gave no answer", sidecar.ErrSmtpPartUnchecked)
}

// The child's main: puts the parent's limits on this process, runs check over the statement and the proof's octets,
// and answers on output. Returns the process's exit code, 0 only once it has answered. check reads the proof as it
// comes, proofByteCount octets, and says whether it holds; its error is a fault of its own, which answers nothing. The
// sender chose the statement and paid for proofByteCount octets alone, so check should refuse a statement whose proof
// would be longer before it has done that proof's work.
func Main(input io.Reader, output io.Writer, check func(statement []byte, proof io.Reader, proofByteCount int64) (holds bool, err error)) int {
	head, err := readHeader(input)
	if err != nil {
		return 2
	}
	if err := limitSelf(head); err != nil {
		return 3
	}
	statement := make([]byte, head.statementByteCount)
	if _, err := io.ReadFull(input, statement); err != nil {
		return 2
	}
	holds, err := check(statement, io.LimitReader(input, int64(head.proofByteCount)), int64(head.proofByteCount))
	if err != nil {
		return 4
	}
	answer := []byte{answerRefused}
	if holds {
		answer = []byte{answerHolds}
	}
	if _, err := output.Write(answer); err != nil {
		return 5
	}
	return 0
}
