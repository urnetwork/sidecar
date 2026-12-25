// A check in a process of its own: a true and a false proof are told apart, everything else that can become of the
// process says nothing of the proof, the limits hold against a check that would pass each, and a check ends with the
// connection that asked for it.

package proofprocess

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar"
)

// The argument that makes this test program the child.
const testChildArg = "proofprocess-test-child"

func TestMain(m *testing.M) {
	if 1 < len(os.Args) && os.Args[1] == testChildArg {
		os.Exit(Main(os.Stdin, os.Stdout, testCheck))
	}
	os.Exit(m.Run())
}

var testHeld [][]byte

// A check that does what its statement names; "sum" holds when the proof is the octets the statement's hash is of.
func testCheck(statement []byte, proof io.Reader, proofByteCount int64) (bool, error) {
	kind, rest, _ := strings.Cut(string(statement), " ")
	switch kind {
	case "sum":
		hash := sha256.New()
		if _, err := io.Copy(hash, proof); err != nil {
			return false, err
		}
		return fmt.Sprintf("%x", hash.Sum(nil)) == rest, nil
	case "count":
		// what the parent says of the proof's length is what comes
		readByteCount, err := io.Copy(io.Discard, proof)
		return readByteCount == proofByteCount, err
	case "early":
		// an answer with the proof unread
		return false, nil
	case "fault":
		return false, errors.New("a fault")
	case "panic":
		panic("a check that breaks")
	case "exit":
		os.Exit(0)
	case "chatter":
		os.Stdout.Write([]byte("yy"))
		return true, nil
	case "spin":
		for sum := 0; ; sum++ {
			if sum < 0 {
				return true, nil
			}
		}
	case "sleep":
		time.Sleep(time.Hour)
	case "memory":
		for {
			block := make([]byte, 16*1024*1024)
			for i := 0; i < len(block); i += 4096 {
				block[i] = 1
			}
			testHeld = append(testHeld, block)
		}
	case "write":
		// a file is made and holds nothing: no octet can be written to it. The kernel's signal for it ends a program
		// that does not take it
		signal.Ignore(syscall.SIGXFSZ)
		file, err := os.CreateTemp(rest, "check")
		if err != nil {
			return false, nil
		}
		_, err = file.Write([]byte("x"))
		return err == nil, nil
	case "limits":
		found := []string{}
		for _, resource := range []int{unix.RLIMIT_CORE, unix.RLIMIT_FSIZE, unix.RLIMIT_NOFILE, unix.RLIMIT_CPU, unix.RLIMIT_DATA} {
			limit := &unix.Rlimit{}
			if err := unix.Getrlimit(resource, limit); err != nil {
				return false, err
			}
			found = append(found, fmt.Sprintf("%d/%d", limit.Cur, limit.Max))
		}
		score, err := os.ReadFile("/proc/self/oom_score_adj")
		if err != nil {
			return false, err
		}
		found = append(found, strings.TrimSpace(string(score)), strings.Join(os.Environ(), ","), fmt.Sprint(runtime.GOMAXPROCS(0)))
		return strings.Join(found, " ") == rest, nil
	}
	return false, errors.New("no such check")
}

func newTestChecker(change func(settings *Settings)) *Checker {
	settings := DefaultSettings()
	settings.Path = "/proc/self/exe"
	settings.Args = []string{testChildArg}
	if change != nil {
		change(settings)
	}
	return NewChecker(settings)
}

func TestCheckTellsATrueProofFromAFalseOne(t *testing.T) {
	checker := newTestChecker(nil)
	proof := bytes.Repeat([]byte("a part's proof "), 300_000)
	statement := []byte(fmt.Sprintf("sum %x", sha256.Sum256(proof)))
	if err := checker.Check(context.Background(), statement, proof); err != nil {
		t.Fatal(err)
	}
	other := bytes.Clone(proof)
	other[len(other)-1] ^= 1
	if err := checker.Check(context.Background(), statement, other); !errors.Is(err, ErrProofRefused) || errors.Is(err, sidecar.ErrSmtpPartUnchecked) {
		t.Fatalf("one octet changed: %v", err)
	}
	if err := checker.Check(context.Background(), []byte("count"), proof); err != nil {
		t.Fatalf("the proof's octets: %v", err)
	}
	if err := checker.Check(context.Background(), []byte("early"), proof); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a proof refused unread: %v", err)
	}
}

// Nothing but an answer says anything of the proof.
func TestCheckThatDoesNotAnswerIsUnchecked(t *testing.T) {
	for _, kind := range []string{"fault", "panic", "exit", "chatter"} {
		if err := newTestChecker(nil).Check(context.Background(), []byte(kind), []byte("proof")); !errors.Is(err, sidecar.ErrSmtpPartUnchecked) || errors.Is(err, ErrProofRefused) {
			t.Errorf("%s: %v", kind, err)
		}
	}
	missing := newTestChecker(func(settings *Settings) { settings.Path = "/nonexistent/check" })
	if err := missing.Check(context.Background(), []byte("early"), nil); !errors.Is(err, sidecar.ErrSmtpPartUnchecked) {
		t.Errorf("no program: %v", err)
	}
	small := newTestChecker(func(settings *Settings) { settings.ProofMaxByteCount = 3 })
	if err := small.Check(context.Background(), []byte("early"), []byte("proof")); !errors.Is(err, sidecar.ErrSmtpPartUnchecked) {
		t.Errorf("a proof past the bound: %v", err)
	}
}

func TestCheckRunsUnderItsLimits(t *testing.T) {
	// 5 s, and 5 µs for each octet of a 1 MiB proof, rounded up to whole seconds
	checker := newTestChecker(func(settings *Settings) { settings.MemoryMaxByteCount = 200 * 1024 * 1024 })
	want := fmt.Sprintf("limits 0/0 0/0 32/32 11/11 %d/%d 1000 GOMAXPROCS=1,GOTRACEBACK=none 1", 200*1024*1024, 200*1024*1024)
	if err := checker.Check(context.Background(), []byte(want), make([]byte, 1024*1024)); err != nil {
		t.Fatalf("the child's limits are not %q: %v", want, err)
	}
	if err := newTestChecker(nil).Check(context.Background(), []byte("write "+t.TempDir()), nil); !errors.Is(err, ErrProofRefused) {
		t.Errorf("a check that writes a file: %v", err)
	}
	if err := newTestChecker(nil).Check(context.Background(), []byte("memory"), nil); !errors.Is(err, sidecar.ErrSmtpPartUnchecked) {
		t.Errorf("a check that takes all memory: %v", err)
	}
	// one second of processor time, and a clock limit far past it, so it is the kernel that ends the first
	spinning := newTestChecker(func(settings *Settings) {
		settings.CpuTimeout = time.Second
		settings.WallTimeoutMultiple = 300
	})
	if err := spinning.Check(context.Background(), []byte("spin"), nil); !errors.Is(err, sidecar.ErrSmtpPartUnchecked) {
		t.Errorf("a check that spins: %v", err)
	}
	sleeping := newTestChecker(func(settings *Settings) {
		settings.CpuTimeout = time.Second
		settings.WallTimeoutMultiple = 1
	})
	if err := sleeping.Check(context.Background(), []byte("sleep"), nil); !errors.Is(err, sidecar.ErrSmtpPartUnchecked) {
		t.Errorf("a check that sleeps: %v", err)
	}
}

// The connection's end ends the process at once, and says so rather than anything of the proof.
func TestCheckEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() {
		ended <- newTestChecker(func(settings *Settings) { settings.CpuTimeout = time.Hour }).Check(ctx, []byte("sleep"), nil)
	}()
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) || errors.Is(err, sidecar.ErrSmtpPartUnchecked) {
		t.Fatal(err)
	}
}
