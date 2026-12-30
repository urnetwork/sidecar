package curl

import (
	"context"
	"errors"
	"io"
	"iter"
	"strconv"
	"strings"
	"sync"
	"time"
)

// One call of curl.
type run struct {
	args *Args
	// Where messages go, which --stderr changes, and the file that it opened.
	stderr    io.Writer
	errorFile File

	operations  []*operation
	configDepth int

	isSilent      bool
	showsErrors   bool
	isVerbose     bool
	isParallel    bool
	parallelCount int
	failsEarly    bool
	// The least time from one transfer's start to the next one's.
	interval time.Duration

	jar *cookieJar
	// The addresses that there were, and that too many options were said.
	addressCount   int
	saidLeftovers  bool
	startedHeaders map[string]bool
}

func newRun(args *Args) *run {
	return &run{
		args: args, stderr: args.Stderr, operations: []*operation{newOperation(args.Settings)},
		jar: &cookieJar{settings: args.Settings, clock: args.Clock}, startedHeaders: map[string]bool{},
	}
}

func (self *run) run(ctx context.Context) Status {
	defer func() {
		if self.errorFile != nil {
			self.errorFile.Close()
		}
	}()
	if len(self.args.Words) == 0 {
		self.print("curl: try 'curl --help' or 'curl --manual' for more information\n")
		return StatusUsage
	}
	err := self.parseWords(ctx)
	if asked := (*shown)(nil); errors.As(err, &asked) {
		_, _ = io.WriteString(self.args.Stdout, asked.text)
		return StatusOk
	}
	if err == nil {
		err = self.checkUsers()
	}
	if err != nil {
		return self.sayFailure(asFailure(err, StatusUsage))
	}
	if self.isParallel {
		return self.runTogether(ctx)
	}
	return self.runInTurn(ctx)
}

// Curl asks the terminal for a password that -u leaves out. There is nobody to ask here.
func (self *run) checkUsers() error {
	for _, operation := range self.operations {
		if operation.hasUser && !strings.Contains(operation.user, ":") {
			self.print("curl: option -u: there is no terminal here to ask for the password. Write it after a colon, -u name:password, or -u name: for none\n")
			return &Failure{Status: StatusUsage, isSaid: true}
		}
	}
	return nil
}

func (self *run) sayFailure(failure *Failure) Status {
	if !failure.isSaid && (!self.isSilent || self.showsErrors) {
		text := "curl: (" + strconv.Itoa(int(failure.Status)) + ") " + failure.Error() + "\n"
		if failure.Status == StatusCertificate {
			text += certificateText
		}
		self.print(text)
	}
	failure.isSaid = true
	return failure.Status
}

const certificateText = `More details here: https://curl.se/docs/sslcerts.html

curl failed to verify the legitimacy of the server and therefore could not
establish a secure connection to it. To learn more about this situation and
how to fix it, please visit the webpage mentioned above.
`

func (self *run) runInTurn(ctx context.Context) Status {
	result, hasTransfers := StatusOk, false
	for next, err := range self.transfers(ctx) {
		if err != nil {
			status := self.sayFailure(asFailure(err, StatusUsage))
			if result == StatusOk || !hasTransfers {
				result = status
			}
			return result
		}
		hasTransfers = true
		start := self.args.Clock.Now()
		result = next.perform(ctx)
		if ctx.Err() != nil || result != StatusOk && self.failsEarly || isFatal(result) {
			return result
		}
		if took := self.args.Clock.Now().Sub(start); took < self.interval && !next.isSkipped {
			self.note("Transfer took %d ms, waits %dms as set by --rate", took.Milliseconds(), (self.interval - took).Milliseconds())
			self.args.Clock.Sleep(ctx, self.interval-took)
		}
	}
	if !hasTransfers {
		self.fail("no transfer performed")
		return StatusRead
	}
	return result
}

// Statuses after which curl starts nothing more.
func isFatal(status Status) bool { return status == StatusUsage }

// Runs transfers at once, as many as the call asks for up to the most that there are here.
func (self *run) runTogether(ctx context.Context) Status {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	count := self.args.Settings.ParallelCount
	if 0 < self.parallelCount {
		count = min(count, self.parallelCount)
	}
	places := make(chan struct{}, count)
	running := sync.WaitGroup{}
	stateLock := sync.Mutex{}
	result := StatusOk
	note := func(status Status) {
		stateLock.Lock()
		defer stateLock.Unlock()
		if status != StatusOk && (result == StatusOk || ctx.Err() == nil) {
			result = status
		}
		if status != StatusOk && self.failsEarly {
			stop()
		}
	}
	for next, err := range self.transfers(ctx) {
		if err != nil {
			note(self.sayFailure(asFailure(err, StatusUsage)))
			break
		}
		select {
		case places <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		running.Go(func() {
			defer func() { <-places }()
			note(next.perform(ctx))
		})
	}
	running.Wait()
	return result
}

// The transfers of the call in order, each made ready when its turn comes. An error is the last.
func (self *run) transfers(ctx context.Context) iter.Seq2[*transfer, error] {
	return func(yield func(*transfer, error) bool) {
		for _, operation := range self.operations {
			if !operation.hasUrl() {
				self.print("curl: (2) no URL specified\ncurl: try 'curl --help' or 'curl --manual' for more information\n")
				yield(nil, &Failure{Status: StatusUsage, isSaid: true})
				return
			}
			if operation.hasData {
				kind := requestPost
				if operation.usesGet {
					if kind = requestGet; operation.isHead {
						kind = requestHead
					}
				}
				if !self.choose(operation, kind) {
					yield(nil, &Failure{Status: StatusUsage, isSaid: true})
					return
				}
			}
			self.loadCookies(ctx, operation)
			for _, target := range operation.targets {
				if !self.targetTransfers(ctx, operation, target, yield) {
					return
				}
			}
		}
	}
}

func (self *run) targetTransfers(ctx context.Context, operation *operation, target *target, yield func(*transfer, error) bool) bool {
	if !target.hasUrl {
		if !self.saidLeftovers {
			self.warn("Got more output options than URLs")
		}
		self.saidLeftovers = true
		return true
	}
	expand := func(text string) ([]*matched, error) {
		if !operation.globs || target.isPlain {
			return []*matched{{text: text}}, nil
		}
		parsed, err := parsePattern(text, self.args.Settings.AddressCount-self.addressCount)
		if err != nil {
			return nil, err
		}
		all := []*matched{}
		parsed.each(func(one *matched) bool {
			all = append(all, one)
			return true
		})
		return all, nil
	}
	uploads := []*matched{{}}
	if target.upload != "" {
		read, err := expand(target.upload)
		if err != nil {
			yield(nil, err)
			return false
		}
		uploads = read
	}
	addresses, err := expand(target.address)
	if err != nil {
		yield(nil, err)
		return false
	}
	self.addressCount += len(uploads) * len(addresses)
	for _, upload := range uploads {
		for _, address := range addresses {
			next := &transfer{run: self, operation: operation, target: target, matched: address, address: address.text, upload: upload.text}
			if err := next.prepare(ctx); err != nil {
				yield(nil, err)
				return false
			}
			if next.isDropped {
				continue
			}
			if !yield(next, nil) {
				return false
			}
		}
	}
	return true
}
