//go:build !ios_extension && !sidecar_http

// A Go app's log on another device of the person's (DESIGN-UI T76, T77; DESIGN-COMPUTE.md §58.7). No device calls
// another here either: the question and the answer lie in the person's vault, where no agent and no Go app reads them
// (GoAppProtectedPath).
//
//	ask      the reading device writes which part of which log it shows: the search, the line before which, how many
//	answer   the device whose log it is writes that part. While somebody looks at the newest lines it writes them again
//	         as the log grows, a few seconds apart, and further apart while the Go app prints without a pause
//	end      a reader says now and then that it still looks. Without a word for a while the device takes the question and
//	         its answer out of the vault. Its own clock tells: the devices' clocks needn't agree
//	away     a device that is off answers nothing. The reader then gets the last answer to the same question, or the end
//	         of the log that a device leaves behind as a run ends that the person keeps there, each with its time
//
// The vault keeps no earlier version of these files where the network's storage can do without.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	goAppVaultLogAskDirectory    = goAppVaultDirectory + "/log-asks"
	goAppVaultLogAnswerDirectory = goAppVaultDirectory + "/log-answers"
	goAppVaultLogEndDirectory    = goAppVaultDirectory + "/log-ends"
)

// The most of a log that one answer has, of lines and of their text, and the longest words to look for.
const (
	goAppLogAnswerLineCount    = 512
	goAppLogAnswerByteCount    = 64 * 1024
	goAppLogSearchMaxByteCount = 1024
	// what a run that the person keeps on a device leaves behind of its log
	goAppLogEndLineCount = 200
	goAppLogEndByteCount = 64 * 1024
	// what one device answers at one time
	goAppLogAskMaxCount = 64
)

const (
	// a question that nobody repeats for so long is over
	goAppLogAskLife = 3 * time.Minute
	// a reader repeats it after so long
	goAppLogAskAgain = time.Minute
	// how long a reader waits for the first answer
	goAppLogAnswerTimeout = 20 * time.Second
	// two answers to one question are at least so far apart, and after a while of printing without a pause this far
	goAppLogAnswerInterval     = 3 * time.Second
	goAppLogAnswerSlowInterval = 10 * time.Second
	goAppLogAnswerSlowAfter    = time.Minute
)

// The device whose log is asked for doesn't answer, and nothing of the log is kept elsewhere.
var ErrGoAppLogAway = errors.New("go app: the device that has the log can't be reached")

// Which part of which log.
type GoAppLogArgs struct {
	Key string
	// nil for this device
	DeviceId *Id
	// lines with these words alone, whatever their case
	Search string
	// before this line, 0 for the newest
	BeforeSeq uint64
	Limit     int
}

// A part of a log, the oldest line first.
type GoAppLogPage struct {
	Lines []*GoAppLogLine `json:"lines"`
	// there are more lines before them
	More bool `json:"more,omitempty"`
	// the device can't be reached, and this is the log as it was then. 0 for the log as it is
	AsOfMillis int64 `json:"as_of_millis,omitempty"`
}

// A question about a log, as it lies in the vault.
type goAppLogAsk struct {
	// who looks
	DeviceId  Id     `json:"device_id"`
	Key       string `json:"key"`
	Search    string `json:"search,omitempty"`
	BeforeSeq uint64 `json:"before_seq,omitempty"`
	Limit     int    `json:"limit"`
	// since when the reader looks at it, and when it last said so, by the asking device's clock. The answer names the
	// first
	FirstMillis int64 `json:"first_millis"`
	AtMillis    int64 `json:"at_millis"`
}

// The name of a question in the vault: one for the same part of the same log on the same reading device.
func (self *goAppLogAsk) name() string {
	return goAppDigest(self.DeviceId, self.Key, self.Search, self.BeforeSeq, self.Limit)[:32]
}

// An answer, or the end that a run left behind.
type goAppLogAnswer struct {
	Key string `json:"key"`
	// the question's FirstMillis, 0 for a run's end
	FirstMillis int64 `json:"first_millis,omitempty"`
	// by the answering device's clock
	AtMillis int64           `json:"at_millis"`
	Lines    []*GoAppLogLine `json:"lines"`
	More     bool            `json:"more,omitempty"`
}

// The vault file that asks another device for a Go app's log.
func goAppLogAskPath(deviceId Id, name string) string {
	return goAppVaultLogAskDirectory + "/" + deviceId.String() + "/" + name
}

// The vault file in which that device answers a question about a Go app's log.
func goAppLogAnswerPath(deviceId Id, name string) string {
	return goAppVaultLogAnswerDirectory + "/" + deviceId.String() + "/" + name
}

// The vault file that says an asker is done with a Go app's log.
func goAppLogEndPath(deviceId Id, key string) string {
	return goAppVaultLogEndDirectory + "/" + deviceId.String() + "/" + goAppFileName(key)
}

// The folders of the questions and the answers. Of what lies there no earlier version is of use.
var goAppVaultLogDirectories = []string{goAppVaultLogAskDirectory, goAppVaultLogAnswerDirectory, goAppVaultLogEndDirectory}

// Whether a file of the vault is only a question or an answer on its way.
func goAppPassing(path string) bool {
	for _, directory := range goAppVaultLogDirectories {
		if strings.HasPrefix(path, directory+"/") {
			return true
		}
	}
	return false
}

// What this device looks at on others, and what others look at here. Safe for concurrent use.
type goAppLogsElsewhere struct {
	stateLock sync.Mutex
	// this device's questions, by the asked device and the name
	pathReading map[string]*goAppLogReading
	// others' questions to this device, by name
	nameAnswering map[string]*goAppLogAnswering
	// the answering goroutine runs, and has to look: at the vault's questions, or only at its own logs
	started    bool
	vaultMoved bool
	wake       chan struct{}
}

// A question of this device's that somebody looks at now.
type goAppLogReading struct {
	key string
	// the first and the last time it was asked, each by this device's clock. An answer that names the first is one to
	// this look at it
	firstMillis int64
	askedAt     time.Time
	// the last call for it
	usedAt time.Time
}

// A question to this device.
type goAppLogAnswering struct {
	ask *goAppLogAsk
	// when this device read the question's last repetition
	heardAt time.Time
	// when it last answered, what it said, and since when it has answered without a pause
	answeredAt time.Time
	digest     string
	busySince  time.Time
	// the log has grown since
	due bool
}

// The record of the logs that are being read from and answered for other devices, both empty.
func newGoAppLogsElsewhere() *goAppLogsElsewhere {
	return &goAppLogsElsewhere{pathReading: map[string]*goAppLogReading{}, nameAnswering: map[string]*goAppLogAnswering{}, wake: make(chan struct{}, 1)}
}

// A part of a Go app's log, on this device or on another one of the person's.
func (self *GoApps) LogPage(ctx context.Context, args *GoAppLogArgs) (*GoAppLogPage, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return nil, err
	}
	if _, _, err := parseGoAppKey(args.Key); err != nil {
		return nil, err
	}
	thisId, _, err := self.parts.thisDevice()
	if err != nil {
		return nil, err
	}
	if args.DeviceId != nil && *args.DeviceId != thisId {
		return self.logPageElsewhere(ctx, thisId, args)
	}
	log, err := self.logOf(args.Key)
	if err != nil {
		return nil, err
	}
	lines, more := log.page(args.Search, args.BeforeSeq, args.Limit)
	return &GoAppLogPage{Lines: lines, More: more}, nil
}

// One page of a Go app's log on another device, asked for through the vault and waited for while that device is online.
func (self *GoApps) logPageElsewhere(ctx context.Context, thisId Id, args *GoAppLogArgs) (*GoAppLogPage, error) {
	if goAppLogSearchMaxByteCount < len(args.Search) {
		return nil, goAppRefusal(GoAppRefusedFailed, "the words to look for are too long", nil)
	}
	deviceId := *args.DeviceId
	places, err := self.parts.places(ctx)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(places, func(place *GoAppPlace) bool { return place.DeviceId == deviceId })
	isOnline := 0 <= at && places[at].Online
	ask := &goAppLogAsk{DeviceId: thisId, Key: args.Key, Search: args.Search, BeforeSeq: args.BeforeSeq, Limit: min(max(1, args.Limit), goAppLogAnswerLineCount)}
	name := ask.name()
	now := self.parts.clock.Now()
	firstMillis, isDue := self.logsElsewhere.read(goAppLogAskPath(deviceId, name), args.Key, now, isOnline)
	if isDue && 0 <= at {
		ask.FirstMillis, ask.AtMillis = firstMillis, now.UnixMilli()
		if _, err := changeGoAppFile(ctx, self.parts.store, goAppLogAskPath(deviceId, name), func(current *goAppLogAsk) (bool, error) {
			*current = *ask
			return true, nil
		}); err != nil {
			self.logsElsewhere.forget(goAppLogAskPath(deviceId, name))
			return nil, err
		}
	}
	end := now.Add(goAppLogAnswerTimeout)
	for {
		answer := &goAppLogAnswer{}
		version, err := loadGoAppFile(ctx, self.parts.store, goAppLogAnswerPath(deviceId, name), answer)
		if err != nil {
			return nil, err
		}
		isAnswer := version != "" && answer.Key == args.Key
		if isAnswer && answer.FirstMillis == firstMillis && isOnline {
			return &GoAppLogPage{Lines: answer.Lines, More: answer.More}, nil
		}
		if !isOnline || !self.parts.clock.Now().Before(end) {
			if isAnswer {
				return &GoAppLogPage{Lines: answer.Lines, More: answer.More, AsOfMillis: answer.AtMillis}, nil
			}
			return self.logEnd(ctx, deviceId, args)
		}
		select {
		case <-self.parts.clock.After(self.parts.settings.PlaceInterval):
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.ctx.Done():
			return nil, self.ctx.Err()
		}
	}
}

// What the last run that the person kept on that device left behind.
func (self *GoApps) logEnd(ctx context.Context, deviceId Id, args *GoAppLogArgs) (*GoAppLogPage, error) {
	kept := &goAppLogAnswer{}
	version, err := loadGoAppFile(ctx, self.parts.store, goAppLogEndPath(deviceId, args.Key), kept)
	if err != nil {
		return nil, err
	}
	if version == "" || kept.Key != args.Key {
		return nil, ErrGoAppLogAway
	}
	lines, more := pageOfGoAppLog(kept.Lines, args.Search, args.BeforeSeq, max(1, args.Limit))
	return &GoAppLogPage{Lines: lines, More: more, AsOfMillis: kept.AtMillis}, nil
}

// Notes a look at a question of this device's: since when it is looked at without a pause, and whether it has to be
// asked now. A device that is away is asked once, and answers when it is back.
func (self *goAppLogsElsewhere) read(path string, key string, now time.Time, isOnline bool) (firstMillis int64, isDue bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for other, reading := range self.pathReading {
		if goAppLogAskLife <= now.Sub(reading.usedAt) {
			delete(self.pathReading, other)
		}
	}
	reading := self.pathReading[path]
	if reading == nil {
		reading = &goAppLogReading{key: key, firstMillis: now.UnixMilli(), askedAt: now, usedAt: now}
		self.pathReading[path] = reading
		return reading.firstMillis, true
	}
	reading.usedAt = now
	if isOnline && goAppLogAskAgain <= now.Sub(reading.askedAt) {
		reading.askedAt = now
		return reading.firstMillis, true
	}
	return reading.firstMillis, false
}

// The Go apps whose log on another device somebody looks at here.
func (self *goAppLogsElsewhere) readKeys(now time.Time) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	keys := []string{}
	for _, reading := range self.pathReading {
		if now.Sub(reading.usedAt) < goAppLogAskLife && !slices.Contains(keys, reading.key) {
			keys = append(keys, reading.key)
		}
	}
	slices.Sort(keys)
	return keys
}

// Hears that a question or an answer about a log changed in the vault. Nothing else of the Go apps has.
func (self *GoApps) logsMoved() {
	self.wakeLogAnswers("")
	for _, key := range self.logsElsewhere.readKeys(self.parts.clock.Now()) {
		self.notify(key, true)
	}
}

// A question that couldn't be asked.
func (self *goAppLogsElsewhere) forget(path string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.pathReading, path)
}

// Has this device look at what others ask of its logs: at the vault's questions, or with key only where that log is
// looked at. The first look starts the goroutine that answers.
func (self *GoApps) wakeLogAnswers(key string) {
	logs := self.logsElsewhere
	isStart, isWoken := func() (bool, bool) {
		logs.stateLock.Lock()
		defer logs.stateLock.Unlock()
		if key != "" {
			isLooked := false
			for _, answering := range logs.nameAnswering {
				if answering.ask.Key == key && !answering.due {
					answering.due, isLooked = true, true
				}
			}
			return false, isLooked
		}
		logs.vaultMoved = true
		isStart := !logs.started
		logs.started = true
		return isStart, true
	}()
	if isStart {
		go self.answerLogs()
	}
	if isWoken {
		select {
		case logs.wake <- struct{}{}:
		default:
		}
	}
}

// Answers what others ask of this device's logs, until the app closes.
func (self *GoApps) answerLogs() {
	for {
		next, err := self.answerLogsOnce(self.ctx)
		if err != nil && self.ctx.Err() == nil {
			self.parts.log.Infof("[go-app]a question about a log here waits: %v", err)
			next = self.parts.settings.FollowInterval
		}
		var again <-chan time.Time
		if 0 < next {
			again = self.parts.clock.After(next)
		}
		select {
		case <-self.logsElsewhere.wake:
		case <-again:
		case <-self.ctx.Done():
			return
		}
	}
}

// Answers what is due, and says after how long to look again without word of a change, 0 for never.
func (self *GoApps) answerLogsOnce(ctx context.Context) (time.Duration, error) {
	deviceId, _, err := self.parts.thisDevice()
	if err != nil {
		return 0, err
	}
	logs := self.logsElsewhere
	logs.stateLock.Lock()
	vaultMoved := logs.vaultMoved
	logs.vaultMoved = false
	logs.stateLock.Unlock()
	if vaultMoved {
		if err := self.readLogAsks(ctx, deviceId); err != nil {
			logs.stateLock.Lock()
			logs.vaultMoved = true
			logs.stateLock.Unlock()
			return 0, err
		}
	}
	now := self.parts.clock.Now()
	next := time.Duration(0)
	soonest := func(wait time.Duration) {
		if next == 0 || wait < next {
			next = max(wait, time.Millisecond)
		}
	}
	overNames, dueNames := []string{}, []string{}
	func() {
		logs.stateLock.Lock()
		defer logs.stateLock.Unlock()
		for name, answering := range logs.nameAnswering {
			if left := goAppLogAskLife - now.Sub(answering.heardAt); left <= 0 {
				overNames = append(overNames, name)
				continue
			} else {
				soonest(left)
			}
			if !answering.due {
				continue
			}
			if wait := answering.waits(now); 0 < wait {
				soonest(wait)
				continue
			}
			answering.due = false
			dueNames = append(dueNames, name)
		}
	}()
	slices.Sort(overNames)
	slices.Sort(dueNames)
	var failed error
	for _, name := range overNames {
		if err := self.endLogAsk(ctx, deviceId, name, now); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	for _, name := range dueNames {
		if err := self.answerLog(ctx, deviceId, name); err != nil {
			failed = errors.Join(failed, err)
			logs.stateLock.Lock()
			if answering := logs.nameAnswering[name]; answering != nil {
				answering.due = true
			}
			logs.stateLock.Unlock()
		}
	}
	return next, failed
}

// How long the next answer still waits, so that a Go app that prints without a pause doesn't fill the storage.
func (self *goAppLogAnswering) waits(now time.Time) time.Duration {
	if self.answeredAt.IsZero() {
		return 0
	}
	interval := goAppLogAnswerInterval
	if goAppLogAnswerSlowAfter <= self.answeredAt.Sub(self.busySince) {
		interval = goAppLogAnswerSlowInterval
	}
	return interval - now.Sub(self.answeredAt)
}

// Reads the questions that lie in the vault for this device. One that is new or was repeated is heard anew.
func (self *GoApps) readLogAsks(ctx context.Context, deviceId Id) error {
	names, err := self.parts.store.list(ctx, goAppVaultLogAskDirectory+"/"+deviceId.String())
	if err != nil {
		return err
	}
	nameAsks := map[string]*goAppLogAsk{}
	for _, name := range names {
		ask := &goAppLogAsk{}
		version, err := loadGoAppFile(ctx, self.parts.store, goAppLogAskPath(deviceId, name), ask)
		if errors.Is(err, ErrGoAppStoreInvalid) {
			// a newer app's, which this one can't answer
			continue
		}
		if err != nil {
			return err
		}
		if version != "" && ask.name() == name && 0 < ask.Limit && ask.Limit <= goAppLogAnswerLineCount && len(ask.Search) <= goAppLogSearchMaxByteCount {
			nameAsks[name] = ask
		}
	}
	now := self.parts.clock.Now()
	logs := self.logsElsewhere
	logs.stateLock.Lock()
	defer logs.stateLock.Unlock()
	for name := range logs.nameAnswering {
		if nameAsks[name] == nil {
			delete(logs.nameAnswering, name)
		}
	}
	for name, ask := range nameAsks {
		answering := logs.nameAnswering[name]
		if answering == nil {
			if goAppLogAskMaxCount <= len(logs.nameAnswering) {
				continue
			}
			// one from before this app's start gets its answer and then its life
			logs.nameAnswering[name] = &goAppLogAnswering{ask: ask, heardAt: now, due: true}
			continue
		}
		if answering.ask.AtMillis != ask.AtMillis {
			// a reader that repeats it has the answer, one that looks at it anew waits for one
			answering.due = answering.due || answering.ask.FirstMillis != ask.FirstMillis
			answering.ask, answering.heardAt = ask, now
		}
	}
	return nil
}

// Writes the answer to one question, unless the same one stands there.
func (self *GoApps) answerLog(ctx context.Context, deviceId Id, name string) error {
	logs := self.logsElsewhere
	logs.stateLock.Lock()
	answering := logs.nameAnswering[name]
	if answering == nil {
		logs.stateLock.Unlock()
		return nil
	}
	ask, digest := answering.ask, answering.digest
	logs.stateLock.Unlock()
	log, err := self.logOf(ask.Key)
	if err != nil {
		return err
	}
	lines, more := log.page(ask.Search, ask.BeforeSeq, ask.Limit)
	lines, isCut := newestGoAppLogLines(lines, goAppLogAnswerByteCount)
	answer := &goAppLogAnswer{Key: ask.Key, FirstMillis: ask.FirstMillis, AtMillis: self.parts.clock.Now().UnixMilli(), Lines: lines, More: more || isCut}
	now := self.parts.clock.Now()
	said := goAppDigest(answer.FirstMillis, answer.Lines, answer.More)
	if said != digest {
		if _, err := changeGoAppFile(ctx, self.parts.store, goAppLogAnswerPath(deviceId, name), func(current *goAppLogAnswer) (bool, error) {
			*current = *answer
			return true, nil
		}); err != nil {
			return err
		}
	}
	logs.stateLock.Lock()
	defer logs.stateLock.Unlock()
	if answering := logs.nameAnswering[name]; answering != nil {
		if answering.answeredAt.IsZero() || 2*goAppLogAnswerSlowInterval <= now.Sub(answering.answeredAt) {
			answering.busySince = now
		}
		answering.answeredAt, answering.digest = now, said
	}
	return nil
}

// Takes a question that nobody looks at any more out of the vault, with its answer. One that was repeated meanwhile
// stays.
func (self *GoApps) endLogAsk(ctx context.Context, deviceId Id, name string, now time.Time) error {
	ask := &goAppLogAsk{}
	version, err := loadGoAppFile(ctx, self.parts.store, goAppLogAskPath(deviceId, name), ask)
	if err != nil && !errors.Is(err, ErrGoAppStoreInvalid) {
		return err
	}
	logs := self.logsElsewhere
	isOver := func() bool {
		logs.stateLock.Lock()
		defer logs.stateLock.Unlock()
		answering := logs.nameAnswering[name]
		if answering == nil {
			return false
		}
		if version != "" && answering.ask.AtMillis != ask.AtMillis {
			answering.due = answering.due || answering.ask.FirstMillis != ask.FirstMillis
			answering.ask, answering.heardAt = ask, now
			return false
		}
		delete(logs.nameAnswering, name)
		return true
	}()
	if !isOver {
		return nil
	}
	if version != "" {
		if _, err := self.parts.store.replace(ctx, goAppLogAskPath(deviceId, name), version, nil); err != nil && !errors.Is(err, errGoAppStoreMoved) {
			return err
		}
	}
	answer := &goAppLogAnswer{}
	answerVersion, err := loadGoAppFile(ctx, self.parts.store, goAppLogAnswerPath(deviceId, name), answer)
	if err != nil || answerVersion == "" {
		return err
	}
	if _, err := self.parts.store.replace(ctx, goAppLogAnswerPath(deviceId, name), answerVersion, nil); err != nil && !errors.Is(err, errGoAppStoreMoved) {
		return err
	}
	return nil
}

// Leaves the end of the log in the vault as a run ends that the person keeps here, so that why it ended can be read
// while this device is off.
func (self *GoApps) leaveLogEnd(live *goAppLive) {
	if live.kept == nil {
		return
	}
	lines, more := live.run.log.page("", 0, goAppLogEndLineCount)
	lines, isCut := newestGoAppLogLines(lines, goAppLogEndByteCount)
	left := &goAppLogAnswer{Key: live.run.appKey, AtMillis: self.parts.clock.Now().UnixMilli(), Lines: lines, More: more || isCut}
	if _, err := changeGoAppFile(self.ctx, self.parts.store, goAppLogEndPath(live.run.deviceId, live.run.appKey), func(current *goAppLogAnswer) (bool, error) {
		*current = *left
		return true, nil
	}); err != nil && self.ctx.Err() == nil {
		self.parts.log.Infof("[go-app]the end of a log wasn't left for the other devices: %v", err)
	}
}

// The newest of lines whose text fits, at least one, and whether any was left out.
func newestGoAppLogLines(lines []*GoAppLogLine, maxByteCount int) ([]*GoAppLogLine, bool) {
	byteCount := 0
	for i := len(lines) - 1; 0 <= i; i -= 1 {
		byteCount += goAppLogLineHeadByteCount + len(lines[i].Text)
		if maxByteCount < byteCount && i < len(lines)-1 {
			return lines[i+1:], true
		}
	}
	return lines, false
}
