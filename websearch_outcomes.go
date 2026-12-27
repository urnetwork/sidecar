//go:build !ios_extension && !sidecar_http

// A device's search outcomes not yet reported (DESIGN-COMPUTE §21.8's Outcomes, D-SRCH-9, compute-11; SRCH-M13-02):
// each paid search's class, ok, provider_error, timeout or refused, and each engine passed over before a payment with its
// reason, counted by engine and class alone, never with a request id, a time, a query or a result. The counts ride the device's next authorization request, and are dropped once the broker
// took one; a device that searches no more reports them once a day, POST compute/v1/search/outcomes, the client's run
// loop asking ReportDue.
//
// They are kept, in the network's sealed store, in a file of their own of class websearch (§5.9's file classes, the
// class proposed), so a restart reports what the last run counted. A count saturates rather than wrap. Every change is
// written before it returns: a failed write fails the call, and a count that could not be kept is logged by its caller,
// never sent. Safe for concurrent use: one stateLock over the file's reads and writes.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The outcome classes (§21.8): identifiers, which the broker's hourly counts take.
const (
	WebSearchOutcomeOk            = "ok"
	WebSearchOutcomeProviderError = "provider_error"
	WebSearchOutcomeTimeout       = "timeout"
	WebSearchOutcomeRefused       = "refused"
)

// The log's place in the network's store, and its format's version: identifiers.
const (
	webSearchStoreDirectory   = "websearch"
	webSearchStoreClass       = "websearch"
	webSearchOutcomeLogName   = "outcomes.json"
	webSearchOutcomeLogFormat = 1
)

var (
	// A class the log does not count.
	ErrWebSearchOutcomeClass = errors.New("web search: no such outcome class")
)

// One engine's counts in the log's file.
type webSearchEngineCounts struct {
	Ok            uint32 `json:"ok,omitempty"`
	ProviderError uint32 `json:"provider_error,omitempty"`
	Timeout       uint32 `json:"timeout,omitempty"`
	Refused       uint32 `json:"refused,omitempty"`
	// By the WebSearchPassed reasons.
	Passed map[string]uint32 `json:"passed,omitempty"`
}

// The log's file.
type webSearchOutcomeFile struct {
	Version       int    `json:"version"`
	Ok            uint32 `json:"ok"`
	ProviderError uint32 `json:"provider_error"`
	Timeout       uint32 `json:"timeout"`
	Refused       uint32 `json:"refused"`
	// By engine, one of WebSearchEngines.
	Engines map[string]*webSearchEngineCounts `json:"engines,omitempty"`
	// When counts last left, by an authorization or the daily report, in Unix milliseconds; 0 for never.
	ReportedMs int64 `json:"reported_ms"`
}

// The counts as the wire carries them, nil where every one is zero.
func (self *webSearchOutcomeFile) outcomes() *protocol.SearchOutcomes {
	outcomes := &protocol.SearchOutcomes{Ok: self.Ok, ProviderError: self.ProviderError, Timeout: self.Timeout, Refused: self.Refused}
	for _, engine := range WebSearchEngines {
		counts := self.Engines[engine]
		if counts == nil {
			continue
		}
		outcomes.Engines = append(outcomes.Engines, &protocol.SearchEngineOutcomes{Engine: engine, Ok: counts.Ok,
			ProviderError: counts.ProviderError, Timeout: counts.Timeout, Refused: counts.Refused,
			PassedUnavailable: counts.Passed[WebSearchPassedUnavailable], PassedRefused: counts.Passed[WebSearchPassedRefused],
			PassedRateLimited: counts.Passed[WebSearchPassedRateLimited], PassedPrice: counts.Passed[WebSearchPassedPrice],
			PassedPayee: counts.Passed[WebSearchPassedPayee], PassedOffer: counts.Passed[WebSearchPassedOffer],
			PassedClosed: counts.Passed[WebSearchPassedClosed]})
	}
	if self.Ok == 0 && self.ProviderError == 0 && self.Timeout == 0 && self.Refused == 0 && len(outcomes.Engines) == 0 {
		return nil
	}
	return outcomes
}

// engine's counts, made where there are none.
func (self *webSearchOutcomeFile) engine(engine string) *webSearchEngineCounts {
	if self.Engines == nil {
		self.Engines = map[string]*webSearchEngineCounts{}
	}
	if self.Engines[engine] == nil {
		self.Engines[engine] = &webSearchEngineCounts{}
	}
	if self.Engines[engine].Passed == nil {
		self.Engines[engine].Passed = map[string]uint32{}
	}
	return self.Engines[engine]
}

// Whether nothing is counted.
func (self *webSearchEngineCounts) empty() bool {
	return self.Ok == 0 && self.ProviderError == 0 && self.Timeout == 0 && self.Refused == 0 && len(self.Passed) == 0
}

// What NewWebSearchOutcomeLog builds on.
type WebSearchOutcomeLogArgs struct {
	// Required: the directory the log's file lives in, sealed under its class.
	Store    SidecarStore
	Settings *WebSearchSettings
	// Nil reads real time.
	Clock Clock
}

// See the file header.
type WebSearchOutcomeLog struct {
	store    SidecarStore
	settings *WebSearchSettings
	clock    Clock

	stateLock sync.Mutex
}

// A log over args. Reads nothing until its first call.
func NewWebSearchOutcomeLog(args *WebSearchOutcomeLogArgs) (*WebSearchOutcomeLog, error) {
	if args == nil || args.Store == nil {
		return nil, errors.New("web search outcome log: a store")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultWebSearchSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	return &WebSearchOutcomeLog{store: args.Store, settings: settings, clock: clock}, nil
}

// The file as kept, an empty one where there is none.
func (self *WebSearchOutcomeLog) readWithLock() (*webSearchOutcomeFile, error) {
	file := &webSearchOutcomeFile{Version: webSearchOutcomeLogFormat}
	reader, err := self.store.Open(webSearchOutcomeLogName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return file, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, int64(self.settings.OutcomeLogMaxByteCount)+1))
	if err != nil {
		return nil, err
	}
	if self.settings.OutcomeLogMaxByteCount < len(data) {
		return nil, fmt.Errorf("web search outcome log: a file past %d bytes", self.settings.OutcomeLogMaxByteCount)
	}
	if err := json.Unmarshal(data, file); err != nil || file.Version != webSearchOutcomeLogFormat {
		return nil, fmt.Errorf("web search outcome log: a file that does not read")
	}
	return file, nil
}

// Writes file whole.
func (self *WebSearchOutcomeLog) writeWithLock(file *webSearchOutcomeFile) error {
	data, err := json.Marshal(file)
	if err != nil {
		return err
	}
	writer, err := self.store.Create(webSearchOutcomeLogName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Counts engine passed over once for reason, one of the WebSearchPassed reasons.
func (self *WebSearchOutcomeLog) AddPassed(engine string, reason string) error {
	if webSearchAdapterOf(engine) == nil {
		return fmt.Errorf("%w: engine %q", ErrWebSearchOutcomeClass, engine)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	file, err := self.readWithLock()
	if err != nil {
		return err
	}
	counts := file.engine(engine)
	if counts.Passed[reason] < math.MaxUint32 {
		counts.Passed[reason] += 1
	}
	return self.writeWithLock(file)
}

// Counts one search of class on engine.
func (self *WebSearchOutcomeLog) Add(engine string, class string) error {
	if webSearchAdapterOf(engine) == nil {
		return fmt.Errorf("%w: engine %q", ErrWebSearchOutcomeClass, engine)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	file, err := self.readWithLock()
	if err != nil {
		return err
	}
	var total, count *uint32
	counts := file.engine(engine)
	switch class {
	case WebSearchOutcomeOk:
		total, count = &file.Ok, &counts.Ok
	case WebSearchOutcomeProviderError:
		total, count = &file.ProviderError, &counts.ProviderError
	case WebSearchOutcomeTimeout:
		total, count = &file.Timeout, &counts.Timeout
	case WebSearchOutcomeRefused:
		total, count = &file.Refused, &counts.Refused
	default:
		return fmt.Errorf("%w: %q", ErrWebSearchOutcomeClass, class)
	}
	for _, one := range []*uint32{total, count} {
		if *one < math.MaxUint32 {
			*one += 1
		}
	}
	return self.writeWithLock(file)
}

// The counts not yet reported, nil where there are none.
func (self *WebSearchOutcomeLog) Unreported() (*protocol.SearchOutcomes, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	file, err := self.readWithLock()
	if err != nil {
		return nil, err
	}
	return file.outcomes(), nil
}

// Drops sent, which the broker took, from the counts, keeping any counted since, and notes the time.
func (self *WebSearchOutcomeLog) Reported(sent *protocol.SearchOutcomes) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	file, err := self.readWithLock()
	if err != nil {
		return err
	}
	take := func(count *uint32, taken uint32) {
		*count -= min(*count, taken)
	}
	take(&file.Ok, sent.GetOk())
	take(&file.ProviderError, sent.GetProviderError())
	take(&file.Timeout, sent.GetTimeout())
	take(&file.Refused, sent.GetRefused())
	for _, engine := range sent.GetEngines() {
		if file.Engines[engine.GetEngine()] == nil {
			continue
		}
		counts := file.engine(engine.GetEngine())
		take(&counts.Ok, engine.GetOk())
		take(&counts.ProviderError, engine.GetProviderError())
		take(&counts.Timeout, engine.GetTimeout())
		take(&counts.Refused, engine.GetRefused())
		for reason, taken := range map[string]uint32{
			WebSearchPassedUnavailable: engine.GetPassedUnavailable(), WebSearchPassedRefused: engine.GetPassedRefused(),
			WebSearchPassedRateLimited: engine.GetPassedRateLimited(), WebSearchPassedPrice: engine.GetPassedPrice(),
			WebSearchPassedPayee: engine.GetPassedPayee(), WebSearchPassedOffer: engine.GetPassedOffer(),
			WebSearchPassedClosed: engine.GetPassedClosed(),
		} {
			if counts.Passed[reason] <= taken {
				delete(counts.Passed, reason)
				continue
			}
			counts.Passed[reason] -= taken
		}
		if counts.empty() {
			delete(file.Engines, engine.GetEngine())
		}
	}
	file.ReportedMs = self.clock.Now().UnixMilli()
	return self.writeWithLock(file)
}

// The counts the daily report sends now, nil where none is due: counts held and none reported for
// OutcomesReportInterval. A report kept as later than now was sent while the clock ran ahead, and holds none back.
func (self *WebSearchOutcomeLog) ReportDue() (*protocol.SearchOutcomes, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	file, err := self.readWithLock()
	if err != nil {
		return nil, err
	}
	outcomes := file.outcomes()
	if outcomes == nil {
		return nil, nil
	}
	now := self.clock.Now()
	if reported := time.UnixMilli(file.ReportedMs); file.ReportedMs != 0 && !now.Before(reported) && now.Before(reported.Add(self.settings.OutcomesReportInterval)) {
		return nil, nil
	}
	return outcomes, nil
}
