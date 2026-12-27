// SiemSink: the store behind a company's log system (DESIGN §7.11, RECORD.md section 9; INTEGRATION.md 10.8 item 5).
// It takes what URnetwork gives such a system and nothing else does:
//
//   - the audit events of the webhooks an AuditWebhookSink verified (TakeAudit), kept once by network and seq however
//     often a retry repeats them;
//   - the lines `ur record export` wrote in its ocsf, otel or jsonl format (TakeExport), kept once by the entry's id.
//
// It then answers what an auditor asks. CheckAudit recomputes each network's hash chain from §7.11's words, with no
// code of the server's: every link, every gap in seq, and time that runs backwards. A repeat that says something else
// than the first is ErrSiemConflict, since a log system that takes both can be told two stories.
//
// Safe for concurrent use.

package sidecartest

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

var (
	// Two events under one place, or two lines under one id, that differ.
	ErrSiemConflict = errors.New("siem sink: a repeat differs from the first")
	// A place between the first and the last event held that never arrived.
	ErrSiemGap = errors.New("siem sink: an event is missing")
	// An event whose chain value does not follow from its fields and the event before it.
	ErrSiemChain = errors.New("siem sink: the hash chain does not hold")
	// A line that is not one event of the format it was said to be.
	ErrSiemLine = errors.New("siem sink: not an event of this format")
)

// The formats `ur record export` writes for a log system.
type SiemExportFormat string

const (
	SiemExportOcsf  SiemExportFormat = "ocsf"
	SiemExportOtel  SiemExportFormat = "otel"
	SiemExportJsonl SiemExportFormat = "jsonl"
)

// The domain string of an audit event's canonical form (§7.11).
const siemAuditChainDomain = "urnetwork network_admin_event v1"

// What seq 1 follows: 32 zero bytes (§7.11).
var siemAuditChainStart = strings.Repeat("0", 2*sha256.Size)

// One audit event as a webhook carries it. No field is a client's address.
type SiemAuditEvent struct {
	Seq         int64     `json:"seq"`
	Time        time.Time `json:"event_time"`
	ActorKind   string    `json:"actor_kind"`
	ActorId     string    `json:"actor_id,omitempty"`
	Action      string    `json:"action"`
	TargetKind  string    `json:"target_kind"`
	TargetId    string    `json:"target_id,omitempty"`
	Result      string    `json:"result"`
	RequestId   string    `json:"request_id,omitempty"`
	PrevSha256  string    `json:"prev_sha256"`
	ChainSha256 string    `json:"chain_sha256"`
}

// One exported line.
type SiemExportEvent struct {
	Format SiemExportFormat
	// The record entry's id: metadata.uid in OCSF, the attribute sidecar.entry in OTLP.
	EntryId string
	Fields  map[string]any
	// The line as written, without its newline.
	Line []byte
}

type SiemSink struct {
	stateLock sync.Mutex
	// By network, then by seq.
	audits map[string]map[int64]*SiemAuditEvent
	// How often each network's events came again after the first time.
	repeatCount int
	exports     []*SiemExportEvent
	errs        []error
}

func NewSiemSink() *SiemSink {
	return &SiemSink{audits: map[string]map[int64]*SiemAuditEvent{}}
}

// Keeps a network's audit events, each once. A repeat that differs is kept out and reported by Check.
func (self *SiemSink) TakeAudit(networkId string, events []*SiemAuditEvent) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.audits[networkId]
	if held == nil {
		held = map[int64]*SiemAuditEvent{}
		self.audits[networkId] = held
	}
	for _, event := range events {
		first := held[event.Seq]
		if first == nil {
			eventCopy := *event
			held[event.Seq] = &eventCopy
			continue
		}
		self.repeatCount += 1
		if !first.equal(event) {
			self.errs = append(self.errs, fmt.Errorf("%w: network %s seq %d", ErrSiemConflict, networkId, event.Seq))
		}
	}
}

func (self *SiemAuditEvent) equal(other *SiemAuditEvent) bool {
	otherCopy := *other
	if !self.Time.Equal(other.Time) {
		return false
	}
	otherCopy.Time = self.Time
	return otherCopy == *self
}

// Reads an export, one event a line, keeping each entry once. Answers how many lines it read and the first that is
// no event of format.
func (self *SiemSink) TakeExport(format SiemExportFormat, export io.Reader) (int, error) {
	reader := bufio.NewReader(export)
	count := 0
	for {
		line, err := reader.ReadBytes('\n')
		line = bytes.TrimSuffix(line, []byte("\n"))
		if len(line) != 0 {
			event, lineErr := siemExportEvent(format, line)
			if lineErr != nil {
				return count, fmt.Errorf("line %d: %w", count+1, lineErr)
			}
			count += 1
			self.keepExport(event)
		}
		if errors.Is(err, io.EOF) {
			return count, nil
		}
		if err != nil {
			return count, err
		}
	}
}

func (self *SiemSink) keepExport(event *SiemExportEvent) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, first := range self.exports {
		if first.Format != event.Format || first.EntryId != event.EntryId {
			continue
		}
		self.repeatCount += 1
		if !reflect.DeepEqual(first.Fields, event.Fields) {
			self.errs = append(self.errs, fmt.Errorf("%w: %s entry %s", ErrSiemConflict, event.Format, event.EntryId))
		}
		return
	}
	self.exports = append(self.exports, event)
}

// One line as its format has it: for OCSF, 1.3.0's required members and the arithmetic between them, so a collector
// that validates its schema would take it.
func siemExportEvent(format SiemExportFormat, line []byte) (*SiemExportEvent, error) {
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.UseNumber()
	fields := map[string]any{}
	if err := decoder.Decode(&fields); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrSiemLine, format)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("%w: %s, more than one value", ErrSiemLine, format)
	}
	event := &SiemExportEvent{Format: format, Fields: fields, Line: slices.Clone(line)}
	switch format {
	case SiemExportJsonl:
		event.EntryId, _ = fields["entry"].(string)
	case SiemExportOtel:
		event.EntryId = siemOtelEntryId(fields)
	case SiemExportOcsf:
		metadata, _ := fields["metadata"].(map[string]any)
		event.EntryId, _ = metadata["uid"].(string)
		product, _ := metadata["product"].(map[string]any)
		number := func(name string) int64 {
			value, _ := fields[name].(json.Number)
			parsed, err := value.Int64()
			if err != nil {
				return -1
			}
			return parsed
		}
		switch {
		case metadata["version"] != "1.3.0" || product["vendor_name"] == nil:
			return nil, fmt.Errorf("%w: ocsf metadata", ErrSiemLine)
		case number("class_uid") <= 0 || number("class_uid")/1000 != number("category_uid"):
			return nil, fmt.Errorf("%w: ocsf class_uid and category_uid", ErrSiemLine)
		case number("activity_id") < 0 || number("type_uid") != number("class_uid")*100+number("activity_id"):
			return nil, fmt.Errorf("%w: ocsf type_uid", ErrSiemLine)
		case number("time") <= 0 || number("severity_id") < 0:
			return nil, fmt.Errorf("%w: ocsf time and severity_id", ErrSiemLine)
		}
	default:
		return nil, fmt.Errorf("%w: unknown format %q", ErrSiemLine, format)
	}
	if event.EntryId == "" {
		return nil, fmt.Errorf("%w: %s names no entry", ErrSiemLine, format)
	}
	return event, nil
}

// The sidecar.entry attribute of the one log record an OTLP line holds, "" for another shape.
func siemOtelEntryId(fields map[string]any) string {
	object := func(value any) map[string]any {
		typed, _ := value.(map[string]any)
		return typed
	}
	// the one element of a list, nil for none or several
	only := func(value any) map[string]any {
		if list, _ := value.([]any); len(list) == 1 {
			return object(list[0])
		}
		return nil
	}
	attributes, _ := only(only(only(fields["resourceLogs"])["scopeLogs"])["logRecords"])["attributes"].([]any)
	for _, attribute := range attributes {
		if object(attribute)["key"] == "sidecar.entry" {
			entryId, _ := object(object(attribute)["value"])["stringValue"].(string)
			return entryId
		}
	}
	return ""
}

// A network's audit events by seq.
func (self *SiemSink) Audit(networkId string) []*SiemAuditEvent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	events := make([]*SiemAuditEvent, 0, len(self.audits[networkId]))
	for _, event := range self.audits[networkId] {
		eventCopy := *event
		events = append(events, &eventCopy)
	}
	slices.SortFunc(events, func(a *SiemAuditEvent, b *SiemAuditEvent) int { return int(a.Seq - b.Seq) })
	return events
}

// The exported entries of a format, in the order they first came.
func (self *SiemSink) Exports(format SiemExportFormat) []*SiemExportEvent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.exports), func(event *SiemExportEvent) bool { return event.Format != format })
}

// How many events and lines came again after the first time: what a retry or a second export repeated.
func (self *SiemSink) RepeatCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.repeatCount
}

// nil when no repeat differed from the first, and every network's audit events check.
func (self *SiemSink) Check() error {
	errs, networkIds := func() ([]error, []string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		networkIds := []string{}
		for networkId := range self.audits {
			networkIds = append(networkIds, networkId)
		}
		slices.Sort(networkIds)
		return slices.Clone(self.errs), networkIds
	}()
	for _, networkId := range networkIds {
		errs = append(errs, self.CheckAudit(networkId))
	}
	return errors.Join(errs...)
}

// nil when the events held of a network run without a gap and chain: each event's value is SHA-256 of the previous
// one and the event's canonical form (§7.11), seq 1 follows 32 zero bytes, and time never runs backwards. A run may
// start past seq 1, as a sink registered late sees it, or an auditor whose oldest events aged out.
func (self *SiemSink) CheckAudit(networkId string) error {
	events := self.Audit(networkId)
	for i, event := range events {
		if event.Seq == 1 && event.PrevSha256 != siemAuditChainStart {
			return fmt.Errorf("%w: network %s seq 1 follows another event", ErrSiemChain, networkId)
		}
		if 0 < i {
			before := events[i-1]
			switch {
			case event.Seq != before.Seq+1:
				return fmt.Errorf("%w: network %s between seq %d and %d", ErrSiemGap, networkId, before.Seq, event.Seq)
			case event.PrevSha256 != before.ChainSha256:
				return fmt.Errorf("%w: network %s seq %d does not follow seq %d", ErrSiemChain, networkId, event.Seq, before.Seq)
			case event.Time.Before(before.Time):
				return fmt.Errorf("%w: network %s seq %d is before seq %d", ErrSiemChain, networkId, event.Seq, before.Seq)
			}
		}
		chain, err := siemAuditChain(networkId, event)
		if err != nil {
			return fmt.Errorf("%w: network %s seq %d: %w", ErrSiemChain, networkId, event.Seq, err)
		}
		if event.ChainSha256 != chain {
			return fmt.Errorf("%w: network %s seq %d", ErrSiemChain, networkId, event.Seq)
		}
	}
	return nil
}

// SHA-256(prev || canonical): canonical is the u16-length-prefixed domain, the network's 16 bytes, seq and the time in
// Unix microseconds as big-endian i64, then the actor's kind and id, the action, the target's kind and id, the result
// and the request id, strings u16-length-prefixed and an id as 0x00 when absent or 0x01 and its 16 bytes.
func siemAuditChain(networkId string, event *SiemAuditEvent) (string, error) {
	prev, err := hex.DecodeString(event.PrevSha256)
	if err != nil || len(prev) != sha256.Size {
		return "", errors.New("prev_sha256 is no SHA-256")
	}
	network, err := sidecar.ParseId(networkId)
	if err != nil {
		return "", err
	}
	canonical := &bytes.Buffer{}
	writeString := func(value string) {
		binary.Write(canonical, binary.BigEndian, uint16(len(value)))
		canonical.WriteString(value)
	}
	writeId := func(value string) error {
		if value == "" {
			canonical.WriteByte(0)
			return nil
		}
		id, err := sidecar.ParseId(value)
		if err != nil {
			return err
		}
		canonical.WriteByte(1)
		canonical.Write(id.Bytes())
		return nil
	}
	writeString(siemAuditChainDomain)
	canonical.Write(network.Bytes())
	binary.Write(canonical, binary.BigEndian, event.Seq)
	binary.Write(canonical, binary.BigEndian, event.Time.UTC().UnixMicro())
	writeString(event.ActorKind)
	actorErr := writeId(event.ActorId)
	writeString(event.Action)
	writeString(event.TargetKind)
	targetErr := writeId(event.TargetId)
	writeString(event.Result)
	requestErr := writeId(event.RequestId)
	if err := errors.Join(actorErr, targetErr, requestErr); err != nil {
		return "", err
	}
	sum := sha256.Sum256(append(prev, canonical.Bytes()...))
	return hex.EncodeToString(sum[:]), nil
}
