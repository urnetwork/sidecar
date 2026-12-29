// Authlog restart (§7.9). Stage the log's bytes and list offsets into the
// same sealed scratch format as a local projection. Authenticate the entire
// document before trusting a saved pin or consulting a head it remembers.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Unlike a malformed file, a scratch failure tells us nothing about the
// validity of the saved pin. A restart must not silently drop that floor.
var errConfigClientScratch = errors.New("config client: cannot stage authlog before reading its pin")

// A private rows source for exactly one restart. Its head check is still the
// ordinary client's check, including the verified anchor and recovery rules.
type configClientStoredLog struct {
	*localConfigProjection
	*configClientRowsSource
	// the keys the retained entries' signers signed with
	signingKeys configProjectionSpan
}

// A field tag is ASCII, but a name that folds to it can need more bytes.
// Allow one full UTF-8 rune per tag character, then use encoding/json's
// simple case folding. Lowercasing can miss a long s or misread a dotted I.
func readConfigClientFields(wire *bridge.ConfigLogJSONReader, names []string, field func(string) error) error {
	var width int
	for _, name := range names {
		width = max(width, len(name)*utf8.UTFMax)
	}
	return wire.ReadObjectFields(width, func(name string) error {
		return field(configProjectionLocalField(name, names...))
	})
}

// Reads a bounded scalar with its exact encoding/json type, including Id's
// refusal of anything other than its quoted, dashed form. The longest is an
// Id. Peek avoids losing read-ahead to the decoder. The enclosing array or
// object checks the very next delimiter, including on a short final read.
func readConfigClientScalar(wire *bridge.ConfigLogJSONReader, target any) error {
	if absent, err := wire.ReadNull(); err != nil {
		return err
	} else if absent {
		return json.Unmarshal([]byte("null"), target)
	}
	prefix, err := wire.Peek(len(Id{}.String()) + 2)
	if err != nil && err != io.EOF {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(prefix))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	_, err = wire.Discard(int(decoder.InputOffset()))
	return err
}

// Parses an array of nullable typed records, including the existing decoder's
// reuse of earlier slots on a repeated field. An empty array resets the slice.
func readConfigClientRecords[T any](wire *bridge.ConfigLogJSONReader, records *[]*T, read func(*T) error) error {
	if absent, err := wire.ReadNull(); err != nil || absent {
		*records = nil
		return err
	}
	list := (*records)[:0]
	err := wire.ReadArray(func() error {
		at := len(list)
		if at < cap(list) {
			list = list[:at+1]
		} else {
			list = append(list, nil)
		}
		if absent, err := wire.ReadNull(); err != nil || absent {
			list[at] = nil
			return err
		}
		if list[at] == nil {
			list[at] = new(T)
		}
		return read(list[at])
	})
	if len(list) == 0 {
		list = []*T{}
	}
	*records = list
	return err
}

// Opens only a visible prefix. An inherited suffix is available while
// decoding subsequent numeric arrays, never while replaying the final value.
func (self *configClientStoredLog) openValue(span configProjectionSpan) *io.SectionReader {
	return io.NewSectionReader(newConfigProjectionExtentReader(self.values, self.index, span), 0, span.size)
}

// Reads one contiguous value for a consumer that still takes a byte slice.
func (self *configClientStoredLog) valueBytes(span configProjectionSpan) ([]byte, error) {
	if span.size < 0 || self.limit < span.size {
		return nil, ErrBlobTooLarge
	}
	value := make([]byte, span.size)
	if err := recordReadFull(self.openValue(span), value, 0); err != nil {
		return nil, err
	}
	return value, nil
}

// Reads a verified head one typed field or recovery binding at a time. Byte
// strings go through the scratch stream before their exact final allocation.
// This keeps the head's encoded form out of memory.
func (self *configClientStoredLog) readHead(wire *bridge.ConfigLogJSONReader, head *configClientHeadRecord) error {
	readBytes := func(target *[]byte) error {
		if absent, err := wire.ReadNull(); err != nil || absent {
			*target = nil
			return err
		}
		previous := (*target)[:cap(*target)]
		value, numeric, err := readConfigProjectionValue(wire, true, bytes.NewReader(previous))
		if err != nil {
			return err
		}
		offset := self.values.Size()
		size, err := copyConfigProjectionValue(self.values.writer, value, self.limit)
		if err != nil {
			return err
		}
		if numeric && size > 0 && size <= int64(len(previous)) {
			*target = previous[:size]
		} else {
			*target = make([]byte, size)
		}
		return recordReadFull(self.values, *target, offset)
	}
	readBinding := func(binding *configClientRecoveryRecord) error {
		return readConfigClientFields(wire, []string{"member_id", "at", "type", "body"}, func(name string) error {
			switch name {
			case "member_id":
				return readConfigClientScalar(wire, &binding.MemberId)
			case "at":
				return readConfigClientScalar(wire, &binding.At)
			case "type":
				return readConfigClientScalar(wire, &binding.Type)
			case "body":
				return readBytes(&binding.Body)
			default:
				return wire.SkipValue()
			}
		})
	}
	return readConfigClientFields(wire, []string{
		"config_head_sha256", "config_version", "settings", "versioning_rules", "recovery_known", "recovery",
		"settings_record_sha256", "versioning_rules_record_sha256", "records_known", "bridge_block_record_sha256", "base_chain",
		"policy_sha256", "bridge_admin_sha256",
	}, func(name string) error {
		switch name {
		case "config_head_sha256":
			return readBytes(&head.ConfigHeadSha256)
		case "config_version":
			return readConfigClientScalar(wire, &head.ConfigVersion)
		case "settings":
			return readBytes(&head.Settings)
		case "versioning_rules":
			return readBytes(&head.VersioningRules)
		case "recovery_known":
			return readConfigClientScalar(wire, &head.RecoveryKnown)
		case "recovery":
			return readConfigClientRecords(wire, &head.Recovery, readBinding)
		case "settings_record_sha256":
			return readBytes(&head.SettingsRecordSha256)
		case "versioning_rules_record_sha256":
			return readBytes(&head.VersioningRulesRecordSha256)
		case "records_known":
			return readConfigClientScalar(wire, &head.RecordsKnown)
		case "bridge_block_record_sha256":
			return readBytes(&head.BridgeBlockRecordSha256)
		case "policy_sha256":
			return readBytes(&head.PolicySha256)
		case "bridge_admin_sha256":
			return readBytes(&head.BridgeAdminSha256)
		case "base_chain":
			return readBytes(&head.BaseChain)
		default:
			return wire.SkipValue()
		}
	})
}

// Requires the authenticated end of the file. No field read from a prefix,
// including a valid pin or anchor, is passed to the standing client.
func (self *configClientStoredLog) readDocument(reader io.Reader) (*configClientDocument, error) {
	limited := &io.LimitedReader{R: reader, N: configClientDocumentMaxByteCount + 1}
	wire := bridge.NewConfigLogJSONReader(limited)
	document := &configClientDocument{}
	var pin *bridge.AuthPin
	err := readConfigClientFields(wire, []string{
		"version", "network_id", "signed_genesis", "pin", "entries", "rows", "signing_keys", "verified_heads", "auth_features", "left_out",
		"refused_base", "decided", "rules_taken", "held",
	}, func(name string) error {
		var err error
		switch name {
		case "version":
			return readConfigClientScalar(wire, &document.Version)
		case "network_id":
			return readConfigClientScalar(wire, &document.NetworkId)
		case "signed_genesis":
			self.genesis, err = self.readValue(wire, self.genesis)
		case "pin":
			pin, err = readConfigProjectionLocalPin(wire, pin)
		case "entries":
			self.entries, err = self.readList(wire, self.entries)
		case "rows":
			self.localConfigProjection.rows, err = self.readList(wire, self.localConfigProjection.rows)
		case "signing_keys":
			self.signingKeys, err = self.readList(wire, self.signingKeys)
		case "verified_heads":
			return readConfigClientRecords(wire, &document.VerifiedHeads, func(head *configClientHeadRecord) error {
				return self.readHead(wire, head)
			})
		case "auth_features":
			return readConfigClientScalar(wire, &document.AuthFeatures)
		case "left_out":
			return readConfigClientRecords(wire, &document.LeftOut, func(record *ConfigLeftOutRecord) error {
				return readConfigClientFields(wire, []string{"record", "config_version", "left_out_version", "signer_id", "member_id"}, func(name string) error {
					switch name {
					case "record":
						return readConfigClientScalar(wire, &record.Record)
					case "config_version":
						return readConfigClientScalar(wire, &record.ConfigVersion)
					case "left_out_version":
						return readConfigClientScalar(wire, &record.LeftOutVersion)
					case "signer_id":
						return readConfigClientScalar(wire, &record.SignerId)
					case "member_id":
						return readConfigClientScalar(wire, &record.MemberId)
					default:
						return wire.SkipValue()
					}
				})
			})
		case "decided":
			return readConfigClientRecords(wire, &document.Decided, func(decided *ConfigBaseDecided) error {
				return readConfigClientFields(wire, []string{
					"statement_id", "signed_type", "n", "signer_id", "signer_member_id", "sidecar_id", "member_id", "took", "base_n", "base_signer_id",
					"base_signer_member_id",
				}, func(name string) error {
					switch name {
					case "statement_id":
						decided.StatementId, err = wire.ReadBytes(sha256.Size)
						return err
					case "signed_type":
						return readConfigClientScalar(wire, &decided.SignedType)
					case "n":
						return readConfigClientScalar(wire, &decided.N)
					case "signer_id":
						return readConfigClientScalar(wire, &decided.SignerId)
					case "signer_member_id":
						return readConfigClientScalar(wire, &decided.SignerMemberId)
					case "sidecar_id":
						return readConfigClientScalar(wire, &decided.SidecarId)
					case "member_id":
						return readConfigClientScalar(wire, &decided.MemberId)
					case "took":
						return readConfigClientScalar(wire, &decided.Took)
					case "base_n":
						return readConfigClientScalar(wire, &decided.BaseN)
					case "base_signer_id":
						return readConfigClientScalar(wire, &decided.BaseSignerId)
					case "base_signer_member_id":
						return readConfigClientScalar(wire, &decided.BaseSignerMemberId)
					default:
						return wire.SkipValue()
					}
				})
			})
		case "rules_taken":
			document.RulesTaken, err = wire.ReadBytes(configRulesTakenMaxCount * 2 * configRulesTakenMaxByteCount)
		case "refused_base":
			if absent, err := wire.ReadNull(); err != nil || absent {
				document.RefusedBase = nil
				return err
			}
			if document.RefusedBase == nil {
				document.RefusedBase = &configRefusedBase{}
			}
			refused := document.RefusedBase
			return readConfigClientFields(wire, []string{"n", "chain", "signer_id", "reason"}, func(name string) error {
				switch name {
				case "n":
					return readConfigClientScalar(wire, &refused.N)
				case "chain":
					refused.Chain, err = wire.ReadBytes(sha256.Size)
				case "signer_id":
					return readConfigClientScalar(wire, &refused.SignerId)
				case "reason":
					refused.Reason, err = wire.ReadBytes(configRefusedReasonMaxByteCount)
				default:
					return wire.SkipValue()
				}
				return err
			})
		case "held":
			if absent, err := wire.ReadNull(); err != nil || absent {
				document.Held = nil
				return err
			}
			if document.Held == nil {
				document.Held = &configHeldRecord{}
			}
			return readConfigHeldRecord(wire, document.Held)
		default:
			return wire.SkipValue()
		}
		return err
	})
	if err == nil {
		err = wire.End()
	}
	if err != nil {
		for _, staged := range []*configProjectionAppendBlob{self.values, self.slots, self.index} {
			if staged.writer.err != nil || staged.readErr != nil {
				return nil, fmt.Errorf("%w: %w", errConfigClientScratch, err)
			}
		}
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("%w: over %d bytes", errConfigClientDocument, configClientDocumentMaxByteCount)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errConfigClientDocument, err)
	}
	if pin != nil {
		document.Pin = &sidecarConfigPinReply{N: pin.GetVersion(), Chain: pin.GetChain()}
	}
	return document, nil
}

// Reads the hold a log was kept with (config_held.go).
func readConfigHeldRecord(wire *bridge.ConfigLogJSONReader, held *configHeldRecord) error {
	return readConfigClientFields(wire, []string{"n", "chain", "features", "word", "reason", "through", "through_chain", "removals"}, func(name string) error {
		var err error
		switch name {
		case "n":
			return readConfigClientScalar(wire, &held.N)
		case "chain":
			held.Chain, err = wire.ReadBytes(sha256.Size)
		case "features":
			return readConfigClientScalar(wire, &held.Features)
		case "word":
			return readConfigClientScalar(wire, &held.Word)
		case "reason":
			held.Reason, err = wire.ReadBytes(configRefusedReasonMaxByteCount)
		case "through":
			return readConfigClientScalar(wire, &held.Through)
		case "through_chain":
			held.ThroughChain, err = wire.ReadBytes(sha256.Size)
		case "removals":
			return readConfigClientRecords(wire, &held.Removals, func(removal *configHeldRemoval) error {
				return readConfigClientFields(wire, []string{"member_id", "sidecar_id", "n", "time_ms", "reason", "parked"}, func(name string) error {
					switch name {
					case "member_id":
						return readConfigClientScalar(wire, &removal.MemberId)
					case "sidecar_id":
						return readConfigClientScalar(wire, &removal.SidecarId)
					case "n":
						return readConfigClientScalar(wire, &removal.N)
					case "time_ms":
						return readConfigClientScalar(wire, &removal.TimeMs)
					case "reason":
						return readConfigClientScalar(wire, &removal.Reason)
					case "parked":
						return readConfigClientScalar(wire, &removal.Parked)
					default:
						return wire.SkipValue()
					}
				})
			})
		default:
			return wire.SkipValue()
		}
		return err
	})
}

// Opens one position of the retained entry or row list.
func (self *configClientStoredLog) span(list configProjectionSpan, i int) (configProjectionSpan, error) {
	if i < 0 || list.size/configProjectionSpanByteCount <= int64(i) {
		return configProjectionSpan{}, io.EOF
	}
	slots := newConfigProjectionExtentReader(self.slots, self.index, list)
	return readConfigProjectionSpan(slots, int64(i)*configProjectionSpanByteCount)
}

// Decodes the entry at one position, keeping its verbatim bytes for the
// standing log and all ordinary verification and fork evidence paths.
func (self *configClientStoredLog) entryAt(i int) (*bridge.AuthEntry, []byte, error) {
	span, err := self.span(self.entries, i)
	if err != nil {
		return nil, nil, err
	}
	body, err := self.valueBytes(span)
	if err != nil {
		return nil, nil, err
	}
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(body, entry); err != nil {
		return nil, nil, fmt.Errorf("%w: kept entry %d: %w", ErrConfigEntryMalformed, i, err)
	}
	return entry, body, nil
}

// A restart usually holds at most two bases. Hash the exact stored bytes in
// chunks and open just the one the verified header asks for.
func (self *configClientStoredLog) findRows(rowsSha256 []byte) (configProjectionSpan, error) {
	rows := self.localConfigProjection.rows
	if len(rowsSha256) == sha256.Size {
		for i := range int(rows.size / configProjectionSpanByteCount) {
			span, err := self.span(rows, i)
			if err != nil {
				return configProjectionSpan{}, err
			}
			digest, err := recordSourceSha256(self.openValue(span))
			if err != nil {
				return configProjectionSpan{}, err
			}
			if bytes.Equal(digest, rowsSha256) {
				return span, nil
			}
		}
	}
	return configProjectionSpan{}, fmt.Errorf("%w: authlog held no rows at %x", ErrConfigRowsUnavailable, rowsSha256)
}

// Implements the same full-reader interface as the page source.
func (self *configClientStoredLog) Rows(networkId Id, rowsSha256 []byte) ([]byte, error) {
	span, err := self.findRows(rowsSha256)
	if err != nil {
		return nil, err
	}
	return self.valueBytes(span)
}

// A run starting at position 1 has no overlap with the private genesis log.
// Preflight every link, its anchor and the availability of each base's rows
// before applying any entry, as ApplyRun does. The sealed values are immutable
// through replay, so the run and prefetched rows need no second in-memory copy.
func (self *configClientStoredLog) replayFromGenesis(log *ConfigLog, count int) error {
	state := log.State()
	var previousN uint64
	var previousChain [sha256.Size]byte
	var anchor, unavailable error
	for i := range count {
		entry, _, err := self.entryAt(i)
		if err != nil {
			if errors.Is(err, ErrConfigEntryMalformed) {
				return &ConfigRunError{Reason: fmt.Sprintf("entry %d of the run does not parse", i)}
			}
			return err
		}
		chain, refusal := log.checkRunEntry(entry, i, previousN, previousChain)
		if refusal != nil {
			return refusal
		}
		if i == 0 && !bytes.Equal(entry.GetPrevChain(), state.chain[:]) {
			anchor = &ConfigRunError{N: 1, LocalChain: state.chain, HasLocalChain: true, Reason: "prev_chain is not this log's A_n"}
		}
		previousN, previousChain = entry.GetN(), chain
		if entry.GetKind() != bridge.AuthEntryKindBase || unavailable != nil {
			continue
		}
		_, header, err := configParseBase(entry)
		if err == nil && len(header.GetRowsSha256()) == sha256.Size {
			if _, err := self.findRows(header.GetRowsSha256()); err != nil {
				unavailable = fmt.Errorf("%w: base %d: %w", ErrConfigRowsUnavailable, entry.GetN(), err)
			}
		}
	}
	if anchor != nil {
		return anchor
	}
	if unavailable != nil {
		return unavailable
	}
	testHookBarrier("config.run.checked", log.networkId.String())
	for i := range count {
		entry, body, err := self.entryAt(i)
		if err != nil {
			return err
		}
		if _, err := log.applyEntry(entry, body, self); err != nil {
			return err
		}
	}
	return nil
}
