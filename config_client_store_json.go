package sidecar

import (
	"encoding/base64"
	"encoding/json"
	"io"
)

// Writes the existing authlog document one value at a time. Large values
// are byte strings, so the JSON base64 passes through the store's writer.
func writeConfigClientDocument(writer io.Writer, document *configClientDocument) error {
	stream := &configClientJSONWriter{writer: writer}
	stream.object(func(fields *configClientJSONFields) {
		fields.scalar("version", document.Version)
		fields.scalar("network_id", document.NetworkId)
		fields.bytes("signed_genesis", document.SignedGenesis)
		if document.Pin != nil {
			fields.scalar("pin", document.Pin)
		}
		if len(document.kept) != 0 {
			fields.field("entries")
			stream.array(len(document.kept), func(i int) {
				stream.bytes(document.kept[i].entryBytes)
			})
		} else {
			fields.byteList("entries", document.Entries)
		}
		if len(document.Rows) != 0 {
			fields.byteList("rows", document.Rows)
		}
		if len(document.SigningKeys) != 0 {
			fields.byteList("signing_keys", document.SigningKeys)
		}
		if len(document.VerifiedHeads) != 0 {
			fields.field("verified_heads")
			stream.array(len(document.VerifiedHeads), func(i int) {
				stream.head(document.VerifiedHeads[i])
			})
		}
		if document.AuthFeatures != 0 {
			fields.scalar("auth_features", document.AuthFeatures)
		}
		if len(document.LeftOut) != 0 {
			fields.scalar("left_out", document.LeftOut)
		}
		if len(document.Decided) != 0 {
			fields.scalar("decided", document.Decided)
		}
		if len(document.RulesTaken) != 0 {
			fields.bytes("rules_taken", document.RulesTaken)
		}
		if document.RefusedBase != nil {
			fields.scalar("refused_base", document.RefusedBase)
		}
		if document.Held != nil {
			fields.scalar("held", document.Held)
		}
	})
	return stream.err
}

// A stream that stops at its first error, including a short write.
type configClientJSONWriter struct {
	writer io.Writer
	err    error
}

// Checks short writes even from a writer that forgets to report an error.
func (self *configClientJSONWriter) Write(data []byte) (int, error) {
	if self.err != nil {
		return 0, self.err
	}
	n, err := self.writer.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	self.err = err
	return n, err
}

// Writes fixed JSON syntax only.
func (self *configClientJSONWriter) literal(text string) {
	if self.err == nil {
		_, self.err = self.Write([]byte(text))
	}
}

// Writes an object and its field separators.
func (self *configClientJSONWriter) object(writeFields func(*configClientJSONFields)) {
	self.literal("{")
	writeFields(&configClientJSONFields{stream: self})
	self.literal("}")
}

// Emits one element at a time and stops after the first write failure.
func (self *configClientJSONWriter) array(count int, writeElement func(int)) {
	self.literal("[")
	for i := 0; i < count && self.err == nil; i++ {
		if 0 < i {
			self.literal(",")
		}
		writeElement(i)
	}
	self.literal("]")
}

// Streams one byte string, retaining the distinction between null and empty.
func (self *configClientJSONWriter) bytes(value []byte) {
	if self.err != nil {
		return
	}
	if value == nil {
		self.literal("null")
		return
	}
	self.literal("\"")
	if self.err == nil {
		encoder := base64.NewEncoder(base64.StdEncoding, self)
		if _, self.err = encoder.Write(value); self.err == nil {
			self.err = encoder.Close()
		}
	}
	self.literal("\"")
}

// Writes the hashes and typed records of a verified config head.
func (self *configClientJSONWriter) head(head *configClientHeadRecord) {
	if head == nil {
		self.literal("null")
		return
	}
	self.object(func(fields *configClientJSONFields) {
		fields.bytes("config_head_sha256", head.ConfigHeadSha256)
		fields.scalar("config_version", head.ConfigVersion)
		fields.optionalBytes("settings", head.Settings)
		fields.optionalBytes("versioning_rules", head.VersioningRules)
		if head.RecoveryKnown {
			fields.scalar("recovery_known", true)
		}
		if len(head.recoveryBodies) > 0 {
			fields.field("recovery")
			self.literal("[")
			first := true
			for memberId, body := range head.recoveryBodies {
				if self.err != nil {
					break
				}
				if !first {
					self.literal(",")
				}
				first = false
				self.recovery(&configClientRecoveryRecord{MemberId: memberId, At: body.at, Type: body.kind, Body: body.body})
			}
			self.literal("]")
		} else if len(head.Recovery) != 0 {
			fields.field("recovery")
			self.array(len(head.Recovery), func(i int) {
				self.recovery(head.Recovery[i])
			})
		}
		fields.optionalBytes("settings_record_sha256", head.SettingsRecordSha256)
		fields.optionalBytes("versioning_rules_record_sha256", head.VersioningRulesRecordSha256)
		if head.RecordsKnown {
			fields.scalar("records_known", true)
		}
		fields.optionalBytes("base_chain", head.BaseChain)
		fields.optionalBytes("bridge_block_record_sha256", head.BridgeBlockRecordSha256)
		fields.optionalBytes("policy_sha256", head.PolicySha256)
		fields.optionalBytes("bridge_admin_sha256", head.BridgeAdminSha256)
	})
}

// Encodes one binding with its effective log position.
func (self *configClientJSONWriter) recovery(record *configClientRecoveryRecord) {
	if record == nil {
		self.literal("null")
		return
	}
	self.object(func(fields *configClientJSONFields) {
		fields.scalar("member_id", record.MemberId)
		fields.scalar("at", record.At)
		fields.scalar("type", record.Type)
		fields.bytes("body", record.Body)
	})
}

// The separator state for a single object.
type configClientJSONFields struct {
	stream *configClientJSONWriter
	wrote  bool
}

// Opens a field whose name is fixed by the authlog schema.
func (self *configClientJSONFields) field(name string) {
	if self.wrote {
		self.stream.literal(",")
	}
	self.wrote = true
	// All callers supply a fixed JSON field name.
	self.stream.literal("\"" + name + "\":")
}

// Uses the exact compact encoding of a bounded scalar or pin.
func (self *configClientJSONFields) scalar(name string, value any) {
	self.field(name)
	if self.stream.err != nil {
		return
	}
	data, err := json.Marshal(value)
	if err != nil {
		self.stream.err = err
		return
	}
	_, self.stream.err = self.stream.Write(data)
}

// Writes a required byte field, even when its value is nil.
func (self *configClientJSONFields) bytes(name string, value []byte) {
	self.field(name)
	self.stream.bytes(value)
}

// Matches the omitempty rule for a byte slice.
func (self *configClientJSONFields) optionalBytes(name string, value []byte) {
	if len(value) != 0 {
		self.bytes(name, value)
	}
}

// Writes a list of byte strings in its original order.
func (self *configClientJSONFields) byteList(name string, values [][]byte) {
	self.field(name)
	if values == nil {
		self.stream.literal("null")
		return
	}
	self.stream.array(len(values), func(i int) {
		self.stream.bytes(values[i])
	})
}
