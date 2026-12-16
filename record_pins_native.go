//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bufio"
	"encoding/json"
	"fmt"
	"iter"
	"maps"
)

// Use streaming only for the built-in durable sealed files. Hosts, wrappers,
// memory stores and scratch keep their existing read and write boundaries.
func recordPinsOnDisk(store SidecarStore) bool {
	sealed, ok := store.(*sealedStore)
	if !ok || sealed == nil || sealed.scratch || sealed.instance == nil {
		return false
	}
	backend, ok := sealed.instance.backend.(*osStoreBackend)
	return ok && backend != nil
}

// Only the built-in durable file writer joins successive writes into the same sealed chunks.
// Never retry a failed stream.
func writeRecordPinsNative(store SidecarStore, logId Id, pins *recordPins) (bool, error) {
	if !recordPinsOnDisk(store) {
		return false, nil
	}
	return true, writeRecordPinRows(store, logId, maps.All(pins.streamVersions), maps.All(pins.writerHeads))
}

// The v1 object in field order. Only its framing is written by hand. Marshal each id and
// typed row as in recordPinDocument, retaining neither an array of rows nor the entire encoding.
func writeRecordPinRows(store SidecarStore, logId Id, streams iter.Seq2[Id, uint64], writers iter.Seq2[Id, RecordChainHead]) error {
	return writeRecordPinDocument(store, logId, func(out *bufio.Writer, id []byte) error {
		return encodeRecordPinRows(out, id, streams, writers)
	})
}

// A failed iterator must be able to veto Commit even after a successful flush.
func writeRecordPinDocument(store SidecarStore, logId Id, encode func(*bufio.Writer, []byte) error) error {
	id, err := json.Marshal(logId)
	if err != nil {
		return err
	}
	file, err := store.Create(recordPinName(logId))
	if err != nil {
		return err
	}
	defer file.Close()
	out := bufio.NewWriterSize(file, 4096)
	if err := encode(out, id); err != nil {
		return err
	}
	return file.Commit()
}

// Also reproduces the recognized prefix when a cold read needs the complete decoder.
func encodeRecordPinRows(out *bufio.Writer, id []byte, streams iter.Seq2[Id, uint64], writers iter.Seq2[Id, RecordChainHead]) error {
	if _, err := fmt.Fprintf(out, `{"version":%d,"log_id":%s,"streams":`, recordPinVersion, id); err != nil {
		return err
	}
	if err := writeRecordPinArray(out, streams, func(id Id, version uint64) ([]byte, error) {
		return json.Marshal(&recordPinStream{SidecarId: id, Version: version})
	}); err != nil {
		return err
	}
	if _, err := out.WriteString(`,"writers":`); err != nil {
		return err
	}
	if err := writeRecordPinArray(out, writers, func(id Id, head RecordChainHead) ([]byte, error) {
		return json.Marshal(&recordPinWriterHead{SidecarId: id, Seq: head.Seq, Leaf: head.Leaf[:]})
	}); err != nil {
		return err
	}
	if err := out.WriteByte('}'); err != nil {
		return err
	}
	return out.Flush()
}

// The old document appended to nil slices. A section with no rows was JSON null.
// Range in caller order and stop the iterator at the first error.
func writeRecordPinArray[V any](out *bufio.Writer, rows iter.Seq2[Id, V], marshal func(Id, V) ([]byte, error)) error {
	delimiter := byte('[')
	for key, value := range rows {
		data, err := marshal(key, value)
		if err != nil {
			return err
		}
		if err := out.WriteByte(delimiter); err != nil {
			return err
		}
		if _, err := out.Write(data); err != nil {
			return err
		}
		delimiter = ','
	}
	if delimiter == '[' {
		_, err := out.WriteString("null")
		return err
	}
	return out.WriteByte(']')
}
