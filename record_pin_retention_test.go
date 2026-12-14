//go:build !js

package sidecar

import (
	"reflect"
	"testing"
)

// Every pass starts from the durable file. A longer alternate history must
// never become the reference point for the next read, even after a restart.
func TestRecordReaderRetainsConflictingWriterPin(t *testing.T) {
	logId, writer, other := Id{1}, Id{2}, Id{3}
	store := NewRecordChainStore(testRecordStore(t), other)
	head := func(seq uint64, leaf byte) RecordChainHead {
		return RecordChainHead{Seq: seq, Leaf: [32]byte{leaf}}
	}
	chain := func(leaves ...byte) *recordReadChain {
		c := newRecordReadChain()
		var prev [32]byte
		for i, leaf := range leaves {
			next := [32]byte{leaf}
			if verdict := c.add(uint64(i+1), prev, next); verdict.forked || verdict.gap {
				t.Fatal("fixture must be internally contiguous")
			}
			prev = next
		}
		return c
	}
	original := &recordPins{
		streamVersions: map[Id]uint64{writer: 5, other: 1},
		writerHeads:    map[Id]RecordChainHead{writer: head(2, 12), other: head(1, 31)},
	}
	if err := writeRecordPins(store, logId, original); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name    string
		offered *recordReadChain
		want    RecordChainHead
		alarm   SidecarRecordAlarm
	}{
		{"equal fork", chain(11, 22), head(2, 12), SidecarRecordAlarmChainFork},
		{"longer fork", chain(11, 22, 23), head(2, 12), SidecarRecordAlarmChainFork},
		{"repeated fork", chain(11, 22, 23), head(2, 12), SidecarRecordAlarmChainFork},
		{"shorter", chain(11), head(2, 12), SidecarRecordAlarmChainGap},
		{"absent", nil, head(2, 12), SidecarRecordAlarmChainGap},
		{"same head", chain(11, 12), head(2, 12), ""},
		{"matching extension", chain(11, 12, 13), head(3, 13), ""},
	} {
		prior, err := readRecordPins(store, logId)
		if err != nil {
			t.Fatal(err)
		}
		log := &recordReadLog{
			logId: logId, pins: prior,
			streamVersions: map[Id]uint64{writer: 4, other: 3},
			writerChains:   map[Id]*recordReadChain{other: chain(31, 32)},
		}
		if step.offered != nil {
			log.writerChains[writer] = step.offered
		}
		var alarms []SidecarRecordAlarm
		reader := &RecordReader{chain: store, alarm: func(alarm *RecordAlarm) {
			if alarm.LogId != logId || alarm.SidecarId == nil || *alarm.SidecarId != writer {
				t.Fatalf("%s: wrong alarm scope: %+v", step.name, alarm)
			}
			alarms = append(alarms, alarm.Reason)
		}}
		if err := reader.pin(log); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		var wantAlarms []SidecarRecordAlarm
		if step.alarm != "" {
			wantAlarms = append(wantAlarms, step.alarm)
		}
		if !reflect.DeepEqual(alarms, wantAlarms) {
			t.Fatalf("%s: alarms %v, want %v", step.name, alarms, wantAlarms)
		}
		want := &recordPins{
			streamVersions: map[Id]uint64{writer: 5, other: 3},
			writerHeads:    map[Id]RecordChainHead{writer: step.want, other: head(2, 32)},
		}
		durable, err := readRecordPins(store, logId)
		if err != nil || !reflect.DeepEqual(log.pins, want) || !reflect.DeepEqual(durable, want) {
			t.Fatalf("%s: warm %+v, durable %+v, want %+v, error %v", step.name, log.pins, durable, want, err)
		}
	}
}
