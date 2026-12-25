//go:build !ios_extension && !sidecar_http

// The bounds of an import's rooms, their wire, its snapshot and its kept setups, as every build's settings name them; a
// browser's hosts no import and reads none.
package sidecar

import "time"

// The bounds of the owner's side.
type ProgramImportRoomsSettings struct {
	Wire  *ProgramImportWireSettings
	Layer *ProgramImportLayerSettings
	// How long a started enclave's room may take to answer its first call, and the pause between tries.
	ReachTimeout  time.Duration
	RetryInterval time.Duration
	// How long a restore may take beside ReachTimeout. A setup has the minutes its values name for all its steps.
	StepTimeout time.Duration
	// The most the sealed files of an import come to on the wire.
	ConfigurationMaxByteCount int64
	// The most bytes this device's record of one import's enclave takes. A larger one is damaged.
	RecordMaxByteCount int64
}

// The defaults: §43.7's snapshot, and a room that answers within its enclave's own start.
func DefaultProgramImportRoomsSettings() *ProgramImportRoomsSettings {
	return &ProgramImportRoomsSettings{
		Wire: DefaultProgramImportWireSettings(), Layer: DefaultProgramImportLayerSettings(), ReachTimeout: 2 * time.Minute, RetryInterval: 2 * time.Second,
		StepTimeout: 20 * time.Minute, ConfigurationMaxByteCount: 128 * 1024 * 1024, RecordMaxByteCount: 1024 * 1024,
	}
}

// The bounds of a room's streams.
type ProgramImportWireSettings struct {
	// The most of a JSON frame, and the size of a part of a body.
	MessageMaxByteCount int
	PartByteCount       int
	// How often a side with nothing to say shows it is there, and how long the other waits without a word.
	AliveInterval  time.Duration
	SilenceTimeout time.Duration
	// The most questions of one link open at once: calls that wait for the person among them.
	AskMaxCount int
}

// The defaults: a reviewed pack's list of items and its trust files fit one message.
func DefaultProgramImportWireSettings() *ProgramImportWireSettings {
	return &ProgramImportWireSettings{MessageMaxByteCount: 8 * 1024 * 1024, PartByteCount: 32 * 1024, AliveInterval: 10 * time.Second, SilenceTimeout: 45 * time.Second,
		AskMaxCount: 64}
}

// The bounds of a snapshot.
type ProgramImportLayerSettings struct {
	// The most a packed snapshot holds (§43.7). An import past it is refused. Zero refuses every snapshot.
	PackedMaxByteCount int64
	// The most files one holds, and the most bytes they come to unpacked.
	EntryMaxCount        int
	UnpackedMaxByteCount int64
	// The zstd window one unpacks with at most.
	WindowMaxByteCount uint64
}

// The design's 2 GiB, and bounds on what it unpacks to that a toolchain stays far below.
func DefaultProgramImportLayerSettings() *ProgramImportLayerSettings {
	return &ProgramImportLayerSettings{PackedMaxByteCount: 2 * 1024 * 1024 * 1024, EntryMaxCount: 2_000_000,
		UnpackedMaxByteCount: 32 * 1024 * 1024 * 1024, WindowMaxByteCount: 64 * 1024 * 1024}
}

// The bounds of the kept setups.
type ProgramImportSetupSettings struct {
	// The most kept, the newest ones, and for how long. A failed one past either has no page any more.
	RecordMaxCount int
	RecordTimeout  time.Duration
	// The most bytes one takes.
	RecordMaxByteCount int64
}

// The defaults: readings, each a page's worth.
func DefaultProgramImportSetupSettings() *ProgramImportSetupSettings {
	return &ProgramImportSetupSettings{RecordMaxCount: 64, RecordTimeout: 30 * 24 * time.Hour, RecordMaxByteCount: 1024 * 1024}
}
