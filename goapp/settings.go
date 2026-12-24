package goapp

import "time"

// The driver's limits and choices. The formats' own numbers are constants beside their code.
type BuildSettings struct {
	// compiles that may run at once. A phone and ur.io have one engine and one core's worth of patience, so theirs is 1;
	// a desktop raises it to its cores. Values under 1 count as 1
	CompileMaxCount int
	// bytes of one source file, module files included; a longer one is refused
	SourceFileMaxByteCount int64
	// bytes of one downloaded module. Go's own limit is 500 MB, which a phone doesn't hold in memory
	ModuleMaxByteCount int64
	// bytes of a go.mod, a version's description or a record of the checksum database
	ModuleRecordMaxByteCount int64
	// downloads that may run at once. Values under 1 count as 1
	ModuleFetchMaxCount int
	// one download, from its request to its last byte
	ModuleFetchTimeout     time.Duration
	ModuleRedirectMaxCount int
	// what is kept of each of a native tool's two output streams
	ToolOutputMaxByteCount int
	// Go's public module proxy, which also mirrors the checksum database, so one host sees which modules are asked for
	ModuleProxyUrl string
	// the checksum database's keys in the form of golang.org/x/mod/sumdb/note: an Ed25519 one, which names the database,
	// and an ML-DSA-44 one that must have signed as well. An empty second key leaves the first alone
	ChecksumDbKey       string
	ChecksumDbSecondKey string
	// passed to the linker as -s and -w: a Go app has no debugger, and a panic's file and line stay
	StripSymbols bool
}

func DefaultBuildSettings() *BuildSettings {
	return &BuildSettings{
		CompileMaxCount:          1,
		SourceFileMaxByteCount:   32 * 1024 * 1024,
		ModuleMaxByteCount:       64 * 1024 * 1024,
		ModuleRecordMaxByteCount: 16 * 1024 * 1024,
		ModuleFetchMaxCount:      4,
		ModuleFetchTimeout:       2 * time.Minute,
		ModuleRedirectMaxCount:   5,
		ToolOutputMaxByteCount:   4 * 1024 * 1024,
		ModuleProxyUrl:           "https://proxy.golang.org",
		ChecksumDbKey:            checksumDbKey,
		ChecksumDbSecondKey:      checksumDbSecondKey,
		StripSymbols:             true,
	}
}
