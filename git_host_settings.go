//go:build !ios_extension

// The outside git hosts' settings (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decision 1146).

package sidecar

import (
	"runtime"
	"time"
)

// What bounds the bundled git's work with an outside host. Everything a host sends is untrusted, so each part of it
// has its own bound here.
type GitHostSettings struct {
	// The longest address taken from a person or an agent, and the longest path in one.
	AddressByteCount int
	PathByteCount    int
	// The most parts of a path, and the longest part.
	PathPartCount     int
	PathPartByteCount int

	// The most repositories, and the most hosts a person confirmed, one member's list keeps.
	RepositoryCount int
	HostCount       int

	// Whether a run that has read anything untrusted asks the person before it opens a repository it hasn't opened yet,
	// although the repository is on their list (Q-GITH-1).
	AskAgainInTaintedRun bool

	// From the first dialed byte until the host has taken the key.
	ConnectTimeout time.Duration
	// The longest a host may send nothing while a transfer runs.
	IdleTimeout time.Duration
	// The most refs a host may list, and their bytes.
	RefCount     int
	RefByteCount int64
	// The most bytes one transfer brings, counted as they arrive, and the most commits a fetch says are here already.
	TransferByteCount int64
	HaveCount         int
	// The most objects a fetched pack holds, the most ids its history names, and the most bytes read to index it.
	PackObjectCount   int
	NamedObjectCount  int
	PackWorkByteCount int64
	// The most of a host's own messages an answer quotes.
	MessageByteCount int

	// The most refs one push updates, and the commits and files its card names; the longest of an agent's texts there.
	PushRefCount      int
	PushCommitCount   int
	PushFileCount     int
	PushLineByteCount int
}

func DefaultGitHostSettings() *GitHostSettings {
	settings := &GitHostSettings{
		AddressByteCount:     1024,
		PathByteCount:        512,
		PathPartCount:        20,
		PathPartByteCount:    255,
		RepositoryCount:      1000,
		HostCount:            100,
		AskAgainInTaintedRun: true,
		ConnectTimeout:       30 * time.Second,
		IdleTimeout:          2 * time.Minute,
		RefCount:             200 * 1000,
		RefByteCount:         32 * 1024 * 1024,
		TransferByteCount:    1024 * 1024 * 1024,
		HaveCount:            200,
		PackObjectCount:      2_000_000,
		NamedObjectCount:     4_000_000,
		PackWorkByteCount:    32 * 1024 * 1024 * 1024,
		MessageByteCount:     2 * 1024,
		PushRefCount:         50,
		PushCommitCount:      20,
		PushFileCount:        10,
		PushLineByteCount:    200,
	}
	if runtime.GOOS == "ios" || runtime.GOOS == "android" {
		settings.TransferByteCount = 256 * 1024 * 1024
		settings.PackObjectCount, settings.NamedObjectCount = 500_000, 1_000_000
		settings.PackWorkByteCount = 8 * 1024 * 1024 * 1024
	}
	return settings
}
