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

	// The longest file or text a person's own SSH key is read from, and the shortest RSA key taken.
	KeyByteCount int
	RsaBitCount  int

	// The most repositories, and the most hosts a person confirmed, one member's list keeps; the most keys confirmed for
	// one host; and the longest row.
	RepositoryCount int
	HostCount       int
	HostPinCount    int
	RowByteCount    int
	// The most of a person's SSH keys, the longest name of one, and the longest name and email of the person themselves.
	KeyCount            int
	KeyNameByteCount    int
	PersonNameByteCount int
	// How often a change that lost to another device's is decided again.
	WriteRetryCount int

	// The longest name of a repository in URnetwork, and the most bytes a person's names take together.
	RepositoryNameByteCount  int
	RepositoryNamesByteCount int
	// How long a name one device began a repository with is that device's alone, and when one that nothing was made for
	// is given up.
	RepositoryMakeWindow   time.Duration
	RepositoryGiveUpWindow time.Duration

	// Whether a run that has read anything untrusted asks the person before it opens a repository it hasn't opened yet,
	// although the repository is on their list (Q-GITH-1).
	AskAgainInTaintedRun bool

	// From the first dialed byte until the host has taken the key.
	ConnectTimeout time.Duration
	// The longest a host may send nothing while a transfer runs, and the longest one session may take, whatever it sends.
	IdleTimeout    time.Duration
	SessionTimeout time.Duration
	// The most refs a host may list, and their bytes; the most bytes in which it says what it can do.
	RefCount            int
	RefByteCount        int64
	CapabilityByteCount int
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
	PushAttemptCount  int
	PushCommitCount   int
	PushFileCount     int
	PushLineByteCount int

	// What a person's cloud computers ask their devices for (git_host_cloud.go): the most devices one ask goes to, how
	// long they have to answer, and how long the person's yes to a waiting repository gives one to come online.
	CloudDeviceCount   int
	CloudAnswerTimeout time.Duration
	CloudWakeTimeout   time.Duration
	// The most asks and the most signatures one of them gets from a device in a window, and the most signatures for
	// one approved push, whose sending may be tried again.
	CloudAskCount      int
	CloudSignCount     int
	CloudWindow        time.Duration
	CloudPushSignCount int
}

// The bounds used when none are set.
func DefaultGitHostSettings() *GitHostSettings {
	settings := &GitHostSettings{
		AddressByteCount:         1024,
		PathByteCount:            512,
		PathPartCount:            20,
		PathPartByteCount:        255,
		KeyByteCount:             16 * 1024,
		RsaBitCount:              3072,
		RepositoryCount:          1000,
		HostCount:                100,
		HostPinCount:             8,
		RowByteCount:             16 * 1024,
		KeyCount:                 16,
		KeyNameByteCount:         64,
		PersonNameByteCount:      254,
		WriteRetryCount:          3,
		RepositoryNameByteCount:  100,
		RepositoryNamesByteCount: 512 * 1024,
		RepositoryMakeWindow:     10 * time.Minute,
		RepositoryGiveUpWindow:   24 * time.Hour,
		AskAgainInTaintedRun:     true,
		ConnectTimeout:           30 * time.Second,
		IdleTimeout:              2 * time.Minute,
		SessionTimeout:           2 * time.Hour,
		RefCount:                 200 * 1000,
		RefByteCount:             32 * 1024 * 1024,
		CapabilityByteCount:      64 * 1024,
		TransferByteCount:        1024 * 1024 * 1024,
		HaveCount:                200,
		PackObjectCount:          2_000_000,
		NamedObjectCount:         4_000_000,
		PackWorkByteCount:        32 * 1024 * 1024 * 1024,
		MessageByteCount:         2 * 1024,
		PushRefCount:             50,
		PushAttemptCount:         20,
		PushCommitCount:          20,
		PushFileCount:            10,
		PushLineByteCount:        200,
		CloudDeviceCount:         16,
		CloudAnswerTimeout:       15 * time.Second,
		CloudWakeTimeout:         30 * time.Second,
		CloudAskCount:            600,
		CloudSignCount:           120,
		CloudWindow:              10 * time.Minute,
		CloudPushSignCount:       3,
	}
	if runtime.GOOS == "ios" || runtime.GOOS == "android" {
		settings.TransferByteCount = 256 * 1024 * 1024
		settings.PackObjectCount, settings.NamedObjectCount = 500_000, 1_000_000
		settings.PackWorkByteCount = 8 * 1024 * 1024 * 1024
	}
	return settings
}
