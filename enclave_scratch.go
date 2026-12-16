//go:build !ios_extension && !sidecar_http

// The enclave's scratch volume (DESIGN-COMPUTE §11.9, §11.10; R-ENC-7, D-ENC-4; ENC-M14-11): the VM's disk, formatted at
// each incarnation by `ur enclave boot`, before any role starts, as dm-crypt over dm-integrity under two keys made in
// memory, and mounted as the containers' and the daemon's scratch.
//
//	integrity  dm-integrity, standalone and keyed: each sector's tag an HMAC-SHA256 under a key of its own, so a host that
//	           changes a block makes its read fail rather than lie. It authenticates each sector, not its age: a host
//	           that puts back a sector's earlier contents from the same incarnation is not detected, the residual the
//	           disclosure states, which the volume's one-incarnation life bounds
//	crypt      dm-crypt in plain mode over it, AES-XTS with a 512-bit key, no on-disk header: not LUKS, whose header a
//	           host can alter (Tinfoil's lesson, [Rpt:bb])
//	keys       drawn from crypto/rand, never written: each reaches its tool through a pipe, the crypt key on its stdin
//	           and the integrity key on descriptor 3 (/dev/fd/3), never in argv, the environment or a file, and is
//	           cleared once the volume is open. They die with the VM's memory, and the volume with them
//	file system ext4 on the crypt device, mounted nodev and nosuid where the containers' upper layers and the daemon's
//	           scratch live (EnclaveContainerSettings.ScratchPath beneath it)
//
// What lasts lives in EVS (R-ENC-7): the volume holds no key (the incarnation's keys stay in the daemon's memory) and
// nothing the next incarnation needs.
//
// The plan is data on every leg (TestEnclaveScratchPlan holds its commands); running it is the enclave leg's
// (enclave_scratch_linux.go: the commands as processes), a test's runner elsewhere. A room on a provider that gives no
// block device of the enclave's own, Cathedral's as offered, formats none: its disk is the provider's, encrypted under a
// key made at each start of the machine, as its disclosure says (§2.8, QD-1632). An EnclaveScratchVolume formats once.

package sidecar

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// The names the volume's device-mapper devices take, and the algorithms: identifiers of the tools' and the kernel's.
const (
	enclaveScratchIntegrityName = "ur-scratch-integrity"
	enclaveScratchCryptName     = "ur-scratch"
	enclaveScratchMapperPath    = "/dev/mapper/"
	enclaveScratchIntegrityAlg  = "hmac-sha256"
	enclaveScratchCipher        = "aes-xts-plain64"
	// The integrity key's descriptor in the tool's process, the first past stdin, stdout and stderr.
	enclaveScratchKeyDescriptor = 3
)

// Which key a command takes, and where.
type EnclaveScratchKey string

const (
	EnclaveScratchKeyNone      EnclaveScratchKey = ""
	EnclaveScratchKeyCrypt     EnclaveScratchKey = "crypt"
	EnclaveScratchKeyIntegrity EnclaveScratchKey = "integrity"
)

var (
	// A setting the volume cannot be made with: a relative path, a key size the algorithms do not take.
	ErrEnclaveScratchSettings = errors.New("invalid enclave scratch settings")
	// The volume could not be made: a command failed or timed out, or it was formatted already. No role starts.
	ErrEnclaveScratchFailed = errors.New("the enclave's scratch volume was not made")
	// This build formats no volume: only the enclave's (linux && ur_enclave) has a runner for it.
	ErrEnclaveScratchUnsupported = errors.New("this build formats no enclave scratch volume")
)

// The volume's settings (QD-702).
type EnclaveScratchSettings struct {
	// The VM's disk the provider gives the incarnation as scratch, which the image names (ENC-M14-16).
	DevicePath string
	// Where the volume is mounted: the parent of EnclaveContainerSettings.ScratchPath.
	MountPath string
	// The tools, in the image.
	IntegritySetupPath string
	CryptSetupPath     string
	MkfsPath           string
	MountCommandPath   string
	// The crypt key, AES-XTS's two 256-bit keys: 64 bytes.
	CryptKeyByteCount int
	// The integrity key, HMAC-SHA256's: 32 bytes.
	IntegrityKeyByteCount int
	// dm-integrity's sector size: 4096 bytes, the file system's block.
	SectorByteCount int
	// How long one command may take: 10 minutes, a format's wipe of 256 GiB, cpu-8's scratch (§11.5), on a slow disk.
	CommandTimeout time.Duration
	// The most of a tool's own words on a failure an error carries, in bytes: 512.
	CommandOutputMaxByteCount int
}

// The design's values.
func DefaultEnclaveScratchSettings() *EnclaveScratchSettings {
	return &EnclaveScratchSettings{
		DevicePath:                "/dev/disk/by-label/ur-scratch",
		MountPath:                 "/var/lib/ur/scratch",
		IntegritySetupPath:        "/usr/sbin/integritysetup",
		CryptSetupPath:            "/usr/sbin/cryptsetup",
		MkfsPath:                  "/usr/sbin/mkfs.ext4",
		MountCommandPath:          "/usr/bin/mount",
		CryptKeyByteCount:         64,
		IntegrityKeyByteCount:     32,
		SectorByteCount:           4096,
		CommandTimeout:            10 * time.Minute,
		CommandOutputMaxByteCount: 512,
	}
}

// The settings' checks.
func (self *EnclaveScratchSettings) check() error {
	for _, path := range []string{self.DevicePath, self.MountPath, self.IntegritySetupPath, self.CryptSetupPath, self.MkfsPath, self.MountCommandPath} {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("%w: a relative path", ErrEnclaveScratchSettings)
		}
	}
	switch {
	case self.CryptKeyByteCount != 32 && self.CryptKeyByteCount != 64:
		// AES-XTS takes two 128-bit or two 256-bit keys
		return fmt.Errorf("%w: a crypt key of %d bytes", ErrEnclaveScratchSettings, self.CryptKeyByteCount)
	case self.IntegrityKeyByteCount < 32:
		return fmt.Errorf("%w: an integrity key of %d bytes", ErrEnclaveScratchSettings, self.IntegrityKeyByteCount)
	case self.SectorByteCount < 512 || self.SectorByteCount&(self.SectorByteCount-1) != 0:
		return fmt.Errorf("%w: a sector of %d bytes", ErrEnclaveScratchSettings, self.SectorByteCount)
	}
	return nil
}

// One command of the plan: its argv, never holding a key, and which key reaches it how.
type EnclaveScratchCommand struct {
	Argv []string
	// The key on its stdin.
	StdinKey EnclaveScratchKey
	// The key on descriptor 3.
	DescriptorKey EnclaveScratchKey
}

// The volume's commands, in order.
type EnclaveScratchPlan struct {
	Commands []*EnclaveScratchCommand
	// The crypt device the file system is made on, and where it is mounted.
	CryptDevicePath string
	MountPath       string
}

// The plan settings give (the file header): format and open dm-integrity, open dm-crypt over it, make the file system
// and mount it.
func NewEnclaveScratchPlan(settings *EnclaveScratchSettings) (*EnclaveScratchPlan, error) {
	if settings == nil {
		return nil, fmt.Errorf("%w: no settings", ErrEnclaveScratchSettings)
	}
	if err := settings.check(); err != nil {
		return nil, err
	}
	integrityKeyFile := "/dev/fd/" + strconv.Itoa(enclaveScratchKeyDescriptor)
	integrityKeyArgs := []string{
		"--integrity", enclaveScratchIntegrityAlg,
		"--integrity-key-file", integrityKeyFile,
		"--integrity-key-size", strconv.Itoa(settings.IntegrityKeyByteCount),
	}
	integrityDevice := enclaveScratchMapperPath + enclaveScratchIntegrityName
	cryptDevice := enclaveScratchMapperPath + enclaveScratchCryptName
	command := func(argv ...string) *EnclaveScratchCommand {
		return &EnclaveScratchCommand{Argv: argv}
	}
	format := command(append([]string{settings.IntegritySetupPath, "format", settings.DevicePath, "--batch-mode",
		"--sector-size", strconv.Itoa(settings.SectorByteCount)}, integrityKeyArgs...)...)
	format.DescriptorKey = EnclaveScratchKeyIntegrity
	openIntegrity := command(append([]string{settings.IntegritySetupPath, "open", settings.DevicePath,
		enclaveScratchIntegrityName}, integrityKeyArgs...)...)
	openIntegrity.DescriptorKey = EnclaveScratchKeyIntegrity
	openCrypt := command(settings.CryptSetupPath, "open", "--type", "plain", "--cipher", enclaveScratchCipher,
		"--key-size", strconv.Itoa(8*settings.CryptKeyByteCount), "--hash", "plain", "--key-file", "-",
		"--keyfile-size", strconv.Itoa(settings.CryptKeyByteCount), "--sector-size", strconv.Itoa(settings.SectorByteCount),
		"--batch-mode", integrityDevice, enclaveScratchCryptName)
	openCrypt.StdinKey = EnclaveScratchKeyCrypt
	return &EnclaveScratchPlan{
		Commands: []*EnclaveScratchCommand{
			format,
			openIntegrity,
			openCrypt,
			command(settings.MkfsPath, "-q", "-F", cryptDevice),
			command(settings.MountCommandPath, "-o", "nodev,nosuid", cryptDevice, settings.MountPath),
		},
		CryptDevicePath: cryptDevice,
		MountPath:       settings.MountPath,
	}, nil
}

// Runs one command with its keys: stdin carries stdinKey and descriptor 3 descriptorKey, each nil for none. The enclave
// leg's runs the process; a test's records. Safe for concurrent use.
type EnclaveScratchRunner interface {
	Run(ctx context.Context, argv []string, stdinKey []byte, descriptorKey []byte) error
}

// The build's runner: the enclave's leg sets it (enclave_scratch_linux.go); nil elsewhere.
var enclaveScratchBuildRunner func(settings *EnclaveScratchSettings) EnclaveScratchRunner

// What NewEnclaveScratchVolume takes.
type EnclaveScratchVolumeArgs struct {
	// Nil is DefaultEnclaveScratchSettings.
	Settings *EnclaveScratchSettings
	// Nil is the build's, and on a build with none Format refuses (ErrEnclaveScratchUnsupported).
	Runner EnclaveScratchRunner
	// Nil is no logging.
	Log Logger
}

// See the file header.
type EnclaveScratchVolume struct {
	settings *EnclaveScratchSettings
	runner   EnclaveScratchRunner
	log      Logger

	stateLock sync.Mutex
	formatted bool
}

// A volume not yet formatted.
func NewEnclaveScratchVolume(args *EnclaveScratchVolumeArgs) *EnclaveScratchVolume {
	if args == nil {
		args = &EnclaveScratchVolumeArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveScratchSettings()
	}
	runner := args.Runner
	if runner == nil && enclaveScratchBuildRunner != nil {
		runner = enclaveScratchBuildRunner(settings)
	}
	return &EnclaveScratchVolume{settings: settings, runner: runner, log: loggerOrDefault(args.Log)}
}

// Formats the volume under two keys made here and mounts it, answering where; the keys are cleared before it answers,
// whatever came of it. Once an incarnation: a second call, or one after a failure, refuses (ErrEnclaveScratchFailed),
// since a half-made volume is not one to run on.
func (self *EnclaveScratchVolume) Format(ctx context.Context) (string, error) {
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		started := self.formatted
		self.formatted = true
		return started
	}()
	if started {
		return "", fmt.Errorf("%w: formatted once already", ErrEnclaveScratchFailed)
	}
	if self.runner == nil {
		return "", ErrEnclaveScratchUnsupported
	}
	plan, err := NewEnclaveScratchPlan(self.settings)
	if err != nil {
		return "", err
	}
	cryptKey := make([]byte, self.settings.CryptKeyByteCount)
	integrityKey := make([]byte, self.settings.IntegrityKeyByteCount)
	defer clear(cryptKey)
	defer clear(integrityKey)
	// never fails: since Go 1.24 a broken system generator crashes the program instead
	cryptorand.Read(cryptKey)
	cryptorand.Read(integrityKey)
	testHookSecret("enclave_scratch_crypt_key", cryptKey)
	testHookSecret("enclave_scratch_integrity_key", integrityKey)
	keyOf := func(key EnclaveScratchKey) []byte {
		switch key {
		case EnclaveScratchKeyCrypt:
			return cryptKey
		case EnclaveScratchKeyIntegrity:
			return integrityKey
		}
		return nil
	}
	for i, command := range plan.Commands {
		commandCtx, cancel := context.WithTimeout(ctx, self.settings.CommandTimeout)
		err := self.runner.Run(commandCtx, command.Argv, keyOf(command.StdinKey), keyOf(command.DescriptorKey))
		cancel()
		if err != nil {
			self.log.Errorf("[enclave]the scratch volume's step %d failed, so no role starts: %v", i+1, err)
			return "", fmt.Errorf("%w: step %d: %w", ErrEnclaveScratchFailed, i+1, err)
		}
	}
	return plan.MountPath, nil
}
