//go:build linux && ur_enclave

// The guest's TEE quotes on the enclave's leg (enclave_guest.go's EnclaveGuestQuoter; DESIGN-COMPUTE §11.3's EPC-2):
// configfs-tsm first, the kernel's one interface for both TEEs since Linux 6.7, which ur-enclave's Debian 13 kernel
// and AWS's Ubuntu 24.04 have; and, on a kernel without it, SEV-SNP's /dev/sev-guest extended report, through the
// ioctl ABI go-sev-guest's linuxabi describes (vendored, CONTRACTS C-28). Mainline Linux gives TDX quotes through
// configfs-tsm alone (its /dev/tdx_guest makes TD reports, not quotes), so a TDX guest without configfs-tsm refuses
// rather than ask a device for what it does not give.
//
// The extended report's certificate buffer starts at one page and grows to what the host asks, within the evidence
// bound; the kernel writes only within the buffers given, which stay reachable until the call returns.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"

	sevabi "github.com/google/go-sev-guest/abi"
	sevlinuxabi "github.com/google/go-sev-guest/client/linuxabi"
	"golang.org/x/sys/unix"
)

// SEV-SNP's provider name as configfs-tsm gives it, which the device path gives too, and the VMPL the report is asked at:
// 0, the only one §5.3 passes. Identifiers of the kernel's and the ABI's.
const (
	enclaveGuestProviderSnp = "sev_guest"
	enclaveGuestSnpVmpl     = 0
)

// Gives the guest this leg's quoter.
func init() {
	enclaveGuestBuildQuoter = func(settings *EnclaveGuestSettings) EnclaveGuestQuoter {
		return &enclaveGuestTeeQuoter{settings: settings}
	}
}

// configfs-tsm where the kernel has it, else the SEV-SNP device. Safe for concurrent use.
type enclaveGuestTeeQuoter struct {
	settings *EnclaveGuestSettings
}

// See EnclaveGuestQuoter.
func (self *enclaveGuestTeeQuoter) Quote(ctx context.Context, reportData [attestReportDataByteCount]byte) (*EnclaveGuestQuote, error) {
	if info, err := os.Stat(self.settings.ConfigfsTsmPath); err == nil && info.IsDir() {
		configfs := &EnclaveGuestConfigfsQuoter{
			Configfs: &EnclaveGuestConfigfsDirectory{Path: self.settings.ConfigfsTsmPath},
			Settings: self.settings,
		}
		return configfs.Quote(ctx, reportData)
	}
	if _, err := os.Stat(self.settings.SevGuestDevicePath); err == nil {
		return self.snpExtendedReport(reportData)
	}
	if _, err := os.Stat(self.settings.TdxGuestDevicePath); err == nil {
		return nil, fmt.Errorf("%w: a TDX guest without configfs-tsm, whose device gives no quote", ErrEnclaveGuestQuote)
	}
	return nil, fmt.Errorf("%w: no configfs-tsm and no TEE guest device", ErrEnclaveGuestQuote)
}

// SNP_GET_EXT_REPORT on the device: the report and the host's certificate table, asked again once with the buffer the
// host names where the first was too small.
func (self *enclaveGuestTeeQuoter) snpExtendedReport(reportData [attestReportDataByteCount]byte) (*EnclaveGuestQuote, error) {
	device, err := os.OpenFile(self.settings.SevGuestDevicePath, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveGuestQuote, err)
	}
	defer device.Close()
	certsByteCount := uint32(max(self.settings.SnpCertificateTableFirstByteCount, 0))
	for attempt := 0; attempt < 2; attempt += 1 {
		if self.settings.Formats.EvidenceMaxByteCount < int(certsByteCount) {
			return nil, fmt.Errorf("%w: a certificate table of %d bytes", ErrEnclaveGuestQuote, certsByteCount)
		}
		request := &sevlinuxabi.SnpExtendedReportReq{
			Data:        sevlinuxabi.SnpReportReqABI{ReportData: reportData, Vmpl: enclaveGuestSnpVmpl},
			Certs:       make([]byte, certsByteCount),
			CertsLength: certsByteCount,
		}
		response := &sevlinuxabi.SnpReportRespABI{}
		guestRequest := &sevlinuxabi.SnpUserGuestRequest{ReqData: request, RespData: response}
		conversion := guestRequest.ABI()
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, device.Fd(), uintptr(sevlinuxabi.IocSnpGetExtendedReport), uintptr(conversion.Pointer()))
		finishErr := conversion.Finish(guestRequest)
		runtime.KeepAlive(request)
		runtime.KeepAlive(response)
		runtime.KeepAlive(conversion)
		if errno == unix.EINVAL && request.CertsLength > certsByteCount && attempt == 0 {
			// the host's table is larger: ask once more with the size it named
			certsByteCount = request.CertsLength
			continue
		}
		if errno != 0 {
			return nil, fmt.Errorf("%w: SNP_GET_EXT_REPORT: %w (firmware error %#x)", ErrEnclaveGuestQuote, errno, guestRequest.FwErr)
		}
		if finishErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrEnclaveGuestQuote, finishErr)
		}
		if int(response.ReportSize) < sevabi.ReportSize || len(response.Data) < sevabi.ReportSize {
			return nil, fmt.Errorf("%w: a report of %d bytes", ErrEnclaveGuestQuote, response.ReportSize)
		}
		report := make([]byte, sevabi.ReportSize)
		copy(report, response.Data[:sevabi.ReportSize])
		certificateTable := make([]byte, min(request.CertsLength, certsByteCount))
		copy(certificateTable, request.Certs)
		return &EnclaveGuestQuote{Provider: enclaveGuestProviderSnp, Evidence: report, CertificateTable: certificateTable}, nil
	}
	return nil, errors.Join(ErrEnclaveGuestQuote, errors.New("the host asked for a certificate table twice"))
}
