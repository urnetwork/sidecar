//go:build !ios_extension && !sidecar_http

// The guest's quote from Google Cloud's Shielded VM vTPM (DESIGN-COMPUTE §11.3's Evidence row and §11.7's Google Cloud
// SEV-SNP paragraph; QD-1667, QD-2043), which stands beside the SEV-SNP report in one evidence answer
// (EnclaveEvidenceAnswer.vtpm_quote) and which the device checks with attest_gce_vtpm.go:
//
//	key      the attestation key Google certifies for the VM: its certificate and its template in the vTPM's NV
//	         indexes, read with owner authorization, the key itself made again from the template as a primary of the
//	         endorsement hierarchy, and used only where it is a restricted signing key of this TPM whose public key is
//	         the certificate's. ECDSA P-256's is taken before RSA's, whose certificate and signature are larger
//	quote    TPM2_Quote over the device's nonce and the SHA-256 bank's VtpmPcrs, and the PCRs' values, whose digest must
//	         be the quote's own, so no value read before or after another boot event is ever sent beside it
//	binding  the boot's one extend of PCR 15 with SHA-256(H) comes before (enclave_guest_cloud.go's bindGcpSnp), and that
//	         boot's is the only quote: no later challenge reads the vTPM
//
// The NV indexes are the ones Google's own go-tpm-tools reads, never checked against a live VM here: another layout
// gives no certificate and so no answer. The certificate's chain is not in the vTPM, so none is sent; the device holds
// Google's certificates from the release's signed measurements (cloud_release_measurements.go).

package sidecar

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/urnetwork/sidecar/protocol"
)

// The most PCRs one TPM2_PCR_Read answers, TPM 2.0's TPML_DIGEST bound: an identifier of the protocol's.
const enclaveVtpmPcrReadCount = 8

// One of Google's attestation keys in a Shielded VM's vTPM: the NV indexes of its certificate, DER, and its template, a
// TPMT_PUBLIC.
type enclaveGceAttestationKey struct {
	name        string
	certificate tpm2.TPMHandle
	template    tpm2.TPMHandle
}

// Google's two attestation keys, the smaller first: identifiers of Google's vTPM, not settings.
func enclaveGceAttestationKeys() []*enclaveGceAttestationKey {
	return []*enclaveGceAttestationKey{
		{name: "ECDSA P-256", certificate: 0x01c10002, template: 0x01c10003},
		{name: "RSA", certificate: 0x01c10000, template: 0x01c10001},
	}
}

// A vTPM device opened at its first command, so a boot that never quotes one needs none: a TDX VM's. Commands go one at
// a time, as a device file takes them. Safe for concurrent use.
type EnclaveGuestVtpmDevice struct {
	open func() (transport.TPMCloser, error)

	stateLock sync.Mutex
	device    transport.TPMCloser
}

// A device that open opens when it is first used, the image's linuxtpm.Open of VtpmDevicePath.
func NewEnclaveGuestVtpmDevice(open func() (transport.TPMCloser, error)) *EnclaveGuestVtpmDevice {
	return &EnclaveGuestVtpmDevice{open: open}
}

// See transport.TPM.
func (self *EnclaveGuestVtpmDevice) Send(command []byte) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.device == nil {
		if self.open == nil {
			return nil, errors.New("no vTPM device")
		}
		device, err := self.open()
		if err != nil {
			return nil, fmt.Errorf("the vTPM device: %w", err)
		}
		self.device = device
	}
	return self.device.Send(command)
}

// Quotes tpm's PCRs over nonce under Google's attestation key, per the file header.
func quoteEnclaveGceVtpm(tpm transport.TPM, nonce []byte, settings *EnclaveGuestCloudSettings, formats *EnclaveFormatSettings) (*protocol.EnclaveVtpmQuote, error) {
	if tpm == nil {
		return nil, errors.New("Google SEV-SNP requires a Shielded VM vTPM")
	}
	var failures []error
	for _, key := range enclaveGceAttestationKeys() {
		quote, err := key.quote(tpm, nonce, settings)
		if err == nil {
			if err := checkEnclaveVtpmQuote(quote, formats); err != nil {
				return nil, err
			}
			return quote, nil
		}
		failures = append(failures, fmt.Errorf("the %s attestation key: %w", key.name, err))
	}
	return nil, errors.Join(failures...)
}

// One key's quote.
func (self *enclaveGceAttestationKey) quote(tpm transport.TPM, nonce []byte, settings *EnclaveGuestCloudSettings) (*protocol.EnclaveVtpmQuote, error) {
	certificateDer, err := readEnclaveVtpmNv(tpm, self.certificate, settings)
	if err != nil {
		return nil, fmt.Errorf("its certificate: %w", err)
	}
	certificate, err := x509.ParseCertificate(certificateDer)
	if err != nil {
		return nil, fmt.Errorf("its certificate: %w", err)
	}
	templateBytes, err := readEnclaveVtpmNv(tpm, self.template, settings)
	if err != nil {
		return nil, fmt.Errorf("its template: %w", err)
	}
	template, err := tpm2.Unmarshal[tpm2.TPMTPublic](templateBytes)
	if err != nil {
		return nil, fmt.Errorf("its template: %w", err)
	}
	// a key that signs what it is handed would sign a forged quote as readily as the TPM's own
	if attributes := template.ObjectAttributes; !attributes.Restricted || !attributes.SignEncrypt || attributes.Decrypt || !attributes.FixedTPM {
		return nil, errors.New("its template is no restricted signing key of this TPM")
	}
	created, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHEndorsement, Auth: tpm2.PasswordAuth(nil)},
		InPublic:      tpm2.New2B(*template),
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("making it: %w", err)
	}
	defer func() {
		// the handle is this VM's alone and gone at its next boot, so a flush that fails costs one slot
		tpm2.FlushContext{FlushHandle: created.ObjectHandle}.Execute(tpm)
	}()
	public, err := created.OutPublic.Contents()
	if err != nil {
		return nil, fmt.Errorf("its public key: %w", err)
	}
	publicKey, err := tpm2.Pub(*public)
	if err != nil {
		return nil, fmt.Errorf("its public key: %w", err)
	}
	if certified, ok := certificate.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !certified.Equal(publicKey) {
		return nil, errors.New("its certificate names another key")
	}

	quoted, err := tpm2.Quote{
		SignHandle:     tpm2.AuthHandle{Handle: created.ObjectHandle, Name: created.Name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: nonce},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect:      enclaveVtpmSelection(settings.VtpmPcrs),
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("its quote: %w", err)
	}
	pcrs, err := readEnclaveVtpmPcrs(tpm, settings.VtpmPcrs)
	if err != nil {
		return nil, err
	}
	attest, err := quoted.Quoted.Contents()
	if err != nil {
		return nil, fmt.Errorf("its quote: %w", err)
	}
	info, err := attest.Attested.Quote()
	if err != nil {
		return nil, fmt.Errorf("its quote: %w", err)
	}
	values := sha256.New()
	for _, pcr := range pcrs {
		values.Write(pcr.GetValue())
	}
	if !slices.Equal(info.PCRDigest.Buffer, values.Sum(nil)) {
		return nil, errors.New("the PCRs read are not the ones quoted")
	}
	return &protocol.EnclaveVtpmQuote{
		AkCertificate: certificateDer,
		Attest:        quoted.Quoted.Bytes(),
		Signature:     tpm2.Marshal(quoted.Signature),
		Pcrs:          pcrs,
	}, nil
}

// The SHA-256 bank's selection of indexes.
func enclaveVtpmSelection(indexes []uint32) tpm2.TPMLPCRSelection {
	selected := []uint{}
	for _, index := range indexes {
		selected = append(selected, uint(index))
	}
	return tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(selected...)},
	}}
}

// The SHA-256 values of indexes, ascending, a TPM2_PCR_Read at a time.
func readEnclaveVtpmPcrs(tpm transport.TPM, indexes []uint32) ([]*protocol.EnclaveVtpmPcr, error) {
	sorted := slices.Clone(indexes)
	slices.Sort(sorted)
	pcrs := []*protocol.EnclaveVtpmPcr{}
	for chunk := range slices.Chunk(slices.Compact(sorted), enclaveVtpmPcrReadCount) {
		selection := enclaveVtpmSelection(chunk)
		read, err := tpm2.PCRRead{PCRSelectionIn: selection}.Execute(tpm)
		if err != nil {
			return nil, fmt.Errorf("reading the PCRs: %w", err)
		}
		// a TPM answers fewer where it holds fewer, which leaves the quote's own set unknown
		if out := read.PCRSelectionOut.PCRSelections; len(out) != 1 || out[0].Hash != tpm2.TPMAlgSHA256 ||
			!slices.Equal(attestVtpmSelection(out[0].PCRSelect), attestVtpmSelection(selection.PCRSelections[0].PCRSelect)) ||
			len(read.PCRValues.Digests) != len(chunk) {
			return nil, errors.New("the vTPM does not hold the PCRs asked of its SHA-256 bank")
		}
		for i, index := range chunk {
			pcrs = append(pcrs, &protocol.EnclaveVtpmPcr{Index: index, Value: slices.Clone(read.PCRValues.Digests[i].Buffer)})
		}
	}
	return pcrs, nil
}

// The NV index's bytes, VtpmNvReadByteCount a command, refused empty or past VtpmNvMaxByteCount.
func readEnclaveVtpmNv(tpm transport.TPM, index tpm2.TPMHandle, settings *EnclaveGuestCloudSettings) ([]byte, error) {
	read, err := tpm2.NVReadPublic{NVIndex: index}.Execute(tpm)
	if err != nil {
		return nil, err
	}
	public, err := read.NVPublic.Contents()
	if err != nil {
		return nil, err
	}
	byteCount := int(public.DataSize)
	if public.NVIndex != index || byteCount == 0 || settings.VtpmNvMaxByteCount < byteCount || settings.VtpmNvReadByteCount <= 0 {
		return nil, fmt.Errorf("an NV index of %d bytes, outside 1 to %d", byteCount, settings.VtpmNvMaxByteCount)
	}
	data := make([]byte, 0, byteCount)
	for len(data) < byteCount {
		part, err := tpm2.NVRead{
			AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: index, Name: read.NVName},
			Size:       uint16(min(settings.VtpmNvReadByteCount, byteCount-len(data))),
			Offset:     uint16(len(data)),
		}.Execute(tpm)
		if err != nil {
			return nil, err
		}
		if len(part.Data.Buffer) == 0 || byteCount < len(data)+len(part.Data.Buffer) {
			return nil, errors.New("an NV read of another size than asked")
		}
		data = append(data, part.Data.Buffer...)
	}
	return data, nil
}
