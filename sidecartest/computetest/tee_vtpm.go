//go:build !js

// FakeVtpm, an SVSM vTPM's stand-in on FakeTeeEvidence (CTEST-M14-01; DESIGN-COMPUTE §11.3's EPC-1 third form on SEV-SNP,
// §11.7's step 6, §18's Attestation row): what a guest above an SVSM extends and quotes, and what a device binds the
// quote to the chip by, for ENC-M14-07's check. Every structure is TPM 2.0's, encoded by go-tpm, so a field-order mistake
// fails in its parser:
//
//	EK        an ECC P-256 storage key on TCG's reference endorsement key template, from the seed, whose public area
//	          (TPMT_PUBLIC) is the SVSM's service manifest for its vTPM
//	SVSM      SvsmReport: the SVSM's own SEV-SNP report, at VMPL 0, of the launch the vTPM runs in, its REPORT_DATA
//	          SHA-512(nonce ‖ the manifest), as the SVSM's attestation protocol answers for one service
//	AK        an ECC P-256 restricted signing key, from the seed, which signs quotes
//	PCRs      the SHA-256 bank's, VtpmPcrCount of them, each from zeros: ExtendPcr by a digest as it stands,
//	          ExtendPcrEvent by an event's data, its SHA-256 the digest
//	quote     Quote: TPMS_ATTEST of the PCRs asked, the caller's nonce as its qualifying data, and the AK's signature
//	          over it (TPMT_SIGNATURE, ECDSA over SHA-256), with the PCRs' values
//	credential
//	          ActivateCredential: what TPM2_ActivateCredential answers, the secret a device sealed to the EK for the AK's
//	          name (tpm2.CreateCredential), so only the vTPM holding both keys answers it; a quote alone does not tie the
//	          AK to the SVSM's EK
//
// Safe for concurrent use: the keys are fixed once made, and the PCRs live under stateLock.

package computetest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	sevabi "github.com/google/go-sev-guest/abi"
	"github.com/google/go-tpm/tpm2"
)

// The firmware version a quote names, and TPM 2.0's credential labels: identifiers.
const (
	fakeVtpmFirmwareVersion          = 1
	fakeVtpmCredentialIdentityLabel  = "IDENTITY"
	fakeVtpmCredentialStorageLabel   = "STORAGE"
	fakeVtpmCredentialIntegrityLabel = "INTEGRITY"
)

// A credential that is not for this vTPM: sealed to another endorsement key, for another attestation key's name, or
// changed on the way.
var ErrFakeVtpmCredential = errors.New("computetest: the vTPM does not hold that credential")

// What NewVtpm makes a vTPM of.
type FakeVtpmArgs struct {
	// Names the vTPM's keys among the fake's; empty is "default". Two vTPMs of one name hold the same keys, as one that
	// was restarted does, and each starts with its own PCRs at zero.
	Name string
	// The chip and family whose SVSM runs it, as FakeSnpReportArgs takes them, and the launch's MEASUREMENT, which
	// measures the SVSM: nil takes SnpImage("default").
	Chip        string
	Family      string
	Measurement *[sevabi.MeasurementSize]byte
	// The launch's HOST_DATA, as the SVSM's report carries it.
	HostData [sevabi.HostDataSize]byte
}

// See the file header.
type FakeVtpm struct {
	tee       *FakeTeeEvidence
	args      FakeVtpmArgs
	ekKey     *ecdh.PrivateKey
	ekPublic  *tpm2.TPMTPublic
	akKey     *ecdsa.PrivateKey
	akPublic  *tpm2.TPMTPublic
	createdAt time.Time

	stateLock sync.Mutex
	pcrs      [][sha256.Size]byte
}

// One PCR's value, as a quote's evidence carries it beside the quote.
type FakeVtpmPcr struct {
	Index uint
	Value [sha256.Size]byte
}

// A quote as TPM2_Quote answers it.
type FakeVtpmQuote struct {
	// TPMS_ATTEST, the bytes signed.
	Attest []byte
	// TPMT_SIGNATURE by the AK over SHA-256 of Attest.
	Signature []byte
	// The AK's public area, TPMT_PUBLIC.
	AttestationPublic []byte
	// The PCRs quoted, ascending.
	Pcrs []*FakeVtpmPcr
}

// A key's public area on template, its point the key's.
func fakeVtpmPublic(template tpm2.TPMTPublic, x []byte, y []byte) *tpm2.TPMTPublic {
	public := template
	public.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: x},
		Y: tpm2.TPM2BECCParameter{Buffer: y},
	})
	return &public
}

// A vTPM of args, its keys from the fake's seed and its PCRs at zero.
func (self *FakeTeeEvidence) NewVtpm(args *FakeVtpmArgs) (*FakeVtpm, error) {
	if args == nil {
		args = &FakeVtpmArgs{}
	}
	name := args.Name
	if name == "" {
		name = "default"
	}
	// the chip is made now, so an unknown family is refused here
	if _, err := self.snpChip(args.Chip, args.Family); err != nil {
		return nil, err
	}
	ekKey, err := fakeP256Key(self.seed, "tee vtpm "+name+" ek")
	if err != nil {
		return nil, err
	}
	akKey, err := fakeP256Key(self.seed, "tee vtpm "+name+" ak")
	if err != nil {
		return nil, err
	}
	ekEcdh, err := ekKey.ECDH()
	if err != nil {
		return nil, err
	}
	point := func(key *ecdsa.PrivateKey) ([]byte, []byte, error) {
		public, err := key.PublicKey.Bytes()
		if err != nil {
			return nil, nil, err
		}
		// an uncompressed point, 0x04 then x and y, 32 bytes each
		return public[1:33], public[33:65], nil
	}
	ekX, ekY, err := point(ekKey)
	if err != nil {
		return nil, err
	}
	akX, akY, err := point(akKey)
	if err != nil {
		return nil, err
	}
	akTemplate := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			NoDA:                true,
			Restricted:          true,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
		}),
	}
	return &FakeVtpm{
		tee:       self,
		args:      *args,
		ekKey:     ekEcdh,
		ekPublic:  fakeVtpmPublic(tpm2.ECCEKTemplate, ekX, ekY),
		akKey:     akKey,
		akPublic:  fakeVtpmPublic(akTemplate, akX, akY),
		createdAt: self.clock.Now(),
		pcrs:      make([][sha256.Size]byte, self.settings.VtpmPcrCount),
	}, nil
}

// The EK's public area, TPMT_PUBLIC: the manifest the SVSM's report binds.
func (self *FakeVtpm) EndorsementPublic() []byte {
	return tpm2.Marshal(*self.ekPublic)
}

// The AK's public area, TPMT_PUBLIC.
func (self *FakeVtpm) AttestationPublic() []byte {
	return tpm2.Marshal(*self.akPublic)
}

// The AK's name, which a device seals a credential for.
func (self *FakeVtpm) AttestationName() ([]byte, error) {
	name, err := tpm2.ObjectName(self.akPublic)
	if err != nil {
		return nil, err
	}
	return name.Buffer, nil
}

// Extends PCR index by digest as it stands: PCR = SHA-256(PCR ‖ digest).
func (self *FakeVtpm) ExtendPcr(index uint, digest [sha256.Size]byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if uint(len(self.pcrs)) <= index {
		return fmt.Errorf("%w: PCR %d", ErrFakeTeeInvalid, index)
	}
	self.pcrs[index] = sha256.Sum256(append(slices.Clone(self.pcrs[index][:]), digest[:]...))
	return nil
}

// Extends PCR index by an event's data, its SHA-256 the digest, as TPM2_PCR_Event does.
func (self *FakeVtpm) ExtendPcrEvent(index uint, eventData []byte) error {
	return self.ExtendPcr(index, sha256.Sum256(eventData))
}

// PCR index's value.
func (self *FakeVtpm) Pcr(index uint) ([sha256.Size]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if uint(len(self.pcrs)) <= index {
		return [sha256.Size]byte{}, fmt.Errorf("%w: PCR %d", ErrFakeTeeInvalid, index)
	}
	return self.pcrs[index], nil
}

// The SVSM's report for nonce: at VMPL 0 of the vTPM's launch, its REPORT_DATA SHA-512(nonce ‖ manifest), and the
// manifest, the EK's public area.
func (self *FakeVtpm) SvsmReport(nonce []byte, faults ...FakeTeeFault) (*FakeSnpReport, []byte, error) {
	manifest := self.EndorsementPublic()
	report, err := self.tee.SnpReport(&FakeSnpReportArgs{
		Chip:        self.args.Chip,
		Family:      self.args.Family,
		Measurement: self.args.Measurement,
		HostData:    self.args.HostData,
		ReportData:  sha512.Sum512(append(slices.Clone(nonce), manifest...)),
		Faults:      faults,
	})
	if err != nil {
		return nil, nil, err
	}
	return report, manifest, nil
}

// A quote over pcrs under nonce, TPM2_Quote's answer.
func (self *FakeVtpm) Quote(nonce []byte, pcrs ...uint) (*FakeVtpmQuote, error) {
	if len(pcrs) == 0 {
		return nil, fmt.Errorf("%w: a quote over no PCR", ErrFakeTeeInvalid)
	}
	selected := slices.Clone(pcrs)
	slices.Sort(selected)
	selected = slices.Compact(selected)
	values := []*FakeVtpmPcr{}
	digest := sha256.New()
	for _, index := range selected {
		value, err := self.Pcr(index)
		if err != nil {
			return nil, err
		}
		values = append(values, &FakeVtpmPcr{Index: index, Value: value})
		digest.Write(value[:])
	}
	name, err := self.AttestationName()
	if err != nil {
		return nil, err
	}
	attest := tpm2.Marshal(tpm2.TPMSAttest{
		Magic:           tpm2.TPMGeneratedValue,
		Type:            tpm2.TPMSTAttestQuote,
		QualifiedSigner: tpm2.TPM2BName{Buffer: fakeVtpmQualifiedName(name)},
		ExtraData:       tpm2.TPM2BData{Buffer: slices.Clone(nonce)},
		ClockInfo: tpm2.TPMSClockInfo{
			Clock:      uint64(self.tee.clock.Now().Sub(self.createdAt).Milliseconds()),
			ResetCount: 1,
			Safe:       true,
		},
		FirmwareVersion: fakeVtpmFirmwareVersion,
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
				Hash:      tpm2.TPMAlgSHA256,
				PCRSelect: tpm2.PCClientCompatible.PCRs(selected...),
			}}},
			PCRDigest: tpm2.TPM2BDigest{Buffer: digest.Sum(nil)},
		}),
	})
	attestSha256 := sha256.Sum256(attest)
	r, s, err := ecdsa.Sign(rand.Reader, self.akKey, attestSha256[:])
	if err != nil {
		return nil, err
	}
	signature := tpm2.Marshal(tpm2.TPMTSignature{
		SigAlg: tpm2.TPMAlgECDSA,
		Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{
			Hash:       tpm2.TPMAlgSHA256,
			SignatureR: tpm2.TPM2BECCParameter{Buffer: r.FillBytes(make([]byte, 32))},
			SignatureS: tpm2.TPM2BECCParameter{Buffer: s.FillBytes(make([]byte, 32))},
		}),
	})
	return &FakeVtpmQuote{Attest: attest, Signature: signature, AttestationPublic: self.AttestationPublic(), Pcrs: values}, nil
}

// The qualified name of a key of name directly under the endorsement hierarchy: the name algorithm, then SHA-256 of the
// hierarchy's handle and the name.
func fakeVtpmQualifiedName(name []byte) []byte {
	hash := sha256.New()
	hash.Write(tpm2.HandleName(tpm2.TPMRHEndorsement).Buffer)
	hash.Write(name)
	return hash.Sum(binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMAlgSHA256)))
}

// TPM2_ActivateCredential's answer: the secret in idObject (TPMS_ID_OBJECT's bytes) and encryptedSecret
// (TPMS_ECC_POINT's), as tpm2.CreateCredential makes them for the EK and the AK's name; ErrFakeVtpmCredential for any
// other EK or AK, or changed bytes.
func (self *FakeVtpm) ActivateCredential(idObject []byte, encryptedSecret []byte) ([]byte, error) {
	refused := func(what string) ([]byte, error) {
		return nil, fmt.Errorf("%w: %s", ErrFakeVtpmCredential, what)
	}
	point, err := tpm2.Unmarshal[tpm2.TPMSECCPoint](encryptedSecret)
	if err != nil {
		return refused("no ephemeral point")
	}
	if len(point.X.Buffer) != 32 || len(point.Y.Buffer) != 32 {
		return refused("an ephemeral point that is not P-256's")
	}
	ephemeral, err := ecdh.P256().NewPublicKey(slices.Concat([]byte{0x04}, point.X.Buffer, point.Y.Buffer))
	if err != nil {
		return refused("an ephemeral point off the curve")
	}
	shared, err := self.ekKey.ECDH(ephemeral)
	if err != nil {
		return refused("no shared secret")
	}
	ekPublic := self.ekKey.PublicKey().Bytes()
	nameHash, err := self.ekPublic.NameAlg.Hash()
	if err != nil {
		return nil, err
	}
	seed := tpm2.KDFe(nameHash, shared, fakeVtpmCredentialIdentityLabel, point.X.Buffer, ekPublic[1:33], nameHash.Size()*8)
	name, err := self.AttestationName()
	if err != nil {
		return nil, err
	}
	// TPMS_ID_OBJECT: the integrity HMAC, sized, then the encrypted identity
	if len(idObject) < 2 {
		return refused("no id object")
	}
	integritySize := int(binary.BigEndian.Uint16(idObject))
	if len(idObject) < 2+integritySize {
		return refused("an id object shorter than its integrity")
	}
	integrity, identity := idObject[2:2+integritySize], idObject[2+integritySize:]
	mac := hmac.New(nameHash.New, tpm2.KDFa(nameHash, seed, fakeVtpmCredentialIntegrityLabel, nil, nil, nameHash.Size()*8))
	mac.Write(identity)
	mac.Write(name)
	if !hmac.Equal(mac.Sum(nil), integrity) {
		return refused("its integrity is another key's or name's")
	}
	block, err := aes.NewCipher(tpm2.KDFa(nameHash, seed, fakeVtpmCredentialStorageLabel, name, nil, 128))
	if err != nil {
		return nil, err
	}
	plaintext := make([]byte, len(identity))
	// TPM 2.0 encrypts a credential with AES in CFB from a zero IV, under the integrity checked above
	cipher.NewCFBDecrypter(block, make([]byte, block.BlockSize())).XORKeyStream(plaintext, identity)
	secret, err := tpm2.Unmarshal[tpm2.TPM2BDigest](plaintext)
	if err != nil {
		return refused("no secret inside")
	}
	return secret.Buffer, nil
}
