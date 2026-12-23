//go:build !js

// Package shieldedvtpm is a stand-in for the vTPM Google's hypervisor gives a Shielded VM, answering TPM 2.0's own wire
// commands, so the guest's quote (sidecar's enclave_guest_vtpm.go; DESIGN-COMPUTE §11.7, QD-1667, QD-2043) runs unchanged
// against it. It imports nothing of the sidecar, so the sidecar's own tests take it too.
//
//	keys    one or both of Google's attestation keys, restricted signing keys whose certificates the caller's stand-in
//	        CA made, each certificate and template in the NV index Google's vTPM keeps it at
//	PCRs    the SHA-256 bank's 24, from zeros: Extend is the firmware's, bootloader's and kernel's part before the guest
//	        runs, and TPM2_PCR_Extend the guest's own, each of which Extends lists
//	answers TPM2_NV_ReadPublic, TPM2_NV_Read, TPM2_CreatePrimary, TPM2_Quote, TPM2_PCR_Read, TPM2_PCR_Extend and
//	        TPM2_FlushContext, decoded and encoded here from the specification's layout rather than by the library the
//	        guest calls, so a command of another shape is refused as a TPM refuses it
//
// Nothing here was ever compared with a live vTPM. Safe for concurrent use.
package shieldedvtpm

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"

	"github.com/google/go-tpm/tpm2"
)

// The bank's PCRs, and the most a TPM reads in one command: identifiers of TPM 2.0's PC client profile.
const (
	pcrCount     = 24
	pcrReadCount = 8
)

// The NV indexes of Google's attestation keys' certificates and templates, and a transient object's handle:
// identifiers.
const (
	rsaCertificateIndex   = 0x01c10000
	rsaTemplateIndex      = 0x01c10001
	ecdsaCertificateIndex = 0x01c10002
	ecdsaTemplateIndex    = 0x01c10003
	transientHandle       = 0x80000001
)

// TPM 2.0's structure tags and the response codes answered here: identifiers.
const (
	tagNoSessions = 0x8001
	tagSessions   = 0x8002
	codeHandle    = 0x18b
	codeSize      = 0x1d5
	codeValue     = 0x1c4
	codeFailure   = 0x101
)

// One attestation key: its private half, ECDSA P-256 or RSA, and its certificate, DER.
type AttestationKey struct {
	Key         crypto.Signer
	Certificate []byte
	// Its template makes a key that signs whatever it is handed, no attestation key at all.
	Unrestricted bool
}

// One TPM2_PCR_Extend the guest sent.
type Extend struct {
	Pcr    int
	Digest [sha256.Size]byte
}

// See the package comment.
type Vtpm struct {
	keys map[uint32]*object
	nv   map[uint32][]byte

	stateLock sync.Mutex
	pcrs      [pcrCount][sha256.Size]byte
	extends   []Extend
	commands  int
	loaded    *object
	fail      func(command uint32) error
}

// A key as the TPM makes it from its template.
type object struct {
	key    crypto.Signer
	public []byte
	name   []byte
}

// A vTPM holding keys, one of each kind at most, its PCRs at zero.
func New(keys ...*AttestationKey) (*Vtpm, error) {
	self := &Vtpm{keys: map[uint32]*object{}, nv: map[uint32][]byte{}}
	for _, key := range keys {
		public, certificateIndex, templateIndex, err := publicOf(key)
		if err != nil {
			return nil, err
		}
		if self.nv[certificateIndex] != nil || len(key.Certificate) == 0 {
			return nil, errors.New("shieldedvtpm: two keys of one kind, or a key with no certificate")
		}
		name, err := tpm2.ObjectName(public)
		if err != nil {
			return nil, err
		}
		self.keys[templateIndex] = &object{key: key.Key, public: tpm2.Marshal(*public), name: name.Buffer}
		self.nv[certificateIndex] = bytes.Clone(key.Certificate)
		self.nv[templateIndex] = tpm2.Marshal(*public)
	}
	return self, nil
}

// The key's public area, a restricted signing key's, and the NV indexes Google keeps its kind at. The template is the
// public area itself: a primary's unique field is input to its derivation, which this stand-in does not derive.
func publicOf(attestation *AttestationKey) (*tpm2.TPMTPublic, uint32, uint32, error) {
	public := &tpm2.TPMTPublic{NameAlg: tpm2.TPMAlgSHA256, ObjectAttributes: tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, NoDA: true,
		Restricted: !attestation.Unrestricted, SignEncrypt: true,
	}}
	switch key := attestation.Key.Public().(type) {
	case *ecdsa.PublicKey:
		point, err := key.Bytes()
		if err != nil {
			return nil, 0, 0, err
		}
		if len(point) != 65 {
			return nil, 0, 0, errors.New("shieldedvtpm: not a P-256 key")
		}
		public.Type = tpm2.TPMAlgECC
		public.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
		})
		public.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: point[1:33]}, Y: tpm2.TPM2BECCParameter{Buffer: point[33:65]},
		})
		return public, ecdsaCertificateIndex, ecdsaTemplateIndex, nil
	case *rsa.PublicKey:
		public.Type = tpm2.TPMAlgRSA
		public.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			Scheme: tpm2.TPMTRSAScheme{
				Scheme:  tpm2.TPMAlgRSASSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSigSchemeRSASSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			KeyBits: tpm2.TPMKeyBits(key.N.BitLen()),
		})
		public.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: key.N.Bytes()})
		return public, rsaCertificateIndex, rsaTemplateIndex, nil
	}
	return nil, 0, 0, errors.New("shieldedvtpm: neither an ECDSA nor an RSA key")
}

// Extends PCR index by digest, as what boots before the guest does.
func (self *Vtpm) Extend(index int, digest [sha256.Size]byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.extend(index, digest)
}

// PCR = SHA-256(PCR ‖ digest), under stateLock.
func (self *Vtpm) extend(index int, digest [sha256.Size]byte) {
	self.pcrs[index] = sha256.Sum256(slices.Concat(self.pcrs[index][:], digest[:]))
}

// PCR index's value now.
func (self *Vtpm) Pcr(index int) [sha256.Size]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pcrs[index]
}

// Every TPM2_PCR_Extend the guest sent, in order.
func (self *Vtpm) Extends() []Extend {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.extends)
}

// How many commands the guest sent.
func (self *Vtpm) CommandCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.commands
}

// Whether a key made for the guest is still loaded.
func (self *Vtpm) Loaded() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.loaded != nil
}

// Has fail answer for each command before it runs, by its command code: an error breaks the connection there. Nil ends
// it.
func (self *Vtpm) Fail(fail func(command uint32) error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fail = fail
}

// A command's bytes past the header, read in order; short once anything was missing.
type reader struct {
	data  []byte
	short bool
}

// The next count bytes, nil where the command ends before them.
func (self *reader) take(count int) []byte {
	if self.short || len(self.data) < count {
		self.short = true
		return nil
	}
	taken := self.data[:count]
	self.data = self.data[count:]
	return taken
}

// The next big-endian integer of byteCount bytes.
func (self *reader) number(byteCount int) uint32 {
	value := uint32(0)
	for _, part := range self.take(byteCount) {
		value = value<<8 | uint32(part)
	}
	return value
}

// The next sized buffer's contents (TPM2B).
func (self *reader) sized() []byte {
	return self.take(int(self.number(2)))
}

// The next TPML_PCR_SELECTION, which must select the SHA-256 bank alone: its indexes, ascending, and whether it reads.
func (self *reader) selection() ([]int, bool) {
	if self.number(4) != 1 || self.number(2) != uint32(tpm2.TPMAlgSHA256) {
		return nil, false
	}
	bitmap := self.take(int(self.number(1)))
	indexes := []int{}
	for i, bits := range bitmap {
		for bit := range 8 {
			if bits&(1<<bit) != 0 {
				indexes = append(indexes, i*8+bit)
			}
		}
	}
	return indexes, !self.short && !slices.ContainsFunc(indexes, func(index int) bool { return pcrCount <= index })
}

// The wire form of a response: its handle where it answers one, then its parameters, and one continued password
// session's answer where the command carried a session.
func success(tag uint32, handle uint32, parameters []byte) []byte {
	body := []byte{}
	if handle != 0 {
		body = binary.BigEndian.AppendUint32(body, handle)
	}
	if tag == tagSessions {
		body = binary.BigEndian.AppendUint32(body, uint32(len(parameters)))
		body = append(append(body, parameters...), 0, 0, 1, 0, 0)
	} else {
		body = append(body, parameters...)
	}
	return header(tag, 0, body)
}

// A response's header before body.
func header(tag uint32, code uint32, body []byte) []byte {
	response := binary.BigEndian.AppendUint16(nil, uint16(tag))
	response = binary.BigEndian.AppendUint32(response, uint32(10+len(body)))
	return append(binary.BigEndian.AppendUint32(response, code), body...)
}

// data as a sized buffer (TPM2B).
func sized(data []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
}

// See transport.TPM.
func (self *Vtpm) Send(command []byte) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.commands++
	read := &reader{data: command}
	tag, size, code := read.number(2), read.number(4), read.number(4)
	if read.short || int(size) != len(command) || tag != tagSessions && tag != tagNoSessions {
		return header(tagNoSessions, codeSize, nil), nil
	}
	if self.fail != nil {
		if err := self.fail(code); err != nil {
			return nil, err
		}
	}
	refused := func(code uint32) ([]byte, error) { return header(tagNoSessions, code, nil), nil }
	// the authorization area after the handles: this stand-in's hierarchies, registers and keys have empty passwords
	authorized := func() bool {
		return tag == tagSessions && bytes.Equal(read.take(int(read.number(4))), []byte{0x40, 0, 0, 0x09, 0, 0, 0, 0, 0})
	}
	switch tpm2.TPMCC(code) {
	case tpm2.TPMCCPCRExtend:
		index := read.number(4)
		if !authorized() || pcrCount <= index {
			return refused(codeHandle)
		}
		if read.number(4) != 1 || read.number(2) != uint32(tpm2.TPMAlgSHA256) || len(read.data) != sha256.Size {
			return refused(codeValue)
		}
		digest := [sha256.Size]byte(read.data)
		self.extend(int(index), digest)
		self.extends = append(self.extends, Extend{Pcr: int(index), Digest: digest})
		return success(tag, 0, nil), nil
	case tpm2.TPMCCNVReadPublic:
		index := read.number(4)
		data := self.nv[index]
		if data == nil || len(read.data) != 0 {
			return refused(codeHandle)
		}
		public := nvPublic(index, data)
		return success(tag, 0, append(sized(public), sized(nvName(public))...)), nil
	case tpm2.TPMCCNVRead:
		hierarchy, index := read.number(4), read.number(4)
		data := self.nv[index]
		if data == nil || hierarchy != uint32(tpm2.TPMRHOwner) || !authorized() {
			return refused(codeHandle)
		}
		count, offset := int(read.number(2)), int(read.number(2))
		if read.short || len(read.data) != 0 || count == 0 || len(data) < offset+count {
			return refused(codeValue)
		}
		return success(tag, 0, sized(data[offset:offset+count])), nil
	case tpm2.TPMCCCreatePrimary:
		if read.number(4) != uint32(tpm2.TPMRHEndorsement) || !authorized() {
			return refused(codeHandle)
		}
		read.sized()
		public := read.sized()
		for _, key := range self.keys {
			if !read.short && bytes.Equal(key.public, public) {
				self.loaded = key
				creation := sized(nil)
				ticket := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTCreation))
				ticket = append(binary.BigEndian.AppendUint32(ticket, uint32(tpm2.TPMRHNull)), sized(nil)...)
				return success(tag, transientHandle, slices.Concat(sized(key.public), creation, sized(nil), ticket, sized(key.name))), nil
			}
		}
		return refused(codeValue)
	case tpm2.TPMCCFlushContext:
		if read.number(4) != transientHandle || self.loaded == nil {
			return refused(codeHandle)
		}
		self.loaded = nil
		return success(tag, 0, nil), nil
	case tpm2.TPMCCPCRRead:
		indexes, ok := read.selection()
		if !ok || len(read.data) != 0 {
			return refused(codeValue)
		}
		indexes = indexes[:min(len(indexes), pcrReadCount)]
		answer := binary.BigEndian.AppendUint32(nil, uint32(1+len(self.extends)))
		answer = append(answer, tpm2.Marshal(selectionOf(indexes))...)
		answer = binary.BigEndian.AppendUint32(answer, uint32(len(indexes)))
		for _, index := range indexes {
			answer = append(answer, sized(self.pcrs[index][:])...)
		}
		return success(tag, 0, answer), nil
	case tpm2.TPMCCQuote:
		if read.number(4) != transientHandle || self.loaded == nil || !authorized() {
			return refused(codeHandle)
		}
		nonce := bytes.Clone(read.sized())
		scheme := read.number(2)
		indexes, ok := read.selection()
		if !ok || scheme != uint32(tpm2.TPMAlgNull) || len(read.data) != 0 {
			return refused(codeValue)
		}
		attest, signature, err := self.quote(nonce, indexes)
		if err != nil {
			return refused(codeFailure)
		}
		return success(tag, 0, append(sized(attest), signature...)), nil
	}
	return refused(codeValue)
}

// An NV index's TPMS_NV_PUBLIC: owner and authorization readable, written.
func nvPublic(index uint32, data []byte) []byte {
	return tpm2.Marshal(tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMHandle(index), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{PolicyWrite: true, PPRead: true, OwnerRead: true, AuthRead: true, NoDA: true, Written: true, PlatformCreate: true},
		DataSize:   uint16(len(data)),
	})
}

// An NV index's name: its name algorithm, then the hash of its public area.
func nvName(public []byte) []byte {
	sum := sha256.Sum256(public)
	return append(binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMAlgSHA256)), sum[:]...)
}

// The SHA-256 bank's selection of indexes.
func selectionOf(indexes []int) tpm2.TPMLPCRSelection {
	selected := []uint{}
	for _, index := range indexes {
		selected = append(selected, uint(index))
	}
	return tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(selected...)}}}
}

// TPMS_ATTEST of the PCRs indexes over nonce, and TPMT_SIGNATURE over it by the loaded key.
func (self *Vtpm) quote(nonce []byte, indexes []int) ([]byte, []byte, error) {
	digest := sha256.New()
	for _, index := range indexes {
		digest.Write(self.pcrs[index][:])
	}
	attest := tpm2.Marshal(tpm2.TPMSAttest{
		Magic: tpm2.TPMGeneratedValue, Type: tpm2.TPMSTAttestQuote, QualifiedSigner: tpm2.TPM2BName{Buffer: self.loaded.name},
		ExtraData: tpm2.TPM2BData{Buffer: nonce}, ClockInfo: tpm2.TPMSClockInfo{Clock: uint64(self.commands), ResetCount: 1, Safe: true},
		FirmwareVersion: 1,
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: selectionOf(indexes), PCRDigest: tpm2.TPM2BDigest{Buffer: digest.Sum(nil)},
		}),
	})
	sum := sha256.Sum256(attest)
	switch key := self.loaded.key.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
		if err != nil {
			return nil, nil, err
		}
		fixed := func(value *big.Int) tpm2.TPM2BECCParameter {
			return tpm2.TPM2BECCParameter{Buffer: value.FillBytes(make([]byte, 32))}
		}
		return attest, tpm2.Marshal(tpm2.TPMTSignature{SigAlg: tpm2.TPMAlgECDSA, Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA,
			&tpm2.TPMSSignatureECC{Hash: tpm2.TPMAlgSHA256, SignatureR: fixed(r), SignatureS: fixed(s)})}), nil
	case *rsa.PrivateKey:
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			return nil, nil, err
		}
		return attest, tpm2.Marshal(tpm2.TPMTSignature{SigAlg: tpm2.TPMAlgRSASSA, Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgRSASSA,
			&tpm2.TPMSSignatureRSA{Hash: tpm2.TPMAlgSHA256, Sig: tpm2.TPM2BPublicKeyRSA{Buffer: signature}})}), nil
	}
	return nil, nil, fmt.Errorf("shieldedvtpm: no key of that kind")
}
