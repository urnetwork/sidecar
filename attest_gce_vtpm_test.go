//go:build !ios_extension && !sidecar_http && !js

// Google's Shielded VM vTPM quote check (attest_gce_vtpm.go; DESIGN-COMPUTE §11.3, QD-1667; STORAGE-814 T70) on a
// stand-in AK CA of this file's and quotes TPM 2.0's own structures encode (go-tpm), each PCR extended as a TPM does,
// so a field-order mistake fails in the parser. Nothing here is a live vTPM's answer.

package sidecar

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
)

// A stand-in for a Google Shielded VM's vTPM: its AK, certified by a stand-in AK CA, and the image's PCR events.
type testGceVtpm struct {
	root         *testGcePki
	intermediate *testGcePki
	ak           *testGcePki
	// the image's events, by PCR, each a SHA-256 digest
	events map[uint32][][]byte
}

// A vTPM whose AK is RSA-2048 where rsaAk, else ECDSA P-256; its image measures PCRs 0 and 4, and binds PCR 15.
func newTestGceVtpm(t *testing.T, rsaAk bool) *testGceVtpm {
	t.Helper()
	root := newTestGcePki(t, "EK/AK CA Root stand-in", testGceRsaKey(t, 4), nil, true, 10*365*24*time.Hour)
	intermediate := newTestGcePki(t, "EK/AK CA Intermediate stand-in", testGceRsaKey(t, 5), root, true, 5*365*24*time.Hour)
	var key crypto.Signer = testGceRsaKey(t, 3)
	if !rsaAk {
		ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = ecdsaKey
	}
	ak := newTestGcePki(t, "a Shielded VM's AK", key, intermediate, false, 365*24*time.Hour)
	event := func(fill byte) []byte { return bytes.Repeat([]byte{fill}, sha256.Size) }
	return &testGceVtpm{
		root:         root,
		intermediate: intermediate,
		ak:           ak,
		events: map[uint32][][]byte{
			0:  {event(0x00), event(0x01)},
			4:  {event(0x40), event(0x41), event(0x42)},
			15: {event(0xf0)},
		},
	}
}

// The profile's replayed registers for the vTPM's events, PCR 15's SHA-256(B) left to the scheme.
func (self *testGceVtpm) replayed() []*ComputePolicyReplayed {
	replayed := []*ComputePolicyReplayed{}
	for _, index := range []uint32{0, 4, 15} {
		events := []string{}
		for _, event := range self.events[index] {
			events = append(events, hex.EncodeToString(event))
		}
		replayed = append(replayed, &ComputePolicyReplayed{Register: "pcr" + strconv.FormatUint(uint64(index), 10), Events: events})
	}
	return replayed
}

// The PCRs as the image extends them, SHA-256(bootstrapSha256) last into PCR 15.
func (self *testGceVtpm) pcrs(bootstrapSha256 []byte) []*AttestVtpmPcr {
	pcrs := []*AttestVtpmPcr{}
	for _, index := range []uint32{0, 4, 15} {
		value := [sha256.Size]byte{}
		events := slices.Clone(self.events[index])
		if index == 15 {
			digest := sha256.Sum256(bootstrapSha256)
			events = append(events, digest[:])
		}
		for _, event := range events {
			value = sha256.Sum256(slices.Concat(value[:], event))
		}
		pcrs = append(pcrs, &AttestVtpmPcr{Index: index, Value: value})
	}
	return pcrs
}

// TPMS_ATTEST of a quote over pcrs, its qualifying data nonce.
func testGceVtpmAttest(nonce []byte, pcrs []*AttestVtpmPcr, bank tpm2.TPMIAlgHash) []byte {
	indexes := []uint{}
	digest := sha256.New()
	for _, pcr := range pcrs {
		indexes = append(indexes, uint(pcr.Index))
		digest.Write(pcr.Value[:])
	}
	return tpm2.Marshal(tpm2.TPMSAttest{
		Magic:           tpm2.TPMGeneratedValue,
		Type:            tpm2.TPMSTAttestQuote,
		QualifiedSigner: tpm2.TPM2BName{Buffer: bytes.Repeat([]byte{0x0b}, 34)},
		ExtraData:       tpm2.TPM2BData{Buffer: slices.Clone(nonce)},
		ClockInfo:       tpm2.TPMSClockInfo{Clock: 1000, ResetCount: 1, Safe: true},
		FirmwareVersion: 7,
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
				Hash:      bank,
				PCRSelect: tpm2.PCClientCompatible.PCRs(indexes...),
			}}},
			PCRDigest: tpm2.TPM2BDigest{Buffer: digest.Sum(nil)},
		}),
	})
}

// TPMT_SIGNATURE over attest by key: RSASSA for an RSA key, ECDSA for a P-256 one, each over SHA-256.
func testGceVtpmSign(t *testing.T, key crypto.Signer, attest []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(attest)
	switch key := key.(type) {
	case *rsa.PrivateKey:
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return tpm2.Marshal(tpm2.TPMTSignature{
			SigAlg: tpm2.TPMAlgRSASSA,
			Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgRSASSA, &tpm2.TPMSSignatureRSA{
				Hash: tpm2.TPMAlgSHA256,
				Sig:  tpm2.TPM2BPublicKeyRSA{Buffer: signature},
			}),
		})
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return tpm2.Marshal(tpm2.TPMTSignature{
			SigAlg: tpm2.TPMAlgECDSA,
			Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{
				Hash:       tpm2.TPMAlgSHA256,
				SignatureR: tpm2.TPM2BECCParameter{Buffer: r.FillBytes(make([]byte, 32))},
				SignatureS: tpm2.TPM2BECCParameter{Buffer: s.FillBytes(make([]byte, 32))},
			}),
		})
	}
	t.Fatal("no such key")
	return nil
}

// The vTPM's evidence for nonce, the image having extended bootstrapSha256 into PCR 15, its chain the intermediate and
// the root.
func (self *testGceVtpm) quote(t *testing.T, nonce []byte, bootstrapSha256 []byte) *AttestGceVtpmEvidence {
	t.Helper()
	pcrs := self.pcrs(bootstrapSha256)
	attest := testGceVtpmAttest(nonce, pcrs, tpm2.TPMAlgSHA256)
	return &AttestGceVtpmEvidence{
		AkCertificate: self.ak.certificate.Raw,
		AkChain:       [][]byte{self.intermediate.certificate.Raw, self.root.certificate.Raw},
		Attest:        attest,
		Signature:     testGceVtpmSign(t, self.ak.key, attest),
		Pcrs:          pcrs,
	}
}

// The provider and profile the vTPM's quotes are checked under.
func (self *testGceVtpm) args(evidence *AttestGceVtpmEvidence, nonce []byte, bootstrapSha256 []byte) *attestGceVtpmArgs {
	return &attestGceVtpmArgs{
		Evidence: evidence,
		Provider: &ComputePolicyProvider{
			Id:    "gcp",
			Roots: []*ComputePolicyProviderRoot{{Name: ComputePolicyRootGceVtpmAk, Sha256: self.root.sha256()}},
		},
		Profile:    &ComputePolicyProfile{Id: "gcp-snp-1", Cpu: ComputePolicyCpuSnp, Replayed: self.replayed()},
		Nonce:      nonce,
		TailEvents: [][]byte{bootstrapSha256},
		Now:        testAttestNow,
	}
}

// A quote under an AK Google's stand-in CA certifies, RSA or ECDSA, passes with the device's nonce and the profile's
// PCRs replayed, SHA-256(B) last into PCR 15. Each break refuses by its check: another nonce (binding), a changed PCR
// value or a signature by another key (signature), an event the profile does not list, a replayed PCR the quote leaves
// out, or SHA-256(B) with PCR 15 not replayed (replay), an AK chained to an unpinned root (root), and TPM structures
// that are not a SHA-256 quote, parsed whole (format).
func TestAttestGceVtpmQuoteNonceAndPcrs(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x6e}, 32)
	bootstrapSha256 := sha256.Sum256([]byte("a cloud enclave's bootstrap"))
	for _, rsaAk := range []bool{false, true} {
		vtpm := newTestGceVtpm(t, rsaAk)
		evidence := vtpm.quote(t, nonce, bootstrapSha256[:])
		claims, err := attestVerifyGceVtpm(vtpm.args(evidence, nonce, bootstrapSha256[:]))
		if err != nil {
			t.Fatalf("an RSA AK %v: %v", rsaAk, err)
		}
		if claims.FirmwareVersion != 7 || len(claims.Pcrs) != 3 || claims.AkCertificateSha256 != sha256.Sum256(evidence.AkCertificate) {
			t.Fatalf("the claims %+v", claims)
		}
	}

	vtpm := newTestGceVtpm(t, false)
	evidence := vtpm.quote(t, nonce, bootstrapSha256[:])
	check := func(label string, check string, edit func(args *attestGceVtpmArgs)) {
		t.Helper()
		copied := *evidence
		copied.Pcrs = slices.Clone(evidence.Pcrs)
		args := vtpm.args(&copied, nonce, bootstrapSha256[:])
		edit(args)
		_, err := attestVerifyGceVtpm(args)
		testGceWantCheck(t, label, err, check)
	}
	resign := func(args *attestGceVtpmArgs, attest []byte) {
		args.Evidence.Attest = attest
		args.Evidence.Signature = testGceVtpmSign(t, vtpm.ak.key, attest)
	}

	check("another nonce", AttestTeeCheckBinding, func(args *attestGceVtpmArgs) { args.Nonce = bytes.Repeat([]byte{0x6f}, 32) })
	check("no nonce", AttestTeeCheckBinding, func(args *attestGceVtpmArgs) { args.Nonce = nil })
	check("a changed PCR value", AttestTeeCheckSignature, func(args *attestGceVtpmArgs) {
		changed := *args.Evidence.Pcrs[1]
		changed.Value[0] ^= 1
		args.Evidence.Pcrs[1] = &changed
	})
	check("a signature by another key", AttestTeeCheckSignature, func(args *attestGceVtpmArgs) {
		args.Evidence.Signature = testGceVtpmSign(t, testGceRsaKey(t, 0), args.Evidence.Attest)
	})
	check("another bootstrap's SHA-256", AttestTeeCheckReplay, func(args *attestGceVtpmArgs) {
		args.TailEvents = [][]byte{bytes.Repeat([]byte{0x99}, sha256.Size)}
	})
	check("an event the profile does not list", AttestTeeCheckReplay, func(args *attestGceVtpmArgs) {
		args.Profile.Replayed[1].Events = args.Profile.Replayed[1].Events[1:]
	})
	check("a replayed PCR the quote leaves out", AttestTeeCheckReplay, func(args *attestGceVtpmArgs) {
		args.Evidence.Pcrs = args.Evidence.Pcrs[:2]
		resign(args, testGceVtpmAttest(nonce, args.Evidence.Pcrs, tpm2.TPMAlgSHA256))
	})
	check("SHA-256(B) with PCR 15 not replayed", AttestTeeCheckReplay, func(args *attestGceVtpmArgs) {
		args.Profile.Replayed = args.Profile.Replayed[:2]
	})
	check("an event that is not a SHA-256", AttestTeeCheckReplay, func(args *attestGceVtpmArgs) {
		args.Profile.Replayed[0].Events = []string{hex.EncodeToString(bytes.Repeat([]byte{0x01}, 48))}
	})
	check("an AK chained to an unpinned root", AttestTeeCheckRoot, func(args *attestGceVtpmArgs) {
		args.Provider.Roots[0].Sha256 = hex.EncodeToString(bytes.Repeat([]byte{0x01}, 32))
	})
	check("no gce-vtpm-ak root", AttestTeeCheckPolicy, func(args *attestGceVtpmArgs) { args.Provider.Roots = nil })
	check("no vTPM evidence", AttestTeeCheckFormat, func(args *attestGceVtpmArgs) { args.Evidence = nil })
	check("bytes after TPMS_ATTEST", AttestTeeCheckFormat, func(args *attestGceVtpmArgs) {
		resign(args, append(slices.Clone(args.Evidence.Attest), 0x00))
	})
	check("a certification, not a quote", AttestTeeCheckFormat, func(args *attestGceVtpmArgs) {
		// TPMS_ATTEST's type, after its four-byte magic, made TPM_ST_ATTEST_CERTIFY's
		attest := slices.Clone(args.Evidence.Attest)
		binary.BigEndian.PutUint16(attest[4:6], uint16(tpm2.TPMSTAttestCertify))
		resign(args, attest)
	})
	check("the SHA-1 bank", AttestTeeCheckFormat, func(args *attestGceVtpmArgs) {
		resign(args, testGceVtpmAttest(nonce, args.Evidence.Pcrs, tpm2.TPMAlgSHA1))
	})
	check("a PCR given that the quote does not select", AttestTeeCheckFormat, func(args *attestGceVtpmArgs) {
		args.Evidence.Pcrs = append(args.Evidence.Pcrs, &AttestVtpmPcr{Index: 7})
	})
	check("a PCR past the bank", AttestTeeCheckFormat, func(args *attestGceVtpmArgs) {
		args.Evidence.Pcrs = append(args.Evidence.Pcrs, &AttestVtpmPcr{Index: 24})
	})
	check("a PCR given twice", AttestTeeCheckFormat, func(args *attestGceVtpmArgs) {
		args.Evidence.Pcrs = append(args.Evidence.Pcrs, args.Evidence.Pcrs[0])
	})
}
