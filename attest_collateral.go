//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §5.7's collateral (R-ATTEST-1, D-ATTEST-10; ATTEST-M14-04): what Intel PCS, AMD KDS and NVIDIA's RIM and
// OCSP services sign, which §5.3's checks read, the format the broker's cache and the device share, and the device's
// client of it. The cache, GET compute/v1/collateral/<vendor>/<item> (computeservice's collateral.go), fetches each item
// from its vendor once and serves its bytes unchanged until the item's own next update, so it can withhold an item or
// serve a stale one but never forge one; the device therefore trusts nothing of the cache but the bytes, and checks
// each item itself against the newest verified compute policy (§5.4) and its own clock.
//
// Items. An item is a vendor, an item name and its parameters (AttestCollateralRef), which name one vendor request, from
// the vendor urls in AttestSettings, and one cache path, its parameters sorted by name, each once:
//
//	intel   tdx-tcb-info     fmspc                 PCS v4's TDX TCB info, JSON, under TCB-Info-Issuer-Chain
//	        tdx-qe-identity                        PCS v4's TDX QE identity, JSON, under SGX-Enclave-Identity-Issuer-Chain
//	        pck-crl          ca                    a PCK CA's CRL, platform or processor, DER, under SGX-PCK-CRL-Issuer-Chain
//	        root-ca-crl                            the SGX root CA's CRL, DER, signed by the root
//	amd     vcek-cert-chain  product               KDS's ASK and ARK, PEM
//	        vcek             product hwid blSPL teeSPL snpSPL ucodeSPL (fmcSPL on turin)
//	                                               a chip's VCEK at a TCB, DER, signed by the ASK
//	        vcek-crl         product               the ARK's CRL of ASKs and VCEKs, DER
//	        vlek-cert-chain  product               KDS's ASVK and ARK, PEM
//	        vlek-crl         product               the ARK's CRL of ASVKs and VLEKs, DER
//	nvidia  rim              id                    a reference integrity manifest, JSON around its signed SWID XML
//	        ocsp             request               an OCSP answer for one certificate; the request is its DER, with no
//	                                               nonce, in base64url, which the cache POSTs to NVIDIA's responder
//
// Intel's PCK certificates are not an item: PCS serves them only under a subscription key, and a TDX quote carries its
// PCK chain in its certification data, which ATTEST-M14-01 reads. A VLEK is not one either: KDS serves it only to the
// cloud provider, whose host hands it over with the report.
//
// Checks (AttestCollateralClient.Get), each failure an *AttestCollateralError naming its check:
//
//	signature  the item's own signature under its signer: Intel's JSON by ECDSA P-256 over the member's bytes, a CRL,
//	           a certificate or an OCSP answer by its issuer
//	root       the signer's chain ends at a root the policy pins by SHA-256: Intel's SGX root, the product's AMD ARK;
//	           an OCSP answer at the issuer its caller verified against NVIDIA's device root, a RIM at the root
//	           ATTEST-M15-02's check pins
//	binding    a signed item, but the one asked for: the TCB info of the asked FMSPC, the asked CA's CRL, the product's
//	           and the chain kind's certificates, the VCEK of the asked chip at the asked TCB, the OCSP answer of the
//	           asked serial under the asked issuer
//	validity   within its own signed issue and next-update times, every certificate of its chain within its own, by
//	           this device's clock (an issue time up to CollateralClockSkew ahead still counts)
//	age        an item the vendor re-signs no older, by its signed issue time, than the policy's maximum age for its
//	           vendor (tcb.max_ages: collateral_days for TCB info and QE identities, revocation_days for CRLs and
//	           OCSP answers, 7 where the vendor re-signs at least weekly); a policy that names no age for the
//	           vendor refuses its items
//	tcb_evaluation  Intel's TCB info and QE identity at or above the policy's tcb.tdx.min_tcb_evaluation_data_number
//
// When the cache's copy of an item the vendor re-signs is older than CollateralOwnFetchAge (a day), or the cache
// withholds it or serves one that does not verify, the device fetches the item itself through its auto egress, the
// vendor seeing an exit's address, with no Origin header, and keeps the newer of the copies that verify, by their signed
// issue times. A certificate does not change once issued, so its copy's age sends the device nowhere. The newest
// verified copy of each item is kept in memory, at most CollateralKeptMaxCount, and served again while it passes and is
// younger than CollateralOwnFetchAge.
//
// A RIM's check is its XML signature, ATTEST-M15-02's (attest_nvidia_rim.go), which registers it: until then every RIM
// is refused unverifiable, closed.
//
// The client is safe for concurrent use; it holds no lock across I/O.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
)

// The items, as the cache's path names them: identifiers of the format.
const (
	AttestCollateralIntelTdxTcbInfo    = "tdx-tcb-info"
	AttestCollateralIntelTdxQeIdentity = "tdx-qe-identity"
	AttestCollateralIntelPckCrl        = "pck-crl"
	AttestCollateralIntelRootCaCrl     = "root-ca-crl"
	AttestCollateralAmdVcekCertChain   = "vcek-cert-chain"
	AttestCollateralAmdVcek            = "vcek"
	AttestCollateralAmdVcekCrl         = "vcek-crl"
	AttestCollateralAmdVlekCertChain   = "vlek-cert-chain"
	AttestCollateralAmdVlekCrl         = "vlek-crl"
	AttestCollateralNvidiaRim          = "rim"
	AttestCollateralNvidiaOcsp         = "ocsp"
)

// The parameters items take, as the cache's query and the vendors' urls name them: identifiers of the format.
const (
	AttestCollateralParamFmspc    = "fmspc"
	AttestCollateralParamCa       = "ca"
	AttestCollateralParamProduct  = "product"
	AttestCollateralParamHwid     = "hwid"
	AttestCollateralParamBlSpl    = "blSPL"
	AttestCollateralParamTeeSpl   = "teeSPL"
	AttestCollateralParamSnpSpl   = "snpSPL"
	AttestCollateralParamUcodeSpl = "ucodeSPL"
	AttestCollateralParamFmcSpl   = "fmcSPL"
	AttestCollateralParamId       = "id"
	AttestCollateralParamRequest  = "request"
)

// Intel's PCK CAs, as a pck-crl item's ca names them.
const (
	AttestCollateralIntelCaPlatform  = "platform"
	AttestCollateralIntelCaProcessor = "processor"
)

// The checks a refusal names: a closed set, which a verifier's tee_unverified repeats (§6.6).
const (
	// Not an item of its kind: bytes that do not parse, a member or certificate missing or in excess.
	AttestCollateralCheckFormat = "format"
	// The item's own signature does not verify under its signer.
	AttestCollateralCheckSignature = "signature"
	// The signer's chain does not end at a root the policy pins.
	AttestCollateralCheckRoot = "root"
	// A certificate of the chain not signed by its issuer, or outside its own validity.
	AttestCollateralCheckChain = "chain"
	// A genuine item, but not the one asked for.
	AttestCollateralCheckBinding = "binding"
	// Outside its own issue and next-update times.
	AttestCollateralCheckValidity = "validity"
	// Older than the policy's maximum age for its vendor.
	AttestCollateralCheckAge = "age"
	// A TCB evaluation data number under the policy's minimum.
	AttestCollateralCheckTcbEvaluation = "tcb_evaluation"
	// No policy, or one that names no maximum age for the item's vendor.
	AttestCollateralCheckPolicy = "policy"
	// Neither the cache nor the device's own fetch gave the item.
	AttestCollateralCheckUnavailable = "unavailable"
	// A kind this build cannot check yet: a RIM until ATTEST-M15-02's check registers.
	AttestCollateralCheckUnverifiable = "unverifiable"
)

// What every refused item wraps, beside its *AttestCollateralError.
var ErrAttestCollateralRefused = errors.New("attestation collateral refused")

// One refused item: which item, by vendor and name alone (its parameters name a platform or a chip, so no error or log
// line carries them), and which check refused it.
type AttestCollateralError struct {
	// vendor/item.
	Item string
	// One of the AttestCollateralCheck words.
	Check string
	// What caused it, nil for none.
	Err error
}

// The item, the check and the cause.
func (self *AttestCollateralError) Error() string {
	if self.Err != nil {
		return fmt.Sprintf("%s: %s: %s: %s", ErrAttestCollateralRefused, self.Item, self.Check, self.Err)
	}
	return fmt.Sprintf("%s: %s: %s", ErrAttestCollateralRefused, self.Item, self.Check)
}

// ErrAttestCollateralRefused, then the cause.
func (self *AttestCollateralError) Unwrap() []error {
	if self.Err != nil {
		return []error{ErrAttestCollateralRefused, self.Err}
	}
	return []error{ErrAttestCollateralRefused}
}

// The check that refused err's item, empty for an error that is no refusal.
func AttestCollateralCheckOf(err error) string {
	if refusal := (*AttestCollateralError)(nil); errors.As(err, &refusal) {
		return refusal.Check
	}
	return ""
}

// The refusal of ref's item by check.
func attestCollateralRefusal(ref *AttestCollateralRef, check string, format string, args ...any) *AttestCollateralError {
	return &AttestCollateralError{Item: ref.String(), Check: check, Err: fmt.Errorf(format, args...)}
}

// The names the checks hold an item to: identifiers of Intel's and AMD's formats.
const (
	attestIntelTdxTcbInfoId          = "TDX"
	attestIntelTdxQeIdentityId       = "TD_QE"
	attestIntelPlatformCaName        = "Intel SGX PCK Platform CA"
	attestIntelProcessorCaName       = "Intel SGX PCK Processor CA"
	attestIntelTcbInfoMember         = "tcbInfo"
	attestIntelQeIdentityMember      = "enclaveIdentity"
	attestIntelSignatureMember       = "signature"
	attestIntelTcbInfoChainHeader    = "TCB-Info-Issuer-Chain"
	attestIntelQeIdentityChainHeader = "SGX-Enclave-Identity-Issuer-Chain"
	attestIntelPckCrlChainHeader     = "SGX-PCK-CRL-Issuer-Chain"
	// Intel's JSON signature: P-256's r and s, 32 bytes each.
	attestIntelSignatureByteCount = 64
	// A VCEK's hardware id, an SEV-SNP report's CHIP_ID.
	attestAmdHwidByteCount = 64
	// OCSP's request body type.
	attestOcspRequestContentType = "application/ocsp-request"
)

// AMD's product names, as KDS's paths and the certificates' names spell each family the policy names.
var attestAmdProducts = map[string]string{
	ComputePolicyAmdMilan: "Milan",
	ComputePolicyAmdGenoa: "Genoa",
	ComputePolicyAmdTurin: "Turin",
}

// A VCEK's extensions (AMD's VCEK specification): the TCB the certificate is for and the chip's hardware id.
var (
	attestAmdBlSplOid    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 1}
	attestAmdTeeSplOid   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 2}
	attestAmdSnpSplOid   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 3}
	attestAmdUcodeSplOid = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 8}
	attestAmdHwidOid     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 4}
)

// The parameters' patterns: an FMSPC, a chip id, a RIM id.
var (
	attestCollateralFmspcPattern = regexp.MustCompile(`^[0-9a-f]{12}$`)
	attestCollateralHwidPattern  = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^[0-9a-f]{128}$`)
	})
	attestCollateralRimIdPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// How an item ages.
type attestCollateralClass int

const (
	// Collateral its vendor re-signs, TCB info and QE identities: max_ages' collateral_days.
	attestCollateralClassSigned attestCollateralClass = 1
	// A CRL or an OCSP answer: max_ages' revocation_days.
	attestCollateralClassRevocation attestCollateralClass = 2
	// A certificate, its own validity alone: it does not change once issued.
	attestCollateralClassCertificate attestCollateralClass = 3
)

// One kind of item: its parameters, its vendor request, its own expiry and its checks.
type attestCollateralKind struct {
	vendor string
	item   string
	class  attestCollateralClass
	// The header the vendor sends the item's issuer chain in, canonical; empty for none.
	chainHeader string
	// Whether the item carries Intel's TCB evaluation data number.
	tcbEvaluation bool
	// The parameters' check, the whole set at once.
	params func(params map[string]string, settings *AttestSettings) error
	// The vendor's url and body, nil for a GET.
	request func(params map[string]string, settings *AttestSettings) (string, []byte)
	// The item's own end, read without its signature, and whether it names one: what the cache keeps it until.
	expiry func(body []byte) (time.Time, bool, error)
	// The device's checks of signature, root and binding, and the item's times.
	verify func(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error)
}

// Every kind, by vendor/item; built at init, since its checks reach the client that reads it.
var attestCollateralKinds map[string]*attestCollateralKind

// Builds the kinds, each item of the file header's table with its parameters, vendor request, own end and checks.
func init() {
	kinds := []*attestCollateralKind{
		{
			vendor: ComputePolicyVendorIntel, item: AttestCollateralIntelTdxTcbInfo, class: attestCollateralClassSigned,
			chainHeader: http.CanonicalHeaderKey(attestIntelTcbInfoChainHeader), tcbEvaluation: true,
			params: func(params map[string]string, settings *AttestSettings) error {
				if err := attestCollateralParamNames(params, AttestCollateralParamFmspc); err != nil {
					return err
				}
				return attestCollateralParamMatch(params, AttestCollateralParamFmspc, attestCollateralFmspcPattern)
			},
			request: func(params map[string]string, settings *AttestSettings) (string, []byte) {
				query := url.Values{AttestCollateralParamFmspc: []string{params[AttestCollateralParamFmspc]}, "update": []string{"early"}}
				return settings.CollateralIntelPcsUrl + "/tdx/certification/v4/tcb?" + query.Encode(), nil
			},
			expiry: attestIntelSignedExpiry(attestIntelTcbInfoMember),
			verify: attestVerifyIntelSigned(attestIntelTcbInfoMember, attestIntelTdxTcbInfoId),
		},
		{
			vendor: ComputePolicyVendorIntel, item: AttestCollateralIntelTdxQeIdentity, class: attestCollateralClassSigned,
			chainHeader: http.CanonicalHeaderKey(attestIntelQeIdentityChainHeader), tcbEvaluation: true,
			params: func(params map[string]string, settings *AttestSettings) error {
				return attestCollateralParamNames(params)
			},
			request: func(params map[string]string, settings *AttestSettings) (string, []byte) {
				// early, as the TCB info is: both are held to the policy's one minimum evaluation number, which Intel's
				// default collateral can stand below for a year
				return settings.CollateralIntelPcsUrl + "/tdx/certification/v4/qe/identity?update=early", nil
			},
			expiry: attestIntelSignedExpiry(attestIntelQeIdentityMember),
			verify: attestVerifyIntelSigned(attestIntelQeIdentityMember, attestIntelTdxQeIdentityId),
		},
		{
			vendor: ComputePolicyVendorIntel, item: AttestCollateralIntelPckCrl, class: attestCollateralClassRevocation,
			chainHeader: http.CanonicalHeaderKey(attestIntelPckCrlChainHeader),
			params: func(params map[string]string, settings *AttestSettings) error {
				if err := attestCollateralParamNames(params, AttestCollateralParamCa); err != nil {
					return err
				}
				if ca := params[AttestCollateralParamCa]; ca != AttestCollateralIntelCaPlatform && ca != AttestCollateralIntelCaProcessor {
					return errors.New("ca is platform or processor")
				}
				return nil
			},
			request: func(params map[string]string, settings *AttestSettings) (string, []byte) {
				query := url.Values{AttestCollateralParamCa: []string{params[AttestCollateralParamCa]}, "encoding": []string{"der"}}
				return settings.CollateralIntelPcsUrl + "/sgx/certification/v4/pckcrl?" + query.Encode(), nil
			},
			expiry: attestCrlExpiry,
			verify: attestVerifyIntelPckCrl,
		},
		{
			vendor: ComputePolicyVendorIntel, item: AttestCollateralIntelRootCaCrl, class: attestCollateralClassRevocation,
			params: func(params map[string]string, settings *AttestSettings) error {
				return attestCollateralParamNames(params)
			},
			request: func(params map[string]string, settings *AttestSettings) (string, []byte) {
				return settings.CollateralIntelCertificatesUrl + "/IntelSGXRootCA.der", nil
			},
			expiry: attestCrlExpiry,
			verify: attestVerifyIntelRootCaCrl,
		},
		{
			vendor: ComputePolicyVendorAmd, item: AttestCollateralAmdVcekCertChain, class: attestCollateralClassCertificate,
			params:  attestAmdProductParams,
			request: attestAmdRequest("vcek", "cert_chain"),
			expiry:  attestCertificatesExpiry,
			verify:  attestVerifyAmdChain("SEV-"),
		},
		{
			vendor: ComputePolicyVendorAmd, item: AttestCollateralAmdVcek, class: attestCollateralClassCertificate,
			params: attestAmdVcekParams,
			request: func(params map[string]string, settings *AttestSettings) (string, []byte) {
				query := url.Values{}
				for _, name := range []string{AttestCollateralParamBlSpl, AttestCollateralParamTeeSpl, AttestCollateralParamSnpSpl, AttestCollateralParamUcodeSpl, AttestCollateralParamFmcSpl} {
					if value, ok := params[name]; ok {
						query.Set(name, value)
					}
				}
				product := attestAmdProducts[params[AttestCollateralParamProduct]]
				return settings.CollateralAmdKdsUrl + "/vcek/v1/" + product + "/" + params[AttestCollateralParamHwid] + "?" + query.Encode(), nil
			},
			expiry: attestCertificatesExpiry,
			verify: attestVerifyAmdVcek,
		},
		{
			vendor: ComputePolicyVendorAmd, item: AttestCollateralAmdVcekCrl, class: attestCollateralClassRevocation,
			params:  attestAmdProductParams,
			request: attestAmdRequest("vcek", "crl"),
			expiry:  attestCrlExpiry,
			verify:  attestVerifyAmdCrl(AttestCollateralAmdVcekCertChain),
		},
		{
			vendor: ComputePolicyVendorAmd, item: AttestCollateralAmdVlekCertChain, class: attestCollateralClassCertificate,
			params:  attestAmdProductParams,
			request: attestAmdRequest("vlek", "cert_chain"),
			expiry:  attestCertificatesExpiry,
			verify:  attestVerifyAmdChain("SEV-VLEK-"),
		},
		{
			vendor: ComputePolicyVendorAmd, item: AttestCollateralAmdVlekCrl, class: attestCollateralClassRevocation,
			params:  attestAmdProductParams,
			request: attestAmdRequest("vlek", "crl"),
			expiry:  attestCrlExpiry,
			verify:  attestVerifyAmdCrl(AttestCollateralAmdVlekCertChain),
		},
		{
			vendor: ComputePolicyVendorNvidia, item: AttestCollateralNvidiaRim, class: attestCollateralClassCertificate,
			params: func(params map[string]string, settings *AttestSettings) error {
				if err := attestCollateralParamNames(params, AttestCollateralParamId); err != nil {
					return err
				}
				if id := params[AttestCollateralParamId]; settings.CollateralRimIdMaxByteCount < len(id) || !attestCollateralRimIdPattern.MatchString(id) {
					return errors.New("id is no RIM id")
				}
				return nil
			},
			request: func(params map[string]string, settings *AttestSettings) (string, []byte) {
				return settings.CollateralNvidiaRimUrl + "/v1/rim/" + params[AttestCollateralParamId], nil
			},
			expiry: attestRimExpiry,
			verify: attestVerifyNvidiaRim,
		},
		{
			vendor: ComputePolicyVendorNvidia, item: AttestCollateralNvidiaOcsp, class: attestCollateralClassRevocation,
			params: attestNvidiaOcspParams,
			request: func(params map[string]string, settings *AttestSettings) (string, []byte) {
				der, _ := base64.RawURLEncoding.DecodeString(params[AttestCollateralParamRequest])
				return settings.CollateralNvidiaOcspUrl + "/", der
			},
			expiry: attestOcspExpiry,
			verify: attestVerifyNvidiaOcsp,
		},
	}
	attestCollateralKinds = map[string]*attestCollateralKind{}
	for _, kind := range kinds {
		attestCollateralKinds[kind.vendor+"/"+kind.item] = kind
	}
}

// Exactly names among params, no other and none missing.
func attestCollateralParamNames(params map[string]string, names ...string) error {
	if len(params) != len(names) {
		return fmt.Errorf("%d parameters, where the item takes %d", len(params), len(names))
	}
	for _, name := range names {
		if _, ok := params[name]; !ok {
			return fmt.Errorf("no %s", name)
		}
	}
	return nil
}

// name's value matches pattern.
func attestCollateralParamMatch(params map[string]string, name string, pattern *regexp.Regexp) error {
	if !pattern.MatchString(params[name]) {
		return fmt.Errorf("%s is not of its form", name)
	}
	return nil
}

// An AMD item of one product.
func attestAmdProductParams(params map[string]string, settings *AttestSettings) error {
	if err := attestCollateralParamNames(params, AttestCollateralParamProduct); err != nil {
		return err
	}
	if _, ok := attestAmdProducts[params[AttestCollateralParamProduct]]; !ok {
		return errors.New("product is milan, genoa or turin")
	}
	return nil
}

// KDS's url for an AMD item of one product: <kds>/<vcek or vlek>/v1/<Product>/<name>.
func attestAmdRequest(signer string, name string) func(params map[string]string, settings *AttestSettings) (string, []byte) {
	return func(params map[string]string, settings *AttestSettings) (string, []byte) {
		product := attestAmdProducts[params[AttestCollateralParamProduct]]
		return settings.CollateralAmdKdsUrl + "/" + signer + "/v1/" + product + "/" + name, nil
	}
}

// A VCEK's parameters: a product, a chip id of 64 bytes, and KDS's patch levels, canonical decimal, ucodeSPL 0-255 and
// the rest 0-127, fmcSPL on turin alone.
func attestAmdVcekParams(params map[string]string, settings *AttestSettings) error {
	names := []string{AttestCollateralParamProduct, AttestCollateralParamHwid, AttestCollateralParamBlSpl, AttestCollateralParamTeeSpl, AttestCollateralParamSnpSpl, AttestCollateralParamUcodeSpl}
	if params[AttestCollateralParamProduct] == ComputePolicyAmdTurin {
		names = append(names, AttestCollateralParamFmcSpl)
	}
	if err := attestCollateralParamNames(params, names...); err != nil {
		return err
	}
	if _, ok := attestAmdProducts[params[AttestCollateralParamProduct]]; !ok {
		return errors.New("product is milan, genoa or turin")
	}
	if err := attestCollateralParamMatch(params, AttestCollateralParamHwid, attestCollateralHwidPattern()); err != nil {
		return err
	}
	for _, name := range names[2:] {
		limit := uint64(127)
		if name == AttestCollateralParamUcodeSpl {
			limit = 255
		}
		value, err := strconv.ParseUint(params[name], 10, 8)
		if err != nil || limit < value || params[name] != strconv.FormatUint(value, 10) {
			return fmt.Errorf("%s is not a patch level", name)
		}
	}
	return nil
}

// An OCSP item's request: base64url with no padding of a DER request this format writes back byte for byte, one
// certificate's id and no extension, so one certificate names one cache entry and no nonce makes it many.
func attestNvidiaOcspParams(params map[string]string, settings *AttestSettings) error {
	if err := attestCollateralParamNames(params, AttestCollateralParamRequest); err != nil {
		return err
	}
	der, err := base64.RawURLEncoding.DecodeString(params[AttestCollateralParamRequest])
	if err != nil || len(der) == 0 || settings.CollateralOcspRequestMaxByteCount < len(der) {
		return errors.New("request is no OCSP request of its bound")
	}
	request, err := ocsp.ParseRequest(der)
	if err != nil {
		return errors.New("request is no OCSP request")
	}
	canonical, err := request.Marshal()
	if err != nil || !bytes.Equal(canonical, der) {
		return errors.New("request is not one certificate's id alone")
	}
	return nil
}

// One item, as a verifier asks for it and as the cache's path names it. Immutable.
type AttestCollateralRef struct {
	kind   *attestCollateralKind
	params map[string]string
	// The certificate an OCSP answer's signature chains to, which its caller verified; nil for every other item.
	issuer *x509.Certificate
}

// Whether vendor and item name a kind of item this format has.
func AttestCollateralItemKnown(vendor string, item string) bool {
	return attestCollateralKinds[vendor+"/"+item] != nil
}

// The item of vendor and item with params, each checked against its kind. ErrAttestCollateralRefused (format) for an
// item no kind takes.
func NewAttestCollateralRef(vendor string, item string, params map[string]string, settings *AttestSettings) (*AttestCollateralRef, error) {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	kind := attestCollateralKinds[vendor+"/"+item]
	if kind == nil {
		return nil, &AttestCollateralError{Item: "unknown", Check: AttestCollateralCheckFormat, Err: errors.New("no such vendor and item")}
	}
	copied := map[string]string{}
	for name, value := range params {
		copied[name] = value
	}
	ref := &AttestCollateralRef{kind: kind, params: copied}
	if err := kind.params(copied, settings); err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "%s", err)
	}
	return ref, nil
}

// The item a cache request names: vendor and item from its path, its query each parameter once.
func ParseAttestCollateralRef(vendor string, item string, query url.Values, settings *AttestSettings) (*AttestCollateralRef, error) {
	params := map[string]string{}
	for name, values := range query {
		if len(values) != 1 {
			return nil, &AttestCollateralError{Item: "unknown", Check: AttestCollateralCheckFormat, Err: errors.New("a parameter more than once")}
		}
		params[name] = values[0]
	}
	return NewAttestCollateralRef(vendor, item, params, settings)
}

// The OCSP item of cert, issued by issuer, which the caller verified: the request is SHA-1's CertID with no nonce, as
// responders cache them, and the answer is checked under issuer.
func NewAttestCollateralOcspRef(cert *x509.Certificate, issuer *x509.Certificate, settings *AttestSettings) (*AttestCollateralRef, error) {
	if cert == nil || issuer == nil {
		return nil, errors.New("an OCSP item needs its certificate and its issuer")
	}
	der, err := ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{Hash: crypto.SHA1})
	if err != nil {
		return nil, err
	}
	ref, err := NewAttestCollateralRef(ComputePolicyVendorNvidia, AttestCollateralNvidiaOcsp, map[string]string{
		AttestCollateralParamRequest: base64.RawURLEncoding.EncodeToString(der),
	}, settings)
	if err != nil {
		return nil, err
	}
	ref.issuer = issuer
	return ref, nil
}

// The vendor.
func (self *AttestCollateralRef) Vendor() string {
	return self.kind.vendor
}

// The item's name.
func (self *AttestCollateralRef) Item() string {
	return self.kind.item
}

// One parameter's value, empty for none.
func (self *AttestCollateralRef) Param(name string) string {
	return self.params[name]
}

// vendor/item, which names no parameter.
func (self *AttestCollateralRef) String() string {
	return self.kind.vendor + "/" + self.kind.item
}

// The cache's path: /v1/collateral/<vendor>/<item>.
func (self *AttestCollateralRef) Path() string {
	return "/v1/collateral/" + self.kind.vendor + "/" + self.kind.item
}

// The cache's query: the parameters sorted by name, each once.
func (self *AttestCollateralRef) RawQuery() string {
	query := url.Values{}
	for name, value := range self.params {
		query.Set(name, value)
	}
	return query.Encode()
}

// What names the item in the cache, <vendor>/<item>?<query>, whose SHA-256 is its {cmpc_} key (compute-9).
func (self *AttestCollateralRef) Canonical() string {
	if query := self.RawQuery(); query != "" {
		return self.String() + "?" + query
	}
	return self.String()
}

// The SHA-256 of Canonical.
func (self *AttestCollateralRef) Sha256() [32]byte {
	return sha256.Sum256([]byte(self.Canonical()))
}

// What the device keeps a verified copy under: Canonical, and for an OCSP item the issuer it was checked under, so a
// copy is never served for another issuer's ask.
func (self *AttestCollateralRef) keptKey() [32]byte {
	if self.issuer == nil {
		return self.Sha256()
	}
	return sha256.Sum256(append([]byte(self.Canonical()+"\x00"), self.issuer.Raw...))
}

// The header the vendor sends the item's issuer chain in, canonical, which the cache keeps beside its bytes; empty for
// an item that has none.
func (self *AttestCollateralRef) ChainHeader() string {
	return self.kind.chainHeader
}

// The item's own end, read without its signature, and whether the item names one: what the cache keeps it until. An
// error for bytes that are no item of its kind, which the cache keeps nothing of.
func (self *AttestCollateralRef) Expiry(body []byte) (time.Time, bool, error) {
	return self.kind.expiry(body)
}

// The vendor's request for the item: GET, or a POST with its body for an OCSP item, to the url settings give it,
// carrying no Origin, no cookie and no credential, since Intel's service answers an empty body to a request with an
// Origin (§5.7). An error for a vendor url that is not https.
func (self *AttestCollateralRef) VendorRequest(settings *AttestSettings) (*http.Request, error) {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	rawUrl, body := self.kind.request(self.params, settings)
	parsed, err := url.Parse(rawUrl)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, fmt.Errorf("%s: the vendor's url is not https", self)
	}
	method := http.MethodGet
	var reader io.Reader
	if body != nil {
		method = http.MethodPost
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequest(method, parsed.String(), reader)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "*/*")
	if body != nil {
		request.Header.Set("Content-Type", attestOcspRequestContentType)
	}
	return request, nil
}

// One item as it arrived, before any check: its bytes and the header its kind keeps.
type attestCollateralAnswer struct {
	body   []byte
	header http.Header
	// whether the cache gave it, else the device's own fetch
	fromCache bool
}

// One verified item. Read-only once Get returns it.
type AttestCollateralItem struct {
	Ref *AttestCollateralRef
	// The vendor's bytes, unchanged.
	Body []byte
	// The vendor header its kind keeps, its issuer chain, canonical; empty for an item that has none.
	Header http.Header
	// From the item's own signed content: TCB info's issueDate and nextUpdate, a CRL's thisUpdate and nextUpdate, an OCSP
	// answer's thisUpdate and nextUpdate (zero where it names none), a certificate's notBefore and notAfter.
	IssuedAt   time.Time
	NextUpdate time.Time
	// Intel's TCB info and QE identity: its tcbEvaluationDataNumber; 0 for every other item.
	TcbEvaluationDataNumber uint32
	// The chain the item verified under, its signer first and the pinned root, or the caller's issuer, last.
	Chain []*x509.Certificate
	// A CRL's, parsed.
	Crl *x509.RevocationList
	// A certificate item's certificates, leaf first: an AMD chain's AS(V)K and ARK, a VCEK.
	Certificates []*x509.Certificate
	// An OCSP item's answer, parsed: its status is the caller's to judge (ATTEST-M15-02).
	Ocsp *ocsp.Response
	// Whether this copy came from the cache, else from the device's own fetch through its egress.
	FromCache bool
	// When this device verified it, by its clock, and the version of the policy it verified under: a kept copy is
	// served only under that version, and checked again from a fresh copy under any other.
	VerifiedAt    time.Time
	PolicyVersion uint64
}

// A copy whose slices and maps a caller cannot change in the kept one.
func (self *AttestCollateralItem) clone() *AttestCollateralItem {
	copied := *self
	copied.Body = slices.Clone(self.Body)
	copied.Header = self.Header.Clone()
	copied.Chain = slices.Clone(self.Chain)
	copied.Certificates = slices.Clone(self.Certificates)
	return &copied
}

// What NewAttestCollateralClient builds on.
type AttestCollateralClientArgs struct {
	// nil: DefaultAttestSettings.
	Settings *AttestSettings
	// The broker's base url, https://<host>[:port] with no path, whose compute/v1/collateral/ serves the cache; empty
	// asks no cache, every item then fetched through the egress.
	CacheUrl string
	// How the cache is reached. nil: a client held to §6.9's rule for URnetwork's hosts, with no proxy, that follows no
	// redirect.
	CacheHttpClient *http.Client
	// The device's own fetch: FETCH's auto egress (FETCH-M13-01). nil fetches nothing itself, so an item the cache does
	// not give fresh and verified is refused.
	Egress ServiceEgressDialer
	// The roots a vendor host's certificate must chain to on the device's own fetch. nil: the system's.
	VendorRootCAs *x509.CertPool
	// nil reads real time.
	Clock Clock
	// nil logs nothing.
	Log Logger
}

// The device's collateral client. See the file header.
type AttestCollateralClient struct {
	settings      *AttestSettings
	cacheBase     *url.URL
	cacheClient   *http.Client
	egress        ServiceEgressDialer
	vendorRootCAs *x509.CertPool
	clock         Clock
	log           Logger

	stateLock sync.Mutex
	// the newest verified copy of each item, by its Sha256
	kept map[[32]byte]*AttestCollateralItem
}

// A client over args. A cache url that is not an absolute https url with a host and no user, path, query or fragment
// is refused.
func NewAttestCollateralClient(args *AttestCollateralClientArgs) (*AttestCollateralClient, error) {
	if args == nil {
		args = &AttestCollateralClientArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	var cacheBase *url.URL
	if args.CacheUrl != "" {
		parsed, err := url.Parse(args.CacheUrl)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
			(parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, fmt.Errorf("collateral client: %w: not an https base url", errServiceUrl)
		}
		parsed.Path = ""
		cacheBase = parsed
	}
	cacheClient := args.CacheHttpClient
	if cacheClient == nil {
		cacheClient = &http.Client{
			Transport: newServiceHttpTransport(serviceKeyExchangeGroups(nil)),
			CheckRedirect: func(request *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	return &AttestCollateralClient{
		settings:      settings,
		cacheBase:     cacheBase,
		cacheClient:   cacheClient,
		egress:        args.Egress,
		vendorRootCAs: args.VendorRootCAs,
		clock:         clock,
		log:           loggerOrDefault(args.Log),
		kept:          map[[32]byte]*AttestCollateralItem{},
	}, nil
}

// The component's name (compute_sidecar.go).
const attestCollateralComponentName = "attest-collateral"

// Registers the client, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(attestCollateralComponentName, newSidecarAttestCollateralClient, nil)
}

// The client on sidecar: the cache at its broker's url, its own fetch through its auto egress.
func newSidecarAttestCollateralClient(sidecar *Sidecar) (*AttestCollateralClient, error) {
	inferSettings := sidecar.settings.Infer
	if inferSettings == nil {
		inferSettings = DefaultInferSettings()
	}
	return NewAttestCollateralClient(&AttestCollateralClientArgs{
		Settings: sidecar.settings.Attest,
		CacheUrl: inferSettings.ComputeServiceUrl,
		Egress:   &sidecarServiceEgressDialer{sidecar: sidecar},
		Clock:    sidecar.inferClock(),
		Log:      sidecar.log,
	})
}

// This Sidecar's collateral client, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) AttestCollateralClient() (*AttestCollateralClient, error) {
	return sidecarComputeComponent[AttestCollateralClient](self, attestCollateralComponentName)
}

// ref's item, verified under policy, the newest verified policy, at this device's clock: the kept copy while it passes
// and is younger than CollateralOwnFetchAge, else the cache's, and the device's own fetch where the cache's copy is
// older than that, withheld or refused, keeping the newer that verifies. Every failure is an *AttestCollateralError
// naming its check; a failure of both sources names the cache's refusal where its copy arrived and did not verify.
func (self *AttestCollateralClient) Get(ctx context.Context, ref *AttestCollateralRef, policy *ComputePolicy) (*AttestCollateralItem, error) {
	if ref == nil || ref.kind == nil {
		return nil, &AttestCollateralError{Item: "unknown", Check: AttestCollateralCheckFormat, Err: errors.New("no item")}
	}
	if policy == nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckPolicy, "no verified policy")
	}
	key := ref.keptKey()
	now := self.clock.Now()
	kept := self.keptItem(key)
	if kept != nil && kept.PolicyVersion != policy.Version {
		// verified under another policy, whose roots may not be this one's: checked again from a fresh copy
		kept = nil
	}
	if kept != nil && self.current(kept, policy, now) == nil && !self.wantsOwn(kept, now) {
		return kept.clone(), nil
	}
	candidates := []*AttestCollateralItem{}
	if kept != nil && self.current(kept, policy, now) == nil {
		candidates = append(candidates, kept)
	}
	var cacheErr error
	var cacheItem *AttestCollateralItem
	if self.cacheBase == nil {
		cacheErr = attestCollateralRefusal(ref, AttestCollateralCheckUnavailable, "no cache")
	} else if answer, err := self.fetched(ctx, ref, self.fetchCache); err != nil {
		cacheErr = attestCollateralRefusal(ref, AttestCollateralCheckUnavailable, "the cache gave none: %w", err)
	} else if cacheItem, err = self.verify(ctx, ref, answer, policy, now); err != nil {
		cacheErr = err
		cacheItem = nil
	} else {
		candidates = append(candidates, cacheItem)
	}
	var ownErr error
	if cacheItem == nil || self.current(cacheItem, policy, now) != nil || self.wantsOwn(cacheItem, now) {
		if self.egress == nil {
			ownErr = attestCollateralRefusal(ref, AttestCollateralCheckUnavailable, "no egress of its own")
		} else if answer, err := self.fetched(ctx, ref, self.fetchOwn); err != nil {
			ownErr = attestCollateralRefusal(ref, AttestCollateralCheckUnavailable, "its own fetch gave none: %w", err)
		} else if ownItem, err := self.verify(ctx, ref, answer, policy, now); err != nil {
			ownErr = err
		} else {
			candidates = append(candidates, ownItem)
		}
	}
	if len(candidates) == 0 {
		// the cache's copy that arrived and failed says more than an egress that gave nothing, and so does a cache that
		// gave none where the device has no egress
		if AttestCollateralCheckOf(cacheErr) != AttestCollateralCheckUnavailable || ownErr == nil || self.cacheBase != nil && self.egress == nil {
			return nil, cacheErr
		}
		return nil, ownErr
	}
	// the newest copy that still passes; where none does, the newest one's refusal
	var newest, newestPassing *AttestCollateralItem
	for _, candidate := range candidates {
		if newest == nil || newest.IssuedAt.Before(candidate.IssuedAt) {
			newest = candidate
		}
		if self.current(candidate, policy, now) == nil && (newestPassing == nil || newestPassing.IssuedAt.Before(candidate.IssuedAt)) {
			newestPassing = candidate
		}
	}
	if newestPassing == nil {
		return nil, self.current(newest, policy, now)
	}
	newest = newestPassing
	if newest != kept {
		self.keep(key, newest)
	}
	return newest.clone(), nil
}

// The kept copy of key, nil for none.
func (self *AttestCollateralClient) keptItem(key [32]byte) *AttestCollateralItem {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.kept[key]
}

// Keeps item as key's newest copy, the one verified longest ago leaving past CollateralKeptMaxCount.
func (self *AttestCollateralClient) keep(key [32]byte, item *AttestCollateralItem) {
	testHookBarrier("attest_collateral.keep.before", hex.EncodeToString(key[:]))
	defer testHookBarrier("attest_collateral.keep.after", hex.EncodeToString(key[:]))
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settings.CollateralKeptMaxCount <= 0 {
		return
	}
	if current := self.kept[key]; current != nil && item.IssuedAt.Before(current.IssuedAt) {
		// another Get kept a newer copy meanwhile
		return
	}
	self.kept[key] = item
	for self.settings.CollateralKeptMaxCount < len(self.kept) {
		var oldestKey [32]byte
		var oldest *AttestCollateralItem
		for otherKey, other := range self.kept {
			if oldest == nil || other.VerifiedAt.Before(oldest.VerifiedAt) {
				oldestKey, oldest = otherKey, other
			}
		}
		delete(self.kept, oldestKey)
	}
}

// Whether a copy of item is old enough that the device fetches it itself: an item its vendor re-signs, issued more than
// CollateralOwnFetchAge before now.
func (self *AttestCollateralClient) wantsOwn(item *AttestCollateralItem, now time.Time) bool {
	if item.Ref.kind.class == attestCollateralClassCertificate {
		return false
	}
	return self.settings.CollateralOwnFetchAge <= 0 || self.settings.CollateralOwnFetchAge < now.Sub(item.IssuedAt)
}

// The checks of time and policy a verified copy must still pass at now: its validity, every certificate of its chain
// within its own, its age within the policy's maximum for its vendor, and Intel's TCB evaluation number.
func (self *AttestCollateralClient) current(item *AttestCollateralItem, policy *ComputePolicy, now time.Time) error {
	ref := item.Ref
	for _, certificate := range append(slices.Clone(item.Chain), item.Certificates...) {
		if now.Before(certificate.NotBefore) || certificate.NotAfter.Before(now) {
			return attestCollateralRefusal(ref, AttestCollateralCheckChain, "a certificate outside its validity")
		}
	}
	if ref.kind.class != attestCollateralClassCertificate {
		if now.Add(self.settings.CollateralClockSkew).Before(item.IssuedAt) {
			return attestCollateralRefusal(ref, AttestCollateralCheckValidity, "issued after this device's clock")
		}
		if !item.NextUpdate.IsZero() && !now.Before(item.NextUpdate) {
			return attestCollateralRefusal(ref, AttestCollateralCheckValidity, "past its own next update")
		}
		maxAge, ok := attestCollateralMaxAge(policy, ref.kind)
		if !ok {
			return attestCollateralRefusal(ref, AttestCollateralCheckPolicy, "the policy names no maximum age for %s", ref.kind.vendor)
		}
		if maxAge < now.Sub(item.IssuedAt) {
			return attestCollateralRefusal(ref, AttestCollateralCheckAge, "older than the policy's %s", maxAge)
		}
	}
	if ref.kind.tcbEvaluation && item.TcbEvaluationDataNumber < policy.Tcb.Tdx.MinTcbEvaluationDataNumber {
		return attestCollateralRefusal(ref, AttestCollateralCheckTcbEvaluation, "TCB evaluation data number %d under the policy's %d",
			item.TcbEvaluationDataNumber, policy.Tcb.Tdx.MinTcbEvaluationDataNumber)
	}
	return nil
}

// The policy's maximum age for kind's items: its vendor's collateral_days for signed collateral, revocation_days for
// revocation lists; false where the policy names none for the vendor.
func attestCollateralMaxAge(policy *ComputePolicy, kind *attestCollateralKind) (time.Duration, bool) {
	for _, maxAge := range policy.Tcb.MaxAges {
		if maxAge.Vendor != kind.vendor {
			continue
		}
		days := maxAge.CollateralDays
		if kind.class == attestCollateralClassRevocation {
			days = maxAge.RevocationDays
		}
		if days == 0 {
			return 0, false
		}
		return time.Duration(days) * 24 * time.Hour, true
	}
	return 0, false
}

// The kind's checks of answer, then the copy's own times at now; the item it came to.
func (self *AttestCollateralClient) verify(ctx context.Context, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
	if self.settings.CollateralItemMaxByteCount < len(answer.body) {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "past %d bytes", self.settings.CollateralItemMaxByteCount)
	}
	item, err := ref.kind.verify(ctx, self, ref, answer, policy, now)
	if err != nil {
		return nil, err
	}
	item.Ref = ref
	item.Body = answer.body
	item.Header = answer.header
	item.FromCache = answer.fromCache
	item.VerifiedAt = now
	item.PolicyVersion = policy.Version
	return item, nil
}

// The cache's copy: GET <broker>/v1/collateral/<vendor>/<item>?<query> with no credential, the route taking none, and
// none of the cache's own time read.
func (self *AttestCollateralClient) fetchCache(ctx context.Context, ref *AttestCollateralRef) (*attestCollateralAnswer, error) {
	target := *self.cacheBase
	target.Path = ref.Path()
	target.RawQuery = ref.RawQuery()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "*/*")
	response, err := self.cacheClient.Do(request)
	if err != nil {
		// the url names the item's parameters, so the error says only that the cache did not answer
		return nil, errors.New("the cache did not answer")
	}
	defer response.Body.Close()
	return self.answer(ref, response, true)
}

// The device's own copy, through its auto egress.
func (self *AttestCollateralClient) fetchOwn(ctx context.Context, ref *AttestCollateralRef) (*attestCollateralAnswer, error) {
	request, err := ref.VendorRequest(self.settings)
	if err != nil {
		return nil, err
	}
	var answer *attestCollateralAnswer
	err = self.exchangeVendor(ctx, request, func(response *http.Response) error {
		var err error
		answer, err = self.answer(ref, response, false)
		return err
	})
	if err != nil {
		return nil, err
	}
	return answer, nil
}

// Google answered, and with no endorsement of the measurement asked for.
var errAttestGceUnendorsed = errors.New("no endorsement of this firmware")

// Whether status is a server's word that it answers later, not its answer.
func attestStatusUnanswered(status int) bool {
	return 500 <= status || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests
}

// Google's launch endorsement of the firmware measurement on cpu (QD-1538), as Google publishes it, through the device's
// own egress alone and never the broker's cache, which would learn the enclave exists (QD-1536). Its bytes are unread
// here: attestVerifyGceEndorsement checks them. A fetch that got no answer is AttestCollateralCheckUnavailable, as a
// maker's record's is; Google's answer that it has none is not.
func (self *AttestCollateralClient) gceEndorsement(ctx context.Context, cpu string, measurement []byte) ([]byte, error) {
	refuse := func(cause error) ([]byte, error) {
		return nil, attestTeeRefusal(cpu, AttestTeeCheckCollateral, "Google's launch endorsement: %w", cause)
	}
	if self.egress == nil {
		return refuse(errors.New("this client fetches nothing itself"))
	}
	url, err := AttestGceEndorsementUrl(cpu, measurement, self.settings)
	if err != nil {
		return refuse(err)
	}
	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return refuse(errors.New("the settings' location is no url"))
	}
	var endorsement []byte
	read := func(response *http.Response) error {
		if attestStatusUnanswered(response.StatusCode) {
			return fmt.Errorf("status %d", response.StatusCode)
		}
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("%w: status %d", errAttestGceUnendorsed, response.StatusCode)
		}
		maxByteCount := self.settings.GceEndorsementMaxByteCount
		body, err := io.ReadAll(io.LimitReader(response.Body, int64(maxByteCount)+1))
		if err != nil {
			return err
		}
		if len(body) == 0 || maxByteCount < len(body) {
			return fmt.Errorf("%w: %d bytes, outside 1 to %d", errAttestGceUnendorsed, len(body), maxByteCount)
		}
		endorsement = body
		return nil
	}
	if _, err := waitForWork(ctx, self.clock, self.recordsWait(), func(ctx context.Context) (struct{}, error) {
		return struct{}{}, self.exchangeVendor(ctx, request, read)
	}); errors.Is(err, errAttestGceUnendorsed) {
		return refuse(err)
	} else if err != nil {
		return refuse(&AttestCollateralError{Item: "google/launch-endorsement", Check: AttestCollateralCheckUnavailable, Err: err})
	}
	return endorsement, nil
}

// One request to a vendor's host through the device's auto egress, its answer handed to read: the vendor's name
// resolved by DoH through the window and dialed at the checked addresses, the device's own TLS to the vendor's host
// under its roots, one HTTP/1.1 request and its answer, the connection closed after.
func (self *AttestCollateralClient) exchangeVendor(ctx context.Context, request *http.Request, read func(response *http.Response) error) error {
	request = request.WithContext(ctx)
	request.Close = true
	host := request.URL.Hostname()
	port := uint16(443)
	if portText := request.URL.Port(); portText != "" {
		parsed, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || parsed == 0 {
			return errors.New("the vendor's url names no port")
		}
		port = uint16(parsed)
	}
	session, err := self.egress.Session(ctx, &ServiceEgressDialArgs{Egress: AclComputeEgressAuto})
	if err != nil {
		return err
	}
	defer session.Close()
	addrs, err := session.Resolve(ctx, host)
	if err != nil {
		return err
	}
	raw, err := session.DialPinned(ctx, host, port, addrs)
	if err != nil {
		return err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName: host,
		RootCAs:    self.vendorRootCAs,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("the vendor's TLS did not verify: %w", err)
	}
	if err := request.Write(tlsConn); err != nil {
		return err
	}
	response, err := http.ReadResponse(bufio.NewReader(tlsConn), request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	return read(response)
}

// An answer's bytes, at most the item bound, and the one header its kind keeps, at most the header bound; an error
// for any status but 200.
func (self *AttestCollateralClient) answer(ref *AttestCollateralRef, response *http.Response, fromCache bool) (*attestCollateralAnswer, error) {
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", response.StatusCode)
	}
	maxByteCount := self.settings.CollateralItemMaxByteCount
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(maxByteCount)+1))
	if err != nil {
		return nil, err
	}
	if maxByteCount < len(body) {
		return nil, fmt.Errorf("past %d bytes", maxByteCount)
	}
	header := http.Header{}
	if name := ref.ChainHeader(); name != "" {
		values := response.Header.Values(name)
		if len(values) != 1 || self.settings.CollateralHeaderMaxByteCount < len(values[0]) {
			return nil, errors.New("not one issuer chain within its bound")
		}
		header.Set(name, values[0])
	}
	return &attestCollateralAnswer{body: body, header: header, fromCache: fromCache}, nil
}

// The verification's call waits for the maker's records at most CollateralFetchTimeout (K-2).
func (self *AttestCollateralClient) recordsWait() *HarnessWait {
	timeout := self.settings.CollateralFetchTimeout
	if timeout <= 0 {
		timeout = DefaultAttestSettings().CollateralFetchTimeout
	}
	return &HarnessWait{Row: "K-2", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall,
		On: "the maker's records of the TEE's hardware", Deadline: self.clock.Now().Add(timeout)}
}

// One fetch's answer, waited for as the maker's records are.
func (self *AttestCollateralClient) fetched(ctx context.Context, ref *AttestCollateralRef,
	fetch func(ctx context.Context, ref *AttestCollateralRef) (*attestCollateralAnswer, error)) (*attestCollateralAnswer, error) {
	return waitForWork(ctx, self.clock, self.recordsWait(), func(ctx context.Context) (*attestCollateralAnswer, error) {
		return fetch(ctx, ref)
	})
}

// Whether cert's SHA-256 is one of hashes, lowercase hex.
func attestCertificatePinned(cert *x509.Certificate, hashes []string) bool {
	sum := sha256.Sum256(cert.Raw)
	return slices.Contains(hashes, hex.EncodeToString(sum[:]))
}

// Exactly count PEM certificates, nothing else beside them.
func attestPemCertificates(data []byte, count int) ([]*x509.Certificate, error) {
	certificates := []*x509.Certificate{}
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("a %s block", block.Type)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, certificate)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("bytes beside the certificates")
	}
	if len(certificates) != count {
		return nil, fmt.Errorf("%d certificates, where %d are", len(certificates), count)
	}
	return certificates, nil
}

// A CRL in DER, or in PEM as some vendors serve it.
func attestParseCrl(body []byte) (*x509.RevocationList, error) {
	if block, rest := pem.Decode(body); block != nil {
		if block.Type != "X509 CRL" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("not one X509 CRL block")
		}
		body = block.Bytes
	}
	return x509.ParseRevocationList(body)
}

// A CRL's own end.
func attestCrlExpiry(body []byte) (time.Time, bool, error) {
	crl, err := attestParseCrl(body)
	if err != nil {
		return time.Time{}, false, err
	}
	if crl.NextUpdate.IsZero() {
		return time.Time{}, false, errors.New("a CRL with no next update")
	}
	return crl.NextUpdate, true, nil
}

// A certificate item's own end: its certificates' earliest notAfter, PEM or a DER certificate alone.
func attestCertificatesExpiry(body []byte) (time.Time, bool, error) {
	certificates := []*x509.Certificate{}
	if block, _ := pem.Decode(body); block != nil {
		parsed, err := attestPemCertificates(body, bytes.Count(body, []byte("-----BEGIN ")))
		if err != nil {
			return time.Time{}, false, err
		}
		certificates = parsed
	} else {
		certificate, err := x509.ParseCertificate(body)
		if err != nil {
			return time.Time{}, false, err
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) == 0 {
		return time.Time{}, false, errors.New("no certificate")
	}
	end := certificates[0].NotAfter
	for _, certificate := range certificates[1:] {
		if certificate.NotAfter.Before(end) {
			end = certificate.NotAfter
		}
	}
	return end, true, nil
}

// Intel's signed JSON: the member's bytes exactly as they arrived, and its signature, the body holding those two
// members alone.
func attestIntelSignedBody(body []byte, member string) ([]byte, []byte, error) {
	outer := map[string]json.RawMessage{}
	if err := json.Unmarshal(body, &outer); err != nil {
		return nil, nil, err
	}
	raw, signatureJson := outer[member], outer[attestIntelSignatureMember]
	if len(outer) != 2 || raw == nil || signatureJson == nil {
		return nil, nil, fmt.Errorf("not %s and its signature alone", member)
	}
	signatureHex := ""
	if err := json.Unmarshal(signatureJson, &signatureHex); err != nil {
		return nil, nil, err
	}
	signature, err := hex.DecodeString(signatureHex)
	if err != nil || len(signature) != attestIntelSignatureByteCount {
		return nil, nil, errors.New("a signature that is not P-256's r and s")
	}
	return raw, signature, nil
}

// The fields of Intel's signed member the checks read.
type attestIntelSignedFields struct {
	Id                      string    `json:"id"`
	IssueDate               time.Time `json:"issueDate"`
	NextUpdate              time.Time `json:"nextUpdate"`
	Fmspc                   string    `json:"fmspc"`
	TcbEvaluationDataNumber int64     `json:"tcbEvaluationDataNumber"`
}

// Intel's signed member's fields, its times set and in order.
func attestIntelSignedRead(raw []byte) (*attestIntelSignedFields, error) {
	fields := &attestIntelSignedFields{}
	if err := json.Unmarshal(raw, fields); err != nil {
		return nil, err
	}
	if fields.IssueDate.IsZero() || fields.NextUpdate.IsZero() || !fields.IssueDate.Before(fields.NextUpdate) {
		return nil, errors.New("issue and next-update times out of order")
	}
	if fields.TcbEvaluationDataNumber < 0 || 1<<32 <= fields.TcbEvaluationDataNumber {
		return nil, errors.New("a TCB evaluation data number past 32 bits")
	}
	return fields, nil
}

// Intel's signed member's own end, for the cache.
func attestIntelSignedExpiry(member string) func(body []byte) (time.Time, bool, error) {
	return func(body []byte) (time.Time, bool, error) {
		raw, _, err := attestIntelSignedBody(body, member)
		if err != nil {
			return time.Time{}, false, err
		}
		fields, err := attestIntelSignedRead(raw)
		if err != nil {
			return time.Time{}, false, err
		}
		return fields.NextUpdate, true, nil
	}
}

// Intel's issuer chain from header name: its signer and the root, URL-escaped PEM, the root one the policy pins, the
// signer under it.
func attestIntelIssuerChain(ref *AttestCollateralRef, header http.Header, name string, policy *ComputePolicy) ([]*x509.Certificate, error) {
	values := header.Values(name)
	if len(values) != 1 {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "not one issuer chain")
	}
	unescaped, err := url.QueryUnescape(values[0])
	if err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "an issuer chain that does not unescape")
	}
	certificates, err := attestPemCertificates([]byte(unescaped), 2)
	if err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "an issuer chain that is not two certificates: %s", err)
	}
	signer, root := certificates[0], certificates[1]
	if !attestCertificatePinned(root, policy.Roots.IntelSgx) {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckRoot, "a root the policy does not pin")
	}
	if err := root.CheckSignature(root.SignatureAlgorithm, root.RawTBSCertificate, root.Signature); err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckChain, "a root that does not sign itself")
	}
	if !bytes.Equal(signer.RawIssuer, root.RawSubject) || signer.CheckSignatureFrom(root) != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckChain, "a signer the root did not sign")
	}
	return certificates, nil
}

// The checks of Intel's TCB info or QE identity: the chain, the ECDSA signature over member's bytes, its id, an FMSPC
// the asked one, its times and its TCB evaluation number.
func attestVerifyIntelSigned(member string, id string) func(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
	return func(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
		chain, err := attestIntelIssuerChain(ref, answer.header, ref.kind.chainHeader, policy)
		if err != nil {
			return nil, err
		}
		raw, signature, err := attestIntelSignedBody(answer.body, member)
		if err != nil {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "%s", err)
		}
		publicKey, ok := chain[0].PublicKey.(*ecdsa.PublicKey)
		if !ok || publicKey.Curve != elliptic.P256() {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckSignature, "a signer whose key is not P-256's")
		}
		digest := sha256.Sum256(raw)
		r := new(big.Int).SetBytes(signature[:attestIntelSignatureByteCount/2])
		s := new(big.Int).SetBytes(signature[attestIntelSignatureByteCount/2:])
		if !ecdsa.Verify(publicKey, digest[:], r, s) {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckSignature, "a signature that does not verify")
		}
		fields, err := attestIntelSignedRead(raw)
		if err != nil {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "%s", err)
		}
		if fields.Id != id {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckBinding, "an item of another id")
		}
		if fmspc := ref.Param(AttestCollateralParamFmspc); fmspc != "" && !strings.EqualFold(fields.Fmspc, fmspc) {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckBinding, "another platform's TCB info")
		}
		return &AttestCollateralItem{
			IssuedAt:                fields.IssueDate,
			NextUpdate:              fields.NextUpdate,
			TcbEvaluationDataNumber: uint32(fields.TcbEvaluationDataNumber),
			Chain:                   chain,
		}, nil
	}
}

// The checks of a CRL under issuer: its signature, its issuer's name, its times set.
func attestVerifyCrl(ref *AttestCollateralRef, body []byte, issuer *x509.Certificate) (*x509.RevocationList, error) {
	crl, err := attestParseCrl(body)
	if err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "no CRL: %s", err)
	}
	if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckBinding, "a CRL of another issuer")
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckSignature, "a CRL its issuer did not sign")
	}
	if crl.ThisUpdate.IsZero() || crl.NextUpdate.IsZero() || !crl.ThisUpdate.Before(crl.NextUpdate) {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "a CRL's times out of order")
	}
	return crl, nil
}

// The checks of a PCK CRL: the chain, its CA the asked one, the CRL under it.
func attestVerifyIntelPckCrl(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
	chain, err := attestIntelIssuerChain(ref, answer.header, ref.kind.chainHeader, policy)
	if err != nil {
		return nil, err
	}
	caName := attestIntelPlatformCaName
	if ref.Param(AttestCollateralParamCa) == AttestCollateralIntelCaProcessor {
		caName = attestIntelProcessorCaName
	}
	if chain[0].Subject.CommonName != caName {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckBinding, "another CA's CRL")
	}
	crl, err := attestVerifyCrl(ref, answer.body, chain[0])
	if err != nil {
		return nil, err
	}
	return &AttestCollateralItem{IssuedAt: crl.ThisUpdate, NextUpdate: crl.NextUpdate, Chain: chain, Crl: crl}, nil
}

// The checks of the SGX root CA's CRL: under the root a verified QE identity's chain ends at, which the policy pins.
func attestVerifyIntelRootCaCrl(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
	identityRef, err := NewAttestCollateralRef(ComputePolicyVendorIntel, AttestCollateralIntelTdxQeIdentity, nil, client.settings)
	if err != nil {
		return nil, err
	}
	identity, err := client.Get(ctx, identityRef, policy)
	if err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckRoot, "no verified root to check it under: %w", err)
	}
	root := identity.Chain[len(identity.Chain)-1]
	crl, err := attestVerifyCrl(ref, answer.body, root)
	if err != nil {
		return nil, err
	}
	return &AttestCollateralItem{IssuedAt: crl.ThisUpdate, NextUpdate: crl.NextUpdate, Chain: []*x509.Certificate{root}, Crl: crl}, nil
}

// The checks of an AMD chain: the AS(V)K and the ARK, the ARK the one the policy pins for the product's family and
// signing itself, the AS(V)K named namePrefix and the product, under it.
func attestVerifyAmdChain(namePrefix string) func(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
	return func(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
		certificates, err := attestPemCertificates(answer.body, 2)
		if err != nil {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "%s", err)
		}
		signer, ark := certificates[0], certificates[1]
		family := ref.Param(AttestCollateralParamProduct)
		hashes := []string{}
		for _, pinned := range policy.Roots.AmdArks {
			if pinned.Family == family {
				hashes = append(hashes, pinned.Sha256)
			}
		}
		if !attestCertificatePinned(ark, hashes) {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckRoot, "an ARK the policy does not pin for its family")
		}
		if err := ark.CheckSignature(ark.SignatureAlgorithm, ark.RawTBSCertificate, ark.Signature); err != nil {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckChain, "an ARK that does not sign itself")
		}
		if !bytes.Equal(signer.RawIssuer, ark.RawSubject) || signer.CheckSignatureFrom(ark) != nil {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckChain, "a signing key the ARK did not sign")
		}
		if signer.Subject.CommonName != namePrefix+attestAmdProducts[family] {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckBinding, "another chain's signing key")
		}
		return &AttestCollateralItem{
			IssuedAt:     signer.NotBefore,
			NextUpdate:   attestEarlier(signer.NotAfter, ark.NotAfter),
			Chain:        certificates,
			Certificates: certificates,
		}, nil
	}
}

// The earlier of a and b.
func attestEarlier(a time.Time, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// The checks of a VCEK: under the ASK of its product's verified chain, the certificate of the asked chip at the asked
// TCB, its extensions holding the hardware id and each patch level asked.
func attestVerifyAmdVcek(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
	chainRef, err := NewAttestCollateralRef(ComputePolicyVendorAmd, AttestCollateralAmdVcekCertChain, map[string]string{
		AttestCollateralParamProduct: ref.Param(AttestCollateralParamProduct),
	}, client.settings)
	if err != nil {
		return nil, err
	}
	chain, err := client.Get(ctx, chainRef, policy)
	if err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckRoot, "no verified ASK to check it under: %w", err)
	}
	vcek, err := x509.ParseCertificate(answer.body)
	if err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "no certificate: %s", err)
	}
	ask := chain.Certificates[0]
	if !bytes.Equal(vcek.RawIssuer, ask.RawSubject) {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckChain, "a VCEK of another ASK")
	}
	if err := vcek.CheckSignatureFrom(ask); err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckSignature, "a VCEK its ASK did not sign")
	}
	hwid, err := hex.DecodeString(ref.Param(AttestCollateralParamHwid))
	if err != nil || !bytes.Equal(attestAmdHwid(vcek), hwid) {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckBinding, "another chip's VCEK")
	}
	for name, oid := range map[string]asn1.ObjectIdentifier{
		AttestCollateralParamBlSpl:    attestAmdBlSplOid,
		AttestCollateralParamTeeSpl:   attestAmdTeeSplOid,
		AttestCollateralParamSnpSpl:   attestAmdSnpSplOid,
		AttestCollateralParamUcodeSpl: attestAmdUcodeSplOid,
	} {
		level, ok := attestAmdSpl(vcek, oid)
		if !ok || strconv.Itoa(level) != ref.Param(name) {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckBinding, "a VCEK at another TCB")
		}
	}
	return &AttestCollateralItem{
		IssuedAt:     vcek.NotBefore,
		NextUpdate:   vcek.NotAfter,
		Chain:        append([]*x509.Certificate{vcek}, chain.Certificates...),
		Certificates: []*x509.Certificate{vcek},
	}, nil
}

// A VCEK's hardware id: KDS writes its 64 bytes untagged, or as an OCTET STRING; nil for neither.
func attestAmdHwid(certificate *x509.Certificate) []byte {
	for _, extension := range certificate.Extensions {
		if !extension.Id.Equal(attestAmdHwidOid) {
			continue
		}
		if len(extension.Value) == attestAmdHwidByteCount {
			return extension.Value
		}
		octets := []byte{}
		if rest, err := asn1.Unmarshal(extension.Value, &octets); err == nil && len(rest) == 0 && len(octets) == attestAmdHwidByteCount {
			return octets
		}
		return nil
	}
	return nil
}

// A VCEK's patch level under oid, an INTEGER 0-255, and whether it has one.
func attestAmdSpl(certificate *x509.Certificate, oid asn1.ObjectIdentifier) (int, bool) {
	for _, extension := range certificate.Extensions {
		if !extension.Id.Equal(oid) {
			continue
		}
		level := 0
		if rest, err := asn1.Unmarshal(extension.Value, &level); err != nil || len(rest) != 0 || level < 0 || 255 < level {
			return 0, false
		}
		return level, true
	}
	return 0, false
}

// The checks of an AMD CRL: under the ARK of its product's verified chain of chainItem.
func attestVerifyAmdCrl(chainItem string) func(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
	return func(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
		chainRef, err := NewAttestCollateralRef(ComputePolicyVendorAmd, chainItem, map[string]string{
			AttestCollateralParamProduct: ref.Param(AttestCollateralParamProduct),
		}, client.settings)
		if err != nil {
			return nil, err
		}
		chain, err := client.Get(ctx, chainRef, policy)
		if err != nil {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckRoot, "no verified ARK to check it under: %w", err)
		}
		ark := chain.Certificates[len(chain.Certificates)-1]
		crl, err := attestVerifyCrl(ref, answer.body, ark)
		if err != nil {
			return nil, err
		}
		return &AttestCollateralItem{IssuedAt: crl.ThisUpdate, NextUpdate: crl.NextUpdate, Chain: []*x509.Certificate{ark}, Crl: crl}, nil
	}
}

// What NVIDIA's RIM service answers around a RIM: the base64 of its signed SWID XML among its members.
type attestNvidiaRimAnswer struct {
	Rim string `json:"rim"`
}

// A RIM names no end of its own: the cache keeps it to its own bound.
func attestRimExpiry(body []byte) (time.Time, bool, error) {
	answer := &attestNvidiaRimAnswer{}
	if err := json.Unmarshal(body, answer); err != nil {
		return time.Time{}, false, err
	}
	if _, err := base64.StdEncoding.DecodeString(answer.Rim); err != nil || answer.Rim == "" {
		return time.Time{}, false, errors.New("no RIM in the answer")
	}
	return time.Time{}, false, nil
}

// A RIM's check: ATTEST-M15-02's XML signature over its SWID document to NVIDIA's pinned RIM root, which fills the
// item's times and chain; nil until it registers.
var attestCollateralRimVerifier func(ref *AttestCollateralRef, body []byte, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error)

// Registers a RIM's check from ATTEST-M15-02's file at init. A second registration, or a nil one, is a build error,
// which panics.
func registerAttestCollateralRimVerifier(verify func(ref *AttestCollateralRef, body []byte, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error)) {
	if verify == nil || attestCollateralRimVerifier != nil {
		panic("a RIM's check registered twice or as nil")
	}
	attestCollateralRimVerifier = verify
}

// The checks of a RIM: the registered check, else refused unverifiable, closed.
func attestVerifyNvidiaRim(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
	if attestCollateralRimVerifier == nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckUnverifiable, "a RIM's XML signature check is not in this build")
	}
	return attestCollateralRimVerifier(ref, answer.body, policy, now)
}

// An OCSP answer's own end, read without its signature: its nextUpdate, or its thisUpdate where it names none, which
// the cache then keeps nothing of, newer answers being ready at any time (RFC 6960).
func attestOcspExpiry(body []byte) (time.Time, bool, error) {
	response, err := ocsp.ParseResponse(body, nil)
	if err != nil {
		return time.Time{}, false, err
	}
	if response.NextUpdate.IsZero() {
		return response.ThisUpdate, true, nil
	}
	return response.NextUpdate, true, nil
}

// The checks of an OCSP answer: its request the asked issuer's, the answer signed by that issuer or by a responder it
// certified for OCSP signing, for the asked serial.
func attestVerifyNvidiaOcsp(ctx context.Context, client *AttestCollateralClient, ref *AttestCollateralRef, answer *attestCollateralAnswer, policy *ComputePolicy, now time.Time) (*AttestCollateralItem, error) {
	issuer := ref.issuer
	if issuer == nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckRoot, "an OCSP answer is checked under the issuer its caller verified")
	}
	der, _ := base64.RawURLEncoding.DecodeString(ref.Param(AttestCollateralParamRequest))
	request, err := ocsp.ParseRequest(der)
	if err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "no OCSP request")
	}
	if !attestOcspRequestNames(request, issuer) {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckBinding, "a request of another issuer")
	}
	response, err := ocsp.ParseResponse(answer.body, issuer)
	if err != nil {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckSignature, "an answer its issuer did not sign: %s", err)
	}
	if response.SerialNumber == nil || response.SerialNumber.Cmp(request.SerialNumber) != 0 {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckBinding, "an answer for another certificate")
	}
	chain := []*x509.Certificate{issuer}
	// an issuer that signs its own answers needs no delegation; a responder it certified needs OCSP signing
	if responder := response.Certificate; responder != nil && !bytes.Equal(responder.Raw, issuer.Raw) {
		if !slices.Contains(responder.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) {
			return nil, attestCollateralRefusal(ref, AttestCollateralCheckChain, "a responder not certified for OCSP signing")
		}
		chain = []*x509.Certificate{responder, issuer}
	}
	if response.ThisUpdate.IsZero() || (!response.NextUpdate.IsZero() && !response.ThisUpdate.Before(response.NextUpdate)) {
		return nil, attestCollateralRefusal(ref, AttestCollateralCheckFormat, "an answer's times out of order")
	}
	return &AttestCollateralItem{IssuedAt: response.ThisUpdate, NextUpdate: response.NextUpdate, Chain: chain, Ocsp: response}, nil
}

// Whether request's issuer hashes are issuer's, under the request's own hash.
func attestOcspRequestNames(request *ocsp.Request, issuer *x509.Certificate) bool {
	if !request.HashAlgorithm.Available() {
		return false
	}
	publicKeyInfo := struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}{}
	if rest, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &publicKeyInfo); err != nil || len(rest) != 0 {
		return false
	}
	nameHash := request.HashAlgorithm.New()
	nameHash.Write(issuer.RawSubject)
	keyHash := request.HashAlgorithm.New()
	keyHash.Write(publicKeyInfo.PublicKey.RightAlign())
	return bytes.Equal(nameHash.Sum(nil), request.IssuerNameHash) && bytes.Equal(keyHash.Sum(nil), request.IssuerKeyHash)
}
