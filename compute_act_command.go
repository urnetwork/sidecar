//go:build !ios_extension && !sidecar_http && !js

// The compute acts an owner makes with their own sign-in (DESIGN-COMPUTE §14.3, D-CACL-9). On Community, and on a Pro
// network whose log is on its own devices, api holds no projection that names an Owner's sidecar, so it answers a
// device's token neither a purchase, a redemption, a refund nor an acceptance, and takes the owner's sign-in. No daemon holds one
// (D-TEAM-7), so `ur` runs the act as one admin command its person allows:
//
//	POST /compute/checkout        credits, or a tier with the month's price and the plan it replaces, as the person
//	                              confirmed them: api runs it only while its own review of the tier says the same
//	POST /compute/credits/crypto  a coin and the number of $5 steps
//	POST /compute/refund          one lot
//	POST /compute/promo/redeem    a commitment to one code
//	POST /compute/terms           the web search clause at the version the person read
//
// A body is one JSON object of texts, byte for byte as this file writes it, and names the network, since the person's
// browser may be signed in to another one. It rides in the browser's URL and the consent page shows it, and a promotion
// code never travels in a URL: a redemption's command commits to its code, and the request that runs it opens the
// commitment in ComputePromoOpeningHeader.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

const (
	computeActCheckoutPath = "/compute/checkout"
	computeActInvoicePath  = "/compute/credits/crypto"
	computeActRefundPath   = "/compute/refund"
	computeActRedeemPath   = "/compute/promo/redeem"
)

// The header beside a redemption's command that opens its commitment: the nonce, a dot and the code.
const ComputePromoOpeningHeader = "Ur-Compute-Promo-Opening"

// What a commitment's digest starts with, so it stands for nothing else.
const computePromoCommitmentLabel = "ur compute promo code v1\x00"

// The bytes of a commitment's nonce, which keep a short code from being found from its digest.
const computePromoNonceByteCount = 32

// A command's body that is not one act as this file writes it: the error names no value.
var ErrComputeActCommand = errors.New("a compute act's command names its network and one act alone")

// One act, as its command's body names it.
type ComputeActCommand struct {
	NetworkId Id
	// The route's own body, as a device sends it; nil for a redemption, whose code comes beside its command.
	Body []byte
	// The tier a checkout subscribes to; 0 for any other act.
	Tier ComputeTier
	// What a redemption commits to; empty for any other act.
	commitment string
}

// The acts' paths, in order. Each takes POST.
func ComputeActCommandPaths() []string {
	return []string{computeActCheckoutPath, computeActInvoicePath, computeActRedeemPath, computeActRefundPath, computeTermsPath}
}

// path's command for networkId, fields its act.
func computeActCommand(path string, networkId Id, fields map[string]string) (*AdminCommand, error) {
	if networkId == (Id{}) {
		return nil, ErrComputeActCommand
	}
	fields[computeViewCommandNetwork] = networkId.String()
	body, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	command := &AdminCommand{Method: http.MethodPost, Path: path, Body: body}
	if err := command.Validate(); err != nil {
		return nil, err
	}
	return command, nil
}

// The act behind `ur compute buy`: credits by Stripe Checkout.
func ComputeCreditsCommand(networkId Id, credits int64) (*AdminCommand, error) {
	if !ComputeCreditsSold(DefaultComputeClientSettings(), credits) {
		return nil, computeArgsError(computeCheckoutRoute, "credits are bought in steps")
	}
	return computeActCommand(computeActCheckoutPath, networkId, map[string]string{"credits": strconv.FormatInt(credits, 10)})
}

// The act behind `ur compute plan <tier>`: the change review shows, with its price and the plan it replaces.
func ComputeTierCommand(review *ComputeTierReview) (*AdminCommand, error) {
	if review == nil || review.Tier.String() == "" || review.MonthNanoUsd <= 0 || review.NetworkPlan == "" {
		return nil, computeArgsError(computeCheckoutRoute, "a compute tier with no current price")
	}
	fields := map[string]string{
		"month_nano_usd": strconv.FormatInt(review.MonthNanoUsd, 10),
		"network_plan":   review.NetworkPlan,
		"tier":           review.Tier.String(),
	}
	if review.Current.Tier != "" {
		fields["current_end_ms"] = strconv.FormatInt(review.Current.EndMs, 10)
		fields["current_state"] = review.Current.State
		fields["current_tier"] = review.Current.Tier
	}
	return computeActCommand(computeActCheckoutPath, review.NetworkId, fields)
}

// The act behind `ur compute buy --crypto`: an invoice of quantity $5 steps in asset.
func ComputeInvoiceCommand(networkId Id, asset string, quantity int64) (*AdminCommand, error) {
	return computeActCommand(computeActInvoicePath, networkId, map[string]string{"asset": asset, "quantity": strconv.FormatInt(quantity, 10)})
}

// The act behind `ur compute refund`: the unspent part of one lot.
func ComputeRefundCommand(networkId Id, lotId Id) (*AdminCommand, error) {
	if lotId == (Id{}) {
		return nil, computeArgsError(computeRefundRoute, "no lot")
	}
	return computeActCommand(computeActRefundPath, networkId, map[string]string{"lot_id": lotId.String()})
}

// The act behind `ur compute redeem`: a commitment to code under a nonce from random, and the opening
// ComputePromoOpeningHeader carries beside the command.
func ComputeRedeemCommand(networkId Id, code string, random io.Reader) (command *AdminCommand, opening string, err error) {
	if !computePromoCodeValid(code, DefaultComputeClientSettings()) {
		return nil, "", computeArgsError(computePromoRedeemRoute, "not a promotion code's form")
	}
	nonce := make([]byte, computePromoNonceByteCount)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, "", err
	}
	command, err = computeActCommand(computeActRedeemPath, networkId, map[string]string{"code_commitment": computePromoCommitment(nonce, code)})
	if err != nil {
		return nil, "", err
	}
	return command, base64.RawURLEncoding.EncodeToString(nonce) + "." + code, nil
}

// The act behind `ur compute terms accept`: the web search clause at version, the one the person read.
func ComputeAcceptTermsCommand(networkId Id, version int64) (*AdminCommand, error) {
	if version <= 0 {
		return nil, computeArgsError(computeAcceptTermsRoute, "a clause's version is positive")
	}
	return computeActCommand(computeTermsPath, networkId, map[string]string{"clause": ComputeTermsClauseWebSearch, "version": strconv.FormatInt(version, 10)})
}

// The commitment to code under nonce, which a redemption's command carries in the code's place.
func computePromoCommitment(nonce []byte, code string) string {
	digest := sha256.New()
	digest.Write([]byte(computePromoCommitmentLabel))
	digest.Write(nonce)
	digest.Write([]byte(code))
	return base64.RawURLEncoding.EncodeToString(digest.Sum(nil))
}

// The route's own body for a redemption, its code opened from opening; an error where opening is not the code the person
// allowed.
func (self *ComputeActCommand) OpenRedemption(opening string) ([]byte, error) {
	encodedNonce, code, ok := strings.Cut(opening, ".")
	nonce, err := base64.RawURLEncoding.Strict().DecodeString(encodedNonce)
	if !ok || err != nil || len(nonce) != computePromoNonceByteCount || !computePromoCodeValid(code, DefaultComputeClientSettings()) ||
		self.commitment == "" || computePromoCommitment(nonce, code) != self.commitment {
		return nil, ErrComputeActCommand
	}
	return json.Marshal(map[string]string{"code": code})
}

// Whether the command of body is the change review shows, as ComputeTierCommand writes it.
func ComputeTierCommandReviewed(body []byte, review *ComputeTierReview) bool {
	command, err := ComputeTierCommand(review)
	return err == nil && bytes.Equal(command.Body, body)
}

// The act the command of path names: its body is the JSON object this file writes, byte for byte, so a consent page
// shows all that is done.
func ParseComputeActCommand(path string, body []byte) (*ComputeActCommand, error) {
	fields := map[string]string{}
	if json.Unmarshal(body, &fields) != nil {
		return nil, ErrComputeActCommand
	}
	if canonical, err := json.Marshal(fields); err != nil || !bytes.Equal(canonical, body) {
		return nil, ErrComputeActCommand
	}
	networkId, err := ParseId(fields[computeViewCommandNetwork])
	if err != nil || networkId == (Id{}) {
		return nil, ErrComputeActCommand
	}
	// whether the fields are keys and the network alone, none of them empty
	only := func(keys ...string) bool {
		for key, value := range fields {
			if value == "" || key != computeViewCommandNetwork && !slices.Contains(keys, key) {
				return false
			}
		}
		return len(fields) == len(keys)+1
	}
	number := func(key string) int64 {
		value, err := strconv.ParseInt(fields[key], 10, 64)
		if err != nil || strconv.FormatInt(value, 10) != fields[key] {
			return 0
		}
		return value
	}
	act := &ComputeActCommand{NetworkId: networkId}
	var routeBody any
	switch {
	case path == computeActCheckoutPath && only("credits"):
		credits := number("credits")
		if !ComputeCreditsSold(DefaultComputeClientSettings(), credits) {
			return nil, ErrComputeActCommand
		}
		routeBody = map[string]int64{"credits": credits}
	case path == computeActCheckoutPath && (only("month_nano_usd", "network_plan", "tier") ||
		only("current_end_ms", "current_state", "current_tier", "month_nano_usd", "network_plan", "tier")):
		tier, ok := ParseComputeTier(fields["tier"])
		if !ok || number("month_nano_usd") <= 0 {
			return nil, ErrComputeActCommand
		}
		act.Tier = tier
		routeBody = map[string]ComputeTier{"tier": tier}
	case path == computeActInvoicePath && only("asset", "quantity"):
		if number("quantity") <= 0 || !slices.Contains(ComputeInvoiceAssets(), fields["asset"]) {
			return nil, ErrComputeActCommand
		}
		routeBody = map[string]any{"asset": fields["asset"], "quantity": number("quantity")}
	case path == computeActRefundPath && only("lot_id"):
		lotId, err := ParseId(fields["lot_id"])
		if err != nil || lotId == (Id{}) || lotId.String() != fields["lot_id"] {
			return nil, ErrComputeActCommand
		}
		routeBody = map[string]Id{"lot_id": lotId}
	case path == computeTermsPath && only("clause", "version"):
		if number("version") <= 0 || fields["clause"] != ComputeTermsClauseWebSearch {
			return nil, ErrComputeActCommand
		}
		routeBody = &computeAcceptTermsArgs{Clause: fields["clause"], Version: number("version")}
	case path == computeActRedeemPath && only("code_commitment"):
		if digest, err := base64.RawURLEncoding.Strict().DecodeString(fields["code_commitment"]); err != nil || len(digest) != sha256.Size {
			return nil, ErrComputeActCommand
		}
		act.commitment = fields["code_commitment"]
		return act, nil
	default:
		return nil, ErrComputeActCommand
	}
	if act.Body, err = json.Marshal(routeBody); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrComputeActCommand, err)
	}
	return act, nil
}
