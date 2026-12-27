// Chutes' SN64 service, btauth/1 request authorization and gamma account (CO-97, QD-1920 and QD-2020).
// The service document supplies the receiver at each gate. It cannot redirect the broker, change the
// reviewed triple or switch the deployment to USDC. G-PROV-chutes must verify the wire formats and a
// real E2E test spend independently before a deployment enables this route.
package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"

	operator "github.com/urnetwork/operator-core"
)

// Network identifiers and the accounting unit. Under Chutes' terms one gamma credits one dollar.
const (
	computeChutesNetuid        = 64
	computeChutesGammaServices = "https://api.chutes.ai/gamma/services.json"
	computeChutesGammaBalance  = "https://api.chutes.ai" + computeChutesGammaBalancePath
	// the target its balance read is signed over, which K_P's signer holds it to
	computeChutesGammaBalancePath = "/gamma/balance"
	ComputeChutesGammaUnit        = "nano-gamma"
)

// Only an explicit deployment selection enters the K-112 path. An absent or bad triple never does.
func (self *chutesProvider) Payment() ComputeProviderPayment {
	none := ComputeProviderPayment{}
	if config := self.settings.Gamma; config != nil {
		payment := config.Payments()[ComputeProviderIdChutes]
		if self.settings.UsdcFallback || payment == nil || payment.Method != ComputeProviderPaymentGamma ||
			payment.Netuid != computeChutesNetuid || payment.Validate() != nil {
			return none
		}
		if listed := self.args.Settings.Payment(self.Id()); listed.Method != ComputeProviderPaymentNone && listed != *payment {
			return none
		}
		return *payment
	}
	if self.settings.UsdcFallback && self.args.Settings.Payment(self.Id()).Method != ComputeProviderPaymentGamma {
		return ComputeProviderPayment{Method: ComputeProviderPaymentDirect, Netuid: computeChutesNetuid}
	}
	return none
}

// The fields the gate consumes. Additional documentation or service entries confer no authority.
type computeChutesGammaDocument struct {
	Publishers []struct {
		Netuid uint32 `json:"netuid"`
		Hotkey string `json:"hotkey"`
	} `json:"publishers"`
	Payments []struct {
		Type      string `json:"type"`
		Signature string `json:"signature"`
		Balance   string `json:"balance"`
	} `json:"payments"`
}

// The account read must name K_P. Omission of the amount differs from an explicit zero.
type computeChutesGammaAnswer struct {
	Hotkey       string `json:"hotkey"`
	BalanceMicro *int64 `json:"balance_micro"`
}

// The same limit applies to both documents. No redirect, raw answer, key or propagated HTTP error.
func (self *chutesProvider) readGamma(request *http.Request, value any) error {
	response, err := self.reach.httpClient.Do(request)
	if err != nil {
		return errors.New("chutes: gamma lookup failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("chutes: gamma lookup refused")
	}
	limit := self.settings.PaymentMaxByteCount
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(data)) > limit || json.Unmarshal(data, value) != nil {
		return errors.New("chutes: invalid gamma response")
	}
	return request.Context().Err()
}

// Require one SN64 publisher and one approved btauth/1 gamma payment entry. No cached receiver.
func (self *chutesProvider) gammaReceiver(ctx context.Context, payment ComputeProviderPayment) (string, error) {
	if payment.Method != ComputeProviderPaymentGamma || self.Payment() != payment {
		return "", errors.New("chutes: no SN64 account")
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.PaymentTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, computeChutesGammaServices, nil)
	if err != nil {
		return "", err
	}
	document := &computeChutesGammaDocument{}
	if err := self.readGamma(request, document); err != nil {
		return "", err
	}
	matched := 0
	var receiver string
	for _, publisher := range document.Publishers {
		if publisher.Netuid == payment.Netuid {
			matched++
			receiver = publisher.Hotkey
		}
	}
	if matched != 1 || receiver != payment.ServiceHotkey {
		return "", errors.New("chutes: SN64 publisher differs from the reviewed account")
	}
	found := false
	for _, method := range document.Payments {
		if method.Type == "gamma" {
			if found || method.Signature != computeBtauthProtocol || method.Balance != computeChutesGammaBalance {
				return "", errors.New("chutes: ambiguous or changed gamma terms")
			}
			found = true
		}
	}
	if !found {
		return "", errors.New("chutes: no gamma payment in the service document")
	}
	return receiver, nil
}

// Ask the signer for a call's cost before its stream opens, or nothing where Chutes is not paid in gamma.
func (self *chutesProvider) permitGammaSpend(payment ComputeProviderPayment) func(context.Context, ComputeHotkeySpend) error {
	if payment.Method != ComputeProviderPaymentGamma {
		return nil
	}
	return func(ctx context.Context, spend ComputeHotkeySpend) error {
		if self.args.HotkeySigner == nil {
			return errors.New("chutes: no btauth signer installed")
		}
		return self.args.HotkeySigner.Permit(ctx, self.Id(), spend)
	}
}

// Sign the exact wire target and raw relay bytes, for the call spend names or, with none, for a read. A failed
// signature never tries a bearer key.
func (self *chutesProvider) authorizeGammaRequest(payment ComputeProviderPayment) func(context.Context, *http.Request, []byte, *ComputeHotkeySpend) error {
	if payment.Method == ComputeProviderPaymentDirect {
		return nil
	}
	return func(ctx context.Context, request *http.Request, body []byte, spend *ComputeHotkeySpend) error {
		receiver, err := self.gammaReceiver(ctx, payment)
		if err != nil {
			return err
		}
		signer := self.args.HotkeySigner
		if signer == nil {
			return errors.New("chutes: no btauth signer installed")
		}
		key, err := signer.Hotkey(self.Id())
		account, parseErr := ParseGammaAccountId(payment.ApiKeyHotkey)
		if err != nil || parseErr != nil || key == nil || key.Ss58 != payment.ApiKeyHotkey || !bytes.Equal(key.PublicKey, account[:]) {
			return errors.New("chutes: signer does not control this gamma account")
		}
		digest := sha256.Sum256(body)
		nonce := self.reach.nextNonce()
		message, err := computeBtauthMessage(key.Scheme, request.Method, request.URL.RequestURI(), digest[:], nonce, key.Ss58, receiver)
		if err != nil {
			return err
		}
		// Account and instance reads carry no spend and remain available for reconciliation.
		if request.Method == http.MethodPost && !self.canInvoke(ctx) {
			return errComputeTeeRefused
		}
		signature, err := signer.SignBtauth(ctx, self.Id(), message, spend)
		if err != nil {
			return fmt.Errorf("chutes: btauth signature refused: %w", err)
		}
		signed, err := computeBtauthHeaders(key, receiver, nonce, signature)
		if err != nil {
			return err
		}
		request.Header.Set(ComputeBtauthHeaderVersion, signed.version)
		request.Header.Set(ComputeBtauthHeaderHotkey, signed.hotkey)
		request.Header.Set(ComputeBtauthHeaderReceiver, signed.receiver)
		request.Header.Set(ComputeBtauthHeaderNonce, strconv.FormatInt(signed.nonce, 10))
		if signed.crypto != "" {
			request.Header.Set(ComputeBtauthHeaderCrypto, signed.crypto)
		}
		request.Header.Set(ComputeBtauthHeaderSignature, signed.signature)
		return ctx.Err()
	}
}

// Read Chutes' balance under K_P, converted to nano-USD exactly. The service can report an
// overdrawn balance, which the forecast must see even though it leaves no room for a reservation.
func (self *chutesProvider) Balance(ctx context.Context) (operator.NanoCents, error) {
	payment := self.Payment()
	if payment.Method != ComputeProviderPaymentGamma {
		return 0, ErrComputeNotOffered
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.PaymentTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, computeChutesGammaBalance, nil)
	if err != nil {
		return 0, err
	}
	if err := self.authorizeGammaRequest(payment)(ctx, request, nil, nil); err != nil {
		return 0, err
	}
	answer := &computeChutesGammaAnswer{}
	if err := self.readGamma(request, answer); err != nil {
		return 0, err
	}
	if answer.Hotkey != payment.ApiKeyHotkey || answer.BalanceMicro == nil ||
		*answer.BalanceMicro > math.MaxInt64/1000 || *answer.BalanceMicro < math.MinInt64/1000 {
		return 0, errors.New("chutes: balance must name this account and an exact amount")
	}
	return *answer.BalanceMicro * 1000, nil
}
