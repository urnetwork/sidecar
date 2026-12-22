// computetest.FakeUsdcRail (TIER-6): a USDC payment on Solana as Helius delivers it to server's POST /pay/solana. The
// invoice names a recipient and a reference; Pay answers one signed-off transfer of USDC naming both, and Deliver posts
// it, as often as the test asks: the same transaction again is the rail's second credit of one invoice.
//
// The mint and the recipient are server's own, passed in by the test. Every other account and each signature is
// synthetic, drawn from the seed. A USDC payment is final when it is delivered, so the rail has no orphan.
//
// Safe for concurrent use.

package computetest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The fake USDC rail's settings (QD-702).
type FakeUsdcRailSettings struct {
	// The USDC mint server credits.
	Mint string
	// What the Authorization header carries: helius.yml's webhook_auth_header, synthetic, test only.
	WebhookAuthHeader string
	// What accounts and signatures are drawn from, so a run reproduces: a fixed synthetic string.
	Seed string
}

// The defaults, the only place one is set, with server's mint.
func DefaultFakeUsdcRailSettings(mint string) *FakeUsdcRailSettings {
	return &FakeUsdcRailSettings{Mint: mint, WebhookAuthHeader: "synthetic-helius-webhook-secret-test-only", Seed: "computetest fake usdc rail"}
}

// A payment made, by its transaction's signature.
type fakeUsdcPayment struct {
	signature string
	sender    string
	body      []byte
	delivered int
}

// The coin side of the USDC rail (see the file header). Safe for concurrent use.
type FakeUsdcRail struct {
	settings *FakeUsdcRailSettings
	clock    sidecar.Clock

	stateLock sync.Mutex
	payments  []*fakeUsdcPayment
}

func NewFakeUsdcRail(settings *FakeUsdcRailSettings, clock sidecar.Clock) *FakeUsdcRail {
	return &FakeUsdcRail{settings: settings, clock: clock}
}

// server's vault resource helius.yml: the webhook's secret and nothing that reads a chain.
func (self *FakeUsdcRail) VaultYaml() string {
	return fakeCryptoRailVaultYaml("helius", [][2]string{{"webhook_auth_header", self.settings.WebhookAuthHeader}})
}

// Pays microUsd to recipient under the invoice's reference, empty for a payment that names none: the transaction's
// synthetic signature, undelivered.
func (self *FakeUsdcRail) Pay(recipient string, reference string, microUsd int64) (string, error) {
	if recipient == "" || microUsd <= 0 {
		return "", fmt.Errorf("%w: a payment names its recipient and an amount", ErrFakeStoreState)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	position := len(self.payments) + 1
	payer := self.syntheticKey(fmt.Sprintf("payer/%d", position), 44)
	accounts := []map[string]any{{"account": payer}, {"account": recipient}}
	if reference != "" {
		accounts = append(accounts, map[string]any{"account": reference})
	}
	timestamp := int64(0)
	if self.clock != nil {
		timestamp = self.clock.Now().Unix()
	}
	signature := self.syntheticKey(fmt.Sprintf("signature/%d", position), 88)
	body, err := json.Marshal([]map[string]any{{"type": "TRANSFER", "source": "SOLANA_PROGRAM_LIBRARY", "signature": signature, "timestamp": timestamp,
		"slot": 1000 + position, "feePayer": payer, "transactionError": nil, "accountData": accounts,
		"tokenTransfers": []map[string]any{{"mint": self.settings.Mint, "fromUserAccount": payer, "toUserAccount": recipient,
			"tokenAmount": json.Number(fmt.Sprintf("%d.%06d", microUsd/1_000_000, microUsd%1_000_000)), "tokenStandard": "Fungible"}}}})
	if err != nil {
		return "", err
	}
	self.payments = append(self.payments, &fakeUsdcPayment{signature: signature, sender: payer, body: body})
	return signature, nil
}

// Posts signature's transaction to url, server's POST /pay/solana, through client, nil for a plain one, and answers the
// status: once is the payment, and each time after a redelivery.
func (self *FakeUsdcRail) Deliver(ctx context.Context, client *http.Client, url string, signature string) (int, error) {
	payment := func() *fakeUsdcPayment {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, payment := range self.payments {
			if payment.signature == signature {
				payment.delivered += 1
				return payment
			}
		}
		return nil
	}()
	if payment == nil {
		return 0, fmt.Errorf("%w: no payment %s", ErrFakeStoreUnknown, signature)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payment.body))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", self.settings.WebhookAuthHeader)
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	io.Copy(io.Discard, response.Body)
	return response.StatusCode, nil
}

// The wallet signature was paid from, "" for a payment the rail never took. Each delivery names it, as Helius does.
func (self *FakeUsdcRail) Sender(signature string) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, payment := range self.payments {
		if payment.signature == signature {
			return payment.sender
		}
	}
	return ""
}

// How many times signature's transaction was delivered.
func (self *FakeUsdcRail) Delivered(signature string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, payment := range self.payments {
		if payment.signature == signature {
			return payment.delivered
		}
	}
	return 0
}

// A base58-looking string of length, drawn from the seed: never a key anyone holds.
func (self *FakeUsdcRail) syntheticKey(label string, length int) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	key := []byte{}
	for block := 0; len(key) < length; block += 1 {
		for _, value := range sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d", self.settings.Seed, label, block))) {
			key = append(key, alphabet[int(value)%len(alphabet)])
		}
	}
	return string(key[:length])
}
