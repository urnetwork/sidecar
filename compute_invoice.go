//go:build !ios_extension && !sidecar_http

package sidecar

import "time"

// The assets accepted by the crypto payment rail. Availability and the
// quote come from the server for every invoice.
func ComputeInvoiceAssets() []string {
	return []string{"usdc_solana", "zec", "xmr", "tao", "btc", "eth", "sol"}
}

// Instructions to display, without a payment credential or status token.
type ComputeInvoice struct {
	IntentId       string    `json:"intent_id"`
	Asset          string    `json:"asset"`
	Quantity       int64     `json:"quantity"`
	Network        string    `json:"network"`
	NetworkWarning string    `json:"network_warning"`
	Amount         string    `json:"amount"`
	Address        string    `json:"address"`
	Memo           string    `json:"memo,omitempty"`
	Uri            string    `json:"uri,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
}
