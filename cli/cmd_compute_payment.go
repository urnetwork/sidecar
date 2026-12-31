// The checkout pages and coin invoices that ur compute opened (DESIGN-UI.md T63 to T65, decision 1184). ur ends as soon as a page is open,
// and the service hears of a payment some time later, so the next `ur compute buy` or `ur compute plan` can't tell by
// itself whether the person has just paid. Each page is therefore kept, over restarts, until it is paid or takes no more
// money:
//
//	the same again   opens the page that is already open, and no second one
//	another choice   reads first. A payment that is in is told, and nothing is bought. One that is not is named with its
//	                 page, and the person says on the terminal to go on, since paying there still counts
//
// An invoice in a coin is such a page too: it has an address in place of a link, and takes money until it expires.
//
// A page is kept as its link and what it is for, in the person's own state directory. What can't be kept or read back is
// said and stops no purchase.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
)

// The most of the file that is read: a page takes under 1 KiB, and one is open for at most a day.
const urComputePagesByteCount = 256 << 10

// One checkout page that can still be paid.
type urComputePage struct {
	NetworkId sidecar.Id `json:"network_id"`
	// What it is for: a tier's word, or credits in dollars.
	Tier    string    `json:"tier,omitempty"`
	Credits int64     `json:"credits,omitempty"`
	Url     string    `json:"url,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
	// For a payment in a coin, how to pay it, in place of the link.
	Invoice *sidecar.ComputeInvoice `json:"invoice,omitempty"`
	// The balance as it was before the page opened, which is where credits show.
	BalanceNanoUsd int64      `json:"balance_nano_usd,omitempty"`
	CreditExpires  *time.Time `json:"credit_expires,omitempty"`
}

func (self *urComputePage) name() string {
	if tier, ok := sidecar.ParseComputeTier(self.Tier); ok {
		return tier.Name()
	}
	if asset := self.asset(); asset != "" {
		return fmt.Sprintf("%d compute credits in %s", self.Credits, asset)
	}
	return fmt.Sprintf("%d compute credits", self.Credits)
}

// The coin that it is paid in, "" for a card page.
func (self *urComputePage) asset() string {
	if self.Invoice == nil {
		return ""
	}
	return self.Invoice.Asset
}

func (self *urComputePage) sells(sale *urComputeSale) bool {
	if sale.args.Tier != 0 {
		return self.Tier == sale.args.Tier.String()
	}
	return self.Tier == "" && self.Credits == sale.args.Credits && self.asset() == sale.asset
}

// Whether what it is for has come: the network has the tier, or its balance rose by the credits or got a later expiry.
func (self *urComputePage) paid(plans *sidecar.ComputeTiers, balance *sidecar.ComputeBalance) bool {
	if self.Tier != "" {
		return plans.Period != nil && plans.Period.Tier == self.Tier
	}
	if later := balance.CreditExpireTime; later != nil && (self.CreditExpires == nil || self.CreditExpires.Before(*later)) {
		return true
	}
	return self.Credits*urComputeNanoUsdPerUsd <= balance.BalanceNanoUsd-self.BalanceNanoUsd
}

// What a purchase knows before it opens a page.
type urComputeSale struct {
	network string
	plans   *sidecar.ComputeTiers
	// nil until it is read
	balance *sidecar.ComputeBalance
	args    *sidecar.ComputeCheckoutArgs
	// The coin that credits are paid in, "" for a card.
	asset string
}

func urComputePagesPath(cli *urCli) (string, error) {
	directory, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return "", err
	}
	return filepath.Join(directory, "compute_pages.json"), nil
}

// The pages that still take money.
func readUrComputePages(cli *urCli) ([]*urComputePage, error) {
	path, err := urComputePagesPath(cli)
	if err != nil {
		return nil, err
	}
	content, err := urReleaseReadBounded(path, urComputePagesByteCount)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pages := []*urComputePage{}
	if err := json.Unmarshal(content, &pages); err != nil {
		return nil, err
	}
	now := urComputeNow()
	return slices.DeleteFunc(pages, func(page *urComputePage) bool {
		return page == nil || page.Url == "" && page.Invoice == nil || !page.Expires.IsZero() && !now.Before(page.Expires)
	}), nil
}

// Writes the pages whole, readable by their person alone: a link of a page lets anyone pay on it, and an address tells
// what its person pays.
func writeUrComputePages(cli *urCli, pages []*urComputePage) error {
	path, err := urComputePagesPath(cli)
	if err != nil {
		return err
	}
	content, err := json.Marshal(pages)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".compute_pages.json.*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err := temporary.Write(append(content, '\n')); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}

// Whether the sale may open a page of its own. Where it may not, what the person needs is said here, and err is what ur
// ends with: nil once the page they asked for is open again.
func (self *urComputeSale) mayOpen(ctx context.Context, cli *urCli) (bool, error) {
	pages, err := readUrComputePages(cli)
	if err != nil {
		cli.printf("ur can't read which payment pages it opened. If one is still open in your browser, close it: paying there still counts. %s\n", err)
		return true, nil
	}
	mine := slices.DeleteFunc(slices.Clone(pages), func(page *urComputePage) bool {
		return self.plans.NetworkId == nil || page.NetworkId != *self.plans.NetworkId
	})
	if len(mine) == 0 {
		return true, nil
	}
	if self.balance == nil && slices.ContainsFunc(mine, func(page *urComputePage) bool { return page.Tier == "" }) {
		self.balance = &sidecar.ComputeBalance{}
		if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeBalance, &sidecar.DaemonComputeParams{Network: self.network}, false, self.balance); err != nil {
			return false, err
		}
	}
	for _, page := range mine {
		if !page.paid(self.plans, self.balance) {
			continue
		}
		pages = slices.DeleteFunc(pages, func(other *urComputePage) bool { return other == page })
		if err := writeUrComputePages(cli, pages); err != nil {
			return false, err
		}
		cli.printf("paid       %s: the payment is in\n", page.name())
		return false, errors.New("nothing more was bought: run it again to buy it as well")
	}
	last := mine[len(mine)-1]
	for _, page := range mine {
		if page.sells(self) {
			last = page
		}
	}
	cli.printf("waiting    for the payment of %s\n", last.name())
	if last.sells(self) {
		showUrComputePage(cli, last)
		return false, nil
	}
	warning := "Close that page in your browser, because paying there still counts."
	if last.Invoice != nil {
		cli.printf("address    %s\n", last.Invoice.Address)
		warning = "Send nothing more to that address, because paying there still counts."
	} else {
		cli.printf("checkout   %s\n", last.Url)
	}
	wanted := &urComputePage{Credits: self.args.Credits}
	if self.args.Tier != 0 {
		wanted.Tier = self.args.Tier.String()
	} else if self.asset != "" {
		wanted.Invoice = &sidecar.ComputeInvoice{Asset: self.asset}
	}
	goesOn, err := confirmOnTty(cli, fmt.Sprintf("%s Buy %s instead?", warning, wanted.name()))
	if err != nil {
		return false, err
	}
	if !goesOn {
		return false, errors.New("nothing was bought")
	}
	return true, nil
}

// Keeps the page that was just opened for the sale, given its way to pay and its end.
func (self *urComputeSale) opened(cli *urCli, page *urComputePage) error {
	if self.plans.NetworkId == nil {
		return errors.New("the network is not known")
	}
	page.NetworkId, page.Credits = *self.plans.NetworkId, self.args.Credits
	if self.args.Tier != 0 {
		page.Tier = self.args.Tier.String()
	}
	if self.balance != nil {
		page.BalanceNanoUsd, page.CreditExpires = self.balance.BalanceNanoUsd, self.balance.CreditExpireTime
	}
	pages, err := readUrComputePages(cli)
	if err != nil {
		// what can't be read back is lost, and the new page is still kept
		pages = nil
	}
	return writeUrComputePages(cli, append(pages, page))
}

func showUrComputePage(cli *urCli, page *urComputePage) {
	if page.Invoice != nil {
		showUrComputeInvoice(cli, page.Credits, page.Invoice)
		return
	}
	cli.printf("checkout   %s\n", page.Url)
	if !page.Expires.IsZero() {
		cli.printf("until      %s; it is added once the payment is in\n", page.Expires.UTC().Format(time.RFC3339))
	}
	if err := urComputeOpenBrowser(page.Url); err != nil {
		cli.printf("No browser opened here. Open the address above in one.\n")
	}
}
