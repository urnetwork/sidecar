// A Team's own subscription beside the metered fixture (§48.10; DESIGN
// §20.9). Setup adds the compute item to the subscription the processor
// already bills, and the period's end cuts one invoice for all its items.
package computetest

import (
	"errors"
	"time"
)

// A Team subscription the processor already bills, as its Checkout made it.
type FakeStripeTeam struct {
	SubscriptionId string
	CustomerId     string
	// The network its metadata names.
	NetworkId string
	// The billing cycle's anchor: the first period's end.
	Anchor time.Time
	// The base item, billed ahead, covers IncludedSeats. The seat item bills
	// each seat past them in arrears.
	BasePriceId   string
	SeatPriceId   string
	BaseCents     int64
	SeatCents     int64
	IncludedSeats int64
	// The seats the subscription's meter reads now.
	Seats int64
}

// What one Team invoice bills.
type FakeStripeTeamInvoice struct {
	InvoiceId  string
	Seats      int64
	SeatCents  int64
	BaseCents  int64
	Blocks     int64
	BlockCents int64
	TotalCents int64
}

// Bill an existing Team subscription, onto which a setup may add its meter.
func (self *FakeStripe) OpenTeamPaygo(team *FakeStripeTeam) {
	self.OpenPaygo(team.CustomerId, team.NetworkId, team.Seats)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := *team
	self.paygo.sub, self.paygo.anchor, self.paygo.team = team.SubscriptionId, team.Anchor.Unix(), &kept
	self.paygo.teamInvoices = map[string]map[string]any{}
}

// Cut and pay the invoice of the period [start, end): the next period's base,
// this one's seats, and every metered block no earlier invoice billed.
func (self *FakeStripe) InvoiceTeam(invoiceId string, start time.Time, end time.Time) (*FakeStripeTeamInvoice, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	m := self.paygo
	if m == nil || m.team == nil || m.teamInvoices[invoiceId] != nil || !start.Before(end) {
		return nil, errors.New("no such Team period to bill")
	}
	bill := &FakeStripeTeamInvoice{InvoiceId: invoiceId, Seats: m.team.Seats, BaseCents: m.team.BaseCents,
		SeatCents: max(0, m.team.Seats-m.team.IncludedSeats) * m.team.SeatCents, Blocks: int64(len(m.usage)) - m.billed}
	bill.BlockCents = bill.Blocks * 500
	bill.TotalCents = bill.BaseCents + bill.SeatCents + bill.BlockCents
	line := func(id string, item string, price string, quantity int64, cents int64, from time.Time, to time.Time) map[string]any {
		return map[string]any{"id": id, "object": "line_item", "type": "subscription", "subscription": m.sub, "currency": "usd",
			"quantity": quantity, "amount": cents, "period": map[string]int64{"start": from.Unix(), "end": to.Unix()},
			"price": map[string]string{"id": price}, "pricing": map[string]any{"price_details": map[string]any{"price": price}},
			"parent": map[string]any{"subscription_item_details": map[string]any{"subscription": m.sub, "subscription_item": item}}}
	}
	lines := []any{
		line("il_team_seats", "si_seats", m.team.SeatPriceId, bill.Seats, bill.SeatCents, start, end),
		line("il_team_base", "si_base", m.team.BasePriceId, 1, bill.BaseCents, end, end.AddDate(0, 1, 0)),
	}
	if bill.Blocks > 0 {
		if m.item == "" {
			return nil, errors.New("metered blocks with no compute item")
		}
		lines = append([]any{line("il_meter", m.item, m.price, bill.Blocks, bill.BlockCents, start, end)}, lines...)
	}
	m.billed += bill.Blocks
	invoice := map[string]any{"id": invoiceId, "object": "invoice", "status": "paid", "currency": "usd", "billing_reason": "subscription_cycle",
		"created": self.clock.Now().Unix(), "customer": m.customer, "subtotal": bill.TotalCents, "total": bill.TotalCents,
		"amount_due": bill.TotalCents, "amount_paid": bill.TotalCents,
		"parent": map[string]any{"type": "subscription_details", "subscription_details": map[string]any{"metadata": m.metadata, "subscription": m.sub}},
		"lines":  fakeStripeList(lines, "/v1/invoices/"+invoiceId+"/lines")}
	self.emitWithLock("invoice.paid", invoice)
	// The invoice as its reader expands it: the subscription and the customer.
	read := map[string]any{}
	for key, value := range invoice {
		read[key] = value
	}
	read["customer"] = map[string]any{"id": m.customer, "object": "customer"}
	read["subscription"] = map[string]any{"id": m.sub, "object": "subscription", "status": "active", "customer": m.customer, "metadata": m.metadata}
	m.teamInvoices[invoiceId] = read
	return bill, nil
}

// The Team's own items, which a setup must leave as they are.
func (self *FakeStripeTeam) items() []any {
	return []any{
		map[string]any{"id": "si_base", "price": map[string]string{"id": self.BasePriceId}, "quantity": 1},
		map[string]any{"id": "si_seats", "price": map[string]string{"id": self.SeatPriceId}, "quantity": self.Seats},
	}
}
