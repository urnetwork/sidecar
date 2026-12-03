package computeservice_test

// A provider paid by hand (PROV-M12-05; QD-1637): the landed ApiKey method reads as a prepaid account an operator tops
// up and records, which the balance check's page and the payout record name, while gamma's triples validate as before;
// a setup a method does not take is refused, so no registry or engine runs on it.

import (
	"testing"

	"github.com/urnetwork/sidecar/computeservice"
)

// ApiKey is the manual method, gamma and none are not; the methods' words are those compute_gamma.yml writes.
func TestProviderPaymentApiKeyIsManual(t *testing.T) {
	for method, want := range map[computeservice.ComputeProviderPaymentMethod]bool{
		computeservice.ComputeProviderPaymentApiKey: true,
		computeservice.ComputeProviderPaymentGamma:  false,
		computeservice.ComputeProviderPaymentNone:   false,
	} {
		if (computeservice.ComputeProviderPayment{Method: method}).ManualPaid() != want {
			t.Errorf("%s reads manual %v", method, !want)
		}
	}
	for method, word := range map[computeservice.ComputeProviderPaymentMethod]string{
		computeservice.ComputeProviderPaymentNone:   "none",
		computeservice.ComputeProviderPaymentGamma:  "gamma",
		computeservice.ComputeProviderPaymentApiKey: "manual",
		9: "method 9",
	} {
		if method.String() != word {
			t.Errorf("method %d reads %q", int(method), method.String())
		}
	}
	// a prepaid account validates with its subnet or none, and names no hotkey
	settings := computeservice.DefaultComputeProviderSettings()
	settings.Payments[computeservice.ComputeProviderIdChutes] = &computeservice.ComputeProviderPayment{Method: computeservice.ComputeProviderPaymentApiKey, Netuid: 64}
	settings.Payments[computeservice.ComputeProviderIdCathedral] = &computeservice.ComputeProviderPayment{Method: computeservice.ComputeProviderPaymentApiKey}
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	if !settings.Payment(computeservice.ComputeProviderIdCathedral).ManualPaid() || settings.Payment(computeservice.ComputeProviderIdEngy).ManualPaid() {
		t.Fatal("the settings' payments read")
	}
}

// Gamma's whole triple validates; gamma without its subnet or either hotkey, with a hotkey that is no SS58 account or
// with S_P and K_P one account, a prepaid account naming a hotkey, none naming anything, a subnet past the chain's and
// an unknown method are each refused, by the payment and by the settings that hold it.
func TestProviderValidateKeepsGammaTriples(t *testing.T) {
	triple := computeservice.ComputeProviderPayment{
		Method:        computeservice.ComputeProviderPaymentGamma,
		Netuid:        53,
		ServiceHotkey: testGammaAccount(2).Ss58(),
		ApiKeyHotkey:  testGammaAccount(3).Ss58(),
	}
	if err := triple.Validate(); err != nil {
		t.Fatal(err)
	}
	settings := computeservice.DefaultComputeProviderSettings()
	settings.Payments[computeservice.ComputeProviderIdEngy] = &triple
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (computeservice.ComputeProviderPayment{Method: computeservice.ComputeProviderPaymentNone}).Validate(); err != nil {
		t.Fatalf("none: %v", err)
	}
	for label, change := range map[string]func(payment *computeservice.ComputeProviderPayment){
		"gamma on no subnet":      func(payment *computeservice.ComputeProviderPayment) { payment.Netuid = 0 },
		"gamma with no S_P":       func(payment *computeservice.ComputeProviderPayment) { payment.ServiceHotkey = "" },
		"gamma with no K_P":       func(payment *computeservice.ComputeProviderPayment) { payment.ApiKeyHotkey = "" },
		"a K_P that is no SS58":   func(payment *computeservice.ComputeProviderPayment) { payment.ApiKeyHotkey = "5ApiKeyHotkey" },
		"S_P and K_P one account": func(payment *computeservice.ComputeProviderPayment) { payment.ServiceHotkey = payment.ApiKeyHotkey },
		"a subnet past the chain": func(payment *computeservice.ComputeProviderPayment) { payment.Netuid = 70000 },
		"a prepaid account's K_P": func(payment *computeservice.ComputeProviderPayment) {
			payment.Method = computeservice.ComputeProviderPaymentApiKey
			payment.ServiceHotkey = ""
		},
		"a prepaid account's S_P": func(payment *computeservice.ComputeProviderPayment) {
			payment.Method = computeservice.ComputeProviderPaymentApiKey
			payment.ApiKeyHotkey = ""
		},
		"none with a subnet": func(payment *computeservice.ComputeProviderPayment) {
			payment.Method = computeservice.ComputeProviderPaymentNone
			payment.ServiceHotkey = ""
			payment.ApiKeyHotkey = ""
		},
		"an unknown method": func(payment *computeservice.ComputeProviderPayment) { payment.Method = 9 },
	} {
		payment := triple
		change(&payment)
		if err := payment.Validate(); err == nil {
			t.Errorf("%s validated", label)
		}
		settings := computeservice.DefaultComputeProviderSettings()
		settings.Payments[computeservice.ComputeProviderIdEngy] = &payment
		if err := settings.Validate(); err == nil {
			t.Errorf("settings holding %s validated", label)
		}
	}
	settings.Payments[computeservice.ComputeProviderIdSaygm] = nil
	if err := settings.Validate(); err == nil {
		t.Error("a nil payment validated")
	}
}
