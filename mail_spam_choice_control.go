//go:build !ios_extension && !sidecar_http

// The person's side of the spam model and the reports (mail_spam_choice.go): what is chosen, what can be, and the two
// switches. The native and remote SDKs use the same operations over a confirmed app call, never as an agent's tool
// (cli's mail.spam).

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// One confirmed operation:
//
//	status   the choice, the models that can be chosen, and the switches
//	choose   the model that reads new mail: "" for the filter alone, MailSpamModelDevice, or a model's name or alias.
//	         One off this device is refused as the router would refuse its first call, so nothing is chosen that can't
//	         be asked
//	reports  turns the reports to URnetwork, to the sender's provider, or both, on or off. Turning the first on, or off,
//	         says that the person has read what a report sends. Message is the one they were asked about, which is
//	         reported too
//	asks     whether the person has to be shown what a report sends before the message with id Message is reported
type MailSpamRequest struct {
	Network   string  `json:"network,omitempty"`
	Action    string  `json:"action"`
	Model     *string `json:"model,omitempty"`
	Reports   *bool   `json:"reports,omitempty"`
	Providers *bool   `json:"providers,omitempty"`
	Message   string  `json:"message,omitempty"`
}

// The answer to an operation: the page as it stands to status, choose and reports, Asks to asks.
type MailSpamResult struct {
	// The choice, as MailSpamRequest.Model names it.
	Model string `json:"model"`
	// Why it doesn't answer on this device now (MailSpam*), "" where it does, or for the filter alone, and the
	// disclosure it waits for.
	NotHere      string `json:"not_here,omitempty"`
	DisclosureId string `json:"disclosure_id,omitempty"`
	// Why the model asked for was not chosen (MailSpam*), "" for nothing refused.
	Refused string `json:"refused,omitempty"`
	// The model of this device that MailSpamModelDevice asks, and why there is none.
	DeviceModel   *InferModelsEntry `json:"device_model,omitempty"`
	DeviceNotHere string            `json:"device_not_here,omitempty"`
	// The models off this device that can be chosen, in the catalog's order, those refused now among them.
	Models []*InferModelsEntry `json:"models"`
	// URnetwork is told of spam that was sent through it, once the person has read what a report sends.
	Reports     bool `json:"reports"`
	ReportsRead bool `json:"reports_read"`
	// The sender's provider is told of the rest.
	Providers bool `json:"providers"`
	// The person has to be shown what a report sends before this one goes out.
	Asks bool `json:"asks,omitempty"`
}

// The one entry for the person's operations. Mixed or incomplete arguments are refused before anything is read.
func (self *MailClient) SpamRequest(ctx context.Context, request *MailSpamRequest) (*MailSpamResult, error) {
	if request == nil || (request.Action == "choose") != (request.Model != nil) || request.Action == "asks" && request.Message == "" ||
		request.Message != "" && request.Action != "asks" && (request.Reports == nil || !*request.Reports) ||
		(request.Action == "reports") != (request.Reports != nil || request.Providers != nil) {
		return nil, ErrMailSpamInvalid
	}
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	var choice *mailSpamChoice
	switch request.Action {
	case "status":
		choice, err = vault.spamChoice(ctx)
	case "choose":
		choice, err = self.chooseSpamModel(ctx, vault, *request.Model)
		if refused, disclosureId := mailSpamNotHere(err); refused != "" && inferErrorRefuses(err) {
			// as before, and why
			if choice, err = vault.spamChoice(ctx); err != nil {
				return nil, err
			}
			result := self.spamResult(ctx, choice)
			result.Refused, result.DisclosureId = refused, disclosureId
			return result, nil
		}
	case "reports":
		choice, err = self.setSpamReports(ctx, vault, request.Reports, request.Providers, request.Message)
	case "asks":
		asks, err := self.spamReportAsks(ctx, vault, request.Message)
		if err != nil {
			return nil, err
		}
		return &MailSpamResult{Models: []*InferModelsEntry{}, Asks: asks}, nil
	default:
		err = ErrMailSpamInvalid
	}
	if err != nil {
		return nil, err
	}
	return self.spamResult(ctx, choice), nil
}

// Whether err is the router's word on a model, and not the mailbox's on the write.
func inferErrorRefuses(err error) bool {
	inferError := &InferError{}
	return errors.As(err, &inferError) || errors.Is(err, ErrInferLocalNone)
}

// Chooses model for all of the person's devices. What another model said before stays.
func (self *MailClient) chooseSpamModel(ctx context.Context, vault *MailVault, model string) (*mailSpamChoice, error) {
	if model != "" && model != MailSpamModelDevice {
		if self.sidecar == nil {
			return nil, ErrInferLocalNone
		}
		call, err := self.sidecar.checkMailSpamModel(ctx, model)
		if err != nil {
			return nil, err
		}
		model = mailSpamModelName(call.Entry)
	}
	choice, err := vault.changeSpamChoice(ctx, func(choice *mailSpamChoice) error {
		if choice.Model == model {
			return nil
		}
		choice.Model, choice.Since = model, self.clock.Now().UnixMilli()
		if model == "" {
			choice.Since = 0
		}
		choice.LeaseDevice, choice.LeaseUntil = Id{}, 0
		return nil
	})
	if err != nil {
		return nil, err
	}
	self.spam.setFailure(nil)
	self.changedMailBlocks()
	return choice, nil
}

// Turns reports on or off, nil leaving one as it is. They count for what the person says is spam from now on, and for
// message, which they were asked about.
func (self *MailClient) setSpamReports(ctx context.Context, vault *MailVault, reports *bool, providers *bool, message string) (*mailSpamChoice, error) {
	said := int64(0)
	if message != "" {
		ref, err := ParseMailMessageRef(message)
		if err != nil {
			return nil, err
		}
		entry, err := self.readEntry(ctx, &MailReadArgs{Month: ref.Month, Id: ref.Id})
		if err != nil && !errors.Is(err, ErrMailViewEntryAbsent) {
			return nil, err
		}
		if err == nil && entry.Flags != nil {
			said = int64(entry.Flags.VerdictSpamTimeMillis)
		}
	}
	choice, err := vault.changeSpamChoice(ctx, func(choice *mailSpamChoice) error {
		now := self.clock.Now().UnixMilli()
		if reports != nil {
			if choice.ReportsOff || choice.ReportsSince == 0 {
				choice.ReportsSince = now
				if 0 < said && said < now {
					choice.ReportsSince = said
				}
			}
			choice.ReportsOff = !*reports
		}
		if providers != nil {
			if !*providers {
				choice.ProviderSince = 0
			} else if choice.ProviderSince == 0 {
				choice.ProviderSince = now
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	self.noteSpamReports()
	return choice, nil
}

// Whether the message, which the person said is spam, would be reported to URnetwork had they read what that sends.
func (self *MailClient) spamReportAsks(ctx context.Context, vault *MailVault, message string) (bool, error) {
	ref, err := ParseMailMessageRef(message)
	if err != nil {
		return false, err
	}
	choice, err := vault.spamChoice(ctx)
	if err != nil || choice.ReportsOff || choice.ReportsSince != 0 {
		return false, err
	}
	entry, err := self.readEntry(ctx, &MailReadArgs{Month: ref.Month, Id: ref.Id})
	if err != nil {
		return false, err
	}
	_, domains, err := self.spamHead(ctx, entry)
	return err == nil && self.spamCarried(domains), err
}

// The page over choice, as this device's models stand.
func (self *MailClient) spamResult(ctx context.Context, choice *mailSpamChoice) *MailSpamResult {
	result := &MailSpamResult{
		Model: choice.Model, Models: []*InferModelsEntry{},
		Reports: !choice.ReportsOff, ReportsRead: choice.ReportsSince != 0, Providers: choice.ProviderSince != 0,
	}
	deviceName := ""
	deviceErr := ErrInferLocalNone
	if self.sidecar != nil {
		resolution, err := self.sidecar.inferLocalQuestionModel(ctx)
		if deviceErr = err; err == nil {
			deviceName = resolution.Name
		}
	}
	result.DeviceNotHere, _ = mailSpamNotHere(deviceErr)
	if self.sidecar != nil {
		if listing, err := self.sidecar.InferModels(ctx, nil, nil); err == nil {
			for _, entry := range listing.Entries {
				switch {
				case entry.Kind == InferCatalogKindLocal:
					if deviceName != "" && slices.Contains(entry.Names, deviceName) {
						result.DeviceModel = entry
					}
				case mailSpamModelOffered(entry.Kind) && entry.Attached == nil && entry.Alias != "":
					result.Models = append(result.Models, entry)
				}
			}
		}
	}
	if choice.Model != "" {
		err := self.spamJudge().ready(ctx, choice.Model)
		if err == nil {
			err = func() error {
				self.spam.stateLock.Lock()
				defer self.spam.stateLock.Unlock()
				return self.spam.failure
			}()
		}
		result.NotHere, result.DisclosureId = mailSpamNotHere(err)
	}
	if !slices.ContainsFunc(result.Models, func(entry *InferModelsEntry) bool { return entry.Alias == choice.Model }) &&
		choice.Model != "" && choice.Model != MailSpamModelDevice && result.NotHere == "" {
		result.NotHere = MailSpamNotAllowed
	}
	return result
}
