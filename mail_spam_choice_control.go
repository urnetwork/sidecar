//go:build !ios_extension && !sidecar_http

// The person's side of the spam model (mail_spam_choice.go): what is chosen, and what can be. The native and remote SDKs
// use the same operations over a confirmed app call, never as an agent's tool (cli's mail.spam).

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// One confirmed operation:
//
//	status   the choice and the models that can be chosen
//	choose   the model that reads new mail: "" for the filter alone, MailSpamModelDevice, or a model's name or alias.
//	         One off this device is refused as the router would refuse its first call, so nothing is chosen that can't
//	         be asked
//	asks     to whom the message with id Message could be reported now, if the person says so (AsksTo). It marks and
//	         reports nothing: MailClient.ReportSpam does, on their tap
type MailSpamRequest struct {
	Network string  `json:"network,omitempty"`
	Action  string  `json:"action"`
	Model   *string `json:"model,omitempty"`
	Message string  `json:"message,omitempty"`
}

// The answer to an operation: the page as it stands to status and choose, AsksTo and NoticeSeen to asks.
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
	// Who a report of the message would tell (MailSpamReportTo*), "" for nobody, and whether the person has read what a
	// report sends (MailSpamReportNotice), which they must before one goes.
	AsksTo     string `json:"asks_to,omitempty"`
	NoticeSeen bool   `json:"notice_seen,omitempty"`
}

// Who a report of a message tells. One message has one of them.
const (
	// It was sent through URnetwork: our spam controls get its headers.
	MailSpamReportToNetwork = "network"
	// It was not, and the person turned these on: the sender's provider gets the whole message.
	MailSpamReportToProvider = "provider"
)

// The one entry for the person's operations. Mixed or incomplete arguments are refused before anything is read.
func (self *MailClient) SpamRequest(ctx context.Context, request *MailSpamRequest) (*MailSpamResult, error) {
	if request == nil || (request.Action == "choose") != (request.Model != nil) || (request.Action == "asks") != (request.Message != "") {
		return nil, ErrMailSpamInvalid
	}
	if request.Action == "asks" {
		to, seen, err := self.spamReportAsks(ctx, request.Message)
		if err != nil {
			return nil, err
		}
		return &MailSpamResult{Models: []*InferModelsEntry{}, AsksTo: to, NoticeSeen: seen}, nil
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

// Who ReportSpam would tell of the message now, by the same rules, "" for nobody, and whether the person has read what a
// report sends. It writes nothing and sends nothing.
func (self *MailClient) spamReportAsks(ctx context.Context, message string) (to string, noticeSeen bool, err error) {
	ref, err := ParseMailMessageRef(message)
	if err != nil {
		return "", false, err
	}
	// a paired device refuses here
	preference, err := self.SpamReportPreference(ctx)
	if err != nil || !preference.ToNetwork && !preference.ToProvider {
		return "", false, err
	}
	binding, parts, err := self.bound()
	if err != nil {
		return "", false, err
	}
	view, _, _, err := self.inboxView(nil)
	if err != nil {
		return "", false, err
	}
	viewEntry, err := view.Entry(ctx, ref.Month, ref.Id)
	if err != nil {
		return "", false, err
	}
	shown := mailInboxMessageOf(viewEntry, self.inboxRoot(), self.inboxAddressKinds(ctx))
	if shown.Reported || mailSpamReportScope(viewEntry, shown) != nil {
		return "", preference.NoticeSeen, nil
	}
	content, _, err := parts.store(viewEntry.RepoId).ReadBlob(ctx, MailMessagePath(ref.Month, ref.Id), int64(self.settings.ReadMaxByteCount))
	if err != nil {
		return "", false, err
	}
	defer content.Close()
	report, err := readMailSpamReport(content, viewEntry.Entry, self.inboxRoot(), self.inboxSettings().spamReportSettings())
	if err != nil {
		return "", false, err
	}
	_, routed := binding.Api.(MailSpamReportApi)
	switch {
	case report.carried && preference.ToNetwork && routed && 0 < len(report.received) && report.headers != nil:
		to = MailSpamReportToNetwork
	case !report.carried && preference.ToProvider && report.provider != "":
		to = MailSpamReportToProvider
	}
	return to, preference.NoticeSeen, nil
}

// The page over choice, as this device's models stand.
func (self *MailClient) spamResult(ctx context.Context, choice *mailSpamChoice) *MailSpamResult {
	result := &MailSpamResult{Model: choice.Model, Models: []*InferModelsEntry{}}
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
