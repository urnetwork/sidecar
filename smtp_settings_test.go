//go:build !sidecar_http

package sidecar

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestDefaultSmtpSenderSettingsMatchDesign(t *testing.T) {
	settings := DefaultSidecarSettings().Connect.SmtpSender
	want := &SmtpSenderSettings{
		RetryFirstTimeout:          30 * time.Minute,
		LostRetryTimeout:           15 * time.Second,
		LostRetryMaxTimeout:        5 * time.Minute,
		RetryMaxTimeout:            4 * time.Hour,
		RetryGiveUpTimeout:         5 * 24 * time.Hour,
		RetryUnitsPerMessagePerDay: 2,
		ProverConcurrency:          1,
		PinTimeout:                 90 * 24 * time.Hour,
		PinMaxCount:                4096,
		TlsAllowanceMaxCount:       4096,
		TlsLookupTimeout:           15 * time.Second,
		MtaStsFetchTimeout:         time.Minute,
		MtaStsPolicyMaxByteCount:   64 * 1024,
		MtaStsFetchRetryTimeout:    5 * time.Minute,
		MtaStsPolicyMaxCount:       4096,
		OutboxProgressInterval:     5 * time.Minute,
		OutboxTakeoverTimeout:      10 * time.Minute,
		DkimRotateTimeout:          90 * 24 * time.Hour,
		DkimRetiredKeepTimeout:     7 * 24 * time.Hour,
		DkimRepostRetireMaxCount:   31,
		DkimRetireMaxCount:         32,
		// QD-1130's lookup of a custom domain's answer
		DkimAnswerLookupTimeout: 15 * time.Second,
		DkimAnswerRetryInterval: 10 * time.Minute,
		DkimServeRetryTimeout:   5 * time.Second,
		DkimServeHoldTimeout:    5 * time.Minute,
		DkimExpireTimeout:       7 * 24 * time.Hour,
		// DESIGN-DETAILS 3.2.8
		HeaderHeadMaxByteCount:  720,
		HeaderBlockMaxByteCount: 16384,
		KeysRetryTimeout:        6 * time.Hour,
		EnvelopeRetryTimeout:    60 * time.Second,
		ProverMeasureInterval:   7 * 24 * time.Hour,
		EnvelopeRetryGroupCount: 1,
		// the driver's and the outbox's readings
		ProofAnswerTimeout:      4 * time.Minute,
		ProofStreamMaxByteCount: 1024 * 1024,
		PreambleResultTimeout:   10 * time.Minute,
		EdgeResetRetryCount:     1,
		OutcomeSendTimeout:      15 * time.Second,
		OutboxPollInterval:      time.Minute,
		ProverIdleInterval:      time.Minute,
		StatusHoldTimeout:       24 * time.Hour,
	}
	if !reflect.DeepEqual(settings, want) {
		t.Errorf("%+v", settings)
	}
}

// D-SMTP-18: a host with no prover is a valid host, one that queues to the outbox and never sends, and
// every default is one.
func TestDefaultSettingsHaveNoProver(t *testing.T) {
	settings := validSidecarSettings()
	if settings.Connect.SmtpProver != nil {
		t.Error("a default prover")
	}
	if err := settings.validate(); err != nil {
		t.Error(err)
	}
}

func TestDefaultSmtpSenderSettingsShareNothing(t *testing.T) {
	first := DefaultSidecarSettings().Connect.SmtpSender
	first.ProverConcurrency = 3
	if DefaultSidecarSettings().Connect.SmtpSender.ProverConcurrency != 1 || DefaultSmtpSenderSettings() == DefaultSmtpSenderSettings() {
		t.Error("an adjustment reached the next default")
	}
}

// The rule of settings.go's header, which the walk in settings_validate_test.go leaves to this file,
// since it skips the connect settings.
func TestEverySmtpSenderNumberMustBePositive(t *testing.T) {
	fields := reflect.TypeFor[SmtpSenderSettings]()
	for i := range fields.NumField() {
		for _, value := range []int64{0, -1} {
			settings := validSidecarSettings()
			field := reflect.ValueOf(settings.Connect.SmtpSender).Elem().Field(i)
			if !field.CanInt() {
				// a switch, which holds no number
				continue
			}
			field.SetInt(value)
			if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
				t.Errorf("%s at %d: %v", fields.Field(i).Name, value, err)
			}
		}
	}
}

func TestSmtpSenderSettingsRefuseSchedulesOutOfOrder(t *testing.T) {
	for _, adjust := range []func(settings *SmtpSenderSettings){
		func(settings *SmtpSenderSettings) { settings.RetryMaxTimeout = settings.RetryFirstTimeout - 1 },
		func(settings *SmtpSenderSettings) { settings.LostRetryMaxTimeout = settings.LostRetryTimeout - 1 },
		func(settings *SmtpSenderSettings) { settings.RetryGiveUpTimeout = settings.RetryMaxTimeout - 1 },
		func(settings *SmtpSenderSettings) { settings.OutboxTakeoverTimeout = settings.OutboxProgressInterval },
		// a custom domain would rotate before its selector signed (QD-1130)
		func(settings *SmtpSenderSettings) { settings.DkimRetiredKeepTimeout = settings.DkimRotateTimeout },
	} {
		settings := validSidecarSettings()
		adjust(settings.Connect.SmtpSender)
		if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
			t.Errorf("%+v: %v", settings.Connect.SmtpSender, err)
		}
	}
	settings := validSidecarSettings()
	settings.Connect.SmtpSender = nil
	if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
		t.Errorf("nil: %v", err)
	}
}

// The head is the header block's start, so a head bound past the block's bound is no bound at all.
func TestSmtpSenderSettingsRefuseAHeadPastTheBlock(t *testing.T) {
	settings := validSidecarSettings()
	settings.Connect.SmtpSender.HeaderHeadMaxByteCount = settings.Connect.SmtpSender.HeaderBlockMaxByteCount + 1
	if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
		t.Errorf("head past the block: %v", err)
	}
	settings.Connect.SmtpSender.HeaderHeadMaxByteCount = settings.Connect.SmtpSender.HeaderBlockMaxByteCount
	if err := settings.validate(); err != nil {
		t.Errorf("head at the block: %v", err)
	}
}
