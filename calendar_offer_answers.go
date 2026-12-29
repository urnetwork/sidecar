//go:build !ios_extension && !sidecar_http

// What the person answered to the events that agents proposed (calendar_offer.go), in one small file of their vault, so
// that a card says the same on each of their devices. It holds the events' UIDs and no word of an event. No agent reads
// or writes it (CalendarOfferProtectedPath): an agent can't say for the person that they added something.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"path"
	"slices"
	"time"
)

// What became of an offer. None is an offer nobody answered.
const (
	// It was given to a calendar app that doesn't say whether the person saved it there.
	CalendarOfferOpened = "opened"
	// The calendar app said that it is saved.
	CalendarOfferAdded = "added"
	// The person said no.
	CalendarOfferDeclined = "declined"
)

const (
	calendarOfferVaultDirectory = "calendar-offers"
	calendarOfferAnswersPath    = calendarOfferVaultDirectory + "/answers"
	// The newest answers are kept: an offer whose answer is gone can be answered again.
	calendarOfferAnswerMaxCount = 1024
	calendarOfferFileByteCount  = 256 * 1024
)

var (
	// No such answer, or an event that no call proposed.
	ErrCalendarOfferInvalid = errors.New("calendar: no such answer to a proposed event")
	// The person's vault isn't open on this device.
	ErrCalendarOfferUnavailable = errors.New("calendar: the person's vault isn't open on this device")
)

// One answer.
type CalendarOfferAnswer struct {
	Uid      string `json:"uid"`
	State    string `json:"state"`
	AtMillis int64  `json:"at"`
}

// The vault file that holds the person's answers to proposed events.
type calendarOfferAnswerFile struct {
	Answers []*CalendarOfferAnswer `json:"answers"`
}

// The answers of one Sidecar's person. Safe for concurrent use.
type CalendarOfferAnswers struct {
	store goAppStore
	watch func(ctx context.Context, changed func()) func()
	now   func() time.Time
}

// Whether a path of the vault is one it keeps for these answers, however it is written, for the agents' guards.
func CalendarOfferProtectedPath(name string) bool {
	return harnessGuardFamily(name, calendarOfferVaultDirectory) || harnessGuardFamily(path.Clean("/"+name), "/"+calendarOfferVaultDirectory)
}

// The person's answers in their vault.
func (self *Sidecar) CalendarOfferAnswers() *CalendarOfferAnswers {
	store := &goAppVault{sidecar: self, maxByteCount: calendarOfferFileByteCount}
	return &CalendarOfferAnswers{store: store, now: clockOrReal(self.clock).Now, watch: func(ctx context.Context, changed func()) func() {
		repo, err := store.repo()
		if err != nil {
			return func() {}
		}
		subscription, err := repo.Subscribe(ctx, &EvsSubscribeArgs{Paths: []string{calendarOfferVaultDirectory}, Changes: func(*EvsRepoChange) {
			// on the subscriber's goroutine, which must not block
			go changed()
		}})
		if err != nil {
			return func() {}
		}
		return subscription.Close
	}}
}

// The answers by the events' UIDs.
func (self *CalendarOfferAnswers) All(ctx context.Context) (map[string]*CalendarOfferAnswer, error) {
	file := &calendarOfferAnswerFile{}
	if _, err := loadGoAppFile(ctx, self.store, calendarOfferAnswersPath, file); err != nil {
		return nil, calendarOfferError(err)
	}
	uidAnswers := map[string]*CalendarOfferAnswer{}
	for _, answer := range file.Answers {
		if answer != nil {
			uidAnswers[answer.Uid] = answer
		}
	}
	return uidAnswers, nil
}

// Keeps the person's answer to an event, or takes it back with state "". An event known to be saved stays so when its
// file is only opened again.
func (self *CalendarOfferAnswers) Answer(ctx context.Context, uid string, state string) error {
	if _, ok := CalendarEventUidDigits(uid); !ok || !slices.Contains([]string{"", CalendarOfferOpened, CalendarOfferAdded, CalendarOfferDeclined}, state) {
		return ErrCalendarOfferInvalid
	}
	_, err := changeGoAppFile(ctx, self.store, calendarOfferAnswersPath, func(file *calendarOfferAnswerFile) (bool, error) {
		file.Answers = slices.DeleteFunc(file.Answers, func(answer *CalendarOfferAnswer) bool { return answer == nil })
		i := slices.IndexFunc(file.Answers, func(answer *CalendarOfferAnswer) bool { return answer.Uid == uid })
		before := ""
		if 0 <= i {
			before = file.Answers[i].State
		}
		if before == state || before == CalendarOfferAdded && state == CalendarOfferOpened {
			return false, nil
		}
		if 0 <= i {
			file.Answers = slices.Delete(file.Answers, i, i+1)
		}
		if state != "" {
			file.Answers = append(file.Answers, &CalendarOfferAnswer{Uid: uid, State: state, AtMillis: self.now().UnixMilli()})
		}
		slices.SortStableFunc(file.Answers, func(a *CalendarOfferAnswer, b *CalendarOfferAnswer) int { return cmp.Compare(b.AtMillis, a.AtMillis) })
		file.Answers = file.Answers[:min(len(file.Answers), calendarOfferAnswerMaxCount)]
		return true, nil
	})
	return calendarOfferError(err)
}

// Calls changed after the answers changed, on whichever device, until the returned func is called.
func (self *CalendarOfferAnswers) Watch(ctx context.Context, changed func()) func() {
	return self.watch(ctx, changed)
}

// Says that the calendar app being unavailable means that proposed events are unavailable.
func calendarOfferError(err error) error {
	if errors.Is(err, ErrGoAppUnavailable) {
		return ErrCalendarOfferUnavailable
	}
	return err
}
