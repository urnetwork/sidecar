// ur mail place's line for each place (STORAGE-814.md T60): its own store; the paired receiver read through, or
// offline since a time; a receiver it is not paired with, named by a short id, or none listed. No line names the
// receiver's whole id.

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Each place's line.
func TestUrMailPlaceFormats(t *testing.T) {
	receiverId := sidecar.NewId()
	receiver := &sidecar.MailPlaceReceiver{SidecarId: receiverId}
	short := receiverId.String()[:urMailPlaceShortIdLength]
	since := time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)
	for _, each := range []struct {
		place *sidecar.MailPlace
		want  []string
	}{
		{place: &sidecar.MailPlace{Kind: sidecar.MailPlaceLocal, Online: true}, want: []string{"own store"}},
		{place: &sidecar.MailPlace{Kind: sidecar.MailPlaceRemote, Receiver: receiver, Online: true}, want: []string{short, "read through it"}},
		{place: &sidecar.MailPlace{Kind: sidecar.MailPlaceRemote, Receiver: receiver, OfflineSince: since}, want: []string{short, "offline since", "sends nothing"}},
		{place: &sidecar.MailPlace{Kind: sidecar.MailPlaceOnReceiver, Receiver: receiver}, want: []string{short, "ur pair add", "store indexer"}},
		{place: &sidecar.MailPlace{Kind: sidecar.MailPlaceOnReceiver}, want: []string{"another of your devices, offline", "ur pair add"}},
	} {
		line := formatUrMailPlace(each.place)
		for _, want := range each.want {
			if !strings.Contains(line, want) {
				t.Fatalf("%s's line %q lacks %q", each.place.Kind, line, want)
			}
		}
		if strings.Contains(line, receiverId.String()) {
			t.Fatalf("%s's line names the whole id: %q", each.place.Kind, line)
		}
	}
}
