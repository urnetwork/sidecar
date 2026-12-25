//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Two publishes of one block set, one after the other.

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
)

// A Done and the pass its writes wake both publish, and at once the network's log would take each share of the set's
// repo twice. So the second waits its turn and then stands on what the first left; one whose context ends gives its
// turn up.
func TestMailBlockPublishesInTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &MailClient{blockPublishTurn: make(chan struct{}, 1)}
		began, done, release := []string{}, make(chan error, 2), make(chan struct{})
		publish := func(ctx context.Context, name string, wait <-chan struct{}) {
			done <- client.publishMailBlocksInTurn(ctx, &mailBlockBook{}, func(book *mailBlockBook) error {
				began = append(began, name)
				if wait != nil {
					<-wait
				}
				return nil
			})
		}
		go publish(t.Context(), "Done", release)
		synctest.Wait()
		ended, end := context.WithCancel(t.Context())
		go publish(ended, "a pass that ends", nil)
		synctest.Wait()
		end()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("a publish whose context ended answered %v", err)
		}
		go publish(t.Context(), "the next pass", nil)
		synctest.Wait()
		if len(began) != 1 {
			t.Fatalf("published at once: %v", began)
		}
		close(release)
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		if len(began) != 2 || began[1] != "the next pass" {
			t.Fatalf("published %v", began)
		}
	})
}
