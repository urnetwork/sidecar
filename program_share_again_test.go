//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device reads its network's rules anew at its start. A review they move under is made again, a few times, and one that is
// refused for another reason isn't.
func TestAShareReviewIsMadeAgainWhileTheRulesMove(t *testing.T) {
	program := testProgramDefinition()
	for name, test := range map[string]struct {
		// how many reads the rules move under, and what a later one answers
		moved int
		then  error
		// the rules move as the file is rendered, not as the definition is read
		rendered bool
		ended    bool
		want     error
		reads    int
	}{
		"they stand":                    {reads: 1},
		"they move twice":               {moved: 2, reads: 3},
		"they move under the file":      {moved: 2, rendered: true, reads: 3},
		"they never stand":              {moved: 100, want: errProgramExportUnavailable, reads: 4},
		"no such program":               {then: ErrProgramNotFound, want: ErrProgramNotFound, reads: 1},
		"they move, then no such":       {moved: 1, then: ErrProgramNotFound, want: ErrProgramNotFound, reads: 2},
		"the person left while it read": {moved: 100, ended: true, want: errProgramExportUnavailable, reads: 1},
	} {
		t.Log(name)
		func() {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			settings := DefaultProgramShareSettings()
			settings.ReviewAgainCount, settings.ReviewAgainInterval = 3, time.Millisecond
			if test.ended {
				settings.ReviewAgainInterval = time.Hour
			}
			reads := 0
			shares, err := NewProgramShares(&ProgramSharesArgs{
				Record: func() (*SidecarRecord, error) { return nil, errors.New("a review reads no record") },
				Authorize: func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
					return errors.New("a review asks nobody")
				},
				Policy: func() (protocol.ProgramsShareMode, error) {
					return protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, nil
				},
				Settings: settings,
				Source: func(ctx context.Context, programId Id, daemon bool) (*ProgramShareSource, error) {
					reads += 1
					if test.ended {
						cancel()
					}
					moves := reads <= test.moved
					if moves && !test.rendered {
						return nil, errProgramExportUnavailable
					}
					if test.then != nil {
						return nil, test.then
					}
					return &ProgramShareSource{
						Program: program, Removed: map[string]int{}, Host: "programs-xzc4wjqf", Zone: "net.example",
						Serving: &ProgramCommunityServing{Readers: []*ProgramCommunityReader{}, Warning: ProgramCommunityServingNone},
						Write: func(ctx context.Context, output io.Writer) error {
							if moves {
								return fmt.Errorf("%w: the rules moved", errProgramExportUnavailable)
							}
							_, err := io.WriteString(output, "the file")
							return err
						},
					}, nil
				},
			})
			if err != nil {
				t.Fatal(name+":", err)
			}
			review, err := shares.Review(ctx, &ProgramShareArgs{ProgramId: program.Id, Audience: ProgramShareAudienceNameAnyone}, true)
			if !errors.Is(err, test.want) || (err == nil) != (test.want == nil) || (review != nil) != (test.want == nil) || reads != test.reads {
				t.Fatalf("%s: %+v, %v after %d reads", name, review, err, reads)
			}
		}()
	}
}
