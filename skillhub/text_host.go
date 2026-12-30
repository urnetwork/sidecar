package skillhub

import (
	"context"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/skillpack"
)

// The SkillsHost of a device that keeps no library, as a browser: it searches the skills it is given and asks nobody.
type TextHost struct {
	settings *skillpack.Settings
}

func NewTextHost(settings *skillpack.Settings) *TextHost {
	return &TextHost{settings: settings}
}

func (self *TextHost) Find(_ context.Context, needed string, count int, own []*sidecar.SkillEntry, _ bool) ([]*sidecar.SkillFound, error) {
	return findIn(needed, count, own, nil, self.settings), nil
}

func (self *TextHost) Open(context.Context, string, string) (*sidecar.SkillContent, error) {
	return nil, sidecar.ErrSkillAbsent
}

// Nil: there is no library to speak of.
func (self *TextHost) Status(context.Context) (*sidecar.SkillLibraryStatus, error) {
	return nil, nil
}

func (self *TextHost) Update(context.Context) error { return sidecar.ErrSkillsUnavailable }

func (self *TextHost) SetKept(context.Context, bool) error { return sidecar.ErrSkillsUnavailable }
