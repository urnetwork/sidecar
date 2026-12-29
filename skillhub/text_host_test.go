package skillhub

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/skillpack"
)

// Without a library the person's own skills are found, and nothing else is there.
func TestTextHostFindsTheGivenSkillsAlone(t *testing.T) {
	host := NewTextHost(skillpack.DefaultSettings())
	own := []*sidecar.SkillEntry{
		{Name: "lamp-wicks", Description: "Trim the wick of an oil lamp", Origin: sidecar.SkillOriginOwn, Text: "Cut the wick level."},
		{Name: "plum-jam", Description: "Cook jam from plums", Origin: sidecar.SkillOriginOwn, Text: "Boil the plums."},
	}
	found, err := host.Find(t.Context(), "trim a wick", 3, own, true)
	if err != nil || len(found) != 1 || found[0].Name != "lamp-wicks" || found[0].Origin != sidecar.SkillOriginOwn {
		t.Errorf("found %+v, %v", found, err)
	}
	if status, err := host.Status(t.Context()); status != nil || err != nil {
		t.Errorf("its library: %+v, %v", status, err)
	}
	if _, err := host.Open(t.Context(), "lamp-wicks", "SKILL.md"); !errors.Is(err, sidecar.ErrSkillAbsent) {
		t.Errorf("opened %v", err)
	}
	if host.Update(t.Context()) == nil || host.SetKept(t.Context(), true) == nil {
		t.Error("a device without a library updated it")
	}
}
