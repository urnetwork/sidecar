//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func newTestAssistantUse() *AssistantUse {
	return &AssistantUse{RequestId: NewId(), Name: "Claude", Site: "claude.ai", SidecarId: NewId(), Address: "https://assistant-x.net.example/mcp",
		Areas: []AssistantArea{AssistantAreaFiles}, Days: 30, Code: "123456"}
}

// What is asked is what is stored, and the card says all of it: who, where it goes, what it may do, until when and the code.
func TestAssistantUseIsWhatIsAsked(t *testing.T) {
	use := newTestAssistantUse()
	stored, err := NewAssistantUseAction(use)
	if err != nil {
		t.Fatal(err)
	}
	read, err := parseAssistantUse(stored.Action.GetDeviceAction())
	if err != nil {
		t.Fatal(err)
	}
	if read.Name != use.Name || read.Site != use.Site || read.Code != use.Code || read.Days != use.Days || read.Change || !slices.Equal(read.Areas, use.Areas) {
		t.Fatalf("%+v was asked, and %+v is stored", use, read)
	}
	if said := strings.Join(use.Lines(), "\n"); !strings.Contains(said, use.Name) || !strings.Contains(said, use.Site) || !strings.Contains(said, use.Code) {
		t.Errorf("the request doesn't say who asks: %s", said)
	}
	if !use.Lets(AssistantAreaFiles, false) || use.Lets(AssistantAreaFiles, true) || use.Lets(AssistantAreaMail, false) {
		t.Error("it lets the assistant do something else than was asked")
	}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if end := assistantUseEnd(use, start.UnixMilli()); end != start.AddDate(0, 0, 30).UnixMilli() {
		t.Errorf("30 days end at %s", time.UnixMilli(end).UTC())
	}

	for name, change := range map[string]func(use *AssistantUse){
		"no name":             func(use *AssistantUse) { use.Name = "" },
		"a hidden sign":       func(use *AssistantUse) { use.Name = "Cl\u202eaude" },
		"no area":             func(use *AssistantUse) { use.Areas = nil },
		"an unknown area":     func(use *AssistantUse) { use.Areas = []AssistantArea{"everything"} },
		"days of its own":     func(use *AssistantUse) { use.Days = 3650 },
		"no end":              func(use *AssistantUse) { use.Days = 0 },
		"no code":             func(use *AssistantUse) { use.Code = "" },
		"no computer":         func(use *AssistantUse) { use.SidecarId = Id{} },
		"a site that is none": func(use *AssistantUse) { use.Site = "claude.ai/evil" },
	} {
		other := newTestAssistantUse()
		change(other)
		if _, err := NewAssistantUseAction(other); !errors.Is(err, ErrAssistantUseInvalid) && !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("%s: it can be asked: %v", name, err)
		}
	}
}

// An answer goes to a public site by https, to the computer that the browser runs on, or to an installed app.
func TestAssistantRedirectSite(t *testing.T) {
	settings := DefaultAssistantUseSettings()
	for redirect, site := range map[string]string{
		"https://claude.ai/api/mcp/auth_callback": "claude.ai",
		"https://chatgpt.com/connector/oauth/abc": "chatgpt.com",
		"http://127.0.0.1:8765/callback":          AssistantSiteThisComputer,
		"http://localhost:8765/callback":          AssistantSiteThisComputer,
		"cursor://anysphere.cursor-mcp/oauth":     "cursor://",
	} {
		if read, err := AssistantRedirectSite(redirect, settings); err != nil || read != site {
			t.Errorf("%s goes to %q, %v", redirect, read, err)
		}
	}
	for _, redirect := range []string{"", "http://claude.ai/callback", "javascript:alert(1)", "data:text/html,x", "https://user@claude.ai/x", "https://claude.ai/x#part",
		"https://10.0.0.1/x", "https://localhost/x", "file:///etc/passwd", "/callback"} {
		if site, err := AssistantRedirectSite(redirect, settings); err == nil {
			t.Errorf("%q goes to %q", redirect, site)
		}
	}
	if name := AssistantNameOf("  Cl\u200baude\n\tDesktop ", settings); name != "Claude Desktop" {
		t.Errorf("the name is shown as %q", name)
	}
	if name := AssistantNameOf(strings.Repeat("x", 500), settings); len(name) != settings.NameCharCount {
		t.Errorf("a name of %d signs is shown", len(name))
	}
}
