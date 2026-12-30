//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
)

// The daemon's methods for skills (skill_library.go): ur skillhub's, and the apps' over ur daemon.
const (
	DaemonMethodSkillsFind    = "skills.find"
	DaemonMethodSkillsStatus  = "skills.status"
	DaemonMethodSkillsLibrary = "skills.library"
	DaemonMethodSkillsUpdate  = "skills.update"
	DaemonMethodSkillsGet     = "skills.get"
	DaemonMethodSkillsRemove  = "skills.remove"
	DaemonMethodSkillsKeep    = "skills.keep"
)

// What to find or open among the skills.
type DaemonSkillsFindParams struct {
	Network string `json:"network,omitempty"`
	// What to find, or a skill's name and maybe one of its files, to open.
	Needed string `json:"needed,omitempty"`
	Name   string `json:"name,omitempty"`
	File   string `json:"file,omitempty"`
	Count  int    `json:"count,omitempty"`
	// A person looks in the library, whatever the switches say. An agent's call goes by its session's switch all the same.
	Library bool `json:"library,omitempty"`
}

// What was found, or the file that was opened.
type DaemonSkillsFindReply struct {
	Found  []*SkillFound `json:"found,omitempty"`
	Opened *SkillContent `json:"opened,omitempty"`
	// A person looked in the library, and it isn't on this device: skills.update brings it.
	Absent bool `json:"absent,omitempty"`
}

// skills.status's and skills.library's params.
type DaemonSkillsLibraryParams struct {
	Network string `json:"network,omitempty"`
	// The session by its run's id, "" for the caller's own.
	Run string `json:"run,omitempty"`
	// What new sessions start with, in place of a session's.
	Default bool `json:"default,omitempty"`
	On      bool `json:"on,omitempty"`
}

// skills.keep's params.
type DaemonSkillsKeepParams struct {
	Network string `json:"network,omitempty"`
	// False takes the library off this device, until it is asked for again.
	Kept bool `json:"kept"`
}

// skills.get's and skills.remove's params.
type DaemonSkillsNameParams struct {
	Network string `json:"network,omitempty"`
	Name    string `json:"name"`
}

// What the daemon's skills methods need of their host.
type DaemonSkillsBackends struct {
	// The run of the harness that the caller is in, nil for a person's own terminal.
	AncestorRun func(ctx context.Context, call *DaemonCall) (*Id, error)
}

// A person's terminal that asks for its session's switch.
var errSkillsNoRun = errors.New("this terminal is in no session: name one with --session, or use --default for new ones")

// The daemon's skills methods. Under the harness keep, get and remove are refused, and library may only turn it off for
// the caller's own session.
func DaemonSkillsMethods(backends *DaemonSkillsBackends) []*DaemonMethod {
	return []*DaemonMethod{
		{Name: DaemonMethodSkillsFind, Network: true, Handler: skillsServe(backends, func(call *skillsCall, ctx context.Context, params *DaemonSkillsFindParams) (*DaemonSkillsFindReply, error) {
			runId, err := call.runId(ctx, "")
			if err != nil {
				return nil, err
			}
			ofPerson := params.Library && !call.UnderHarness(ctx)
			if params.Name != "" {
				if ofPerson {
					opened, err := call.skills.OpenForPerson(ctx, params.Name, params.File)
					if errors.Is(err, ErrSkillAbsent) {
						if here, hereErr := call.skills.libraryIsHere(ctx); hereErr == nil && !here {
							return &DaemonSkillsFindReply{Absent: true}, nil
						}
					}
					return &DaemonSkillsFindReply{Opened: opened}, err
				}
				opened, err := call.skills.Open(ctx, runId, params.Name, params.File)
				return &DaemonSkillsFindReply{Opened: opened}, err
			}
			count := call.skills.settings.FindCount
			if 0 < params.Count {
				count = min(params.Count, call.skills.settings.OwnCount)
			}
			if ofPerson {
				if here, err := call.skills.libraryIsHere(ctx); err != nil || !here {
					return &DaemonSkillsFindReply{Absent: !here}, err
				}
				found, err := call.skills.FindInLibrary(ctx, params.Needed, count)
				return &DaemonSkillsFindReply{Found: found}, err
			}
			found, err := call.skills.Find(ctx, runId, params.Needed, count)
			return &DaemonSkillsFindReply{Found: found}, err
		})},
		{Name: DaemonMethodSkillsStatus, Network: true, Handler: skillsServe(backends, (*skillsCall).status)},
		{Name: DaemonMethodSkillsLibrary, Network: true, Handler: skillsServe(backends, func(call *skillsCall, ctx context.Context, params *DaemonSkillsLibraryParams) (*SkillsView, error) {
			runId, err := call.runId(ctx, params.Run)
			if err != nil {
				return nil, err
			}
			under := call.UnderHarness(ctx)
			switch {
			case under && (params.On || params.Default || params.Run != ""):
				// an agent may do without the library in its own session, and no more
				return nil, ErrSkillsPersonOnly
			case params.Default:
				runId = Id{}
			case runId == Id{}:
				return nil, errSkillsNoRun
			}
			if err := call.skills.SetLibrary(ctx, runId, params.On); err != nil {
				return nil, err
			}
			return call.status(ctx, params)
		})},
		{Name: DaemonMethodSkillsUpdate, Network: true, Long: true, Handler: skillsServe(backends, func(call *skillsCall, ctx context.Context, params *DaemonSkillsLibraryParams) (*SkillsView, error) {
			host, err := call.skills.Host()
			if err != nil {
				return nil, err
			}
			if err := host.Update(ctx); err != nil {
				return nil, err
			}
			return call.status(ctx, params)
		})},
		{Name: DaemonMethodSkillsKeep, Network: true, Handler: skillsServe(backends, func(call *skillsCall, ctx context.Context, params *DaemonSkillsKeepParams) (*SkillsView, error) {
			if call.UnderHarness(ctx) {
				return nil, ErrSkillsPersonOnly
			}
			if err := call.skills.SetKept(ctx, params.Kept); err != nil {
				return nil, err
			}
			return call.status(ctx, &DaemonSkillsLibraryParams{Network: params.Network})
		})},
		{Name: DaemonMethodSkillsGet, Network: true, Confirm: true, Handler: skillsServe(backends, func(call *skillsCall, ctx context.Context, params *DaemonSkillsNameParams) (*SkillFound, error) {
			if call.UnderHarness(ctx) {
				return nil, ErrSkillsPersonOnly
			}
			return call.skills.Get(ctx, params.Name)
		})},
		{Name: DaemonMethodSkillsRemove, Network: true, Confirm: true, Handler: skillsServe(backends, func(call *skillsCall, ctx context.Context, params *DaemonSkillsNameParams) (*SkillFound, error) {
			if call.UnderHarness(ctx) {
				return nil, ErrSkillsPersonOnly
			}
			return &SkillFound{Name: params.Name, Origin: SkillOriginOwn}, call.skills.Remove(ctx, params.Name)
		})},
	}
}

// One call of a skills method, with the network's skills.
type skillsCall struct {
	*DaemonCall
	skills   *Skills
	backends *DaemonSkillsBackends
}

// A method's handler: it finds the network's skills, decodes the params into what serve takes and gives serve's reply.
func skillsServe[P any, R any](backends *DaemonSkillsBackends, serve func(call *skillsCall, ctx context.Context, params *P) (*R, error)) func(ctx context.Context, call *DaemonCall) (any, error) {
	return func(ctx context.Context, call *DaemonCall) (any, error) {
		if call.Sidecar == nil {
			return nil, ErrSkillsUnavailable
		}
		skills, err := call.Sidecar.Skills()
		if err != nil {
			return nil, err
		}
		params := new(P)
		if err := json.Unmarshal(call.Params, params); err != nil {
			return nil, err
		}
		reply, err := serve(&skillsCall{DaemonCall: call, skills: skills, backends: backends}, ctx, params)
		if err != nil {
			return nil, err
		}
		return reply, nil
	}
}

// The run named, else the caller's own, else the zero id.
func (self *skillsCall) runId(ctx context.Context, named string) (Id, error) {
	if named != "" {
		return ParseId(named)
	}
	if self.backends == nil || self.backends.AncestorRun == nil {
		return Id{}, nil
	}
	runId, err := self.backends.AncestorRun(ctx, self.DaemonCall)
	if runId == nil || err != nil {
		return Id{}, err
	}
	return *runId, nil
}

// The skills as they stand for the run named, else the caller's own.
func (self *skillsCall) status(ctx context.Context, params *DaemonSkillsLibraryParams) (*SkillsView, error) {
	runId, err := self.runId(ctx, params.Run)
	if err != nil {
		return nil, err
	}
	return self.skills.View(ctx, runId)
}
