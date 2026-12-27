//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The zone a person means by a wall time, where only the app knows it.
package sidecar

import (
	"testing"
	"time"
)

// An app's host that knows its person's zone, as a phone's does.
type harnessZoneTestHost struct {
	harnessTestHost
	zone *time.Location
}

// The zone the test gave it, nil for an app that has not told it.
func (self *harnessZoneTestHost) TimeZone() *time.Location {
	return self.zone
}

// DUE-1. Go keeps no local zone on a phone, so the process reads every wall
// time as UTC. "By 5 pm" is still 5 pm where the person is, and the answer
// that goes on without them names that time. A host that knows no zone leaves
// the Harness its own.
func TestHarnessDeadlineInThePersonsZone(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	now := world.clock.Now()
	phone := time.FixedZone("phone", -6*60*60)
	goOn := []HarnessQuestion{{Question: "Continue with the remaining steps, or stop here for now?", Options: []HarnessQuestionOption{{Label: "Continue"}, {Label: "Stop here for now"}}}}
	for _, c := range []struct {
		name string
		host HarnessHost
		zone *time.Location
	}{
		{name: "a phone's app", host: &harnessZoneTestHost{zone: phone}, zone: phone},
		{name: "an app that has not told its zone", host: &harnessZoneTestHost{}, zone: time.UTC},
		{name: "an app that knows of no zone", host: &harnessTestHost{}, zone: time.UTC},
	} {
		world.harness.SetHost(c.host)
		agent.startDeadline(&harnessInput{requested: now, text: "Fix the login by 5 pm", origin: HarnessPersonOrigin()})
		reading := agent.deadlineSnapshot(now)
		local := now.In(c.zone)
		if want := time.Date(local.Year(), local.Month(), local.Day(), 17, 0, 0, 0, c.zone); reading.Source != HarnessDeadlinePerson || !reading.Due.Equal(want) {
			t.Errorf("%s: by 5 pm is %s by %s, want %s", c.name, reading.Due, reading.Source, want)
		}
		agent.deadline.lock.Lock()
		agent.deadline.scope = &agentWorkIntent{FirstPass: []string{"login"}}
		agent.deadline.lock.Unlock()
		if answer := agent.deadlineQuestion(goOn); answer == nil || answer.Text != "Go on: the plan is agreed, due 5:00 pm" {
			t.Errorf("%s: went on with %+v", c.name, answer)
		}
	}
}
