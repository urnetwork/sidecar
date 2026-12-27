package sidecar

import "testing"

func TestPushTopicClasses(t *testing.T) {
	groupId := NewId()
	repoId := NewId()
	for _, c := range []struct {
		topic   string
		class   PushTopicClass
		raising bool
	}{
		{topic: PushTopicCore, class: PushTopicClock, raising: true},
		{topic: PushTopicTeam, class: PushTopicDurable},
		{topic: PushTopicSock, class: PushTopicClock, raising: true},
		{topic: PushTopicMail, class: PushTopicClock, raising: true},
		{topic: PushTopicTls, class: PushTopicClock, raising: true},
		{topic: PushTopicDns, class: PushTopicDurable},
		{topic: PushTopicGkm, class: PushTopicClock, raising: true},
		{topic: PushTopicCompute, class: PushTopicClock, raising: true},
		{topic: PushTopicSupport, class: PushTopicClock, raising: true},
		{topic: PushTopicGkmGroup(groupId), class: PushTopicDurable},
		{topic: PushTopicEvs(repoId), class: PushTopicClock},
		{topic: "", class: PushTopicUnknown},
		{topic: "sockets", class: PushTopicUnknown},
		{topic: "evs:", class: PushTopicUnknown},
		{topic: "evs:r", class: PushTopicUnknown},
		// one repo has one topic: the 32-character form is refused
		{topic: "evs:" + repoId.String()[0:8] + repoId.String()[9:13] + repoId.String()[14:18] + repoId.String()[19:23] + repoId.String()[24:], class: PushTopicUnknown},
		{topic: "gkm:" + groupId.String() + "x", class: PushTopicUnknown},
		{topic: "CORE", class: PushTopicUnknown},
	} {
		if got := PushTopicClassOf(c.topic); got != c.class {
			t.Errorf("%q: class %d, want %d", c.topic, got, c.class)
		}
		if got := PushTopicRaisesClock(c.topic); got != c.raising {
			t.Errorf("%q: raises %t", c.topic, got)
		}
	}
}
