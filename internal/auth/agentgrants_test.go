package auth

import (
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// TestAgentGrantsAreTheAgentsAlone (PAMv2's Phase 5): a grant to an agent by
// name admits that agent and nobody else, a person's grant never admits an
// agent of the same name, a grant only agents can hold leaves a target people
// reach openly open to them, and an agent reaches only what a grant names.
func TestAgentGrantsAreTheAgentsAlone(t *testing.T) {
	now := time.Now()
	bot := &Principal{Name: "deploy-bot", Role: RoleAgent}
	person := &Principal{Name: "deploy-bot", Role: RoleUser}
	agentGrant := []store.TargetGrant{{ID: 1, SubjectType: store.GrantSubjectAgent, Subject: "deploy-bot"}}
	userGrant := []store.TargetGrant{{ID: 2, SubjectType: "user", Subject: "deploy-bot"}}
	roleGrant := []store.TargetGrant{{ID: 3, SubjectType: "role", Subject: string(RoleAgent)}}

	for _, c := range []struct {
		name    string
		p       *Principal
		grants  []store.TargetGrant
		ungated UngatedDefault
		want    bool
	}{
		{"the agent, by an agent grant", bot, agentGrant, UngatedDeny, true},
		{"a person of the agent's name, by the agent's grant", person, agentGrant, UngatedDeny, false},
		{"the agent, by a person's grant of its name", bot, userGrant, UngatedDeny, false},
		{"the person, by their own grant", person, userGrant, UngatedDeny, true},
		{"the agent, by the role agent", bot, roleGrant, UngatedDeny, true},
		{"a person, on a target only agents are granted, open by default", person, agentGrant, UngatedOpen, true},
		{"a person, on a target only the role agent is granted, open by default", person, roleGrant, UngatedOpen, true},
		{"a person, on that target, closed by default", person, agentGrant, UngatedDeny, false},
		{"an agent, on a target nothing gates, open by default", bot, nil, UngatedOpen, false},
		{"an agent, on a target only people are granted, open by default", bot, userGrant, UngatedOpen, false},
	} {
		if got := CanAccessTargetAt(c.p, c.grants, false, false, c.ungated, now, ActionUse); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if subjects := GrantSubjects(bot); len(subjects) != 2 || subjects[0] != (store.GrantSubject{Type: store.GrantSubjectAgent, Name: "deploy-bot"}) {
		t.Fatalf("an agent's grant subjects: %+v", subjects)
	}
	if !bot.IsAgent() || person.IsAgent() || (*Principal)(nil).IsAgent() {
		t.Fatal("IsAgent")
	}
}
