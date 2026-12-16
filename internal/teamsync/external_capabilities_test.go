package teamsync

import (
	"context"
	"testing"

	"github.com/botmux-ai/botmux-platform/internal/store"
	"github.com/botmux-ai/botmux-platform/internal/tunnel"
)

func TestDaemonSupportsExternalBots(t *testing.T) {
	cases := map[string]bool{
		"": false, "test": false, "0.0.0": false, "3.59": false,
		"v3.59.21": false, "3.59.21": false,
		"v3.59.22": true, " 3.59.22 ": true, "3.59.22+build.1": true,
		"3.59.22-canary.1": false,
		"v3.59.23":         true, "3.60.0": true, "4.0.0-canary.1": true,
	}
	for version, want := range cases {
		if got := daemonSupportsExternalBots(version); got != want {
			t.Errorf("daemonSupportsExternalBots(%q) = %v, want %v", version, got, want)
		}
	}
}

func TestTeamSyncMessageFiltersExternalBotsForLegacyDaemons(t *testing.T) {
	f := newHallFixture(t, "oc_hall")
	f.service.SetFeishuWrites(false)
	ctx := context.Background()
	if err := f.repo.PutTeamExternalBot(ctx, "team1", store.TeamExternalBot{
		AppID: "cli_ext", UnionID: "on_ext", Name: "Outside", RegisteredBy: "on_owner", RegisteredAt: 1,
	}); err != nil {
		t.Fatal(err)
	}

	legacy, _, err := f.service.teamSyncMessage(ctx, tunnel.MachineConn{UnionID: "on_owner", BotmuxVersion: "v3.59.21"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if legacy == nil || len(legacy.Teams) != 1 || len(legacy.Teams[0].Bots) != 1 || legacy.Teams[0].Bots[0].AppID != "cli_a" {
		t.Fatalf("legacy payload = %+v, want only the ordinary botmux bot", legacy)
	}
	for _, team := range legacy.Teams {
		for _, bot := range team.Bots {
			if bot.External || bot.AppID == "cli_ext" {
				t.Fatalf("legacy daemon received external entry: %+v", bot)
			}
		}
	}

	current, _, err := f.service.teamSyncMessage(ctx, tunnel.MachineConn{UnionID: "on_owner", BotmuxVersion: "v3.59.22"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if current == nil || len(current.Teams[0].Bots) != 2 {
		t.Fatalf("current payload = %+v, want ordinary and external bots", current)
	}
	if legacy.Rev == current.Rev {
		t.Fatalf("filtered and unfiltered payloads share revision %q", legacy.Rev)
	}
	unknown, _, err := f.service.teamSyncMessage(ctx, tunnel.MachineConn{UnionID: "on_owner", BotmuxVersion: "test"}, legacy.Rev)
	if err != nil {
		t.Fatal(err)
	}
	if unknown != nil {
		t.Fatalf("unknown version with the filtered revision was re-sent: %+v", unknown)
	}
	if again, _, err := f.service.teamSyncMessage(ctx, tunnel.MachineConn{UnionID: "on_owner", BotmuxVersion: "test"}, current.Rev); err != nil || again == nil || again.Rev != legacy.Rev {
		t.Fatalf("unknown version did not receive its own filtered revision: message=%+v err=%v", again, err)
	}
}

func TestRevisionTracksExternalFlagWithoutChangingLegacyGolden(t *testing.T) {
	team := Team{TeamID: "team1", TeamName: "Team", GroupChatIDs: []string{}, Bots: []Bot{{
		AppID: "cli_ext", UnionID: "on_ext", Name: "Outside", OwnerUnionID: "on_owner",
	}}, MemberUnionIDs: []string{}}
	legacyJSON := string(CanonicalJSON([]Team{team}))
	legacyRevision := Revision([]Team{team})
	team.Bots[0].External = true
	externalJSON := string(CanonicalJSON([]Team{team}))
	externalRevision := Revision([]Team{team})
	if legacyRevision == externalRevision {
		t.Fatalf("external-only trust change kept revision %q", legacyRevision)
	}
	if legacyJSON != `[{"teamId":"team1","teamName":"Team","groupChatIds":[],"bots":[{"appId":"cli_ext","unionId":"on_ext","name":"Outside","ownerUnionId":"on_owner"}],"memberUnionIds":[]}]` {
		t.Fatalf("legacy canonical JSON changed: %s", legacyJSON)
	}
	if externalJSON != `[{"teamId":"team1","teamName":"Team","groupChatIds":[],"bots":[{"appId":"cli_ext","unionId":"on_ext","name":"Outside","ownerUnionId":"on_owner","external":true}],"memberUnionIds":[]}]` {
		t.Fatalf("external canonical JSON = %s", externalJSON)
	}
}
