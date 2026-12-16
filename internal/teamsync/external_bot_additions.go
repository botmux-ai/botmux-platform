package teamsync

import (
	"context"
	"fmt"

	"github.com/botmux-ai/botmux-platform/internal/store"
)

// addExternalBotsToHall uses durable add intents for the external part of a
// hall update. Ordinary botmux bots keep the existing best-effort add path.
func (s *Service) addExternalBotsToHall(ctx context.Context, teamID, hallChatID string, candidates []string) ([]string, error) {
	additions, err := s.repository.PrepareTeamExternalBotAdditions(ctx, teamID, hallChatID, candidates)
	if err != nil || len(additions) == 0 {
		return nil, err
	}
	appIDs := make([]string, 0, len(additions))
	for _, addition := range additions {
		appIDs = append(appIDs, addition.AppID)
	}
	token, err := s.feishu.TenantAccessToken(ctx)
	if err != nil {
		return nil, err
	}
	invalid, _ := s.feishu.AddBotsToChat(ctx, token, hallChatID, appIDs)
	if err := s.repository.ResolveTeamExternalBotAdditions(ctx, teamID, hallChatID, additions); err != nil {
		return invalid, err
	}
	return invalid, nil
}

// resolveExternalBotAddition settles one intent after a crash or a missed
// post-write guard. Active additions are completed idempotently; revoked ones
// become durable removals without being added again first.
func (s *Service) resolveExternalBotAddition(ctx context.Context, teamID string, addition store.TeamExternalBotAddition, token string) error {
	_, _, activeIDs, err := s.latestHallState(ctx, teamID)
	if err != nil {
		return err
	}
	active := false
	for _, appID := range activeIDs {
		if appID == addition.AppID {
			active = true
			break
		}
	}
	if active {
		invalid, _ := s.feishu.AddBotsToChat(ctx, token, addition.ChatID, []string{addition.AppID})
		if len(invalid) > 0 {
			return fmt.Errorf("complete active bot addition refused: %v", invalid)
		}
	}
	return s.repository.ResolveTeamExternalBotAdditions(ctx, teamID, addition.ChatID, []store.TeamExternalBotAddition{addition})
}
