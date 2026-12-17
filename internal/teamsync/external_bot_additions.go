package teamsync

import (
	"context"
	"fmt"

	"github.com/botmux-ai/botmux-platform/internal/store"
)

// addExternalBotsToHall uses durable add intents for the external part of a
// hall update. Ordinary botmux bots keep the existing best-effort add path.
func (s *Service) addExternalBotsToHall(ctx context.Context, teamID, hallChatID string, candidates []string) ([]string, error) {
	additions, err := s.repository.PrepareHallTeamExternalBotAdditions(ctx, teamID, hallChatID, candidates)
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
	// Settle each hall intent with a hall-identity CAS. A hall replacement in
	// the Prepare→Resolve window makes the guarded pull miss; convert that
	// intent to an unconditional old-hall removal instead of dropping it.
	for _, addition := range additions {
		settled, settleErr := s.repository.ResolveHallExternalBotAdditionIfCurrent(ctx, teamID, addition)
		if settleErr != nil {
			return invalid, settleErr
		}
		if !settled {
			if convertErr := s.repository.ConvertTeamExternalBotAdditionToRemoval(ctx, teamID, addition); convertErr != nil {
				return invalid, convertErr
			}
		}
	}
	return invalid, nil
}

// resolveExternalBotAddition settles one intent after a crash or a missed
// post-write guard. Active additions are completed idempotently; revoked ones
// become durable removals without being added again first.
//
// Scope policy: only an explicit group/arbitrary invite is allowed to settle
// active-preserving. Hall, legacy empty and unknown scopes cannot prove their
// origin, so an intent bound to a chat the team no longer tracks (a replaced
// hall, or an untracked group) is converted to an unconditional removal even
// when the app is active under a fresh registration. For an intent still bound
// to the current hall, the final pull is conditioned on hallChatId so a CAS
// replacement landing in the check→commit window is caught and converted.
func (s *Service) resolveExternalBotAddition(ctx context.Context, teamID string, addition store.TeamExternalBotAddition, token string) error {
	team, _, activeIDs, err := s.latestHallState(ctx, teamID)
	if err != nil {
		return err
	}
	explicitInvite := explicitExternalInvite(addition.Scope)
	if !explicitInvite && !trackedTeamChat(team, addition.ChatID) {
		// Hall-like intent whose chat is no longer tracked: an old-epoch
		// membership. Convert to an unconditional removal even if the app is
		// active under a fresh registration. Explicit group/arbitrary invites
		// keep active-preserving resolution below.
		return s.repository.ConvertTeamExternalBotAdditionToRemoval(ctx, teamID, addition)
	}
	active := false
	for _, appID := range activeIDs {
		if appID == addition.AppID {
			active = true
			break
		}
	}
	if active {
		invalid, err := s.feishu.AddBotsToChat(ctx, token, addition.ChatID, []string{addition.AppID})
		if err != nil {
			return err
		}
		if len(invalid) > 0 {
			return fmt.Errorf("complete active bot addition refused: %v", invalid)
		}
	}
	if !explicitInvite && addition.ChatID == team.HallChatID {
		// Identity-guarded settlement for the current hall. The store call
		// re-checks hallChatId at commit time and also queues a removal if the
		// app was revoked while the add was in flight. A miss means the hall
		// was replaced (or a concurrent pass settled the intent); convert is a
		// no-op once the intent is gone.
		settled, err := s.repository.ResolveHallExternalBotAdditionIfCurrent(ctx, teamID, addition)
		if err != nil {
			return err
		}
		if settled {
			return nil
		}
		return s.repository.ConvertTeamExternalBotAdditionToRemoval(ctx, teamID, addition)
	}
	return s.repository.ResolveTeamExternalBotAdditions(ctx, teamID, addition.ChatID, []store.TeamExternalBotAddition{addition})
}
