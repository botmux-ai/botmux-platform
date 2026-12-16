package teamsync

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/botmux-ai/botmux-platform/internal/store"
)

const externalRemovalRetryDelay = 10 * time.Minute

// reconcileExternalBotRemovals drains the durable revocation queue. force is
// used by user-driven pushes; heartbeats honour the per-team backoff. A second
// pod may run the same idempotent work, while this pod suppresses duplicates.
func (s *Service) reconcileExternalBotRemovals(ctx context.Context, teamID string, force bool) (returnErr error) {
	if !s.feishuWritable() {
		return nil
	}
	s.mu.Lock()
	if s.externalRemovalRunning[teamID] || (!force && s.now().Before(s.externalRemovalRetryAt[teamID])) {
		s.mu.Unlock()
		return nil
	}
	s.externalRemovalRunning[teamID] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.externalRemovalRunning, teamID)
		if returnErr != nil {
			s.externalRemovalRetryAt[teamID] = s.now().Add(externalRemovalRetryDelay)
		} else {
			delete(s.externalRemovalRetryAt, teamID)
		}
		s.mu.Unlock()
	}()

	team, err := s.repository.GetTeam(ctx, teamID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if team.HallChatID != "" && len(team.ExternalBots) > 0 {
		candidates := make([]string, 0, len(team.ExternalBots))
		for _, bot := range team.ExternalBots {
			candidates = append(candidates, bot.AppID)
		}
		// Active hall maintenance is also performed here, after team-sync was
		// sent, so a missing add cannot block the authoritative roster push.
		if _, err := s.addExternalBotsToHall(ctx, teamID, team.HallChatID, candidates); err != nil {
			return err
		}
	}
	if len(team.ExternalBotRemovals) == 0 && len(team.ExternalBotAdditions) == 0 {
		return nil
	}
	token, err := s.feishu.TenantAccessToken(ctx)
	if err != nil {
		return err
	}
	if len(team.ExternalBotAdditions) > 0 {
		for _, addition := range team.ExternalBotAdditions {
			if err := s.resolveExternalBotAddition(ctx, teamID, addition, token); err != nil {
				return err
			}
		}
		team, err = s.repository.GetTeam(ctx, teamID)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(team.ExternalBotRemovals) == 0 {
			return nil
		}
	}
	var failures []error
	for _, removal := range team.ExternalBotRemovals {
		if err := ctx.Err(); err != nil {
			return err
		}
		latest, _, activeIDs, err := s.latestHallState(ctx, teamID)
		if err != nil {
			return err
		}
		if slices.Contains(activeIDs, removal.AppID) && removal.ChatID == latest.HallChatID {
			// Only the hall follows a re-registration. Ordinary-group membership
			// was granted under the old epoch and is always evicted below; a new
			// registration never revives it implicitly.
			if err := s.readdActiveHallBots(ctx, teamID, removal.ChatID, []string{removal.AppID}); err != nil {
				failures = append(failures, err)
				continue
			}
			if err := s.completeExternalBotRemoval(ctx, teamID, removal); err != nil {
				failures = append(failures, err)
			}
			continue
		}

		if err := s.feishu.RemoveBotsFromChat(ctx, token, removal.ChatID, []string{removal.AppID}); err != nil {
			failures = append(failures, fmt.Errorf("remove external bot from team chat: %w", err))
			continue
		}
		// The registration may have landed between the active check and the
		// delete. Re-read after the delete and restore the hall if necessary.
		// A later registration runs its own hall add after this second read.
		if err := s.readdActiveHallBots(ctx, teamID, removal.ChatID, []string{removal.AppID}); err != nil {
			failures = append(failures, err)
			continue
		}
		if err := s.completeExternalBotRemoval(ctx, teamID, removal); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (s *Service) completeExternalBotRemoval(ctx context.Context, teamID string, removal store.TeamExternalBotRemoval) error {
	err := s.repository.CompleteTeamExternalBotRemoval(ctx, teamID, removal.ID, removal.AppID, removal.ChatID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

func (s *Service) latestHallState(ctx context.Context, teamID string) (store.TeamDoc, []store.MachineDoc, []string, error) {
	team, err := s.repository.GetTeam(ctx, teamID)
	if err != nil {
		return store.TeamDoc{}, nil, nil, err
	}
	machines, err := s.repository.ListMachinesForUsers(ctx, team.Members)
	if err != nil {
		return store.TeamDoc{}, nil, nil, err
	}
	return team, machines, team.HallBotAppIDs(machines), nil
}

// readdActiveHallBots is the post-delete TOCTOU guard shared by ordinary hall
// maintenance and the durable external-bot reconciler. It is a no-op for a
// replaced hall: a concurrent rebuild/add owns the new chat.
func (s *Service) readdActiveHallBots(ctx context.Context, teamID, hallChatID string, candidates []string) error {
	team, _, activeIDs, err := s.latestHallState(ctx, teamID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if team.HallChatID == "" || team.HallChatID != hallChatID {
		return nil
	}
	readd := make([]string, 0, len(candidates))
	for _, appID := range candidates {
		if slices.Contains(activeIDs, appID) {
			readd = append(readd, appID)
		}
	}
	if len(readd) == 0 {
		return nil
	}
	token, err := s.feishu.TenantAccessToken(ctx)
	if err != nil {
		return err
	}
	invalid, _ := s.feishu.AddBotsToChat(ctx, token, hallChatID, readd)
	if len(invalid) > 0 {
		return fmt.Errorf("re-add active hall bots refused: %v", invalid)
	}
	slog.Info("restored active bots after stale hall removal", "teamId", teamID, "count", len(readd))
	return nil
}
