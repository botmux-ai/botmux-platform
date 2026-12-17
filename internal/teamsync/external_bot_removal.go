package teamsync

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/botmux-ai/botmux-platform/internal/feishu"
	"github.com/botmux-ai/botmux-platform/internal/store"
)

const (
	externalRemovalRetryDelay = 10 * time.Minute
	// Phase budgets keep slow Feishu addition calls from consuming the budget
	// needed for security-critical eviction. Removals run first, so even a
	// tight parent deadline reaches them before additions.
	externalRemovalPhaseBudget  = 20 * time.Second
	externalAdditionPhaseBudget = 15 * time.Second
)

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
	var failures []error

	// Only skip when there is genuinely no work: no durable queues AND no
	// active external bots that still need hall repair. An empty queue with
	// active ExternalBots must still run the phase-2 hall maintenance.
	if len(team.ExternalBotRemovals) == 0 && len(team.ExternalBotAdditions) == 0 && len(team.ExternalBots) == 0 {
		return nil
	}

	// Phase 1 (first): drain the EXISTING durable removals under an isolated
	// budget BEFORE any store conversion or addition can consume the parent
	// deadline. A slow stale-addition conversion must never starve eviction of
	// rows that are already durable; conversions performed in phase 0 below
	// produce new rows that phase 3 drains. visited is keyed by the full
	// (id, appId, chatId) row because one removal ID is shared by a bot's
	// hall and group rows.
	visitedRemovalRows := make(map[string]struct{}, len(team.ExternalBotRemovals))
	if len(team.ExternalBotRemovals) > 0 {
		removalCtx, cancelRemoval := context.WithTimeout(ctx, externalRemovalPhaseBudget)
		token, err := s.feishu.TenantAccessToken(removalCtx)
		if err != nil {
			cancelRemoval()
			return err
		}
		s.drainExternalRemovals(removalCtx, teamID, token, team.ExternalBotRemovals, &failures, visitedRemovalRows)
		cancelRemoval()
	}

	// Phase 0 (store-only, after eviction): an addition intent bound to a chat
	// the team no longer tracks (a hall replaced by CAS, or an untracked group)
	// represents an old-epoch membership. Convert it atomically into an
	// UNCONDITIONAL removal before roster-state evaluation, so a fresh
	// re-registration does not settle the old obligation away. One conversion
	// failure must not stop the others; record it and continue. The joined
	// error still arms the retry backoff; the new rows are drained in phase 3.
	if len(team.ExternalBotAdditions) > 0 {
		updated, convertErr := s.convertStaleAdditions(ctx, team)
		if convertErr != nil {
			failures = append(failures, convertErr)
		}
		team = updated
	}

	// Phase 2: additions and active-hall maintenance run AFTER eviction under
	// their own budget. A slow/refused add can no longer block removals.
	addCtx, cancelAddition := context.WithTimeout(ctx, externalAdditionPhaseBudget)
	defer cancelAddition()
	team, err = s.repository.GetTeam(addCtx, teamID)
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
		// Active hall maintenance is best-effort here; a failure is recorded but
		// never aborts the already-completed removal drain.
		if _, err := s.addExternalBotsToHall(addCtx, teamID, team.HallChatID, candidates); err != nil {
			failures = append(failures, fmt.Errorf("active hall maintenance: %w", err))
		}
	}
	if len(team.ExternalBotAdditions) > 0 {
		addToken, err := s.feishu.TenantAccessToken(addCtx)
		if err != nil {
			failures = append(failures, err)
		} else {
			// Isolate each addition: one permanently refused/stale intent must
			// not stop the others.
			for _, addition := range team.ExternalBotAdditions {
				if err := s.resolveExternalBotAddition(addCtx, teamID, addition, addToken); err != nil {
					failures = append(failures, err)
				}
			}
		}
	}

	// Phase 3: addition resolution can enqueue removals (a tracked addition
	// whose app was revoked, or a late stale conversion). Drain those in the
	// same pass so a recovered intent settles immediately. Skip when the parent
	// budget is already exhausted; the durable obligations retry next pass.
	if ctx.Err() == nil {
		fresh, err := s.repository.GetTeam(ctx, teamID)
		if errors.Is(err, store.ErrNotFound) {
			return errors.Join(failures...)
		}
		if err != nil {
			// A phase-2 resolve may have just enqueued removals that this read
			// would drain. Losing the read error would report a false success;
			// record it so the caller/backoff treats the pass as incomplete.
			failures = append(failures, fmt.Errorf("re-read team before final removal drain: %w", err))
		} else {
			// Drain rows not actually visited in phase 1 (budget cutoff) plus
			// removals newly enqueued by phase 2. Filtering by the full row key
			// keeps a shared removal ID across hall/group rows distinct.
			pendingRemovals := unvisitedRemovalRows(fresh.ExternalBotRemovals, visitedRemovalRows)
			if len(pendingRemovals) > 0 {
				removalCtx3, cancel3 := context.WithTimeout(ctx, externalRemovalPhaseBudget)
				if token3, tokErr := s.feishu.TenantAccessToken(removalCtx3); tokErr == nil {
					s.drainExternalRemovals(removalCtx3, teamID, token3, pendingRemovals, &failures, visitedRemovalRows)
				} else {
					failures = append(failures, tokErr)
				}
				cancel3()
			}
		}
	}
	return errors.Join(failures...)
}

// convertStaleAdditions converts hall-like intents whose chat the team no
// longer tracks into unconditional removal obligations. Only an explicitly
// persisted group/arbitrary invite is exempt and keeps active-preserving
// resolution. Hall, legacy empty and unknown scopes cannot prove their origin,
// so they default to safe revocation; an explicit invite to a persisted group
// or an arbitrary existing chat is not a stale hall and a still-active bot must
// not be wrongly evicted. It returns the re-read team so the caller drains the
// new removals in the same pass.
func (s *Service) convertStaleAdditions(ctx context.Context, team store.TeamDoc) (store.TeamDoc, error) {
	var errs []error
	for _, addition := range team.ExternalBotAdditions {
		if explicitExternalInvite(addition.Scope) {
			continue
		}
		if trackedTeamChat(team, addition.ChatID) {
			continue
		}
		if err := s.repository.ConvertTeamExternalBotAdditionToRemoval(ctx, team.ID, addition); err != nil {
			// Isolate a single failed conversion so one stuck intent cannot
			// prevent later conversions or the removal drain.
			errs = append(errs, fmt.Errorf("convert stale addition %s: %w", addition.ID, err))
		}
	}
	// Re-read so successful conversions are visible to the drain phases. If the
	// read fails, keep the pre-conversion snapshot (its existing removals still
	// drain) and surface the read error alongside any conversion errors.
	fresh, err := s.repository.GetTeam(ctx, team.ID)
	if err != nil {
		return team, errors.Join(append(errs, fmt.Errorf("re-read team after stale conversions: %w", err))...)
	}
	return fresh, errors.Join(errs...)
}

// explicitExternalInvite reports a scope that positively records a non-hall
// invite (a persisted team group or an arbitrary existing chat). Every other
// value — explicit hall, a legacy empty scope, or an unknown enum from another
// writer — is treated as hall-like and defaults to safe revocation once its
// chat leaves the tracked set.
func explicitExternalInvite(scope string) bool {
	return scope == store.ExternalBotAdditionScopeGroup ||
		scope == store.ExternalBotAdditionScopeArbitrary
}

// removalRowKey identifies one obligation row. The same removal ID is shared
// by a bot's hall and group rows, so identity must include app and chat.
func removalRowKey(removal store.TeamExternalBotRemoval) string {
	return removal.ID + "\x00" + removal.AppID + "\x00" + removal.ChatID
}

// unvisitedRemovalRows returns rows whose full (id, appId, chatId) key was not
// visited by an earlier drain pass. A shared removal ID across a bot's hall
// and group rows must not cause one row to mask another.
func unvisitedRemovalRows(removals []store.TeamExternalBotRemoval, visited map[string]struct{}) []store.TeamExternalBotRemoval {
	var out []store.TeamExternalBotRemoval
	for _, removal := range removals {
		if _, ok := visited[removalRowKey(removal)]; !ok {
			out = append(out, removal)
		}
	}
	return out
}

// drainExternalRemovals performs the existence check, eviction and
// acknowledgement for the durable removal snapshot. Failures are appended to
// the shared slice; individual items are isolated. Visited records the full
// (id, appId, chatId) key of every row actually iterated, so a later phase can
// pick up rows skipped by a budget cutoff without retrying attempted rows.
func (s *Service) drainExternalRemovals(ctx context.Context, teamID, token string, removals []store.TeamExternalBotRemoval, failures *[]error, visited map[string]struct{}) {
	for _, removal := range removals {
		if err := ctx.Err(); err != nil {
			*failures = append(*failures, err)
			return
		}
		if visited != nil {
			visited[removalRowKey(removal)] = struct{}{}
		}
		latest, _, activeIDs, err := s.latestHallState(ctx, teamID)
		if err != nil {
			*failures = append(*failures, err)
			return
		}
		if !trackedTeamChat(latest, removal.ChatID) {
			// The target chat was replaced (an old hall CAS) or is no longer a
			// tracked team group. Only settle when Feishu confirms the chat is
			// deleted for good (232009). 232001/232002 (no permission / bot not
			// in chat) and transient errors mean the old chat may still hold the
			// revoked bot, so keep the durable removal for retry rather than
			// acking it prematurely. An accessible chat falls through to the
			// normal RemoveBotsFromChat eviction below.
			switch s.feishu.GetChatExistence(ctx, token, removal.ChatID) {
			case feishu.ChatDeleted:
				if err := s.completeExternalBotRemoval(ctx, teamID, removal); err != nil {
					*failures = append(*failures, err)
				}
				continue
			case feishu.ChatAccessible:
				// fall through to evict below
			default:
				*failures = append(*failures, fmt.Errorf("untracked chat %q not confirmed deleted; retaining removal for %s", removal.ChatID, removal.AppID))
				continue
			}
		}
		if slices.Contains(activeIDs, removal.AppID) && removal.ChatID == latest.HallChatID {
			// Only the hall follows a re-registration. Ordinary-group membership
			// was granted under the old epoch and is always evicted below; a new
			// registration never revives it implicitly.
			if err := s.readdActiveHallBots(ctx, teamID, removal.ChatID, []string{removal.AppID}); err != nil {
				*failures = append(*failures, err)
				continue
			}
			if err := s.completeExternalBotRemoval(ctx, teamID, removal); err != nil {
				*failures = append(*failures, err)
			}
			continue
		}

		if err := s.feishu.RemoveBotsFromChat(ctx, token, removal.ChatID, []string{removal.AppID}); err != nil {
			// The chat can disappear between the existence probe and the
			// delete. Feishu 232009 means the group is gone for good, so the
			// eviction target no longer exists: settle the obligation instead
			// of retrying a dead chat forever. Any other error (including
			// 232001/232002 or transient failures) stays durable.
			var apiErr *feishu.APIError
			if errors.As(err, &apiErr) && apiErr.Code == 232009 {
				if cErr := s.completeExternalBotRemoval(ctx, teamID, removal); cErr != nil {
					*failures = append(*failures, cErr)
				}
				continue
			}
			*failures = append(*failures, fmt.Errorf("remove external bot from team chat: %w", err))
			continue
		}
		// The registration may have landed between the active check and the
		// delete. Re-read after the delete and restore the hall if necessary.
		// A later registration runs its own hall add after this second read.
		if err := s.readdActiveHallBots(ctx, teamID, removal.ChatID, []string{removal.AppID}); err != nil {
			*failures = append(*failures, err)
			continue
		}
		if err := s.completeExternalBotRemoval(ctx, teamID, removal); err != nil {
			*failures = append(*failures, err)
		}
	}
}

// trackedTeamChat reports whether chatID is the team's current hall or one of
// its persisted ordinary team groups. Intents/obligations bound to any other
// chat belong to a replaced hall or an untracked group and are moot.
func trackedTeamChat(team store.TeamDoc, chatID string) bool {
	if chatID == "" {
		return false
	}
	if chatID == team.HallChatID {
		return true
	}
	return slices.Contains(team.GroupChatIDs, chatID)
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
