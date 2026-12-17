package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

// externalBotHallRemovalID derives a stable removal-row id for one
// (team, app, replaced-hall) obligation. A deterministic id lets the atomic
// rebuild CAS baseline and its post-swap top-up describe the SAME document, so
// `$addToSet` collapses them instead of leaving duplicate rows. The id only has
// to be unique inside one team's externalBotRemovals array; completion filters
// by (id, appId, chatId).
func externalBotHallRemovalID(teamID, appID, hallChatID string) string {
	sum := sha256.Sum256([]byte(teamID + "\x00" + appID + "\x00" + hallChatID))
	return "xrm_" + hex.EncodeToString(sum[:12])
}

func externalBotHallRemovalList(teamID string, appIDs []string, hallChatID string) []TeamExternalBotRemoval {
	out := make([]TeamExternalBotRemoval, 0, len(appIDs))
	for _, appID := range appIDs {
		out = append(out, TeamExternalBotRemoval{
			ID:     externalBotHallRemovalID(teamID, appID, hallChatID),
			AppID:  appID,
			ChatID: hallChatID,
		})
	}
	return out
}

// QueueOldHallRemovalsForCurrentBots re-reads the team after a hall swap and
// idempotently enqueues unconditional removals for every currently registered
// external bot on the replaced hall. It closes the read-to-write window inside
// CompareAndReplaceTeamHallChatWithOldHallRemovals: a bot registered (and its
// old-hall add settled) between the CAS method's roster read and its update is
// visible here, while a bot registered after the swap targets the new hall and
// the extra old-hall DELETE is a harmless no-op. Deterministic ids make this a
// no-op for rows the CAS already queued.
func (s *DocumentRepository) QueueOldHallRemovalsForCurrentBots(
	ctx context.Context, teamID, oldHallChatID string,
) error {
	if oldHallChatID == "" {
		return nil
	}
	team, err := s.GetTeam(ctx, teamID)
	if err != nil {
		return err
	}
	appIDs := make([]string, 0, len(team.ExternalBots))
	for _, bot := range team.ExternalBots {
		appIDs = append(appIDs, bot.AppID)
	}
	if len(appIDs) == 0 {
		return nil
	}
	// Snapshot the ids already present so repeated/sequential top-ups do not
	// duplicate a deterministic obligation. A concurrent top-up may still race
	// and add a redundant row; eviction is idempotent and such rows converge.
	existing := make(map[string]struct{}, len(team.ExternalBotRemovals))
	for _, removal := range team.ExternalBotRemovals {
		existing[removal.ID] = struct{}{}
	}
	c, err := s.collection(ctx, collectionTeams)
	if err != nil {
		return err
	}
	for _, removal := range externalBotHallRemovalList(teamID, appIDs, oldHallChatID) {
		if _, ok := existing[removal.ID]; ok {
			continue
		}
		if _, err := c.UpdateOne(
			ctx,
			Document{"_id": teamID},
			Document{"$push": Document{"externalBotRemovals": externalBotRemovalDocument(removal)}},
			false,
		); err != nil {
			return normalizeDBError(err)
		}
		existing[removal.ID] = struct{}{}
	}
	return nil
}
