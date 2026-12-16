package store

import (
	"context"
)

// PrepareTeamExternalBotAdditions persists which currently active external
// bots may be added to an already trusted chat. The returned intents are the
// exact epochs the caller must resolve after the Feishu write. A revocation
// racing the CAS makes the method return no intent for that appId instead.
func (s *DocumentRepository) PrepareTeamExternalBotAdditions(ctx context.Context, teamID, chatID string, appIDs []string) ([]TeamExternalBotAddition, error) {
	c, err := s.collection(ctx, collectionTeams)
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < externalBotReplaceAttempts; attempt++ {
		team, err := s.GetTeam(ctx, teamID)
		if err != nil {
			return nil, err
		}
		machines, err := s.ListMachinesForUsers(ctx, team.Members)
		if err != nil {
			return nil, err
		}
		active := team.ActiveExternalBots(machines)
		activeByApp := make(map[string]bool, len(active))
		for _, bot := range active {
			activeByApp[bot.AppID] = true
		}
		additions := make([]TeamExternalBotAddition, 0, len(appIDs))
		seen := make(map[string]bool)
		for _, appID := range appIDs {
			if activeByApp[appID] && !seen[appID] {
				seen[appID] = true
				additions = append(additions, TeamExternalBotAddition{ID: randomDocumentID("xra_"), AppID: appID, ChatID: chatID})
			}
		}
		if len(additions) == 0 {
			return []TeamExternalBotAddition{}, nil
		}
		filter := externalBotLengthCASFilter(team)
		for i, bot := range team.ExternalBots {
			if seen[bot.AppID] {
				for field, value := range externalBotSlotCAS(bot, i) {
					filter[field] = value
				}
			}
		}
		documents := make([]Document, 0, len(additions))
		for _, addition := range additions {
			documents = append(documents, externalBotAdditionDocument(addition))
		}
		r, err := c.UpdateOne(ctx, filter, Document{"$addToSet": Document{"externalBotAdditions": Document{"$each": documents}}}, false)
		if err != nil {
			return nil, normalizeDBError(err)
		}
		if r.Matched > 0 {
			return additions, nil
		}
	}
	return nil, ErrConflict
}

// ResolveTeamExternalBotAdditions acknowledges exact in-flight epochs and,
// using the latest roster, atomically queues evictions for any bot revoked
// while its Feishu add was in flight. Intent IDs prevent an old resolver from
// acknowledging a newer add of the same app to the same chat.
func (s *DocumentRepository) ResolveTeamExternalBotAdditions(ctx context.Context, teamID, chatID string, additions []TeamExternalBotAddition) error {
	if len(additions) == 0 {
		return nil
	}
	team, err := s.GetTeam(ctx, teamID)
	if err != nil {
		return err
	}
	machines, err := s.ListMachinesForUsers(ctx, team.Members)
	if err != nil {
		return err
	}
	activeIDs := team.HallBotAppIDs(machines)
	inactive := make([]string, 0)
	ids := make([]string, 0, len(additions))
	for _, addition := range additions {
		ids = append(ids, addition.ID)
		if !contains(activeIDs, addition.AppID) {
			inactive = append(inactive, addition.AppID)
		}
	}
	update := Document{"$pull": Document{"externalBotAdditions": Document{"id": Document{"$in": ids}}}}
	queueExternalBotRemovalsForChats(update, inactive, []string{chatID})
	return s.updateTeamRequired(ctx, teamID, update)
}

func externalBotAdditionDocument(addition TeamExternalBotAddition) Document {
	return Document{"id": addition.ID, "appId": addition.AppID, "chatId": addition.ChatID}
}

func externalBotAdditionDocuments(additions []TeamExternalBotAddition) []Document {
	out := make([]Document, 0, len(additions))
	for _, addition := range additions {
		out = append(out, externalBotAdditionDocument(addition))
	}
	return out
}
