package store

import (
	"context"
)

// PrepareTeamExternalBotAdditions persists which currently active external
// bots may be added to an already trusted chat. The returned intents are the
// exact epochs the caller must resolve after the Feishu write. A revocation
// racing the CAS makes the method return no intent for that appId instead.
func (s *DocumentRepository) PrepareTeamExternalBotAdditions(ctx context.Context, teamID, chatID string, appIDs []string) ([]TeamExternalBotAddition, error) {
	return s.prepareTeamExternalBotAdditions(ctx, teamID, chatID, appIDs, "")
}

// PrepareHallTeamExternalBotAdditions records an addition intent for a hall
// add and forces Scope=hall. The hall-add caller passes the hall id from its
// own earlier read; a concurrent rebuild can swap HallChatID before this
// method re-reads the team, in which case classifying the stale id against the
// newer team would mislabel an old-hall intent as arbitrary. Forcing hall lets
// the hall-identity settlement guard convert a stale intent to an unconditional
// removal instead of trusting it as an explicit invite.
func (s *DocumentRepository) PrepareHallTeamExternalBotAdditions(ctx context.Context, teamID, hallChatID string, appIDs []string) ([]TeamExternalBotAddition, error) {
	return s.prepareTeamExternalBotAdditions(ctx, teamID, hallChatID, appIDs, ExternalBotAdditionScopeHall)
}

func (s *DocumentRepository) prepareTeamExternalBotAdditions(ctx context.Context, teamID, chatID string, appIDs []string, forceScope string) ([]TeamExternalBotAddition, error) {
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
		scope := forceScope
		if scope == "" {
			scope = classifyAdditionScope(team, chatID)
		}
		additions := make([]TeamExternalBotAddition, 0, len(appIDs))
		seen := make(map[string]bool)
		for _, appID := range appIDs {
			if activeByApp[appID] && !seen[appID] {
				seen[appID] = true
				additions = append(additions, TeamExternalBotAddition{ID: randomDocumentID("xra_"), AppID: appID, ChatID: chatID, Scope: scope})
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
	doc := Document{"id": addition.ID, "appId": addition.AppID, "chatId": addition.ChatID}
	if addition.Scope != "" {
		doc["scope"] = addition.Scope
	}
	return doc
}

// classifyAdditionScope records the trust domain of chatID at creation time so
// reconciliation can distinguish a replaced hall from an explicit invite to
// an arbitrary existing group.
func classifyAdditionScope(team TeamDoc, chatID string) string {
	if chatID == team.HallChatID {
		return ExternalBotAdditionScopeHall
	}
	if contains(team.GroupChatIDs, chatID) {
		return ExternalBotAdditionScopeGroup
	}
	return ExternalBotAdditionScopeArbitrary
}

func externalBotAdditionDocuments(additions []TeamExternalBotAddition) []Document {
	out := make([]Document, 0, len(additions))
	for _, addition := range additions {
		out = append(out, externalBotAdditionDocument(addition))
	}
	return out
}
