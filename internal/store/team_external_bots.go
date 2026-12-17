package store

import (
	"context"
	"errors"
	"strconv"
)

// MaxTeamExternalBots caps team.externalBots: every entry is pulled into the
// team hall and sent to every member machine in team-sync.
const MaxTeamExternalBots = 50

// externalBotReplaceAttempts bounds the read-then-CAS loop of a
// re-registration racing other writes to the same array.
const externalBotReplaceAttempts = 3

// externalHallCASAttempts bounds the roster-snapshot CAS retry loop of a hall
// rebuild racing external-bot registration/removal in the read-to-write window.
const externalHallCASAttempts = 5

// ErrNotTeamMember means the member who would vouch for an external bot is
// not (or no longer) in the team.
var ErrNotTeamMember = errors.New("store: not a team member")

// PutTeamExternalBot stores bot in team.externalBots. The entry for
// bot.AppID is replaced in place (one atomic write, the bot never drops out
// of the roster in between) when bot.RegisteredBy made it, or when the member
// who made it has left the team. Every write requires bot.RegisteredBy to be
// a member at write time, so a leave racing this call cannot strand a bot
// nobody vouches for. ErrNotTeamMember: the registrant is not a member.
// ErrConflict: a current member registered that appId, the team already
// holds MaxTeamExternalBots, or the entry kept moving under concurrent
// writes. ErrNotFound: no such team. Authorization is the caller's.
func (s *DocumentRepository) PutTeamExternalBot(ctx context.Context, teamID string, bot TeamExternalBot) error {
	c, err := s.collection(ctx, collectionTeams)
	if err != nil {
		return err
	}
	document := externalBotDocument(bot)
	for attempt := 0; attempt < externalBotReplaceAttempts; attempt++ {
		team, err := s.GetTeam(ctx, teamID)
		if err != nil {
			return err
		}
		if !contains(team.Members, bot.RegisteredBy) {
			return ErrNotTeamMember
		}
		index := -1
		for i, existing := range team.ExternalBots {
			if existing.AppID == bot.AppID {
				index = i
				break
			}
		}
		var filter, update Document
		if index >= 0 {
			previous := team.ExternalBots[index].RegisteredBy
			if previous != bot.RegisteredBy && contains(team.Members, previous) {
				return ErrConflict
			}
			// Replace only while the slot still holds the entry read above
			// (a concurrent removal shifts the array and fails the match)
			// and, for an orphan, while its registrant is still gone.
			slot := "externalBots." + strconv.Itoa(index)
			var members any = bot.RegisteredBy
			if previous != bot.RegisteredBy {
				members = Document{"$in": []string{bot.RegisteredBy}, "$ne": previous}
			}
			filter = Document{"_id": teamID, "members": members, slot + ".appId": bot.AppID, slot + ".registeredBy": previous}
			update = Document{"$set": Document{slot: document}}
		} else {
			// The appId must still be free and the array below the cap at
			// write time, not just at read time.
			filter = Document{
				"_id":                teamID,
				"members":            bot.RegisteredBy,
				"externalBots.appId": Document{"$ne": bot.AppID},
				"externalBots." + strconv.Itoa(MaxTeamExternalBots-1): Document{"$exists": false},
			}
			update = Document{"$push": Document{"externalBots": document}}
		}
		r, err := c.UpdateOne(ctx, filter, update, false)
		if err != nil {
			return normalizeDBError(err)
		}
		if r.Matched > 0 {
			return nil
		}
		if index < 0 && len(team.ExternalBots) >= MaxTeamExternalBots {
			return ErrConflict
		}
	}
	return ErrConflict
}

// RemoveTeamExternalBot removes the entry registeredBy made for appID and, in
// the same atomic write, records every Feishu chat eviction it still owes.
// The slot-and-length CAS prevents a concurrent re-registration from being
// pulled without depending on BSON subdocument field order.
// actor is the member asking: unless it is the registrant, the same write
// requires actor to be the creator or an admin, so a demotion racing the
// request wins (ErrConflict). removed is false when the entry was already gone.
func (s *DocumentRepository) RemoveTeamExternalBot(ctx context.Context, teamID, appID, registeredBy, actor string) (bool, error) {
	c, err := s.collection(ctx, collectionTeams)
	if err != nil {
		return false, err
	}
	for attempt := 0; attempt < externalBotReplaceAttempts; attempt++ {
		team, err := s.GetTeam(ctx, teamID)
		if err != nil {
			return false, err
		}
		if actor != registeredBy && !IsTeamAdmin(team, actor) {
			return false, ErrConflict
		}
		found := -1
		for i, bot := range team.ExternalBots {
			if bot.AppID == appID && bot.RegisteredBy == registeredBy {
				found = i
				break
			}
		}
		if found < 0 {
			return false, nil
		}
		filter := externalBotLengthCASFilter(team)
		for field, value := range externalBotSlotCAS(team.ExternalBots[found], found) {
			filter[field] = value
		}
		if actor != registeredBy {
			filter["$or"] = []Document{{"createdBy": actor}, {"admins": actor}}
		}
		update := Document{"$pull": Document{"externalBots": Document{"appId": appID, "registeredBy": registeredBy}}}
		queueExternalBotRemovals(update, team, []string{appID})
		r, err := c.UpdateOne(ctx, filter, update, false)
		if err != nil {
			return false, normalizeDBError(err)
		}
		if r.Matched > 0 {
			return true, nil
		}
	}
	return false, ErrConflict
}

// RemoveTeamExternalBotsBy removes every external bot registeredBy added (the
// member is leaving or joining again), atomically queuing the corresponding
// hall and ordinary-team-chat evictions for durable retry.
func (s *DocumentRepository) RemoveTeamExternalBotsBy(ctx context.Context, teamID, registeredBy string) error {
	return s.removeTeamExternalBotsBy(ctx, teamID, registeredBy, false)
}

// RemoveTeamExternalBotsByWhileNonMember is the post-leave cleanup pass. If a
// rejoin has already landed it does nothing, so an old leave cannot delete or
// re-queue registrations from the new membership epoch.
func (s *DocumentRepository) RemoveTeamExternalBotsByWhileNonMember(ctx context.Context, teamID, registeredBy string) error {
	return s.removeTeamExternalBotsBy(ctx, teamID, registeredBy, true)
}

func (s *DocumentRepository) removeTeamExternalBotsBy(ctx context.Context, teamID, registeredBy string, onlyNonMember bool) error {
	c, err := s.collection(ctx, collectionTeams)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < externalBotReplaceAttempts; attempt++ {
		team, err := s.GetTeam(ctx, teamID)
		if err != nil {
			return err
		}
		if onlyNonMember && contains(team.Members, registeredBy) {
			return nil
		}
		appIDs := make([]string, 0)
		for _, bot := range team.ExternalBots {
			if bot.RegisteredBy == registeredBy {
				appIDs = append(appIDs, bot.AppID)
			}
		}
		if len(appIDs) == 0 {
			return nil
		}
		filter := externalBotLengthCASFilter(team)
		for i, bot := range team.ExternalBots {
			if bot.RegisteredBy == registeredBy {
				for field, value := range externalBotSlotCAS(bot, i) {
					filter[field] = value
				}
			}
		}
		if onlyNonMember {
			filter["members"] = Document{"$ne": registeredBy}
		}
		update := Document{"$pull": Document{"externalBots": Document{"registeredBy": registeredBy}}}
		queueExternalBotRemovals(update, team, appIDs)
		r, err := c.UpdateOne(ctx, filter, update, false)
		if err != nil {
			return normalizeDBError(err)
		}
		if r.Matched > 0 {
			return nil
		}
	}
	return ErrConflict
}

func externalBotLengthCASFilter(team TeamDoc) Document {
	filter := Document{"_id": team.ID}
	if len(team.ExternalBots) > 0 {
		filter["externalBots"] = Document{"$size": len(team.ExternalBots)}
	}
	return filter
}

func externalBotSlotCAS(bot TeamExternalBot, index int) Document {
	slot := "externalBots." + strconv.Itoa(index)
	return Document{
		slot + ".appId":        bot.AppID,
		slot + ".registeredBy": bot.RegisteredBy,
		slot + ".registeredAt": bsonNumber(bot.RegisteredAt),
	}
}

// AddTeamGroupChatWithBotGuard records a newly created team chat and, after
// the Feishu write, queues any requested bot that was revoked meanwhile.
func (s *DocumentRepository) AddTeamGroupChatWithBotGuard(ctx context.Context, teamID, chatID string, appIDs []string) error {
	return s.recordTeamGroupBots(ctx, teamID, chatID, appIDs)
}

func (s *DocumentRepository) recordTeamGroupBots(ctx context.Context, teamID, chatID string, appIDs []string) error {
	c, err := s.collection(ctx, collectionTeams)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < externalBotReplaceAttempts; attempt++ {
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
		for _, appID := range appIDs {
			if !contains(activeIDs, appID) {
				inactive = append(inactive, appID)
			}
		}
		filter := externalBotLengthCASFilter(team)
		if len(team.Bots) > 0 {
			filter["bots"] = Document{"$size": len(team.Bots)}
		}
		for i, bot := range team.ExternalBots {
			if contains(appIDs, bot.AppID) {
				for field, value := range externalBotSlotCAS(bot, i) {
					filter[field] = value
				}
			}
		}
		for i, ref := range team.Bots {
			if contains(appIDs, ref.AppID) {
				slot := "bots." + strconv.Itoa(i)
				filter[slot+".machineId"] = ref.MachineID
				filter[slot+".appId"] = ref.AppID
			}
		}
		update := Document{}
		queueExternalBotRemovalsForChats(update, inactive, []string{chatID})
		addToSet, _ := update["$addToSet"].(Document)
		if addToSet == nil {
			addToSet = Document{}
		}
		addToSet["groupChatIds"] = chatID
		update["$addToSet"] = addToSet
		r, err := c.UpdateOne(ctx, filter, update, false)
		if err != nil {
			return normalizeDBError(err)
		}
		if r.Matched > 0 {
			return nil
		}
	}
	return ErrConflict
}

// CompleteTeamExternalBotRemoval acknowledges one idempotent Feishu eviction
// (or cancels it when the same appId is active again). Repeating a completed
// eviction after a crash is harmless; repeating this acknowledgement is too.
func (s *DocumentRepository) CompleteTeamExternalBotRemoval(ctx context.Context, teamID, removalID, appID, chatID string) error {
	return s.updateTeamRequired(ctx, teamID, Document{"$pull": Document{"externalBotRemovals": Document{"id": removalID, "appId": appID, "chatId": chatID}}})
}

// ConvertTeamExternalBotAdditionToRemoval atomically replaces one addition
// intent with an unconditional removal obligation for the same app/chat. The
// filter on the intent id makes the conversion a no-op once the intent is
// already settled, so concurrent reconcilers cannot duplicate the obligation
// from a stale intent.
func (s *DocumentRepository) ConvertTeamExternalBotAdditionToRemoval(ctx context.Context, teamID string, addition TeamExternalBotAddition) error {
	c, err := s.collection(ctx, collectionTeams)
	if err != nil {
		return err
	}
	removal := TeamExternalBotRemoval{
		ID:     randomDocumentID("xrm_"),
		AppID:  addition.AppID,
		ChatID: addition.ChatID,
	}
	update := Document{
		"$pull":     Document{"externalBotAdditions": Document{"id": addition.ID}},
		"$addToSet": Document{"externalBotRemovals": Document{"$each": externalBotRemovalDocuments([]TeamExternalBotRemoval{removal})}},
	}
	r, err := c.UpdateOne(ctx, Document{"_id": teamID, "externalBotAdditions.id": addition.ID}, update, false)
	if err != nil {
		return normalizeDBError(err)
	}
	_ = r
	return nil
}

// ResolveHallExternalBotAdditionIfCurrent is the identity-CAS settlement for a
// hall-bound intent. The update filter requires hallChatId to still equal the
// intent's chat, so a hall replacement that lands between the caller's identity
// read and this commit prevents the pull: matched is false and the intent
// survives for the caller to convert into an unconditional removal. When the
// app was revoked while the add was in flight, an unconditional removal for the
// same chat is queued atomically with the pull.
func (s *DocumentRepository) ResolveHallExternalBotAdditionIfCurrent(ctx context.Context, teamID string, addition TeamExternalBotAddition) (bool, error) {
	c, err := s.collection(ctx, collectionTeams)
	if err != nil {
		return false, err
	}
	team, err := s.GetTeam(ctx, teamID)
	if err != nil {
		return false, err
	}
	machines, err := s.ListMachinesForUsers(ctx, team.Members)
	if err != nil {
		return false, err
	}
	activeIDs := team.HallBotAppIDs(machines)
	update := Document{"$pull": Document{"externalBotAdditions": Document{"id": addition.ID}}}
	if !contains(activeIDs, addition.AppID) {
		removal := TeamExternalBotRemoval{
			ID:     randomDocumentID("xrm_"),
			AppID:  addition.AppID,
			ChatID: addition.ChatID,
		}
		update["$addToSet"] = Document{"externalBotRemovals": Document{"$each": externalBotRemovalDocuments([]TeamExternalBotRemoval{removal})}}
	}
	filter := Document{
		"_id":                     teamID,
		"externalBotAdditions.id": addition.ID,
		"hallChatId":              addition.ChatID,
	}
	r, err := c.UpdateOne(ctx, filter, update, false)
	if err != nil {
		return false, normalizeDBError(err)
	}
	return r.Matched > 0, nil
}

func queueExternalBotRemovals(update Document, team TeamDoc, appIDs []string) {
	removals := externalBotRemovalsFor(team, appIDs)
	if len(removals) > 0 {
		update["$addToSet"] = Document{"externalBotRemovals": Document{"$each": externalBotRemovalDocuments(removals)}}
	}
}

func queueExternalBotRemovalsForChats(update Document, appIDs, chatIDs []string) {
	if len(appIDs) == 0 || len(chatIDs) == 0 {
		return
	}
	removals := externalBotRemovalList(appIDs, chatIDs)
	update["$addToSet"] = Document{"externalBotRemovals": Document{"$each": externalBotRemovalDocuments(removals)}}
}

func externalBotRemovalsFor(team TeamDoc, appIDs []string) []TeamExternalBotRemoval {
	chatIDs := make([]string, 0, len(team.GroupChatIDs)+1)
	seen := make(map[string]bool)
	for _, chatID := range append([]string{team.HallChatID}, team.GroupChatIDs...) {
		if chatID != "" && !seen[chatID] {
			seen[chatID] = true
			chatIDs = append(chatIDs, chatID)
		}
	}
	return externalBotRemovalList(appIDs, chatIDs)
}

func externalBotRemovalList(appIDs, chatIDs []string) []TeamExternalBotRemoval {
	out := make([]TeamExternalBotRemoval, 0, len(appIDs)*len(chatIDs))
	for _, appID := range appIDs {
		removalID := randomDocumentID("xrm_")
		for _, chatID := range chatIDs {
			out = append(out, TeamExternalBotRemoval{ID: removalID, AppID: appID, ChatID: chatID})
		}
	}
	return out
}

// MachineReportsBot reports whether a registered (not RETIRED) machine runs
// appID: such a bot joins teams through its owner, never as an external bot.
func (s *DocumentRepository) MachineReportsBot(ctx context.Context, appID string) (bool, error) {
	docs, err := s.findMachines(ctx, Document{"bots.appId": appID, "status": notRetired()})
	if err != nil {
		return false, err
	}
	return len(docs) > 0, nil
}

// externalBotDocument keeps the legacy physical schema: timestamps are BSON
// doubles and an unknown union_id is omitted rather than stored empty.
func externalBotDocument(bot TeamExternalBot) Document {
	document := Document{
		"appId": bot.AppID, "name": bot.Name, "registeredBy": bot.RegisteredBy,
		"registeredAt": bsonNumber(bot.RegisteredAt),
	}
	if bot.UnionID != "" {
		document["unionId"] = bot.UnionID
	}
	return document
}

func externalBotDocuments(bots []TeamExternalBot) []Document {
	out := make([]Document, 0, len(bots))
	for _, bot := range bots {
		out = append(out, externalBotDocument(bot))
	}
	return out
}

func externalBotRemovalDocument(removal TeamExternalBotRemoval) Document {
	return Document{"id": removal.ID, "appId": removal.AppID, "chatId": removal.ChatID}
}

func externalBotRemovalDocuments(removals []TeamExternalBotRemoval) []Document {
	out := make([]Document, 0, len(removals))
	for _, removal := range removals {
		out = append(out, externalBotRemovalDocument(removal))
	}
	return out
}

// ActiveExternalBots returns the external bots the team honours: the member
// who registered the bot is still in the team, and no botmux bot uses the
// same appId, neither one of the team nor one that a machine in
// memberMachines reports (a botmux bot has a verified owner and joins
// through that owner; a bot installed on botmux after it was registered
// stops counting as external). memberMachines are the members' machines
// when the caller has them; nil checks team.bots only.
func (t TeamDoc) ActiveExternalBots(memberMachines []MachineDoc) []TeamExternalBot {
	botmuxApps := make(map[string]bool, len(t.Bots))
	for _, ref := range t.Bots {
		botmuxApps[ref.AppID] = true
	}
	for _, machine := range memberMachines {
		for _, bot := range machine.Bots {
			botmuxApps[bot.AppID] = true
		}
	}
	out := make([]TeamExternalBot, 0, len(t.ExternalBots))
	for _, bot := range t.ExternalBots {
		if botmuxApps[bot.AppID] || !contains(t.Members, bot.RegisteredBy) {
			continue
		}
		out = append(out, bot)
	}
	return out
}

// BotmuxBotAppIDs is the team-bot portion every hall should hold even when
// the member-machine read needed to validate external bots is unavailable.
func (t TeamDoc) BotmuxBotAppIDs() []string {
	out := make([]string, 0, len(t.Bots))
	for _, ref := range t.Bots {
		out = append(out, ref.AppID)
	}
	return out
}

// HallBotAppIDs is every bot the team hall should hold: the botmux bots
// first, then the active external bots. Callers must pass the current members'
// non-retired machines; nil deliberately checks team.bots only.
func (t TeamDoc) HallBotAppIDs(memberMachines []MachineDoc) []string {
	external := t.ActiveExternalBots(memberMachines)
	out := t.BotmuxBotAppIDs()
	for _, bot := range external {
		out = append(out, bot.AppID)
	}
	return out
}
