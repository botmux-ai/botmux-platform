package teamsync

import (
	"regexp"
	"strconv"
	"strings"
)

// externalBotsMinBotmuxVersion is the first daemon release that preserves the
// external bit and requires a Feishu-stamped appId to pair with its unionId.
var externalBotsMinBotmuxVersion = [3]int{3, 59, 22}

var botmuxExternalCapabilityVersion = regexp.MustCompile(`^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})(-[^+]*)?(\+.*)?$`)

// daemonSupportsExternalBots fails closed for source-build placeholders,
// malformed/missing versions and prereleases of exactly the minimum release.
// Such daemons still receive ordinary team bots, never external entries.
func daemonSupportsExternalBots(version string) bool {
	match := botmuxExternalCapabilityVersion.FindStringSubmatch(strings.TrimSpace(version))
	if match == nil {
		return false
	}
	var parts [3]int
	for i := range parts {
		n, err := strconv.Atoi(match[i+1])
		if err != nil {
			return false
		}
		parts[i] = n
	}
	if parts == [3]int{} {
		return false
	}
	for i := range parts {
		if parts[i] != externalBotsMinBotmuxVersion[i] {
			return parts[i] > externalBotsMinBotmuxVersion[i]
		}
	}
	return match[4] == ""
}

func withoutExternalBots(teams []Team) []Team {
	out := make([]Team, len(teams))
	copy(out, teams)
	for i := range out {
		bots := make([]Bot, 0, len(out[i].Bots))
		for _, bot := range out[i].Bots {
			if !bot.External {
				bots = append(bots, bot)
			}
		}
		out[i].Bots = bots
	}
	return out
}
