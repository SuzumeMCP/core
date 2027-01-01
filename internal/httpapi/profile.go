package httpapi

import "strings"

// ProfileID names one of the four SuzumeMCP Profiles
// (docs/suzumemcp-architecture-master.md §2). The empty value means "no
// profile": a request outside every profile base path (for example the
// discovery documents under /.well-known/ and /profiles/).
type ProfileID string

const (
	// ProfileMCP is the AI-facing MCP Profile served at /mcp.
	ProfileMCP ProfileID = "mcp"
	// ProfileConsole is the administrator Console Profile served at /console/v0.
	ProfileConsole ProfileID = "console"
	// ProfileAPI is the minimal API Profile served at /api/v0.
	ProfileAPI ProfileID = "api"
	// ProfileBoard is the Board Profile served at /board/v0.
	ProfileBoard ProfileID = "board"
)

// ProfileBasePaths maps every Profile to its base path.
var profileBasePaths = map[ProfileID]string{
	ProfileMCP:     "/mcp",
	ProfileConsole: "/console/v0",
	ProfileAPI:     "/api/v0",
	ProfileBoard:   "/board/v0",
}

// AllProfiles returns the four Profiles in the canonical order used by
// /.well-known/suzume-mcp and GET /api/v0/meta (mcp, console, api, board).
func AllProfiles() []ProfileID {
	return []ProfileID{ProfileMCP, ProfileConsole, ProfileAPI, ProfileBoard}
}

// Valid reports whether p is one of the four standard Profiles.
func (p ProfileID) Valid() bool {
	_, ok := profileBasePaths[p]
	return ok
}

// BasePath returns the base path of the Profile ("/mcp", "/console/v0",
// "/api/v0", "/board/v0") or "" for an unknown Profile.
func (p ProfileID) BasePath() string { return profileBasePaths[p] }

// ProfileOfPath returns the Profile whose base path contains path, or "" when
// path is not under any Profile base path. The match is segment-aware: "/mcp"
// and "/mcp/..." belong to mcp, while "/mcpx" does not.
func ProfileOfPath(path string) ProfileID {
	if path == "" {
		return ""
	}
	// Fixed order so the result never depends on map iteration.
	for _, p := range AllProfiles() {
		base := profileBasePaths[p]
		if path == base || strings.HasPrefix(path, base+"/") {
			return p
		}
	}
	return ""
}
