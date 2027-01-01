package httpapi

import "net/http"

// DefaultBoardSchemaVersion is the Board schema version reported when no
// BoardSchemaVersion resolver is wired into the Router.
const DefaultBoardSchemaVersion = "2026-12-31"

// BoardSchemaVersionHeader is the header attached to every /board/v0 response
// (polling detection, compatibility.md §5).
const BoardSchemaVersionHeader = "X-Suzume-Schema-Version"

// boardSchemaHeader sets X-Suzume-Schema-Version on every response under the
// Board Profile base path (/board/v0), before the handler runs so error and
// 404/405 responses carry it too.
func boardSchemaHeader(resolver func() string) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if ProfileOfPath(r.URL.Path) == ProfileBoard {
				version := ""
				if resolver != nil {
					version = resolver()
				}
				if version == "" {
					version = DefaultBoardSchemaVersion
				}
				w.Header().Set(BoardSchemaVersionHeader, version)
			}
			next.ServeHTTP(w, r)
		})
	}
}
