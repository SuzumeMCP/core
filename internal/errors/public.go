package errors

import (
	"embed"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// publicFiles embeds the generated public JSON catalogs under public/:
//
//	public/errors/np.json
//	public/errors/sv.json
//	public/profiles/mcp/errors.json
//	public/profiles/console/errors.json
//	public/profiles/api/errors.json
//	public/profiles/board/errors.json
//
//go:embed public
var publicFiles embed.FS

var publicRoot = func() fs.FS {
	sub, err := fs.Sub(publicFiles, "public")
	if err != nil {
		panic(err)
	}
	return sub
}()

var publicPaths = func() []string {
	var paths []string
	_ = fs.WalkDir(publicRoot, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		paths = append(paths, p)
		return nil
	})
	sort.Strings(paths)
	return paths
}()

// PublicFS returns the read-only filesystem of the generated public JSON
// catalogs, rooted at public/ (paths such as "errors/np.json" and
// "profiles/mcp/errors.json"). PR-05 Discovery serves these files.
func PublicFS() fs.FS { return publicRoot }

// PublicPaths returns the sorted paths served by Discovery, e.g.
// "errors/np.json", "profiles/mcp/errors.json".
func PublicPaths() []string { return append([]string(nil), publicPaths...) }

// PublicJSON returns a copy of the generated public JSON catalog at p (for
// example "errors/np.json" or "profiles/mcp/errors.json"). The second result is
// false when p is not a public catalog. A leading "/" is accepted.
func PublicJSON(p string) ([]byte, bool) {
	clean := strings.TrimPrefix(path.Clean("/"+p), "/")
	if clean == "" || clean == "." || strings.HasPrefix(clean, "..") {
		return nil, false
	}
	data, err := fs.ReadFile(publicRoot, clean)
	if err != nil {
		return nil, false
	}
	return append([]byte(nil), data...), true
}
