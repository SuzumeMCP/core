package files

import (
	"context"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// LatestByPath resolves a /server virtual path to its latest active file
// generation. It is used by the MCP file_* tools that address files by path.
func (s *Service) LatestByPath(ctx context.Context, rawPath string) (File, bool, *errors.Error) {
	norm, e := ValidatePath(rawPath, PathInput{Mode: "posix", CaseSensitive: true})
	if e != nil {
		return File{}, false, e
	}
	if !strings.HasPrefix(norm, "/server/") {
		return File{}, false, errCode("SV_FIL101", "server files must be under /server/")
	}
	folder, name, ok := parentAndBase(norm)
	if !ok {
		return File{}, false, errCode("SV_FIL101", "path does not name a file")
	}
	var (
		out   File
		found bool
	)
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		f, ok, err := txFileOne(ctx, tx, sqlFileLatestByName, []any{folder, name})
		if err != nil {
			return internalErr("files: file lookup failed")
		}
		out, found = f, ok
		return nil
	})
	if txe != nil {
		return File{}, false, txe
	}
	return out, found, nil
}

// Mkdir creates a /server folder (and its ancestors when parents is true).
// It is idempotent: an existing folder is not an error.
func (s *Service) Mkdir(ctx context.Context, principalID, rawPath string, parents bool) (string, *errors.Error) {
	norm, e := ValidatePath(rawPath, PathInput{Mode: "posix", CaseSensitive: true})
	if e != nil {
		return "", e
	}
	if norm == "/server" {
		return norm, nil
	}
	if !strings.HasPrefix(norm, "/server/") {
		return "", errCode("SV_FIL101", "server folders must be under /server/")
	}
	now := s.nowUnix()
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		if parents {
			if err := ensureFoldersTx(ctx, tx, norm, principalID, now); err != nil {
				return internalErr("files: folder creation failed")
			}
			return nil
		}
		if _, err := tx.Exec(ctx, sqlFolderEnsure, norm, principalID, now); err != nil {
			return internalErr("files: folder creation failed")
		}
		return nil
	})
	if txe != nil {
		return "", txe
	}
	return norm, nil
}
