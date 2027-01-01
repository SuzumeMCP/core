package board

import (
	"context"
	"strings"

	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/errors"
)

// Board grant resources evaluated through the single authz.Engine.Evaluate.
const (
	ResourceRead   = "board.read"
	ResourceWrite  = "board.write"
	ResourceMail   = "board.mail"
	ResourceAttach = "board.attach"
	ResourceMod    = "board.moderate"
)

// authorize runs the single authorization engine for one Board resource and
// maps any non-allow decision to 403 BO_AUT201 BOARD_ACCESS_DENIED. A disabled
// principal is refused before the grant evaluation.
func (s *Service) authorize(ctx context.Context, principalID, resource string) *errors.Error {
	principalID = strings.TrimSpace(principalID)
	if principalID == "" {
		return boardDenied()
	}
	if p, err := s.st.GetPrincipal(ctx, principalID); err != nil || p.Status == "disabled" {
		return boardDenied()
	}
	dec := s.az.Evaluate(ctx, authz.Request{PrincipalID: principalID, Resource: resource})
	if !dec.Allowed || dec.Effect != authz.EffectAllow {
		return boardDenied().WithDetail("board access denied: " + resource)
	}
	return nil
}

// allowModerate reports whether principalID holds board.moderate (allows
// deleting content written by another principal).
func (s *Service) allowModerate(ctx context.Context, principalID string) bool {
	dec := s.az.Evaluate(ctx, authz.Request{PrincipalID: principalID, Resource: ResourceMod})
	return dec.Allowed && dec.Effect == authz.EffectAllow
}
