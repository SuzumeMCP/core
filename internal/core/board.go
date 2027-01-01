package core

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/board"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/oauth"
)

// PR-14 Board use cases. The Board Profile entry (internal/entry/board) calls
// the domain directly through App.Board() after AuthenticateBoard; the Console
// entry (which may not import internal/board) goes through these wrappers so
// the same domain transitions and audit records run for every surface.

func (a *App) requireBoard() *errors.Error {
	if a.board == nil {
		return notWired("board service")
	}
	return nil
}

// BoardSchemaVersion returns the current Board schema version for the
// X-Suzume-Schema-Version header.
func (a *App) BoardSchemaVersion() string {
	if a.board == nil {
		return board.DefaultSchemaVersion
	}
	return a.board.SchemaVersion()
}

// AuthenticateBoard verifies a Board Profile credential: an OAuth access token
// with aud=board (DPoP enforced when sender constrained) or a principal token
// issued with audience board. Disabled principals are refused with SV_AUT203.
func (a *App) AuthenticateBoard(ctx context.Context, bearer, dpopProof, method, requestURL string) (APIIdentity, *errors.Error) {
	if a.oauth == nil {
		return APIIdentity{}, notWired("oauth service")
	}
	if strings.TrimSpace(bearer) == "" {
		return APIIdentity{}, errors.New("SV_OAU201").WithDetail("access token is missing")
	}
	ac, e := a.oauth.VerifyBoardToken(ctx, bearer, oauth.DPoPInput{Proof: dpopProof, Method: method, URL: requestURL})
	if e != nil {
		return APIIdentity{}, e
	}
	if a.st != nil && ac.PrincipalID != "" {
		p, err := a.st.GetPrincipal(ctx, ac.PrincipalID)
		if err != nil {
			return APIIdentity{}, errors.New("SV_OAU202").WithDetail("token principal does not exist")
		}
		if p.Status == "disabled" {
			return APIIdentity{}, errors.New("SV_AUT203").WithDetail("principal is disabled")
		}
	}
	return APIIdentity{
		PrincipalID: ac.PrincipalID, TokenID: ac.TokenID, Audience: ac.Audience,
		Scope: ac.Scope, Static: ac.Static,
	}, nil
}

// ---------------------------------------------------------------- Console mail

// ConsoleMailList lists every live mail message (GET /console/v0/mail).
func (a *App) ConsoleMailList(ctx context.Context, limit int) ([]board.Mail, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.board.ConsoleListMail(ctx, limit)
}

// ConsoleMailGet returns one mail message (GET /console/v0/mail/{id}).
func (a *App) ConsoleMailGet(ctx context.Context, id string) (*board.Mail, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.board.ConsoleGetMail(ctx, id)
}

// ConsoleMailDelete soft-deletes one mail message (DELETE /console/v0/mail/{id}).
func (a *App) ConsoleMailDelete(ctx context.Context, actor Actor, id string) *errors.Error {
	if e := a.requireBoard(); e != nil {
		return e
	}
	if e := a.board.ConsoleDeleteMail(ctx, actor.ID, id); e != nil {
		return e
	}
	a.recordAudit(ctx, actor, audit.ActionMailDeleted, "mail", id, audit.OutcomeSuccess, map[string]any{})
	return nil
}

// ---------------------------------------------------------------- Console board

// ConsoleThreadsList lists live threads (GET /console/v0/board/threads).
func (a *App) ConsoleThreadsList(ctx context.Context, limit int) ([]board.Thread, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.board.ConsoleListThreads(ctx, limit)
}

// ConsoleThreadGet returns a thread with its posts.
func (a *App) ConsoleThreadGet(ctx context.Context, id string) (*board.ThreadDetail, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.board.ConsoleGetThread(ctx, id)
}

// ConsoleThreadUpdate edits a thread (PUT /console/v0/board/threads/{id}).
func (a *App) ConsoleThreadUpdate(ctx context.Context, actor Actor, id string, body []byte) (*board.Thread, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	var in board.UpdateThreadInput
	if e := decodeStrictBody(body, &in); e != nil {
		return nil, e
	}
	t, e := a.board.ConsoleUpdateThread(ctx, actor.ID, id, in)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionBoardThreadUpdated, "board_thread", t.ID, audit.OutcomeSuccess, map[string]any{
		"pinned": t.PinnedAt != nil,
	})
	return t, nil
}

// ConsoleThreadDelete soft-deletes a thread (DELETE /console/v0/board/threads/{id}).
func (a *App) ConsoleThreadDelete(ctx context.Context, actor Actor, id string) *errors.Error {
	if e := a.requireBoard(); e != nil {
		return e
	}
	if e := a.board.ConsoleDeleteThread(ctx, actor.ID, id); e != nil {
		return e
	}
	a.recordAudit(ctx, actor, audit.ActionBoardThreadDeleted, "board_thread", id, audit.OutcomeSuccess, map[string]any{})
	return nil
}

// ConsolePostDelete soft-deletes a post (DELETE /console/v0/board/posts/{id}).
func (a *App) ConsolePostDelete(ctx context.Context, actor Actor, id string) *errors.Error {
	if e := a.requireBoard(); e != nil {
		return e
	}
	if e := a.board.ConsoleDeletePost(ctx, actor.ID, id); e != nil {
		return e
	}
	a.recordAudit(ctx, actor, audit.ActionBoardPostDeleted, "board_post", id, audit.OutcomeSuccess, map[string]any{})
	return nil
}

// ConsoleBoardSchema returns the current Board schema (GET /console/v0/board/schema).
func (a *App) ConsoleBoardSchema(ctx context.Context) (*board.SchemaView, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.board.ConsoleSchema(ctx)
}

// ConsoleUpdateBoardSchema bumps board_schema.schema_version and emits one
// schema.changed event in the same transaction (PUT /console/v0/board/schema).
// The request body carries facts only: schema_version, compat and changes[];
// unknown fields (including any instruction/advice text) are rejected.
func (a *App) ConsoleUpdateBoardSchema(ctx context.Context, actor Actor, body []byte) (*board.SchemaView, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	var in board.SchemaUpdateInput
	if e := decodeStrictBody(body, &in); e != nil {
		return nil, e
	}
	view, e := a.board.UpdateSchema(ctx, actor.ID, in)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionBoardSchemaUpdated, "board_schema", view.SchemaVersion, audit.OutcomeSuccess, map[string]any{
		"previous_schema_version": view.PreviousSchemaVersion,
		"compat":                  view.Compat,
		"changes":                 len(view.Changes),
	})
	return view, nil
}

// ---------------------------------------------------------------- Console overview

// ConsoleOverview returns GET /console/v0/overview.
func (a *App) ConsoleOverview(ctx context.Context) (*board.Overview, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.board.Overview(ctx)
}

// ConsoleDashboard returns GET /console/v0/dashboard.
func (a *App) ConsoleDashboard(ctx context.Context) (*board.Dashboard, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.board.Dashboard(ctx)
}

// ConsoleBadges returns GET /console/v0/badges.
func (a *App) ConsoleBadges(ctx context.Context) (*board.Badges, *errors.Error) {
	if e := a.requireBoard(); e != nil {
		return nil, e
	}
	return a.board.Badges(ctx)
}

// decodeStrictBody decodes a JSON object, rejecting unknown fields (so a
// caller cannot smuggle instruction or advice fields into factual documents).
func decodeStrictBody(body []byte, dst any) *errors.Error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return errors.New("SV_REQ101").WithDetail("request body is required")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("SV_REQ101").WithDetail("request body is not valid JSON for this document")
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err == nil {
		return errors.New("SV_REQ101").WithDetail("request body has trailing data")
	}
	return nil
}
