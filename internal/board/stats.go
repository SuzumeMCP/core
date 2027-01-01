package board

import (
	"context"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

func countQuery(ctx context.Context, rx *store.DomainRead, query string, args []any) (int64, error) {
	var n int64
	_, err := rx.QueryRow(ctx, query, args, &n)
	return n, err
}

// Overview returns the simple Console aggregate summary.
func (s *Service) Overview(ctx context.Context) (*Overview, *errors.Error) {
	schema, e := s.ConsoleSchema(ctx)
	if e != nil {
		return nil, e
	}
	out := &Overview{Schema: schema.Schema, SchemaVersion: schema.SchemaVersion}
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		var qerr error
		if out.Threads, qerr = countQuery(ctx, rx, sqlCountThreadsLive, nil); qerr != nil {
			return qerr
		}
		if out.Posts, qerr = countQuery(ctx, rx, sqlCountPostsLive, nil); qerr != nil {
			return qerr
		}
		if out.Mail, qerr = countQuery(ctx, rx, sqlCountMailLive, nil); qerr != nil {
			return qerr
		}
		if out.Attachments, qerr = countQuery(ctx, rx, sqlCountAttachmentsLive, nil); qerr != nil {
			return qerr
		}
		if out.Events, qerr = countQuery(ctx, rx, `SELECT COUNT(*) FROM events`, nil); qerr != nil {
			return qerr
		}
		return nil
	})
	if err != nil {
		return nil, internalErr("overview could not be computed")
	}
	return out, nil
}

// Dashboard returns the Console dashboard document.
func (s *Service) Dashboard(ctx context.Context) (*Dashboard, *errors.Error) {
	ov, e := s.Overview(ctx)
	if e != nil {
		return nil, e
	}
	now := s.nowUnix()
	out := &Dashboard{Overview: *ov}
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		var qerr error
		if out.PendingApprovals, qerr = countQuery(ctx, rx, sqlCountPendingApprovals, nil); qerr != nil {
			return qerr
		}
		if out.ActiveStops, qerr = countQuery(ctx, rx, sqlCountActiveStops, []any{now}); qerr != nil {
			return qerr
		}
		if out.ActiveNodes, qerr = countQuery(ctx, rx, sqlCountActiveNodes, nil); qerr != nil {
			return qerr
		}
		if out.ActivePrincipals, qerr = countQuery(ctx, rx, sqlCountActivePrincipals, nil); qerr != nil {
			return qerr
		}
		return nil
	})
	if err != nil {
		return nil, internalErr("dashboard could not be computed")
	}
	return out, nil
}

// Badges returns the Console badge counters.
func (s *Service) Badges(ctx context.Context) (*Badges, *errors.Error) {
	now := s.nowUnix()
	out := &Badges{}
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		var qerr error
		if out.PendingApprovals, qerr = countQuery(ctx, rx, sqlCountPendingApprovals, nil); qerr != nil {
			return qerr
		}
		if out.ActiveStops, qerr = countQuery(ctx, rx, sqlCountActiveStops, []any{now}); qerr != nil {
			return qerr
		}
		if out.PendingPairings, qerr = countQuery(ctx, rx, sqlCountPendingPairings, nil); qerr != nil {
			return qerr
		}
		if out.UndeclaredNodes, qerr = countQuery(ctx, rx, sqlCountNodesUndeclared, nil); qerr != nil {
			return qerr
		}
		return nil
	})
	if err != nil {
		return nil, internalErr("badges could not be computed")
	}
	return out, nil
}
