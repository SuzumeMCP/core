package board

import (
	"context"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// Overview returns the simple Console aggregate summary.
func (s *Service) Overview(ctx context.Context) (*Overview, *errors.Error) {
	schema, e := s.ConsoleSchema(ctx)
	if e != nil {
		return nil, e
	}
	out := &Overview{Schema: schema.Schema, SchemaVersion: schema.SchemaVersion}
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		var qerr error
		if out.Threads, qerr = rx.CountThreadsLive(ctx); qerr != nil {
			return qerr
		}
		if out.Posts, qerr = rx.CountPostsLive(ctx); qerr != nil {
			return qerr
		}
		if out.Mail, qerr = rx.CountMailLive(ctx); qerr != nil {
			return qerr
		}
		if out.Attachments, qerr = rx.CountAttachmentsLive(ctx); qerr != nil {
			return qerr
		}
		if out.Events, qerr = rx.CountEvents(ctx); qerr != nil {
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
		if out.PendingApprovals, qerr = rx.CountPendingApprovals(ctx); qerr != nil {
			return qerr
		}
		if out.ActiveStops, qerr = rx.CountActiveStops(ctx, now); qerr != nil {
			return qerr
		}
		if out.ActiveNodes, qerr = rx.CountActiveNodes(ctx); qerr != nil {
			return qerr
		}
		if out.ActivePrincipals, qerr = rx.CountActivePrincipals(ctx); qerr != nil {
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
		if out.PendingApprovals, qerr = rx.CountPendingApprovals(ctx); qerr != nil {
			return qerr
		}
		if out.ActiveStops, qerr = rx.CountActiveStops(ctx, now); qerr != nil {
			return qerr
		}
		if out.PendingPairings, qerr = rx.CountPendingPairings(ctx); qerr != nil {
			return qerr
		}
		if out.UndeclaredNodes, qerr = rx.CountNodesUndeclared(ctx); qerr != nil {
			return qerr
		}
		return nil
	})
	if err != nil {
		return nil, internalErr("badges could not be computed")
	}
	return out, nil
}
