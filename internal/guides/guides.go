// Package guides is the L2 domain for guides, guide proposals and the
// promotion of node_docs into guides.
//
// Quarantined Node-supplied documentation lives in node_docs keyed by
// (node_id, doc_id, hash) and never appears in any guides listing or get
// until a human approves it: only PromoteNodeDoc (called after the Console
// approval of a node doc) writes it into guides.
//
// Dependencies: store, platform (L0-L1).
package guides

import (
	"context"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Limits.
const (
	maxTitleChars = 200
	maxBodyBytes  = 256 * 1024
)

// Service is the guides domain service.
type Service struct {
	st    *store.Store
	clock platform.Clock
	gen   *platform.Generator
}

// New builds the service.
func New(st *store.Store, clock platform.Clock, gen *platform.Generator) *Service {
	if clock == nil {
		clock = platform.RealClock{}
	}
	if gen == nil {
		gen = platform.NewGenerator(clock)
	}
	return &Service{st: st, clock: clock, gen: gen}
}

func (s *Service) now() int64 { return s.clock.Now().Unix() }

func invalid(detail string) *errors.Error { return errors.New("SV_REQ102").WithDetail(detail) }

func notFound() *errors.Error { return errors.New("CO_RES301").WithDetail("guide does not exist") }

func internalErr() *errors.Error { return errors.New("SV_SYS902") }

// GuideView is the guide JSON document.
type GuideView struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Body         string `json:"body"`
	Status       string `json:"status"`
	SourceNodeID string `json:"source_node_id,omitempty"`
	SourceDocID  string `json:"source_doc_id,omitempty"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

// ProposalView is the guide proposal JSON document.
type ProposalView struct {
	ID          string `json:"id"`
	GuideID     string `json:"guide_id,omitempty"`
	ProposedBy  string `json:"proposed_by"`
	Title       string `json:"title"`
	Body        string `json:"body"`
	Status      string `json:"status"`
	CreatedAt   int64  `json:"created_at"`
	DecidedAt   int64  `json:"decided_at,omitempty"`
	DecidedBy   string `json:"decided_by,omitempty"`
	PayloadJSON string `json:"-"`
}

// GuideInput is the create/update body.
type GuideInput struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// ProposalInput is the proposal create body.
type ProposalInput struct {
	GuideID string `json:"guide_id,omitempty"`
	Title   string `json:"title"`
	Body    string `json:"body"`
}

func view(g store.Guide) GuideView {
	return GuideView{ID: g.ID, Title: g.Title, Body: g.Body, Status: g.Status, SourceNodeID: g.SourceNodeID, SourceDocID: g.SourceDocID, CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt}
}

func validateGuide(in GuideInput) *errors.Error {
	title := strings.TrimSpace(in.Title)
	if title == "" || utf8.RuneCountInString(title) > maxTitleChars {
		return invalid("title is required and must be at most 200 characters")
	}
	for i := 0; i < len(title); i++ {
		if title[i] < 0x20 || title[i] == 0x7f {
			return invalid("title contains a control character")
		}
	}
	if len(in.Body) > maxBodyBytes {
		return invalid("body is too large")
	}
	if !utf8.ValidString(in.Body) {
		return invalid("body is not valid UTF-8")
	}
	return nil
}

// List returns every guide (approved and pending) for the Console.
func (s *Service) List(ctx context.Context) ([]GuideView, *errors.Error) {
	rows, err := s.st.GuideList(ctx, "")
	if err != nil {
		return nil, internalErr()
	}
	out := make([]GuideView, 0, len(rows))
	for _, g := range rows {
		out = append(out, view(g))
	}
	return out, nil
}

// ListApproved returns approved guides only (the AI-facing guide list; an
// unapproved node_docs entry is never part of it).
func (s *Service) ListApproved(ctx context.Context) ([]GuideView, *errors.Error) {
	rows, err := s.st.GuideList(ctx, store.GuideStatusApproved)
	if err != nil {
		return nil, internalErr()
	}
	out := make([]GuideView, 0, len(rows))
	for _, g := range rows {
		out = append(out, view(g))
	}
	return out, nil
}

// Get returns one guide.
func (s *Service) Get(ctx context.Context, id string) (*GuideView, *errors.Error) {
	g, err := s.st.GuideGet(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, notFound()
		}
		return nil, internalErr()
	}
	v := view(g)
	return &v, nil
}

// Create adds a guide.
func (s *Service) Create(ctx context.Context, in GuideInput) (*GuideView, *errors.Error) {
	if e := validateGuide(in); e != nil {
		return nil, e
	}
	id, gerr := s.gen.New(platform.PrefixGuide)
	if gerr != nil {
		return nil, internalErr()
	}
	now := s.now()
	g := store.Guide{ID: id, Title: strings.TrimSpace(in.Title), Body: in.Body, Status: store.GuideStatusApproved, CreatedAt: now, UpdatedAt: now}
	if err := s.st.GuideCreate(ctx, g); err != nil {
		return nil, internalErr()
	}
	v := view(g)
	return &v, nil
}

// Update replaces a guide's title and body.
func (s *Service) Update(ctx context.Context, id string, in GuideInput) (*GuideView, *errors.Error) {
	if e := validateGuide(in); e != nil {
		return nil, e
	}
	g, err := s.st.GuideGet(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, notFound()
		}
		return nil, internalErr()
	}
	g.Title, g.Body, g.UpdatedAt = strings.TrimSpace(in.Title), in.Body, s.now()
	if _, uerr := s.st.GuideUpdate(ctx, g); uerr != nil {
		return nil, internalErr()
	}
	v := view(g)
	return &v, nil
}

// Delete removes a guide.
func (s *Service) Delete(ctx context.Context, id string) *errors.Error {
	found, err := s.st.GuideDelete(ctx, id)
	if err != nil {
		return internalErr()
	}
	if !found {
		return notFound()
	}
	return nil
}

// ---------------------------------------------------------------- proposals

type proposalPayload struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

func proposalView(p store.GuideProposal) ProposalView {
	v := ProposalView{ID: p.ID, GuideID: p.GuideID, ProposedBy: p.ProposedBy, Status: p.Status, CreatedAt: p.CreatedAt, DecidedAt: p.DecidedAt, DecidedBy: p.DecidedBy, PayloadJSON: p.PayloadJSON}
	var pl proposalPayload
	if err := json.Unmarshal([]byte(p.PayloadJSON), &pl); err == nil {
		v.Title, v.Body = pl.Title, pl.Body
	}
	return v
}

// ListProposals returns every proposal newest first.
func (s *Service) ListProposals(ctx context.Context, status string) ([]ProposalView, *errors.Error) {
	rows, err := s.st.GuideProposalList(ctx, status)
	if err != nil {
		return nil, internalErr()
	}
	out := make([]ProposalView, 0, len(rows))
	for _, p := range rows {
		out = append(out, proposalView(p))
	}
	return out, nil
}

// GetProposal returns one proposal.
func (s *Service) GetProposal(ctx context.Context, id string) (*ProposalView, *errors.Error) {
	p, err := s.st.GuideProposalGet(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("guide proposal does not exist")
		}
		return nil, internalErr()
	}
	v := proposalView(p)
	return &v, nil
}

// CreateProposal stores a pending guide change proposal. A new guide is
// proposed without guide_id; an update names the guide_id.
func (s *Service) CreateProposal(ctx context.Context, proposedBy string, in ProposalInput) (*ProposalView, *errors.Error) {
	if e := validateGuide(GuideInput{Title: in.Title, Body: in.Body}); e != nil {
		return nil, e
	}
	if in.GuideID != "" {
		if _, err := s.st.GuideGet(ctx, in.GuideID); err != nil {
			if store.IsKind(err, store.KindNotFound) {
				return nil, notFound()
			}
			return nil, internalErr()
		}
	}
	id, gerr := s.gen.New(platform.PrefixGuide)
	if gerr != nil {
		return nil, internalErr()
	}
	// Proposal ids use the guide prefix with a "gp_" tag so they are distinct
	// from guide ids while remaining ULID-ordered.
	pid := "gp_" + strings.TrimPrefix(id, string(platform.PrefixGuide))
	payload, _ := json.Marshal(proposalPayload{Title: strings.TrimSpace(in.Title), Body: in.Body})
	p := store.GuideProposal{ID: pid, GuideID: in.GuideID, ProposedBy: proposedBy, PayloadJSON: string(payload), Status: store.ProposalPending}
	p.CreatedAt = s.now()
	if err := s.st.GuideProposalCreate(ctx, p); err != nil {
		return nil, internalErr()
	}
	v := proposalView(p)
	v.Title, v.Body = strings.TrimSpace(in.Title), in.Body
	return &v, nil
}

// DecideProposal accepts or rejects a pending proposal. Accepting creates a
// new guide (no guide_id) or updates the named guide. An already decided
// proposal is 409 SV_APR401.
func (s *Service) DecideProposal(ctx context.Context, id string, accept bool, decidedBy string) (*ProposalView, *errors.Error) {
	now := s.now()
	status := store.ProposalRejected
	if accept {
		status = store.ProposalAccepted
	}
	p, decided, err := s.st.GuideProposalDecide(ctx, id, status, decidedBy, now)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("guide proposal does not exist")
		}
		return nil, internalErr()
	}
	if !decided {
		return nil, errors.New("SV_APR401").WithDetail("guide proposal is already decided")
	}
	if accept {
		var pl proposalPayload
		if jerr := json.Unmarshal([]byte(p.PayloadJSON), &pl); jerr != nil || validateGuide(GuideInput{Title: pl.Title, Body: pl.Body}) != nil {
			return nil, errors.New("SV_APR401").WithDetail("proposal payload is not a valid guide")
		}
		if p.GuideID == "" {
			gid, gerr := s.gen.New(platform.PrefixGuide)
			if gerr != nil {
				return nil, internalErr()
			}
			g := store.Guide{ID: gid, Title: strings.TrimSpace(pl.Title), Body: pl.Body, Status: store.GuideStatusApproved, CreatedAt: now, UpdatedAt: now}
			if cerr := s.st.GuideCreate(ctx, g); cerr != nil {
				return nil, internalErr()
			}
		} else {
			g, gerr := s.st.GuideGet(ctx, p.GuideID)
			if gerr != nil {
				return nil, internalErr()
			}
			g.Title, g.Body, g.Status, g.UpdatedAt = strings.TrimSpace(pl.Title), pl.Body, store.GuideStatusApproved, now
			if _, uerr := s.st.GuideUpdate(ctx, g); uerr != nil {
				return nil, internalErr()
			}
		}
	}
	v := proposalView(p)
	return &v, nil
}

// ---------------------------------------------------------------- node_docs promotion

// PromoteNodeDoc writes an approved node doc into guides (the single path by
// which Node-supplied documentation becomes a guide). The doc is identified
// by (nodeID, docID); a later approved hash of the same doc updates the same
// guide in place.
func (s *Service) PromoteNodeDoc(ctx context.Context, nodeID, docID, title, body string) (*GuideView, *errors.Error) {
	if nodeID == "" || docID == "" {
		return nil, invalid("node id and doc id are required")
	}
	if title == "" {
		title = docID
	}
	if utf8.RuneCountInString(title) > maxTitleChars {
		title = string([]rune(title)[:maxTitleChars])
	}
	if len(body) > maxBodyBytes {
		return nil, invalid("doc body is too large to promote")
	}
	id, gerr := s.gen.New(platform.PrefixGuide)
	if gerr != nil {
		return nil, internalErr()
	}
	g, err := s.st.GuidePromoteFromNodeDoc(ctx, nodeID, docID, id, title, body, s.now())
	if err != nil {
		return nil, internalErr()
	}
	v := view(g)
	return &v, nil
}

// RemovePromoted withdraws the guide promoted from a node doc (used when the
// document is rejected again).
func (s *Service) RemovePromoted(ctx context.Context, nodeID, docID string) *errors.Error {
	if err := s.st.GuideDeleteBySource(ctx, nodeID, docID); err != nil {
		return internalErr()
	}
	return nil
}
