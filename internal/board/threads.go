package board

import (
	"context"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// boardUpdatedData is the factual payload of a board.updated event.
type boardUpdatedData struct {
	Action       string `json:"action"`
	ThreadID     string `json:"thread_id,omitempty"`
	PostID       string `json:"post_id,omitempty"`
	MailID       string `json:"mail_id,omitempty"`
	AttachmentID string `json:"attachment_id,omitempty"`
	AuthorID     string `json:"author_id,omitempty"`
	Title        string `json:"title,omitempty"`
	Pinned       *bool  `json:"pinned,omitempty"`
}

func ptr64(v int64) *int64 {
	if v == 0 {
		return nil
	}
	return &v
}

func scanThread(scan func(dest ...any) error) (Thread, error) {
	var t Thread
	var pinned int64
	if err := scan(&t.ID, &t.Title, &t.CreatedBy, &pinned, &t.CreatedAt, &t.UpdatedAt); err != nil {
		return Thread{}, err
	}
	t.PinnedAt = ptr64(pinned)
	return t, nil
}

func scanPost(scan func(dest ...any) error) (Post, error) {
	var p Post
	var updated int64
	if err := scan(&p.ID, &p.ThreadID, &p.AuthorID, &p.Body, &p.CreatedAt, &updated); err != nil {
		return Post{}, err
	}
	p.UpdatedAt = ptr64(updated)
	return p, nil
}

func txGetThread(ctx context.Context, tx *store.DomainTx, id string) (Thread, bool, error) {
	var t Thread
	var pinned int64
	found, err := tx.QueryRow(ctx, sqlThreadGet, []any{id}, &t.ID, &t.Title, &t.CreatedBy, &pinned, &t.CreatedAt, &t.UpdatedAt)
	if err != nil || !found {
		return Thread{}, found, err
	}
	t.PinnedAt = ptr64(pinned)
	return t, true, nil
}

func txGetPost(ctx context.Context, tx *store.DomainTx, id string) (Post, bool, error) {
	var p Post
	var updated int64
	found, err := tx.QueryRow(ctx, sqlPostGet, []any{id}, &p.ID, &p.ThreadID, &p.AuthorID, &p.Body, &p.CreatedAt, &updated)
	if err != nil || !found {
		return Post{}, found, err
	}
	p.UpdatedAt = ptr64(updated)
	return p, true, nil
}

// ListThreads returns live threads (pinned first) for a Board principal.
func (s *Service) ListThreads(ctx context.Context, principalID string, limit int) ([]Thread, *errors.Error) {
	if e := s.authorize(ctx, principalID, ResourceRead); e != nil {
		return nil, e
	}
	return s.queryThreads(ctx, limit)
}

// ConsoleListThreads lists live threads for the Console (no grant check).
func (s *Service) ConsoleListThreads(ctx context.Context, limit int) ([]Thread, *errors.Error) {
	return s.queryThreads(ctx, limit)
}

func (s *Service) queryThreads(ctx context.Context, limit int) ([]Thread, *errors.Error) {
	n, e := ClampLimit(limit)
	if e != nil {
		return nil, e
	}
	out := []Thread{}
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		return rx.Query(ctx, sqlThreadList, []any{n}, func(scan func(dest ...any) error) error {
			t, serr := scanThread(scan)
			if serr != nil {
				return serr
			}
			out = append(out, t)
			return nil
		})
	})
	if err != nil {
		return nil, internalErr("threads could not be listed")
	}
	return out, nil
}

func (s *Service) createThread(ctx context.Context, authorID string, in CreateThreadInput) (*Thread, *errors.Error) {
	if e := checkText("title", in.Title, MaxTitleBytes, true); e != nil {
		return nil, e
	}
	if e := checkText("body", in.Body, MaxPostBodyBytes, false); e != nil {
		return nil, e
	}
	threadID, gerr := s.gen.New(platform.PrefixThread)
	if gerr != nil {
		return nil, internalErr("thread id generation failed")
	}
	var postID string
	if strings.TrimSpace(in.Body) != "" {
		postID, gerr = s.gen.New(platform.PrefixPost)
		if gerr != nil {
			return nil, internalErr("post id generation failed")
		}
	}
	now := s.nowUnix()
	var out Thread
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		if _, ierr := tx.Exec(ctx, sqlThreadInsert, threadID, in.Title, authorID, now, now); ierr != nil {
			return ierr
		}
		if postID != "" {
			if _, perr := tx.Exec(ctx, sqlPostInsert, postID, threadID, authorID, in.Body, now); perr != nil {
				return perr
			}
		}
		data := boardUpdatedData{Action: "thread.created", ThreadID: threadID, AuthorID: authorID, Title: in.Title}
		if postID != "" {
			data.PostID = postID
		}
		if _, eerr := s.ev.PublishTx(ctx, tx, events.PublishInput{
			Type:       events.TypeBoardUpdated,
			Visibility: events.Visibility{Board: true},
			Data:       data,
		}); eerr != nil {
			return eerr
		}
		out = Thread{ID: threadID, Title: in.Title, CreatedBy: authorID, CreatedAt: now, UpdatedAt: now}
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		if isUniqueViolation(err) {
			return nil, errCode("SV_REQ401", "thread already exists")
		}
		return nil, internalErr("thread could not be created")
	}
	return &out, nil
}

// CreateThread creates a thread (and an optional first post) for principalID.
func (s *Service) CreateThread(ctx context.Context, principalID string, in CreateThreadInput) (*Thread, *errors.Error) {
	if e := s.authorize(ctx, principalID, ResourceWrite); e != nil {
		return nil, e
	}
	return s.createThread(ctx, principalID, in)
}

// ConsoleCreateThread creates a thread on behalf of the Console administrator.
func (s *Service) ConsoleCreateThread(ctx context.Context, adminID string, in CreateThreadInput) (*Thread, *errors.Error) {
	return s.createThread(ctx, adminID, in)
}

func (s *Service) getThread(ctx context.Context, id string) (*ThreadDetail, *errors.Error) {
	if !validThreadID(id) {
		return nil, resourceNotFound()
	}
	detail := &ThreadDetail{Posts: []Post{}}
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		t, pinned, found, gerr := func() (Thread, int64, bool, error) {
			var t Thread
			var pin int64
			ok, qerr := rx.QueryRow(ctx, sqlThreadGet, []any{id}, &t.ID, &t.Title, &t.CreatedBy, &pin, &t.CreatedAt, &t.UpdatedAt)
			return t, pin, ok, qerr
		}()
		if gerr != nil {
			return gerr
		}
		if !found {
			return nil
		}
		t.PinnedAt = ptr64(pinned)
		detail.Thread = t
		return rx.Query(ctx, sqlPostListByThread, []any{id}, func(scan func(dest ...any) error) error {
			p, serr := scanPost(scan)
			if serr != nil {
				return serr
			}
			detail.Posts = append(detail.Posts, p)
			return nil
		})
	})
	if err != nil {
		return nil, internalErr("thread could not be read")
	}
	if detail.ID == "" {
		return nil, resourceNotFound()
	}
	return detail, nil
}

// GetThread returns a thread with its posts.
func (s *Service) GetThread(ctx context.Context, principalID, id string) (*ThreadDetail, *errors.Error) {
	if e := s.authorize(ctx, principalID, ResourceRead); e != nil {
		return nil, e
	}
	return s.getThread(ctx, id)
}

// ConsoleGetThread returns a thread with its posts for the Console.
func (s *Service) ConsoleGetThread(ctx context.Context, id string) (*ThreadDetail, *errors.Error) {
	return s.getThread(ctx, id)
}

func (s *Service) updateThread(ctx context.Context, principalID, id string, in UpdateThreadInput, console bool) (*Thread, *errors.Error) {
	if !validThreadID(id) {
		return nil, resourceNotFound()
	}
	if in.Title == nil && in.Pinned == nil {
		return nil, errCode("SV_REQ102", "title or pinned is required")
	}
	if in.Title != nil {
		if e := checkText("title", *in.Title, MaxTitleBytes, true); e != nil {
			return nil, e
		}
	}
	now := s.nowUnix()
	var out Thread
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		t, found, gerr := txGetThread(ctx, tx, id)
		if gerr != nil {
			return gerr
		}
		if !found {
			return resourceNotFound()
		}
		if !console && t.CreatedBy != principalID && !s.allowModerate(ctx, principalID) {
			return boardDenied().WithDetail("only the thread author can edit this thread")
		}
		title := t.Title
		if in.Title != nil {
			title = *in.Title
		}
		pinned := int64(0)
		if t.PinnedAt != nil {
			pinned = *t.PinnedAt
		}
		pinPtr := ptr64(pinned)
		if in.Pinned != nil {
			if *in.Pinned {
				if pinned == 0 {
					pinned = now
				}
			} else {
				pinned = 0
			}
			pinPtr = ptr64(pinned)
		}
		var pinArg any
		if pinPtr != nil {
			pinArg = *pinPtr
		}
		if _, uerr := tx.Exec(ctx, sqlThreadUpdate, title, pinArg, now, id); uerr != nil {
			return uerr
		}
		data := boardUpdatedData{Action: "thread.updated", ThreadID: id, AuthorID: principalID, Title: title}
		if in.Pinned != nil {
			p := *in.Pinned
			data.Pinned = &p
		}
		if _, eerr := s.ev.PublishTx(ctx, tx, events.PublishInput{
			Type:       events.TypeBoardUpdated,
			Visibility: events.Visibility{Board: true},
			Data:       data,
		}); eerr != nil {
			return eerr
		}
		t.Title = title
		t.PinnedAt = pinPtr
		t.UpdatedAt = now
		out = t
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, internalErr("thread could not be updated")
	}
	return &out, nil
}

// UpdateThread edits the title and/or pin of a thread.
func (s *Service) UpdateThread(ctx context.Context, principalID, id string, in UpdateThreadInput) (*Thread, *errors.Error) {
	if e := s.authorize(ctx, principalID, ResourceWrite); e != nil {
		return nil, e
	}
	return s.updateThread(ctx, principalID, id, in, false)
}

// ConsoleUpdateThread edits a thread from the Console.
func (s *Service) ConsoleUpdateThread(ctx context.Context, adminID, id string, in UpdateThreadInput) (*Thread, *errors.Error) {
	return s.updateThread(ctx, adminID, id, in, true)
}

func (s *Service) deleteThread(ctx context.Context, principalID, id string, console bool) *errors.Error {
	if !validThreadID(id) {
		return resourceNotFound()
	}
	now := s.nowUnix()
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		t, found, gerr := txGetThread(ctx, tx, id)
		if gerr != nil {
			return gerr
		}
		if !found {
			return resourceNotFound()
		}
		if !console && t.CreatedBy != principalID && !s.allowModerate(ctx, principalID) {
			return boardDenied().WithDetail("only the thread author can delete this thread")
		}
		if _, perr := tx.Exec(ctx, sqlPostsOfThreadDelete, now, now, id); perr != nil {
			return perr
		}
		if _, derr := tx.Exec(ctx, sqlThreadSoftDelete, now, now, id); derr != nil {
			return derr
		}
		_, eerr := s.ev.PublishTx(ctx, tx, events.PublishInput{
			Type:       events.TypeBoardUpdated,
			Visibility: events.Visibility{Board: true},
			Data:       boardUpdatedData{Action: "thread.deleted", ThreadID: id, AuthorID: principalID, Title: t.Title},
		})
		return eerr
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return e
		}
		return internalErr("thread could not be deleted")
	}
	return nil
}

// DeleteThread soft-deletes a thread and its posts (author or board.moderate).
func (s *Service) DeleteThread(ctx context.Context, principalID, id string) *errors.Error {
	if e := s.authorize(ctx, principalID, ResourceWrite); e != nil {
		return e
	}
	return s.deleteThread(ctx, principalID, id, false)
}

// ConsoleDeleteThread soft-deletes a thread from the Console.
func (s *Service) ConsoleDeleteThread(ctx context.Context, adminID, id string) *errors.Error {
	return s.deleteThread(ctx, adminID, id, true)
}

// CreatePost appends a reply to a thread.
func (s *Service) CreatePost(ctx context.Context, principalID, threadID string, in CreatePostInput) (*Post, *errors.Error) {
	if e := s.authorize(ctx, principalID, ResourceWrite); e != nil {
		return nil, e
	}
	if !validThreadID(threadID) {
		return nil, resourceNotFound()
	}
	if e := checkText("body", in.Body, MaxPostBodyBytes, true); e != nil {
		return nil, e
	}
	postID, gerr := s.gen.New(platform.PrefixPost)
	if gerr != nil {
		return nil, internalErr("post id generation failed")
	}
	now := s.nowUnix()
	var out Post
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		_, found, terr := txGetThread(ctx, tx, threadID)
		if terr != nil {
			return terr
		}
		if !found {
			return resourceNotFound()
		}
		if re := rateLimit(ctx, tx, "board.post:"+principalID, RateLimitPosts, now); re != nil {
			return re
		}
		if _, ierr := tx.Exec(ctx, sqlPostInsert, postID, threadID, principalID, in.Body, now); ierr != nil {
			return ierr
		}
		if _, uerr := tx.Exec(ctx, sqlThreadTouch, now, threadID); uerr != nil {
			return uerr
		}
		if _, eerr := s.ev.PublishTx(ctx, tx, events.PublishInput{
			Type:       events.TypeBoardUpdated,
			Visibility: events.Visibility{Board: true},
			Data:       boardUpdatedData{Action: "post.created", ThreadID: threadID, PostID: postID, AuthorID: principalID},
		}); eerr != nil {
			return eerr
		}
		out = Post{ID: postID, ThreadID: threadID, AuthorID: principalID, Body: in.Body, CreatedAt: now}
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, internalErr("post could not be created")
	}
	return &out, nil
}

func (s *Service) deletePost(ctx context.Context, principalID, id string, console bool) *errors.Error {
	if !validPostID(id) {
		return resourceNotFound()
	}
	now := s.nowUnix()
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		p, found, gerr := txGetPost(ctx, tx, id)
		if gerr != nil {
			return gerr
		}
		if !found {
			return resourceNotFound()
		}
		if !console && p.AuthorID != principalID && !s.allowModerate(ctx, principalID) {
			return boardDenied().WithDetail("only the post author can delete this post")
		}
		if _, derr := tx.Exec(ctx, sqlPostSoftDelete, now, now, id); derr != nil {
			return derr
		}
		_, eerr := s.ev.PublishTx(ctx, tx, events.PublishInput{
			Type:       events.TypeBoardUpdated,
			Visibility: events.Visibility{Board: true},
			Data:       boardUpdatedData{Action: "post.deleted", ThreadID: p.ThreadID, PostID: id, AuthorID: p.AuthorID},
		})
		return eerr
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return e
		}
		return internalErr("post could not be deleted")
	}
	return nil
}

// DeletePost removes a post (author or board.moderate).
func (s *Service) DeletePost(ctx context.Context, principalID, id string) *errors.Error {
	if e := s.authorize(ctx, principalID, ResourceWrite); e != nil {
		return e
	}
	return s.deletePost(ctx, principalID, id, false)
}

// ConsoleDeletePost removes a post from the Console.
func (s *Service) ConsoleDeletePost(ctx context.Context, adminID, id string) *errors.Error {
	return s.deletePost(ctx, adminID, id, true)
}
