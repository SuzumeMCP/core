package boardentry

import (
	"bytes"
	"encoding/json"
	stderrors "errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/SuzumeMCP/server/internal/board"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/platform"
)

// Board Profile routes (spec §2.6).
const (
	PathSchema             = "/board/v0/schema"
	PathThreads            = "/board/v0/threads"
	PathThread             = "/board/v0/threads/{id}"
	PathThreadPosts        = "/board/v0/threads/{id}/posts"
	PathPost               = "/board/v0/posts/{id}"
	PathMail               = "/board/v0/mail"
	PathMailMessage        = "/board/v0/mail/{id}"
	PathAttachments        = "/board/v0/attachments"
	PathAttachment         = "/board/v0/attachments/{id}"
	maxBoardJSONBodyBytes  = 256 * 1024
	maxMultipartOverhead   = 1 << 20
	maxMultipartFieldsSize = 4 * 1024
)

// Options configures Register.
type Options struct {
	Config *config.Config
	Clock  platform.Clock
	Logger *slog.Logger
	// Core is the shared use-case gateway (auth + board domain).
	Core *core.App
}

type handler struct {
	cfg  *config.Config
	core *core.App
}

// Register adds the Board Profile routes to r:
//
//	GET                     /board/v0/schema
//	GET, POST               /board/v0/threads
//	GET, PATCH, DELETE      /board/v0/threads/{id}
//	POST                    /board/v0/threads/{id}/posts
//	DELETE                  /board/v0/posts/{id}
//	GET, POST               /board/v0/mail
//	GET, DELETE             /board/v0/mail/{id}
//	POST                    /board/v0/attachments
//	GET, DELETE             /board/v0/attachments/{id}
//
// Every response (success, domain error, 404/405) carries
// X-Suzume-Schema-Version through the httpapi chain middleware; the Router's
// BoardSchemaVersion option must be wired to core.App.BoardSchemaVersion.
func Register(r *httpapi.Router, opts Options) error {
	if r == nil {
		return errors.NewInvalidConfig("boardentry: nil router")
	}
	if opts.Core == nil {
		return errors.NewInvalidConfig("boardentry: core app is required")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	h := &handler{cfg: cfg, core: opts.Core}

	r.HandleFunc(http.MethodGet, PathSchema, h.handleSchema)
	r.HandleFunc(http.MethodGet, PathThreads, h.handleThreadsList)
	r.HandleFunc(http.MethodPost, PathThreads, h.handleThreadCreate)
	r.HandleFunc(http.MethodGet, PathThread, h.handleThreadGet)
	r.HandleFunc(http.MethodPatch, PathThread, h.handleThreadPatch)
	r.HandleFunc(http.MethodDelete, PathThread, h.handleThreadDelete)
	r.HandleFunc(http.MethodPost, PathThreadPosts, h.handlePostCreate)
	r.HandleFunc(http.MethodDelete, PathPost, h.handlePostDelete)
	r.HandleFunc(http.MethodGet, PathMail, h.handleMailList)
	r.HandleFunc(http.MethodPost, PathMail, h.handleMailSend)
	r.HandleFunc(http.MethodGet, PathMailMessage, h.handleMailGet)
	r.HandleFunc(http.MethodDelete, PathMailMessage, h.handleMailDelete)
	r.HandleFunc(http.MethodPost, PathAttachments, h.handleAttachmentUpload)
	r.HandleFunc(http.MethodGet, PathAttachment, h.handleAttachmentGet)
	r.HandleFunc(http.MethodDelete, PathAttachment, h.handleAttachmentDelete)
	return nil
}

func requestURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + r.URL.RequestURI()
}

// authenticate verifies the Board bearer credential (aud=board OAuth access
// token, DPoP aud=board, or a principal token issued with audience board) and
// writes the error response itself on failure.
func (h *handler) authenticate(w http.ResponseWriter, r *http.Request) (core.APIIdentity, bool) {
	if h.core.Board() == nil {
		errors.WriteHTTP(w, errors.New("CO_CFG101").WithDetail("board service is not wired"))
		return core.APIIdentity{}, false
	}
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	bearer := ""
	if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
		bearer = strings.TrimSpace(authHeader[7:])
	}
	if bearer == "" {
		if ch, err := errors.WWWAuthenticateMissingToken(r.Host, errors.ProfileBoard); err == nil {
			w.Header().Set("WWW-Authenticate", ch)
		}
		errors.WriteHTTP(w, errors.New("SV_OAU201").WithDetail("access token is missing"))
		return core.APIIdentity{}, false
	}
	ident, e := h.core.AuthenticateBoard(r.Context(), bearer, r.Header.Get("DPoP"), r.Method, requestURL(r))
	if e != nil {
		switch e.Code {
		case "SV_OAU201", "SV_OAU202", "SV_OAU206", "SV_OAU208", "SV_OAU203", "SV_OAU204", "SV_OAU205":
			if ch, err := errors.WWWAuthenticateInvalidToken(r.Host, errors.ProfileBoard); err == nil {
				w.Header().Set("WWW-Authenticate", ch)
			}
		}
		writeBoardError(w, e)
		return core.APIIdentity{}, false
	}
	return ident, true
}

// writeBoardError writes a typed error; a 429 BO_SYS501 also carries
// Retry-After with the rate-limit window length.
func writeBoardError(w http.ResponseWriter, e *errors.Error) {
	if e == nil {
		httpapi.WriteCode(w, "SV_SYS902")
		return
	}
	if e.Code == "BO_SYS501" {
		w.Header().Set("Retry-After", strconv.FormatInt(board.RateWindowSec, 10))
	}
	httpapi.WriteError(w, e)
}

// readJSONBody reads a bounded JSON body. Oversized bodies are 413 BO_REQ501;
// a wrong Content-Type is 415 SV_REQ103.
func readJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, bool) {
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	if ct != "application/json" {
		writeBoardError(w, errors.New("SV_REQ103").WithDetail("Content-Type must be application/json"))
		return nil, false
	}
	if r.Body == nil {
		writeBoardError(w, errors.New("SV_REQ101").WithDetail("request body is required"))
		return nil, false
	}
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var mbe *http.MaxBytesError
		if stderrors.As(err, &mbe) {
			writeBoardError(w, errors.New("BO_REQ501").WithDetail("request body exceeds the size limit"))
			return nil, false
		}
		writeBoardError(w, errors.New("SV_REQ101").WithDetail("request body could not be read"))
		return nil, false
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		writeBoardError(w, errors.New("SV_REQ101").WithDetail("request body is required"))
		return nil, false
	}
	return body, true
}

func decodeStrict(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return stderrors.New("trailing data")
	}
	return nil
}

func parseLimit(r *http.Request) (int, bool, *errors.Error) {
	raw, present := r.URL.Query()["limit"]
	if !present {
		return 0, true, nil
	}
	s := ""
	if len(raw) > 0 {
		s = strings.TrimSpace(raw[0])
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > board.MaxListLimit {
		return 0, false, errors.New("SV_REQ102").WithDetail("limit must be an integer 1..200")
	}
	return n, true, nil
}

// ---------------------------------------------------------------- schema

func (h *handler) handleSchema(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	view, e := h.core.Board().GetSchema(r.Context(), ident.PrincipalID)
	if e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- threads

func (h *handler) handleThreadsList(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	limit, ok, e := parseLimit(r)
	if e != nil {
		writeBoardError(w, e)
		return
	}
	_ = ok
	threads, e := h.core.Board().ListThreads(r.Context(), ident.PrincipalID, limit)
	if e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"threads": threads})
}

func (h *handler) handleThreadCreate(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	body, ok := readJSONBody(w, r, maxBoardJSONBodyBytes)
	if !ok {
		return
	}
	var in board.CreateThreadInput
	if err := decodeStrict(body, &in); err != nil {
		writeBoardError(w, errors.New("SV_REQ101").WithDetail("request body is not valid JSON"))
		return
	}
	t, e := h.core.Board().CreateThread(r.Context(), ident.PrincipalID, in)
	if e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, t)
}

func (h *handler) handleThreadGet(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	d, e := h.core.Board().GetThread(r.Context(), ident.PrincipalID, r.PathValue("id"))
	if e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, d)
}

func (h *handler) handleThreadPatch(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	body, ok := readJSONBody(w, r, maxBoardJSONBodyBytes)
	if !ok {
		return
	}
	var in board.UpdateThreadInput
	if err := decodeStrict(body, &in); err != nil {
		writeBoardError(w, errors.New("SV_REQ101").WithDetail("request body is not valid JSON"))
		return
	}
	t, e := h.core.Board().UpdateThread(r.Context(), ident.PrincipalID, r.PathValue("id"), in)
	if e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, t)
}

func (h *handler) handleThreadDelete(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if e := h.core.Board().DeleteThread(r.Context(), ident.PrincipalID, id); e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}

// ---------------------------------------------------------------- posts

func (h *handler) handlePostCreate(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	body, ok := readJSONBody(w, r, maxBoardJSONBodyBytes)
	if !ok {
		return
	}
	var in board.CreatePostInput
	if err := decodeStrict(body, &in); err != nil {
		writeBoardError(w, errors.New("SV_REQ101").WithDetail("request body is not valid JSON"))
		return
	}
	p, e := h.core.Board().CreatePost(r.Context(), ident.PrincipalID, r.PathValue("id"), in)
	if e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, p)
}

func (h *handler) handlePostDelete(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if e := h.core.Board().DeletePost(r.Context(), ident.PrincipalID, id); e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}

// ---------------------------------------------------------------- mail

func (h *handler) handleMailList(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	limit, _, e := parseLimit(r)
	if e != nil {
		writeBoardError(w, e)
		return
	}
	msgs, e := h.core.Board().ListMail(r.Context(), ident.PrincipalID, limit)
	if e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

func (h *handler) handleMailSend(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	body, ok := readJSONBody(w, r, maxBoardJSONBodyBytes)
	if !ok {
		return
	}
	var in board.SendMailInput
	if err := decodeStrict(body, &in); err != nil {
		writeBoardError(w, errors.New("SV_REQ101").WithDetail("request body is not valid JSON"))
		return
	}
	m, e := h.core.Board().SendMail(r.Context(), ident.PrincipalID, in)
	if e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, m)
}

func (h *handler) handleMailGet(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	m, e := h.core.Board().GetMail(r.Context(), ident.PrincipalID, r.PathValue("id"))
	if e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, m)
}

func (h *handler) handleMailDelete(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if e := h.core.Board().DeleteMail(r.Context(), ident.PrincipalID, id); e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}

// ---------------------------------------------------------------- attachments

// handleAttachmentUpload accepts multipart/form-data with one "file" (or
// "attachment") part and optional message_id / post_id text fields. The body
// is capped by http.MaxBytesReader and every part is read through an
// io.LimitReader bounded at board.MaxAttachmentBytes; exceeding the limit is
// 413 BO_REQ501.
func (h *handler) handleAttachmentUpload(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "multipart/form-data") {
		writeBoardError(w, errors.New("SV_REQ103").WithDetail("Content-Type must be multipart/form-data"))
		return
	}
	if r.Body == nil {
		writeBoardError(w, errors.New("SV_REQ101").WithDetail("request body is required"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, int64(board.MaxAttachmentBytes)+maxMultipartOverhead)
	mr, err := r.MultipartReader()
	if err != nil {
		writeBoardError(w, errors.New("SV_REQ101").WithDetail("multipart body is invalid"))
		return
	}
	var filename, mimeType string
	var msgID, postID *string
	var content bytes.Buffer
	haveFile := false
	for {
		part, perr := mr.NextPart()
		if perr == io.EOF {
			break
		}
		if perr != nil {
			var mbe *http.MaxBytesError
			if stderrors.As(perr, &mbe) {
				writeBoardError(w, errors.New("BO_REQ501").WithDetail("attachment exceeds the size limit"))
				return
			}
			writeBoardError(w, errors.New("SV_REQ101").WithDetail("multipart body could not be read"))
			return
		}
		name := part.FormName()
		switch name {
		case "file", "attachment":
			if haveFile {
				_ = part.Close()
				writeBoardError(w, errors.New("SV_REQ102").WithDetail("only one file part is allowed"))
				return
			}
			haveFile = true
			filename = part.FileName()
			rawCT := strings.TrimSpace(part.Header.Get("Content-Type"))
			mimeType = strings.TrimSpace(strings.SplitN(rawCT, ";", 2)[0])
			limited := io.LimitReader(part, int64(board.MaxAttachmentBytes)+1)
			_, cerr := io.Copy(&content, limited)
			_ = part.Close()
			if cerr != nil {
				var mbe *http.MaxBytesError
				if stderrors.As(cerr, &mbe) {
					writeBoardError(w, errors.New("BO_REQ501").WithDetail("attachment exceeds the size limit"))
					return
				}
				writeBoardError(w, errors.New("SV_REQ101").WithDetail("attachment content could not be read"))
				return
			}
			if content.Len() > board.MaxAttachmentBytes {
				writeBoardError(w, errors.New("BO_REQ501").WithDetail("attachment exceeds the size limit"))
				return
			}
		case "message_id", "post_id":
			var field bytes.Buffer
			if _, cerr := io.Copy(&field, io.LimitReader(part, maxMultipartFieldsSize+1)); cerr != nil {
				_ = part.Close()
				writeBoardError(w, errors.New("SV_REQ101").WithDetail("form field could not be read"))
				return
			}
			_ = part.Close()
			if field.Len() > maxMultipartFieldsSize {
				writeBoardError(w, errors.New("SV_REQ102").WithDetail("form field is too large"))
				return
			}
			v := strings.TrimSpace(field.String())
			if v != "" {
				if name == "message_id" {
					msgID = &v
				} else {
					postID = &v
				}
			}
		default:
			// Ignore unknown small fields (consumed and discarded, bounded).
			_, _ = io.Copy(io.Discard, io.LimitReader(part, maxMultipartFieldsSize))
			_ = part.Close()
		}
	}
	if !haveFile || content.Len() == 0 {
		writeBoardError(w, errors.New("SV_REQ101").WithDetail("a file part is required"))
		return
	}
	att, e := h.core.Board().UploadAttachment(r.Context(), ident.PrincipalID, board.UploadAttachmentInput{
		OwnerID:   ident.PrincipalID,
		Filename:  filename,
		MimeType:  mimeType,
		Size:      int64(content.Len()),
		MessageID: msgID,
		PostID:    postID,
		Content:   bytes.NewReader(content.Bytes()),
	})
	if e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, att)
}

func safeDispositionFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' || r == '/' {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if out == "" {
		return "attachment"
	}
	return out
}

func (h *handler) handleAttachmentGet(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if strings.TrimSpace(r.URL.Query().Get("download")) == "1" {
		meta, data, e := h.core.Board().OpenAttachment(r.Context(), ident.PrincipalID, id)
		if e != nil {
			writeBoardError(w, e)
			return
		}
		hdr := w.Header()
		hdr.Set("Content-Type", meta.MimeType)
		hdr.Set("Content-Disposition", "attachment; filename=\""+safeDispositionFilename(meta.Filename)+"\"")
		hdr.Set("Content-Security-Policy", "sandbox")
		hdr.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
		return
	}
	meta, e := h.core.Board().GetAttachment(r.Context(), ident.PrincipalID, id)
	if e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, meta)
}

func (h *handler) handleAttachmentDelete(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if e := h.core.Board().DeleteAttachment(r.Context(), ident.PrincipalID, id); e != nil {
		writeBoardError(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}
