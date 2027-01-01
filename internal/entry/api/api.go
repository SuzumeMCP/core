// Package apientry is the L4 entry package for the API Profile:
// /api/v0/uploads* (multipart uploads). GET /api/v0/events lands in PR-14.
//
// Allowed internal imports: L0, core, httpapi.
package apientry

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/platform"
)

// API Profile route paths (plan §3 PR-13 and PR-14).
const (
	PathUploads        = "/api/v0/uploads"
	PathUploadPart     = "/api/v0/uploads/{id}/parts/{n}"
	PathUploadComplete = "/api/v0/uploads/{id}/complete"
	PathUpload         = "/api/v0/uploads/{id}"
	PathEvents         = "/api/v0/events"
)

// maxUploadJSONBytes bounds the POST /api/v0/uploads JSON body.
const maxUploadJSONBytes int64 = 64 * 1024

// Options configures Register.
type Options struct {
	Config *config.Config
	Clock  platform.Clock
	Logger *slog.Logger
	// Core is the shared use-case gateway (auth + upload domain).
	Core *core.App
	// ReceiveTimeout is the receive read deadline of the streaming part
	// upload route (PUT /api/v0/uploads/{id}/parts/{n}). Non-positive means
	// httpapi.DefaultReceiveTimeout (60s); a part body still being sent when
	// the deadline fires answers 408 NP_TRN102. Tests inject a short value.
	ReceiveTimeout time.Duration
}

type handler struct {
	cfg            *config.Config
	core           *core.App
	receiveTimeout time.Duration
}

// Register adds the API Profile upload routes to r:
//
//	POST   /api/v0/uploads                  open a multipart upload session
//	PUT    /api/v0/uploads/{id}/parts/{n}   upload one ordered part
//	POST   /api/v0/uploads/{id}/complete    verify and store the blob in the CAS
//	DELETE /api/v0/uploads/{id}             abort and discard the upload
//
// Every route requires an aud=api OAuth access token or an aud=api principal
// token; when api.uploads_enabled is false every route answers 403 SV_AUT204.
func Register(r *httpapi.Router, opts Options) error {
	if r == nil {
		return errors.NewInvalidConfig("apientry: nil router")
	}
	if opts.Core == nil {
		return errors.NewInvalidConfig("apientry: core app is required")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	h := &handler{cfg: cfg, core: opts.Core, receiveTimeout: opts.ReceiveTimeout}
	r.HandleFunc(http.MethodPost, PathUploads, h.handleCreate)
	r.HandleFunc(http.MethodPut, PathUploadPart, h.handlePutPart)
	r.HandleFunc(http.MethodPost, PathUploadComplete, h.handleComplete)
	r.HandleFunc(http.MethodDelete, PathUpload, h.handleDelete)
	r.HandleFunc(http.MethodGet, PathEvents, h.handleEvents)
	return nil
}

func requestURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + r.URL.RequestURI()
}

// authenticate enforces the uploads feature flag and the API bearer
// credential. It writes the error response itself and returns ok=false on
// failure.
func (h *handler) authenticate(w http.ResponseWriter, r *http.Request) (core.APIIdentity, bool) {
	if !h.cfg.API.UploadsEnabled {
		errors.WriteHTTP(w, errors.New("SV_AUT204").WithDetail("api.uploads_enabled=false"))
		return core.APIIdentity{}, false
	}
	return h.authenticateBearer(w, r)
}

// authenticateBearer verifies an aud=api OAuth access token or principal token
// (DPoP aud=api supported). Missing token answers 401 SV_OAU201 with the API
// WWW-Authenticate challenge.
func (h *handler) authenticateBearer(w http.ResponseWriter, r *http.Request) (core.APIIdentity, bool) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	bearer := ""
	if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
		bearer = strings.TrimSpace(authHeader[7:])
	}
	if bearer == "" {
		if ch, err := errors.WWWAuthenticateMissingToken(r.Host, errors.ProfileAPI); err == nil {
			w.Header().Set("WWW-Authenticate", ch)
		}
		errors.WriteHTTP(w, errors.New("SV_OAU201").WithDetail("access token is missing"))
		return core.APIIdentity{}, false
	}
	ident, e := h.core.AuthenticateAPI(r.Context(), bearer, r.Header.Get("DPoP"), r.Method, requestURL(r))
	if e != nil {
		switch e.Code {
		case "SV_OAU201", "SV_OAU202", "SV_OAU206", "SV_OAU208", "SV_OAU203", "SV_OAU204", "SV_OAU205":
			if ch, err := errors.WWWAuthenticateInvalidToken(r.Host, errors.ProfileAPI); err == nil {
				w.Header().Set("WWW-Authenticate", ch)
			}
		}
		errors.WriteHTTP(w, e)
		return core.APIIdentity{}, false
	}
	return ident, true
}

func (h *handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxUploadJSONBytes))
	if err != nil {
		errors.WriteHTTP(w, errors.New("SV_REQ501").WithDetail("request body is too large"))
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		errors.WriteHTTP(w, errors.New("SV_REQ101").WithDetail("request body is required"))
		return
	}
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	if ct != "application/json" {
		errors.WriteHTTP(w, errors.New("SV_REQ103").WithDetail("Content-Type must be application/json"))
		return
	}
	var in core.UploadCreateParams
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		errors.WriteHTTP(w, errors.New("SV_REQ101").WithDetail("request body is not valid JSON"))
		return
	}
	view, e := h.core.CreateUpload(r.Context(), ident.PrincipalID, in)
	if e != nil {
		errors.WriteHTTP(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, view)
}

func (h *handler) handlePutPart(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 1 {
		errors.WriteHTTP(w, errors.New("SV_REQ102").WithDetail("part number must be a positive integer"))
		return
	}
	var offset *int64
	if raw := strings.TrimSpace(r.Header.Get("Upload-Offset")); raw != "" {
		off, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || off < 0 {
			errors.WriteHTTP(w, errors.New("SV_REQ102").WithDetail("Upload-Offset must be a non-negative integer"))
			return
		}
		offset = &off
	}
	// Receive timeout: the part body must arrive within the read deadline
	// (408 NP_TRN102 when it does not). The deadline is armed after the
	// credential check so authentication itself is never cut short.
	r, finishReceive := httpapi.ArmReceiveDeadline(w, r, h.receiveTimeout)
	timedOut := false
	defer func() { finishReceive(timedOut) }()
	body := &receiveBody{rc: r.Body}
	in := core.UploadPartParams{
		UploadID:      id,
		PartNo:        n,
		Offset:        offset,
		ContentLength: r.ContentLength,
		Body:          body,
	}
	view, e := h.core.PutUploadPart(r.Context(), ident.PrincipalID, in)
	if e != nil {
		if httpapi.IsReceiveTimeout(body.Err()) || httpapi.IsReceiveTimeout(r.Context().Err()) {
			timedOut = true
			errors.WriteHTTP(w, errors.New("NP_TRN102").WithDetail("part body was not received within the read deadline"))
			return
		}
		errors.WriteHTTP(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleComplete(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	res, e := h.core.CompleteUpload(r.Context(), ident.PrincipalID, r.PathValue("id"))
	if e != nil {
		errors.WriteHTTP(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	view, e := h.core.AbortUploadOwned(r.Context(), ident.PrincipalID, r.PathValue("id"))
	if e != nil {
		errors.WriteHTTP(w, e)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// receiveBody wraps a streaming request body and remembers the first non-EOF
// read error. The upload domain reports any body read failure as AP_UPL101, so
// the handler uses Err to tell a receive deadline (os.ErrDeadlineExceeded or a
// net.Error timeout) apart and map it to 408 NP_TRN102 instead.
type receiveBody struct {
	rc  io.Reader
	err error
}

func (b *receiveBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if err != nil && err != io.EOF && b.err == nil {
		b.err = err
	}
	return n, err
}

// Err returns the first non-EOF read error, or nil.
func (b *receiveBody) Err() error { return b.err }
