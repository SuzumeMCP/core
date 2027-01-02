// Package nodev0 is the L4 HTTP entry for /node/v0/* (SNP v0.2.0, PR-10):
// pairing (pair / reveal / status), keys (GET and dual-signed PUT), e2ee
// negotiation, ping and heartbeat.
//
// Every route except POST /node/v0/pair requires an RFC 9421 HTTP Message
// Signature (ecdsa-p256-sha256, raw r||s, tag "suzume-node") with the
// mandatory components, Content-Digest (RFC 9530) and single-use nonce
// enforced by internal/snp. The pre-signature body limit is applied by the
// httpapi middleware before any signature work. Every response, including
// errors and 204, is signed with the active server_key and binds the request
// signature ("signature";req;key="sig1") when the request was signed.
package nodev0

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
)

// Route paths (SNP v0.2.0 §2, base path /node/v0).
const (
	PathPair       = "/node/v0/pair"
	PathPairReveal = "/node/v0/pair/{id}/reveal"
	PathPairStatus = "/node/v0/pair/{id}"
	PathKeys       = "/node/v0/keys"
	PathE2EE       = "/node/v0/e2ee"
	PathPing       = "/node/v0/ping"
	PathHeartbeat  = "/node/v0/heartbeat"
	// PairBodyMaxBytes is the 4 KiB pre-signature cap on POST /pair bodies.
	PairBodyMaxBytes int64 = 4096
	// MaxPingNonceChars bounds the echoed ping nonce.
	MaxPingNonceChars = 128
)

// Options configures Register.
type Options struct {
	// Nodes is the required Node domain service.
	Nodes *nodes.Service
	// Jobs is the PR-12 job queue service. When nil the /node/v0/jobs* routes
	// are not registered (PR-10/11 wiring only).
	Jobs *jobs.Service
	// Clock is the time source for signature freshness (default real clock).
	Clock platform.Clock
	// Logger receives non-secret access diagnostics.
	Logger *slog.Logger
	// ExpectedAuthority is the configured base_url authority (host[:port]);
	// when empty the request Host is the authority (dev/test default).
	ExpectedAuthority string
	// PreSignatureBodyMax is the pre-signature body cap for signed /node/v0
	// routes (default config.DefaultPreSignatureBodyMaxBytes = 64 KiB).
	PreSignatureBodyMax int64
	// MaxNonceRecords overrides snp.DefaultMaxNonces.
	MaxNonceRecords int
	// ReceiveTimeout is the receive read deadline of the streaming routes
	// PUT /node/v0/jobs/{id}/content and POST /node/v0/jobs/{id}/live.
	// Non-positive means httpapi.DefaultReceiveTimeout (60s); a body still
	// being sent when the deadline fires answers a signed 408 NP_TRN102.
	// Tests inject a short value.
	ReceiveTimeout time.Duration
}

type service struct {
	nodes          *nodes.Service
	jobs           *jobs.Service
	clock          platform.Clock
	log            *slog.Logger
	authority      string
	bodyMax        int64
	maxNonces      int
	pollWaitSec    int
	receiveTimeout time.Duration
}

// Register adds the PR-10 /node/v0 routes to r.
func Register(r *httpapi.Router, opts Options) error {
	if r == nil || opts.Nodes == nil {
		return errors.New("nodev0: router and nodes service are required")
	}
	s := &service{
		nodes:          opts.Nodes,
		jobs:           opts.Jobs,
		clock:          opts.Clock,
		log:            opts.Logger,
		authority:      strings.TrimSpace(opts.ExpectedAuthority),
		bodyMax:        opts.PreSignatureBodyMax,
		maxNonces:      opts.MaxNonceRecords,
		pollWaitSec:    nodes.DefaultPollWaitSec,
		receiveTimeout: opts.ReceiveTimeout,
	}
	if s.clock == nil {
		s.clock = platform.RealClock{}
	}
	if s.bodyMax <= 0 {
		s.bodyMax = config.DefaultPreSignatureBodyMaxBytes
	}
	if s.bodyMax > config.MaxPreSignatureBodyMaxBytes {
		s.bodyMax = config.MaxPreSignatureBodyMaxBytes
	}
	r.HandleFunc(http.MethodPost, PathPair, s.handlePair)
	r.HandleFunc(http.MethodPost, PathPairReveal, s.handleReveal)
	r.HandleFunc(http.MethodGet, PathPairStatus, s.handlePairStatus)
	r.HandleFunc(http.MethodGet, PathKeys, s.handleGetKeys)
	r.HandleFunc(http.MethodPut, PathKeys, s.handlePutKeys)
	r.HandleFunc(http.MethodGet, PathE2EE, s.handleGetE2EE)
	r.HandleFunc(http.MethodPut, PathE2EE, s.handlePutE2EE)
	r.HandleFunc(http.MethodPost, PathPing, s.handlePing)
	r.HandleFunc(http.MethodPost, PathHeartbeat, s.handleHeartbeat)
	// PR-11: manifest declaration/status, Node-originated requests and events.
	r.HandleFunc(http.MethodGet, PathManifest, s.handleGetManifest)
	r.HandleFunc(http.MethodPut, PathManifest, s.handlePutManifest)
	r.HandleFunc(http.MethodPost, PathRequests, s.handlePostRequest)
	r.HandleFunc(http.MethodGet, PathRequest, s.handleGetRequest)
	r.HandleFunc(http.MethodDelete, PathRequest, s.handleDeleteRequest)
	r.HandleFunc(http.MethodPost, PathEvents, s.handlePostEvents)
	// PR-12: job queue, ack, events, result, chunked content and live frames.
	if s.jobs != nil {
		r.HandleFunc(http.MethodGet, PathJobs, s.handleGetJobs)
		r.HandleFunc(http.MethodPost, PathJobAck, s.handleJobAck)
		r.HandleFunc(http.MethodPost, PathJobEvents, s.handleJobEvents)
		r.HandleFunc(http.MethodPost, PathJobResult, s.handleJobResult)
		r.HandleFunc(http.MethodHead, PathJobContent, s.handleJobContentHead)
		r.HandleFunc(http.MethodPut, PathJobContent, s.handleJobContentPut)
		r.HandleFunc(http.MethodGet, PathJobContent, s.handleJobContentGet)
		r.HandleFunc(http.MethodPost, PathJobLive, s.handleJobLive)
	}
	// Middleware-level 413 NP_TRN103 responses under /node/v0 are signed too.
	r.SetErrorSigner(s.signMiddlewareError)
	return nil
}

// signMiddlewareError signs a middleware-generated error response (the
// pre-signature body limit 413) with the active server_key, binding the
// request signature when the request carried one.
func (s *service) signMiddlewareError(r *http.Request, h http.Header, status int, body []byte) bool {
	keyID, priv := s.nodes.ServerKey()
	binding := requestBinding(r)
	h.Set(snp.HeaderContentDigest, snp.ContentDigestSHA256(body))
	return snp.SignResponse(h, snp.ResponseSignInput{
		Status: status, Body: body, ServerKeyID: keyID, ServerKey: priv, Request: binding, Now: s.now(),
	}) == nil
}

func (s *service) now() time.Time { return s.clock.Now().UTC() }

// readBounded reads at most limit bytes of the request body. A declared
// Content-Length above the limit or a body that exceeds it is NP_TRN103 (413)
// without reading/allocation proportional to the declared size.
func (s *service) readBounded(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, *errors.Error) {
	if r.ContentLength > limit {
		return nil, errors.New("NP_TRN103").WithDetail("request body limit is " + strconv.FormatInt(limit, 10) + " bytes")
	}
	if r.Body == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		if httpapi.IsBodyTooLarge(err) {
			return nil, errors.New("NP_TRN103").WithDetail("request body limit is " + strconv.FormatInt(limit, 10) + " bytes")
		}
		return nil, errors.New("NP_TRN101").WithDetail("request body could not be read")
	}
	if int64(len(data)) > limit {
		return nil, errors.New("NP_TRN103").WithDetail("request body limit is " + strconv.FormatInt(limit, 10) + " bytes")
	}
	return data, nil
}

// requestBinding extracts the sig1 signature bytes from the request so the
// response can bind them via "signature";req;key="sig1". It returns nil when
// the request carried no parseable sig1 (unsigned POST /pair or malformed).
func requestBinding(r *http.Request) *snp.ResponseBinding {
	sigs, e := snp.ParseSignatureHeader(r.Header.Get(snp.HeaderSignature))
	if e != nil {
		return nil
	}
	raw, ok := sigs["sig1"]
	if !ok || len(raw) == 0 {
		return nil
	}
	return &snp.ResponseBinding{Label: "sig1", Signature: raw}
}

// writeResponse writes (optionally encrypted) body bytes with a redundant
// Content-Digest header and an RFC 9421 response signature from the active
// server_key.
func (s *service) writeResponse(w http.ResponseWriter, r *http.Request, status int, contentType string, body []byte, binding *snp.ResponseBinding, nodeE2EEHeader string) {
	s.writeResponseExtra(w, r, status, contentType, body, binding, nodeE2EEHeader, nil)
}

// writeResponseExtra is writeResponse with additional response headers (for
// example Node-Offset, Node-Range, Retry-After) that are covered by the
// response signature when they are part of the SNP response component list.
func (s *service) writeResponseExtra(w http.ResponseWriter, r *http.Request, status int, contentType string, body []byte, binding *snp.ResponseBinding, nodeE2EEHeader string, extra http.Header) {
	keyID, priv := s.nodes.ServerKey()
	h := http.Header{}
	for k, vs := range extra {
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	h.Set("Cache-Control", "no-transform")
	if nodeE2EEHeader != "" {
		h.Set(snp.HeaderNodeE2EE, nodeE2EEHeader)
	}
	if status != http.StatusNoContent {
		if contentType != "" {
			h.Set("Content-Type", contentType)
		}
		h.Set(snp.HeaderContentDigest, snp.ContentDigestSHA256(body))
	}
	if e := snp.SignResponse(h, snp.ResponseSignInput{
		Status: status, Body: body, ServerKeyID: keyID, ServerKey: priv, Request: binding, Now: s.now(),
	}); e != nil {
		// Signing failure is an internal error; never emit an unsigned body.
		writeUnsignedInternal(w)
		return
	}
	for k, vs := range h {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if r != nil && r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func writeUnsignedInternal(w http.ResponseWriter) {
	w.Header().Set("Content-Type", httpapi.ContentTypeJSON)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusInternalServerError)
	body, err := errors.MarshalSNPEnvelope(errors.New("NP_SYS803"))
	if err != nil {
		// *errors.Error contains only strings, ints and bools, so this cannot
		// happen; keep a minimal SNP §11 envelope fallback instead of panicking.
		body = []byte(`{"error":{"code":"SYS803","name":"INTERNAL_ERROR","retryable":true}}` + "\n")
	}
	_, _ = w.Write(body)
}

// writeError sends a signed JSON error response. Errors are always plaintext
// so a peer that failed negotiation or authentication can read the code.
// The body is the SNP v0.2.0 §11 error envelope with the bare SNP code (no
// "NP_" namespace prefix); this conversion happens only at the /node/v0
// boundary and never changes the flat Server error format of other entries.
func (s *service) writeError(w http.ResponseWriter, r *http.Request, e *errors.Error, binding *snp.ResponseBinding) {
	s.writeErrorExtra(w, r, e, binding, nil)
}

// writeErrorExtra is writeError with additional signed response headers
// (Node-Offset on 416 DAT602, Retry-After on 429 SYS801).
func (s *service) writeErrorExtra(w http.ResponseWriter, r *http.Request, e *errors.Error, binding *snp.ResponseBinding, extra http.Header) {
	if e == nil {
		e = errors.New("NP_SYS803")
	}
	body, err := errors.MarshalSNPEnvelope(e)
	if err != nil {
		writeUnsignedInternal(w)
		return
	}
	status := e.HTTPStatus
	if status < 100 || status > 599 {
		status = http.StatusInternalServerError
	}
	s.writeResponseExtra(w, r, status, httpapi.ContentTypeJSON, body, binding, "", extra)
}

// writeJSON marshals v and writes it as a signed JSON response.
func (s *service) writeJSON(w http.ResponseWriter, r *http.Request, status int, v any, binding *snp.ResponseBinding) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(true)
	if err := enc.Encode(v); err != nil {
		s.writeError(w, r, errors.New("NP_SYS803"), binding)
		return
	}
	s.writeResponse(w, r, status, httpapi.ContentTypeJSON, buf.Bytes(), binding, "")
}

// authResult is the outcome of authenticating a signed request.
type authResult struct {
	NodeID    string
	Signature *snp.SignedRequest
}

// nodeAuth authenticates an ordinary node request (keys/e2ee/ping/heartbeat):
// RFC 9421 signature with the active node_key, mandatory components, digest,
// clock skew, single-use nonce, Node-Protocol acceptance.
func (s *service) nodeAuth(w http.ResponseWriter, r *http.Request, body []byte) (*authResult, *snp.ResponseBinding, bool) {
	ctx := r.Context()
	binding := requestBinding(r)
	now := s.now()
	var nodeID string
	keyFor := func(_ *http.Request, keyID string) (*ecdsa.PublicKey, *errors.Error) {
		id, pub, e := s.nodes.NodeIdentityForKey(ctx, keyID)
		if e != nil {
			return nil, e
		}
		nodeID = id
		return pub, nil
	}
	sr, e := snp.VerifyRequest(r, body, now, s.effectiveAuthority(r), keyFor)
	if e != nil {
		s.writeError(w, r, e, binding)
		return nil, binding, false
	}
	if e := snp.CheckNonce(ctx, s.nodes, snp.NonceKindSNP, sr.KeyID, sr.Nonce, time.Unix(sr.Created, 0), now, s.maxNonces); e != nil {
		s.writeError(w, r, e, binding)
		return nil, binding, false
	}
	if e := s.nodes.AcceptNodeProtocol(ctx, nodeID, r.Header.Get("Node-Protocol")); e != nil {
		s.writeError(w, r, e, binding)
		return nil, binding, false
	}
	return &authResult{NodeID: nodeID, Signature: sr}, binding, true
}

// effectiveAuthority returns the configured base_url authority or, when
// unconfigured, the request Host.
func (s *service) effectiveAuthority(r *http.Request) string {
	if s.authority != "" {
		return s.authority
	}
	return r.Host
}

// decodeJSON decodes a bounded JSON body ignoring unknown fields.
func decodeJSON(body []byte, v any) *errors.Error {
	if len(bytes.TrimSpace(body)) == 0 {
		return errors.New("NP_TRN101").WithDetail("request body is required")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(v); err != nil {
		return errors.New("NP_TRN101").WithDetail("request body is not valid JSON")
	}
	if dec.More() {
		return errors.New("NP_TRN101").WithDetail("request body has trailing data")
	}
	return nil
}
