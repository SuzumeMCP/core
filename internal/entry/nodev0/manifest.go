package nodev0

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
)

// PR-11 Production endpoints: GET/PUT /node/v0/manifest, POST /node/v0/requests,
// GET/DELETE /node/v0/requests/{id}, POST /node/v0/events (SNP v0.2.0 §7, §10).
// They run behind the same RFC 9421 signature verification and E2EE
// middleware as heartbeat: a Production request body is decrypted through the
// single snp.OpenBody choke point and the response is encrypted through
// snp.SealBody when the negotiated mode is e2ee.
const (
	PathManifest = "/node/v0/manifest"
	PathRequests = "/node/v0/requests"
	PathRequest  = "/node/v0/requests/{id}"
	PathEvents   = "/node/v0/events"
)

// e2eeState is the negotiated peer state needed to seal a Production
// response.
type e2eeState struct {
	server snp.PeerState
	node   snp.PeerState
	keys   snp.EnvelopeKeys
	privs  snp.EnvelopePrivateKeys
}

func (s *service) peerStates(ctx context.Context, nodeID string) (*e2eeState, *errors.Error) {
	server, node, keys, privs, pe := s.nodes.PeerStates(ctx, nodeID)
	if pe != nil {
		return nil, pe
	}
	return &e2eeState{server: server, node: node, keys: keys, privs: privs}, nil
}

// openProduction opens the request body of a Production endpoint. When the
// request carries a Node-E2EE header or the E2EE content type the body is
// decrypted with the header kid; otherwise snp.OpenBody enforces the same
// policy matrix for a plaintext body (policy=require and a negotiated e2ee
// mode refuse plaintext with NP_CRP301/302). On failure the signed error
// response has already been written and ok is false.
func (s *service) openProduction(w http.ResponseWriter, r *http.Request, auth *authResult, binding *snp.ResponseBinding, body []byte) (plain []byte, st *e2eeState, ok bool) {
	ctx := r.Context()
	st, pe := s.peerStates(ctx, auth.NodeID)
	if pe != nil {
		s.writeError(w, r, pe, binding)
		return nil, nil, false
	}
	now := s.now()
	hdrRaw := strings.TrimSpace(r.Header.Get(snp.HeaderNodeE2EE))
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if hdrRaw != "" || strings.HasPrefix(ct, snp.ContentTypeE2EE) {
		hdr, he := snp.ParseNodeE2EEHeader(hdrRaw)
		if he != nil {
			s.writeError(w, r, he, binding)
			return nil, nil, false
		}
		aad := snp.RequestAAD{
			Method: r.Method, Authority: r.Host, PathQuery: requestPathQuery(r),
			SigKeyID: auth.Signature.KeyID, Nonce: auth.Signature.Nonce,
			NodeE2EE: hdrRaw, NodeRange: r.Header.Get("Node-Range"), ContentRange: r.Header.Get("Content-Range"),
		}.Bytes()
		pt, oe := snp.OpenBody(snp.NodeToServer, st.server, st.node, st.keys, st.privs, hdr.Kid, aad, body, now.Unix())
		if oe != nil {
			s.writeError(w, r, oe, binding)
			return nil, nil, false
		}
		return pt, st, true
	}
	aad := snp.RequestAAD{
		Method: r.Method, Authority: r.Host, PathQuery: requestPathQuery(r),
		SigKeyID: auth.Signature.KeyID, Nonce: auth.Signature.Nonce,
		NodeRange: r.Header.Get("Node-Range"), ContentRange: r.Header.Get("Content-Range"),
	}.Bytes()
	pt, oe := snp.OpenBody(snp.NodeToServer, st.server, st.node, st.keys, st.privs, "", aad, body, now.Unix())
	if oe != nil {
		s.writeError(w, r, oe, binding)
		return nil, nil, false
	}
	return pt, st, true
}

// writeProductionJSON writes a signed (and, when the negotiated mode is e2ee,
// encrypted) JSON response of a Production endpoint.
func (s *service) writeProductionJSON(w http.ResponseWriter, r *http.Request, st *e2eeState, auth *authResult, binding *snp.ResponseBinding, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if err := enc.Encode(v); err != nil {
		s.writeError(w, r, errors.New("NP_SYS803"), binding)
		return
	}
	jsonBody := buf.Bytes()
	neg := snp.Negotiate(st.server, st.node)
	if neg.Mode == snp.ModeBlocked {
		s.writeError(w, r, errors.New(neg.ErrorCode).WithDetail("E2EE negotiation is blocked"), binding)
		return
	}
	if neg.Mode == snp.ModeE2EE {
		hdrVal := snp.FormatNodeE2EEHeader(st.keys.NodeKid, "application/json; charset=utf-8")
		aad := snp.ResponseAAD{
			Status: status, Method: r.Method, PathQuery: requestPathQuery(r),
			ServerKeyID: s.nodes.ServerKeyID(), RequestNonce: auth.Signature.Nonce, NodeE2EE: hdrVal,
		}.Bytes()
		wire, encrypted, se := snp.SealBody(snp.ServerToNode, st.server, st.node, st.keys, aad, jsonBody)
		if se != nil {
			s.writeError(w, r, se, binding)
			return
		}
		if encrypted {
			s.writeResponse(w, r, status, snp.ContentTypeE2EE, wire, binding, hdrVal)
			return
		}
	}
	s.writeResponse(w, r, status, "application/json; charset=utf-8", jsonBody, binding, "")
}

// handleGetManifest implements GET /node/v0/manifest (Production): the same
// approval status document as the PUT response so a Node can poll without
// re-sending its manifest.
func (s *service) handleGetManifest(w http.ResponseWriter, r *http.Request) {
	auth, binding, ok := s.nodeAuth(w, r, nil)
	if !ok {
		return
	}
	st, pe := s.peerStates(r.Context(), auth.NodeID)
	if pe != nil {
		s.writeError(w, r, pe, binding)
		return
	}
	status, me := s.nodes.ManifestStatus(r.Context(), auth.NodeID)
	if me != nil {
		s.writeError(w, r, me, binding)
		return
	}
	s.writeProductionJSON(w, r, st, auth, binding, http.StatusOK, status)
}

// handlePutManifest implements PUT /node/v0/manifest (Production).
func (s *service) handlePutManifest(w http.ResponseWriter, r *http.Request) {
	body, e := s.readBounded(w, r, s.bodyMax)
	if e != nil {
		s.writeError(w, r, e, requestBinding(r))
		return
	}
	auth, binding, ok := s.nodeAuth(w, r, body)
	if !ok {
		return
	}
	plain, st, ok := s.openProduction(w, r, auth, binding, body)
	if !ok {
		return
	}
	status, pe := s.nodes.ManifestPut(r.Context(), auth.NodeID, plain)
	if pe != nil {
		s.writeError(w, r, pe, binding)
		return
	}
	s.writeProductionJSON(w, r, st, auth, binding, http.StatusOK, status)
}

// handlePostRequest implements POST /node/v0/requests (Production).
func (s *service) handlePostRequest(w http.ResponseWriter, r *http.Request) {
	body, e := s.readBounded(w, r, s.bodyMax)
	if e != nil {
		s.writeError(w, r, e, requestBinding(r))
		return
	}
	auth, binding, ok := s.nodeAuth(w, r, body)
	if !ok {
		return
	}
	plain, st, ok := s.openProduction(w, r, auth, binding, body)
	if !ok {
		return
	}
	req, pe := nodes.ParseNodeRequest(plain)
	if pe != nil {
		s.writeError(w, r, pe, binding)
		return
	}
	resp, ce := s.nodes.CreateNodeRequest(r.Context(), auth.NodeID, req)
	if ce != nil {
		s.writeError(w, r, ce, binding)
		return
	}
	s.writeProductionJSON(w, r, st, auth, binding, http.StatusCreated, resp)
}

func validNodeRequestID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	return platform.ValidateID(platform.PrefixNodeRequest, id) == nil
}

// handleGetRequest implements GET /node/v0/requests/{id}?wait=<sec>
// (Production, long-poll).
func (s *service) handleGetRequest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	auth, binding, ok := s.nodeAuth(w, r, nil)
	if !ok {
		return
	}
	st, pe := s.peerStates(ctx, auth.NodeID)
	if pe != nil {
		s.writeError(w, r, pe, binding)
		return
	}
	id := r.PathValue("id")
	if !validNodeRequestID(id) {
		s.writeError(w, r, errors.New("NP_TRN106").WithDetail("request not found"), binding)
		return
	}
	wait, we := s.parseWait(r.URL.Query().Get("wait"))
	if we != nil {
		s.writeError(w, r, we, binding)
		return
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	for {
		state, qe := s.nodes.PollNodeRequest(ctx, auth.NodeID, id)
		if qe != nil {
			s.writeError(w, r, qe, binding)
			return
		}
		if state.State != "pending" || wait == 0 || time.Now().After(deadline) {
			s.writeProductionJSON(w, r, st, auth, binding, http.StatusOK, state)
			return
		}
		select {
		case <-ctx.Done():
			s.writeProductionJSON(w, r, st, auth, binding, http.StatusOK, state)
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// handleDeleteRequest implements DELETE /node/v0/requests/{id} (Production):
// withdraws a pending request; a terminal request is an idempotent 204.
func (s *service) handleDeleteRequest(w http.ResponseWriter, r *http.Request) {
	auth, binding, ok := s.nodeAuth(w, r, nil)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !validNodeRequestID(id) {
		s.writeError(w, r, errors.New("NP_TRN106").WithDetail("request not found"), binding)
		return
	}
	if de := s.nodes.WithdrawNodeRequest(r.Context(), auth.NodeID, id); de != nil {
		s.writeError(w, r, de, binding)
		return
	}
	s.writeResponse(w, r, http.StatusNoContent, "", nil, binding, "")
}

// handlePostEvents implements POST /node/v0/events (Production): non-job
// notifications, at most 256 per batch, all-or-nothing validation,
// deduplicated by event_id per node.
func (s *service) handlePostEvents(w http.ResponseWriter, r *http.Request) {
	body, e := s.readBounded(w, r, s.bodyMax)
	if e != nil {
		s.writeError(w, r, e, requestBinding(r))
		return
	}
	auth, binding, ok := s.nodeAuth(w, r, body)
	if !ok {
		return
	}
	plain, _, ok := s.openProduction(w, r, auth, binding, body)
	if !ok {
		return
	}
	events, pe := nodes.ParseNodeEvents(plain)
	if pe != nil {
		s.writeError(w, r, pe, binding)
		return
	}
	if re := s.nodes.RecordNodeEvents(r.Context(), auth.NodeID, events); re != nil {
		s.writeError(w, r, re, binding)
		return
	}
	s.writeResponse(w, r, http.StatusNoContent, "", nil, binding, "")
}
