package nodev0

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
)

type pairRequestJSON struct {
	Name             string   `json:"name"`
	Platform         string   `json:"platform"`
	Software         string   `json:"software"`
	ProtocolVersions []string `json:"protocol_versions"`
	Host             string   `json:"host"`
	Tags             []string `json:"tags"`
	NodeCommit       string   `json:"node_commit"`
}

// handlePair implements POST /node/v0/pair (Setup; request unsigned).
func (s *service) handlePair(w http.ResponseWriter, r *http.Request) {
	binding := requestBinding(r)
	body, e := s.readBounded(w, r, PairBodyMaxBytes)
	if e != nil {
		s.writeError(w, r, e, binding)
		return
	}
	var req pairRequestJSON
	if e := decodeJSON(body, &req); e != nil {
		s.writeError(w, r, e, binding)
		return
	}
	resp, pe := s.nodes.Pair(r.Context(), nodes.PairRequest{
		Name: req.Name, Platform: req.Platform, Software: req.Software, Host: req.Host,
		ProtocolVersions: req.ProtocolVersions, Tags: req.Tags, NodeCommit: req.NodeCommit,
	})
	if pe != nil {
		s.writeError(w, r, pe, binding)
		return
	}
	// The 201 is self-signed with the server_key carried in this body and has
	// no "signature";req binding because the POST /pair request is unsigned.
	s.writeJSON(w, r, http.StatusCreated, resp, nil)
}

type revealRequestJSON struct {
	NodeKey   *svcrypto.JWK `json:"node_key"`
	NodeNonce string        `json:"node_nonce"`
}

func validPairingID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	return platform.ValidateID(platform.PrefixPairing, id) == nil
}

// handleReveal implements POST /node/v0/pair/{id}/reveal (Setup). The request
// must be signed with the NEW node_key carried in the body.
func (s *service) handleReveal(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	binding := requestBinding(r)
	id := r.PathValue("id")
	if !validPairingID(id) {
		s.writeError(w, r, errors.New("NP_AUT206").WithDetail("pairing is expired or unknown"), binding)
		return
	}
	body, e := s.readBounded(w, r, s.bodyMax)
	if e != nil {
		s.writeError(w, r, e, binding)
		return
	}
	var req revealRequestJSON
	if e := decodeJSON(body, &req); e != nil {
		s.writeError(w, r, e, binding)
		return
	}
	if req.NodeKey == nil {
		s.writeError(w, r, errors.New("NP_TRN101").WithDetail("node_key is required"), binding)
		return
	}
	if err := req.NodeKey.Validate(); err != nil {
		s.writeError(w, r, errors.New("NP_TRN101").WithDetail("node_key is not a valid P-256 JWK"), binding)
		return
	}
	pub, perr := req.NodeKey.PublicKey()
	if perr != nil {
		s.writeError(w, r, errors.New("NP_TRN101").WithDetail("node_key is not a valid P-256 JWK"), binding)
		return
	}
	thumb, terr := req.NodeKey.Thumbprint()
	if terr != nil {
		s.writeError(w, r, errors.New("NP_TRN101").WithDetail("node_key thumbprint failed"), binding)
		return
	}
	now := s.now()
	keyFor := func(_ *http.Request, keyID string) (*ecdsa.PublicKey, *errors.Error) {
		if keyID != thumb {
			return nil, nil // unknown keyid -> 401 NP_AUT201
		}
		return pub, nil
	}
	sr, ve := snp.VerifyRequest(r, body, now, s.effectiveAuthority(r), keyFor)
	if ve != nil {
		s.writeError(w, r, ve, binding)
		return
	}
	if ne := snp.CheckNonce(ctx, s.nodes, snp.NonceKindSNP, sr.KeyID, sr.Nonce, time.Unix(sr.Created, 0), now, s.maxNonces); ne != nil {
		s.writeError(w, r, ne, binding)
		return
	}
	if re := s.nodes.Reveal(ctx, id, *req.NodeKey, req.NodeNonce); re != nil {
		s.writeError(w, r, re, binding)
		return
	}
	s.writeResponse(w, r, http.StatusNoContent, "", nil, binding, "")
}

type pingRequestJSON struct {
	Nonce string `json:"nonce"`
}

type pingResponseJSON struct {
	Nonce      string `json:"nonce"`
	ServerTime string `json:"server_time"`
}

func validPingNonce(s string) bool {
	if len(s) == 0 || len(s) > MaxPingNonceChars {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
		default:
			return false
		}
	}
	return true
}

// handlePing implements POST /node/v0/ping (Setup). Only a validated,
// restricted-ASCII nonce is echoed back (never an arbitrary caller string).
func (s *service) handlePing(w http.ResponseWriter, r *http.Request) {
	body, e := s.readBounded(w, r, s.bodyMax)
	if e != nil {
		s.writeError(w, r, e, requestBinding(r))
		return
	}
	auth, binding, ok := s.nodeAuth(w, r, body)
	if !ok {
		return
	}
	_ = auth
	var req pingRequestJSON
	if e := decodeJSON(body, &req); e != nil {
		s.writeError(w, r, e, binding)
		return
	}
	if !validPingNonce(req.Nonce) {
		s.writeError(w, r, errors.New("NP_TRN101").WithDetail("nonce is required and must be 1..128 characters of [A-Za-z0-9._~-]"), binding)
		return
	}
	s.writeJSON(w, r, http.StatusOK, pingResponseJSON{Nonce: req.Nonce, ServerTime: s.now().Format(time.RFC3339)}, binding)
}

// handleGetKeys implements GET /node/v0/keys (Setup).
func (s *service) handleGetKeys(w http.ResponseWriter, r *http.Request) {
	auth, binding, ok := s.nodeAuth(w, r, nil)
	if !ok {
		return
	}
	_ = auth
	s.writeJSON(w, r, http.StatusOK, s.nodes.KeysInfo(), binding)
}

type putKeysRequestJSON struct {
	NodeKey *svcrypto.JWK `json:"node_key"`
}

// handlePutKeys implements PUT /node/v0/keys (Setup): dual-signed by the old
// node_key (sig1) and the new node_key (sig2), each with its own nonce.
func (s *service) handlePutKeys(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	binding := requestBinding(r)
	body, e := s.readBounded(w, r, s.bodyMax)
	if e != nil {
		s.writeError(w, r, e, binding)
		return
	}
	var req putKeysRequestJSON
	if e := decodeJSON(body, &req); e != nil {
		s.writeError(w, r, e, binding)
		return
	}
	if req.NodeKey == nil || req.NodeKey.Validate() != nil {
		s.writeError(w, r, errors.New("NP_TRN101").WithDetail("node_key is required and must be a valid P-256 JWK"), binding)
		return
	}
	newPub, perr := req.NodeKey.PublicKey()
	if perr != nil {
		s.writeError(w, r, errors.New("NP_TRN101").WithDetail("node_key is not a valid P-256 JWK"), binding)
		return
	}
	newThumb, terr := req.NodeKey.Thumbprint()
	if terr != nil {
		s.writeError(w, r, errors.New("NP_TRN101").WithDetail("node_key thumbprint failed"), binding)
		return
	}
	input, pe := snp.ParseSignatureInput(r.Header.Get(snp.HeaderSignatureInput))
	if pe != nil {
		s.writeError(w, r, pe, binding)
		return
	}
	sigs, se := snp.ParseSignatureHeader(r.Header.Get(snp.HeaderSignature))
	if se != nil {
		s.writeError(w, r, se, binding)
		return
	}
	if len(input.Signatures) != 2 || len(sigs) != 2 {
		s.writeError(w, r, errors.New("NP_AUT202").WithDetail("PUT /keys requires exactly two signatures (sig1 old key, sig2 new key)"), binding)
		return
	}
	byLabel := map[string]snp.ParsedSignature{}
	for _, sig := range input.Signatures {
		byLabel[sig.Label] = sig
	}
	sig1, ok1 := byLabel["sig1"]
	sig2, ok2 := byLabel["sig2"]
	raw1, rok1 := sigs["sig1"]
	raw2, rok2 := sigs["sig2"]
	if !ok1 || !ok2 || !rok1 || !rok2 {
		s.writeError(w, r, errors.New("NP_AUT202").WithDetail("PUT /keys requires labels sig1 and sig2"), binding)
		return
	}
	if len(raw1) != 64 || len(raw2) != 64 {
		s.writeError(w, r, errors.New("NP_AUT202").WithDetail("signatures must be raw r||s (64 bytes); DER is rejected"), binding)
		return
	}
	if sig1.KeyID == "" || raw2 == nil {
		s.writeError(w, r, errors.New("NP_AUT201").WithDetail("sig1 keyid is required"), binding)
		return
	}
	// sig1 must be the old active node key; sig2 must be the new node_key.
	nodeID, oldPub, ie := s.nodes.NodeIdentityForKey(ctx, sig1.KeyID)
	if ie != nil {
		s.writeError(w, r, ie, binding)
		return
	}
	if sig2.KeyID != newThumb {
		s.writeError(w, r, errors.New("NP_AUT202").WithDetail("sig2 keyid must be the thumbprint of the new node_key"), binding)
		return
	}
	now := s.now()
	auth1 := snp.RequestAuth{Now: now, ExpectedAuthority: s.effectiveAuthority(r), KeyID: sig1.KeyID, PublicKey: oldPub}
	if ve := snp.VerifyRequestSignature(r, body, sig1, raw1, auth1); ve != nil {
		s.writeError(w, r, ve, binding)
		return
	}
	auth2 := snp.RequestAuth{Now: now, ExpectedAuthority: s.effectiveAuthority(r), KeyID: sig2.KeyID, PublicKey: newPub}
	if ve := snp.VerifyRequestSignature(r, body, sig2, raw2, auth2); ve != nil {
		s.writeError(w, r, ve, binding)
		return
	}
	// Independent nonces per keyid: a replay on either signature is AUT203.
	if ne := snp.CheckNonce(ctx, s.nodes, snp.NonceKindSNP, sig1.KeyID, sig1.Nonce, time.Unix(sig1.Created, 0), now, s.maxNonces); ne != nil {
		s.writeError(w, r, ne, binding)
		return
	}
	if ne := snp.CheckNonce(ctx, s.nodes, snp.NonceKindSNP, sig2.KeyID, sig2.Nonce, time.Unix(sig2.Created, 0), now, s.maxNonces); ne != nil {
		s.writeError(w, r, ne, binding)
		return
	}
	if ae := s.nodes.AcceptNodeProtocol(ctx, nodeID, r.Header.Get("Node-Protocol")); ae != nil {
		s.writeError(w, r, ae, binding)
		return
	}
	if re := s.nodes.RotateNodeKey(ctx, nodeID, sig1.KeyID, *req.NodeKey); re != nil {
		s.writeError(w, r, re, binding)
		return
	}
	// The 204 binds the old key's signature sig1 and is signed by the active
	// server_key.
	s.writeResponse(w, r, http.StatusNoContent, "", nil, &snp.ResponseBinding{Label: "sig1", Signature: raw1}, "")
}

// handleGetE2EE implements GET /node/v0/e2ee (Setup).
func (s *service) handleGetE2EE(w http.ResponseWriter, r *http.Request) {
	auth, binding, ok := s.nodeAuth(w, r, nil)
	if !ok {
		return
	}
	resp, e := s.nodes.GetE2EE(r.Context(), auth.NodeID)
	if e != nil {
		s.writeError(w, r, e, binding)
		return
	}
	s.writeJSON(w, r, http.StatusOK, resp, binding)
}

// handlePutE2EE implements PUT /node/v0/e2ee (Setup).
func (s *service) handlePutE2EE(w http.ResponseWriter, r *http.Request) {
	body, e := s.readBounded(w, r, s.bodyMax)
	if e != nil {
		s.writeError(w, r, e, requestBinding(r))
		return
	}
	auth, binding, ok := s.nodeAuth(w, r, body)
	if !ok {
		return
	}
	var req nodes.E2EEPutRequest
	if e := decodeJSON(body, &req); e != nil {
		s.writeError(w, r, e, binding)
		return
	}
	resp, pe := s.nodes.PutE2EE(r.Context(), auth.NodeID, req)
	if pe != nil {
		s.writeError(w, r, pe, binding)
		return
	}
	s.writeJSON(w, r, http.StatusOK, resp, binding)
}

type pairStatusWait struct {
	seconds int
}

// parseWait parses ?wait=<sec>: a non-integer or negative value is 400
// NP_TRN101; values above poll_wait_sec are clamped (not an error).
func (s *service) parseWait(raw string) (int, *errors.Error) {
	if raw == "" {
		return 0, nil
	}
	if len(raw) > 6 {
		return 0, errors.New("NP_TRN101").WithDetail("wait must be a non-negative integer")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errors.New("NP_TRN101").WithDetail("wait must be a non-negative integer")
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, errors.New("NP_TRN101").WithDetail("wait must be a non-negative integer")
	}
	if n > s.pollWaitSec {
		n = s.pollWaitSec
	}
	return n, nil
}

// handlePairStatus implements GET /node/v0/pair/{id} (Setup, node_key signed).
func (s *service) handlePairStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	binding := requestBinding(r)
	id := r.PathValue("id")
	if !validPairingID(id) {
		s.writeError(w, r, errors.New("NP_AUT206").WithDetail("pairing is expired or unknown"), binding)
		return
	}
	wait, we := s.parseWait(r.URL.Query().Get("wait"))
	if we != nil {
		s.writeError(w, r, we, binding)
		return
	}
	now := s.now()
	keyFor := func(_ *http.Request, keyID string) (*ecdsa.PublicKey, *errors.Error) {
		pub, e := s.nodes.PairingKey(ctx, id, keyID)
		if e != nil {
			return nil, e
		}
		return pub, nil
	}
	sr, ve := snp.VerifyRequest(r, nil, now, s.effectiveAuthority(r), keyFor)
	if ve != nil {
		s.writeError(w, r, ve, binding)
		return
	}
	if ne := snp.CheckNonce(ctx, s.nodes, snp.NonceKindSNP, sr.KeyID, sr.Nonce, time.Unix(sr.Created, 0), now, s.maxNonces); ne != nil {
		s.writeError(w, r, ne, binding)
		return
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	for {
		st, pe := s.nodes.Poll(ctx, id)
		if pe != nil {
			s.writeError(w, r, pe, binding)
			return
		}
		if st.Status != "pending" || wait == 0 || time.Now().After(deadline) {
			s.writeJSON(w, r, http.StatusOK, st, binding)
			return
		}
		select {
		case <-ctx.Done():
			s.writeJSON(w, r, http.StatusOK, st, binding)
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

type heartbeatRequestJSON struct {
	Stopped      bool            `json:"stopped"`
	ManifestHash string          `json:"manifest_hash"`
	RunningJobs  []string        `json:"running_jobs"`
	Software     string          `json:"software"`
	Platform     string          `json:"platform"`
	Elevated     *bool           `json:"elevated"`
	Features     json.RawMessage `json:"features"`
	Limits       json.RawMessage `json:"limits"`
	Targets      json.RawMessage `json:"targets"`
	Metrics      json.RawMessage `json:"metrics"`
}

func requestPathQuery(r *http.Request) string {
	p := r.URL.EscapedPath()
	if p == "" {
		p = "/"
	}
	if r.URL.RawQuery != "" {
		return p + "?" + r.URL.RawQuery
	}
	return p
}

// handleHeartbeat implements POST /node/v0/heartbeat (Production). When the
// negotiated E2EE mode is e2ee, the request body is decrypted and the
// response body encrypted through the single snp.OpenBody / snp.SealBody
// choke points; plaintext is refused whenever E2EE is required or negotiated.
func (s *service) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	body, e := s.readBounded(w, r, s.bodyMax)
	if e != nil {
		s.writeError(w, r, e, requestBinding(r))
		return
	}
	auth, binding, ok := s.nodeAuth(w, r, body)
	if !ok {
		return
	}
	server, node, keys, privs, pe := s.nodes.PeerStates(ctx, auth.NodeID)
	if pe != nil {
		s.writeError(w, r, pe, binding)
		return
	}
	now := s.now()
	hdrRaw := strings.TrimSpace(r.Header.Get(snp.HeaderNodeE2EE))
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	plain := body
	if hdrRaw != "" || strings.HasPrefix(ct, snp.ContentTypeE2EE) {
		hdr, he := snp.ParseNodeE2EEHeader(hdrRaw)
		if he != nil {
			s.writeError(w, r, he, binding)
			return
		}
		aad := snp.RequestAAD{
			Method: r.Method, Authority: r.Host, PathQuery: requestPathQuery(r),
			SigKeyID: auth.Signature.KeyID, Nonce: auth.Signature.Nonce,
			NodeE2EE: hdrRaw, NodeRange: r.Header.Get("Node-Range"), ContentRange: r.Header.Get("Content-Range"),
		}.Bytes()
		pt, oe := snp.OpenBody(snp.NodeToServer, server, node, keys, privs, hdr.Kid, aad, body, now.Unix())
		if oe != nil {
			s.writeError(w, r, oe, binding)
			return
		}
		plain = pt
	} else {
		aad := snp.RequestAAD{
			Method: r.Method, Authority: r.Host, PathQuery: requestPathQuery(r),
			SigKeyID: auth.Signature.KeyID, Nonce: auth.Signature.Nonce,
			NodeRange: r.Header.Get("Node-Range"), ContentRange: r.Header.Get("Content-Range"),
		}.Bytes()
		pt, oe := snp.OpenBody(snp.NodeToServer, server, node, keys, privs, "", aad, body, now.Unix())
		if oe != nil {
			s.writeError(w, r, oe, binding)
			return
		}
		plain = pt
	}
	var req heartbeatRequestJSON
	if e := decodeJSON(plain, &req); e != nil {
		s.writeError(w, r, e, binding)
		return
	}
	hb, he := s.nodes.Heartbeat(ctx, auth.NodeID, nodes.HeartbeatRequest{
		Stopped: req.Stopped, ManifestHash: req.ManifestHash, RunningJobs: req.RunningJobs,
		Software: req.Software, Platform: req.Platform, Elevated: req.Elevated,
		Features: req.Features, Limits: req.Limits, Targets: req.Targets, Metrics: req.Metrics,
	})
	if he != nil {
		s.writeError(w, r, he, binding)
		return
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if err := enc.Encode(hb); err != nil {
		s.writeError(w, r, errors.New("NP_SYS803"), binding)
		return
	}
	jsonBody := buf.Bytes()
	// Response side: encrypt when the negotiated mode is e2ee.
	neg := snp.Negotiate(server, node)
	if neg.Mode == snp.ModeBlocked {
		code := neg.ErrorCode
		s.writeError(w, r, errors.New(code).WithDetail("E2EE negotiation is blocked"), binding)
		return
	}
	if neg.Mode == snp.ModeE2EE {
		hdrVal := snp.FormatNodeE2EEHeader(keys.NodeKid, "application/json; charset=utf-8")
		aad := snp.ResponseAAD{
			Status: http.StatusOK, Method: http.MethodPost, PathQuery: PathHeartbeat,
			ServerKeyID: s.nodes.ServerKeyID(), RequestNonce: auth.Signature.Nonce, NodeE2EE: hdrVal,
		}.Bytes()
		wire, encrypted, se := snp.SealBody(snp.ServerToNode, server, node, keys, aad, jsonBody)
		if se != nil {
			s.writeError(w, r, se, binding)
			return
		}
		if encrypted {
			s.writeResponse(w, r, http.StatusOK, snp.ContentTypeE2EE, wire, binding, hdrVal)
			return
		}
	}
	s.writeResponse(w, r, http.StatusOK, "application/json; charset=utf-8", jsonBody, binding, "")
}
