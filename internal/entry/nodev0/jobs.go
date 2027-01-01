package nodev0

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/snp"
)

// PR-12 Production endpoints (SNP v0.2.0 §8, §9):
//
//	GET  /node/v0/jobs                    long-poll delivery, cancellation list
//	POST /node/v0/jobs/{id}/ack           accept or reject a delivered job
//	POST /node/v0/jobs/{id}/events        streamed events batch (<= 256)
//	POST /node/v0/jobs/{id}/result        final job result
//	HEAD/PUT/GET /node/v0/jobs/{id}/content chunked raw binary transfer
//	POST /node/v0/jobs/{id}/live          live screen frames (paced to fps <= 10)
//
// All of them are Production endpoints: RFC 9421 signature, Content-Digest,
// single-use nonce, Node-Protocol acceptance and the negotiated E2EE mode are
// enforced. /content and /live are streaming routes: the wire body is written
// to a bounded temporary file while its SHA-256 is computed and the signature
// is verified against that digest before any plaintext is looked at (the
// pre-signature middleware applies no body cap to these two routes, so the
// handler enforces chunk_max_bytes / frame_max_bytes plus HPKE overhead).
const (
	PathJobs       = "/node/v0/jobs"
	PathJobAck     = "/node/v0/jobs/{id}/ack"
	PathJobEvents  = "/node/v0/jobs/{id}/events"
	PathJobResult  = "/node/v0/jobs/{id}/result"
	PathJobContent = "/node/v0/jobs/{id}/content"
	PathJobLive    = "/node/v0/jobs/{id}/live"

	// e2eeOverhead is the HPKE overhead (65-byte encapsulated key + 16-byte
	// tag) added to a plaintext chunk/frame on the wire.
	e2eeOverhead int64 = 81
)

// handleGetJobs implements GET /node/v0/jobs?wait=<sec>.
func (s *service) handleGetJobs(w http.ResponseWriter, r *http.Request) {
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
	wait, we := s.parseWait(r.URL.Query().Get("wait"))
	if we != nil {
		s.writeError(w, r, we, binding)
		return
	}
	var (
		batch *jobs.DeliveryBatch
		je    *errors.Error
	)
	if wait == 0 {
		batch, je = s.jobs.Deliver(ctx, auth.NodeID)
	} else {
		batch, je = s.jobs.DeliverLongPoll(ctx, auth.NodeID, time.Duration(wait)*time.Second)
	}
	if je != nil {
		s.writeError(w, r, je, binding)
		return
	}
	if batch.Empty() {
		s.writeResponse(w, r, http.StatusNoContent, "", nil, binding, "")
		return
	}
	s.writeProductionJSON(w, r, st, auth, binding, http.StatusOK, batch)
}

// handleJobAck implements POST /node/v0/jobs/{id}/ack.
func (s *service) handleJobAck(w http.ResponseWriter, r *http.Request) {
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
	var req struct {
		Accepted *bool `json:"accepted"`
		Error    *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if e := decodeJSON(plain, &req); e != nil {
		s.writeError(w, r, e, binding)
		return
	}
	if req.Accepted == nil {
		s.writeError(w, r, errors.New("NP_TRN101").WithDetail("accepted is required"), binding)
		return
	}
	code := ""
	if req.Error != nil {
		code = req.Error.Code
	}
	if _, ae := s.jobs.Ack(r.Context(), auth.NodeID, r.PathValue("id"), jobs.AckInput{Accepted: *req.Accepted, ErrorCode: code}); ae != nil {
		s.writeError(w, r, ae, binding)
		return
	}
	s.writeResponse(w, r, http.StatusNoContent, "", nil, binding, "")
}

// handleJobEvents implements POST /node/v0/jobs/{id}/events.
func (s *service) handleJobEvents(w http.ResponseWriter, r *http.Request) {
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
	res, ee := s.jobs.Events(r.Context(), auth.NodeID, r.PathValue("id"), plain)
	if ee != nil {
		s.writeError(w, r, ee, binding)
		return
	}
	s.writeProductionJSON(w, r, st, auth, binding, http.StatusOK, res)
}

// handleJobResult implements POST /node/v0/jobs/{id}/result.
func (s *service) handleJobResult(w http.ResponseWriter, r *http.Request) {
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
	if re := s.jobs.Result(r.Context(), auth.NodeID, r.PathValue("id"), plain); re != nil {
		s.writeError(w, r, re, binding)
		return
	}
	s.writeResponse(w, r, http.StatusNoContent, "", nil, binding, "")
}

// handleJobContentHead implements HEAD /node/v0/jobs/{id}/content: 200 with
// Node-Offset = plaintext bytes the Server has already received and stored.
func (s *service) handleJobContentHead(w http.ResponseWriter, r *http.Request) {
	auth, binding, ok := s.nodeAuth(w, r, nil)
	if !ok {
		return
	}
	cs, ce := s.jobs.ContentHead(r.Context(), auth.NodeID, r.PathValue("id"))
	if ce != nil {
		s.writeError(w, r, ce, binding)
		return
	}
	extra := http.Header{}
	// Node-Offset is the plaintext bytes the receiving side already stored.
	// For a Server → Node upload (std.fs.write) the receiver is the Node, so
	// the Server has no received offset to report: it answers 0 (the sender
	// resumes from its own saved state). For a download (std.fs.read) the
	// Server is the receiver and reports the stored byte count (PR-E5).
	offset := cs.Received
	if cs.Direction == "upload" {
		offset = 0
	}
	extra.Set("Node-Offset", strconv.FormatInt(offset, 10))
	s.writeResponseExtra(w, r, http.StatusOK, "application/octet-stream", nil, binding, "", extra)
}

// handleJobContentPut implements PUT /node/v0/jobs/{id}/content: the wire
// body is streamed to a temp file, the signature is verified against its
// SHA-256 digest, then the (decrypted when E2EE) plaintext chunk is stored.
func (s *service) handleJobContentPut(w http.ResponseWriter, r *http.Request) {
	binding := requestBinding(r)
	limit := jobs.ChunkMaxBytes + e2eeOverhead + 1024
	// Receive timeout: the chunk wire body must arrive within the read deadline
	// (signed 408 NP_TRN102 when it does not). The expired deadline is left in
	// place on timeout so net/http closes the connection without draining a
	// stalled body.
	r, finishReceive := httpapi.ArmReceiveDeadline(w, r, s.receiveTimeout)
	timedOut := false
	defer func() { finishReceive(timedOut) }()
	tmpPath, sum, hasBody, se := s.streamBodyToTemp(r, limit)
	if se != nil {
		if se.Code == "NP_TRN102" {
			timedOut = true
		}
		s.writeError(w, r, se, binding)
		return
	}
	defer func() { _ = os.Remove(tmpPath) }()
	ctx := r.Context()
	auth, sbinding, ok := s.streamAuth(w, r, sum, hasBody)
	if !ok {
		return
	}
	binding = sbinding
	wire, re := readTempBounded(tmpPath, limit)
	if re != nil {
		s.writeError(w, r, re, binding)
		return
	}
	plain, _, ok := s.openProduction(w, r, auth, binding, wire)
	if !ok {
		return
	}
	rng, pe := jobs.ParseNodeRange(r.Header.Get("Node-Range"))
	if pe != nil {
		s.writeError(w, r, pe, binding)
		return
	}
	res, ce := s.jobs.ContentPut(ctx, auth.NodeID, r.PathValue("id"), rng, plain)
	if ce != nil {
		var extra http.Header
		if res != nil {
			extra = http.Header{}
			extra.Set("Node-Offset", strconv.FormatInt(res.Received, 10))
		}
		s.writeErrorExtra(w, r, ce, binding, extra)
		return
	}
	s.writeResponse(w, r, res.Status, "", nil, binding, "")
}

// handleJobContentGet implements GET /node/v0/jobs/{id}/content.
func (s *service) handleJobContentGet(w http.ResponseWriter, r *http.Request) {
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
	var rng *jobs.NodeRange
	if raw := strings.TrimSpace(r.Header.Get("Node-Range")); raw != "" {
		rr, re := jobs.ParseNodeRange(raw)
		if re != nil {
			s.writeError(w, r, re, binding)
			return
		}
		rng = &rr
	}
	sl, ce := s.jobs.ContentGet(ctx, auth.NodeID, r.PathValue("id"), rng)
	if ce != nil {
		var extra http.Header
		if sl != nil {
			extra = http.Header{}
			extra.Set("Node-Offset", strconv.FormatInt(sl.Total, 10))
		}
		s.writeErrorExtra(w, r, ce, binding, extra)
		return
	}
	extra := http.Header{}
	rangeHeader := ""
	if sl.Ranged {
		rangeHeader = formatNodeRange(sl.Start, sl.End, sl.Total)
		extra.Set("Node-Range", rangeHeader)
	}
	neg := snp.Negotiate(st.server, st.node)
	if neg.Mode == snp.ModeBlocked {
		s.writeError(w, r, errors.New(neg.ErrorCode).WithDetail("E2EE negotiation is blocked"), binding)
		return
	}
	if neg.Mode == snp.ModeE2EE {
		// E2EE download is always 200 with the HPKE ciphertext of the slice.
		hdrVal := snp.FormatNodeE2EEHeader(st.keys.NodeKid, "application/octet-stream")
		aad := snp.ResponseAAD{
			Status: http.StatusOK, Method: r.Method, PathQuery: requestPathQuery(r),
			ServerKeyID: s.nodes.ServerKeyID(), RequestNonce: auth.Signature.Nonce,
			NodeE2EE: hdrVal, NodeRange: rangeHeader,
		}.Bytes()
		wire, encrypted, se := snp.SealBody(snp.ServerToNode, st.server, st.node, st.keys, aad, sl.Data)
		if se != nil {
			s.writeError(w, r, se, binding)
			return
		}
		if encrypted {
			if rangeHeader != "" {
				extra.Set("Node-Range", rangeHeader)
			}
			s.writeResponseExtra(w, r, http.StatusOK, snp.ContentTypeE2EE, wire, binding, hdrVal, extra)
			return
		}
	}
	status := http.StatusOK
	if sl.Ranged {
		status = http.StatusPartialContent
		extra.Set("Content-Range", rangeHeader)
	}
	s.writeResponseExtra(w, r, status, "application/octet-stream", sl.Data, binding, "", extra)
}

func formatNodeRange(start, end, total int64) string {
	return "bytes " + strconv.FormatInt(start, 10) + "-" + strconv.FormatInt(end, 10) + "/" + strconv.FormatInt(total, 10)
}

// handleJobLive implements POST /node/v0/jobs/{id}/live: one image per
// request framed by Node-Frame-Seq and Node-Frame-Meta (or the E2EE live
// frame envelope). The wire body is streamed to a temp file and verified
// against its digest before the frame is parsed.
func (s *service) handleJobLive(w http.ResponseWriter, r *http.Request) {
	binding := requestBinding(r)
	limit := jobs.FrameMaxBytes + e2eeOverhead + 1024
	// Receive timeout: the live frame wire body must arrive within the read
	// deadline (signed 408 NP_TRN102 when it does not).
	r, finishReceive := httpapi.ArmReceiveDeadline(w, r, s.receiveTimeout)
	timedOut := false
	defer func() { finishReceive(timedOut) }()
	tmpPath, sum, hasBody, se := s.streamBodyToTemp(r, limit)
	if se != nil {
		if se.Code == "NP_TRN102" {
			timedOut = true
		}
		s.writeError(w, r, se, binding)
		return
	}
	defer func() { _ = os.Remove(tmpPath) }()
	ctx := r.Context()
	auth, sbinding, ok := s.streamAuth(w, r, sum, hasBody)
	if !ok {
		return
	}
	binding = sbinding
	seq, qe := parseFrameSeq(r.Header.Get("Node-Frame-Seq"))
	if qe != nil {
		s.writeError(w, r, qe, binding)
		return
	}
	wire, re := readTempBounded(tmpPath, limit)
	if re != nil {
		s.writeError(w, r, re, binding)
		return
	}
	plain, _, ok := s.openProduction(w, r, auth, binding, wire)
	if !ok {
		return
	}
	hdrRaw := strings.TrimSpace(r.Header.Get(snp.HeaderNodeE2EE))
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	e2eeFrame := hdrRaw != "" || strings.HasPrefix(ct, snp.ContentTypeE2EE)
	var (
		meta     []byte
		mimeType string
		imageLen int
	)
	if e2eeFrame {
		if len(plain) < 4 {
			s.writeError(w, r, errors.New("NP_TRN101").WithDetail("live frame is truncated"), binding)
			return
		}
		rawLen := binary.BigEndian.Uint32(plain[:4])
		if rawLen > jobs.MaxFrameMetaBytes {
			s.writeError(w, r, errors.New("NP_TRN103").WithDetail("live frame meta exceeds 16 KiB"), binding)
			return
		}
		metaLen := int(rawLen)
		if len(plain) < 4+metaLen {
			s.writeError(w, r, errors.New("NP_TRN101").WithDetail("live frame meta length exceeds the body"), binding)
			return
		}
		meta = plain[4 : 4+metaLen]
		imageLen = len(plain) - 4 - metaLen
		// E2EE mode requires meta.mime_type.
		var m struct {
			MimeType string `json:"mime_type"`
		}
		if json.Unmarshal(meta, &m) != nil || strings.TrimSpace(m.MimeType) == "" {
			s.writeError(w, r, errors.New("NP_TRN101").WithDetail("live frame meta requires mime_type in E2EE mode"), binding)
			return
		}
		mimeType = m.MimeType
	} else {
		metaRaw := strings.TrimSpace(r.Header.Get("Node-Frame-Meta"))
		if metaRaw == "" {
			s.writeError(w, r, errors.New("NP_TRN101").WithDetail("Node-Frame-Meta header is required"), binding)
			return
		}
		if len(metaRaw) > jobs.MaxFrameMetaBytes {
			s.writeError(w, r, errors.New("NP_TRN103").WithDetail("Node-Frame-Meta exceeds 16 KiB"), binding)
			return
		}
		decoded, derr := base64.RawURLEncoding.DecodeString(metaRaw)
		if derr != nil {
			s.writeError(w, r, errors.New("NP_TRN101").WithDetail("Node-Frame-Meta must be unpadded base64url JSON"), binding)
			return
		}
		meta = decoded
		mimeType = ct
		imageLen = len(plain)
	}
	res, le := s.jobs.LiveFrame(ctx, auth.NodeID, r.PathValue("id"), jobs.LiveFrameInput{
		Seq: seq, MetaJSON: meta, MimeType: mimeType, ImageLen: imageLen,
	})
	if le != nil {
		var extra http.Header
		if res != nil && res.RetryAfter != nil {
			extra = http.Header{}
			extra.Set("Retry-After", strconv.Itoa(*res.RetryAfter))
		}
		s.writeErrorExtra(w, r, le, binding, extra)
		return
	}
	s.writeResponse(w, r, http.StatusNoContent, "", nil, binding, "")
}

func parseFrameSeq(raw string) (int64, *errors.Error) {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > 19 {
		return 0, errors.New("NP_TRN101").WithDetail("Node-Frame-Seq must be a positive integer")
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return 0, errors.New("NP_TRN101").WithDetail("Node-Frame-Seq must be a positive integer")
		}
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 1 {
		return 0, errors.New("NP_TRN101").WithDetail("Node-Frame-Seq must be a positive integer")
	}
	return n, nil
}

// streamBodyToTemp streams the request wire body into a bounded temporary
// file and returns its path, the SHA-256 of the wire bytes and whether a body
// was present. A body above limit is 413 NP_TRN103 without unbounded
// allocation; a body that does not arrive within the receive read deadline is
// 408 NP_TRN102.
func (s *service) streamBodyToTemp(r *http.Request, limit int64) (string, []byte, bool, *errors.Error) {
	if r.ContentLength > limit {
		return "", nil, false, errors.New("NP_TRN103").WithDetail("request body limit is " + strconv.FormatInt(limit, 10) + " bytes")
	}
	f, err := os.CreateTemp(s.jobs.TempDir(), "stream-*")
	if err != nil {
		return "", nil, false, errors.New("NP_SYS803").WithDetail("temporary storage is unavailable")
	}
	name := f.Name()
	h := sha256.New()
	var n int64
	if r.Body != nil {
		n, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(r.Body, limit+1))
	}
	cerr := f.Close()
	if cerr != nil && err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(name)
		if httpapi.IsReceiveTimeout(err) || httpapi.IsReceiveTimeout(r.Context().Err()) {
			return "", nil, false, errors.New("NP_TRN102").WithDetail("request body was not received within the read deadline")
		}
		return "", nil, false, errors.New("NP_TRN101").WithDetail("request body could not be read")
	}
	if n > limit {
		_ = os.Remove(name)
		return "", nil, false, errors.New("NP_TRN103").WithDetail("request body limit is " + strconv.FormatInt(limit, 10) + " bytes")
	}
	return name, h.Sum(nil), n > 0, nil
}

// readTempBounded reads a bounded temp file back into memory (at most
// limit+1 bytes; the caller's limit is already chunk_max/frame_max + HPKE
// overhead, so the allocation stays bounded).
func readTempBounded(path string, limit int64) ([]byte, *errors.Error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("NP_SYS803").WithDetail("temporary storage is unavailable")
	}
	defer f.Close()
	data, rerr := io.ReadAll(io.LimitReader(f, limit+1))
	if rerr != nil {
		return nil, errors.New("NP_TRN101").WithDetail("request body could not be read")
	}
	if int64(len(data)) > limit {
		return nil, errors.New("NP_TRN103").WithDetail("request body limit is " + strconv.FormatInt(limit, 10) + " bytes")
	}
	return data, nil
}

// streamAuth authenticates a request whose body was streamed to storage:
// RFC 9421 signature verified against the precomputed wire SHA-256 digest,
// single-use nonce and Node-Protocol acceptance.
func (s *service) streamAuth(w http.ResponseWriter, r *http.Request, sum []byte, hasBody bool) (*authResult, *snp.ResponseBinding, bool) {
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
	sr, e := snp.VerifyRequestDigest(r, sum, hasBody, now, s.effectiveAuthority(r), keyFor)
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
