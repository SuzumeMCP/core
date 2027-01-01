package files

import (
	"context"
	"net/http"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Share link SQL.
const (
	shareColumns = `id, token_hash, file_id, max_hits, hits, max_total_bytes, transferred_bytes,
		COALESCE(expires_at,0), COALESCE(revoked_at,0), created_by, created_at, COALESCE(last_hit_at,0)`

	sqlShareInsert = `INSERT INTO share_links (id, token_hash, file_id, max_hits, hits, max_total_bytes,
		transferred_bytes, expires_at, revoked_at, created_by, created_at, last_hit_at)
		VALUES (?, ?, ?, ?, 0, ?, 0, ?, NULL, ?, ?, NULL)`
	sqlShareByTokenHash = `SELECT ` + shareColumns + ` FROM share_links WHERE token_hash = ?`
	sqlShareGet         = `SELECT ` + shareColumns + ` FROM share_links WHERE id = ?`
	sqlShareList        = `SELECT ` + shareColumns + ` FROM share_links ORDER BY created_at DESC, id DESC LIMIT 500`
	sqlShareRevoke      = `UPDATE share_links SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`

	sqlShareConsumeHit = `UPDATE share_links SET hits = hits + 1, last_hit_at = ? WHERE id = ? AND hits < max_hits`
	sqlShareAddBytes   = `UPDATE share_links SET transferred_bytes = transferred_bytes + ?, last_hit_at = ?
		WHERE id = ? AND transferred_bytes + ? <= max_total_bytes`

	sqlShareWindowInsert = `INSERT OR IGNORE INTO share_hit_windows
		(token_hash, ip_hash, ua_hash, window_start, hit_consumed, updated_at) VALUES (?, ?, ?, ?, 0, ?)`
	sqlShareWindowGet = `SELECT hit_consumed FROM share_hit_windows
		WHERE token_hash = ? AND ip_hash = ? AND ua_hash = ? AND window_start = ?`
	sqlShareWindowMark = `UPDATE share_hit_windows SET hit_consumed = 1, updated_at = ?
		WHERE token_hash = ? AND ip_hash = ? AND ua_hash = ? AND window_start = ?`
	sqlShareWindowPrune = `DELETE FROM share_hit_windows WHERE window_start < ?`
)

// Share is one share_links row.
type Share struct {
	ID               string
	TokenHash        string
	FileID           string
	MaxHits          int
	Hits             int
	MaxTotalBytes    int64
	TransferredBytes int64
	ExpiresAt        int64
	RevokedAt        int64
	CreatedBy        string
	CreatedAt        int64
	LastHitAt        int64
}

// ShareView is the admin/API view of a share link. The plaintext token is
// only ever present on the create response; list and detail views carry the
// masked hash prefix instead.
type ShareView struct {
	ID               string `json:"id"`
	FileID           string `json:"file_id"`
	Token            string `json:"token,omitempty"`
	TokenHashPrefix  string `json:"token_hash_prefix"`
	MaxHits          int    `json:"max_hits"`
	Hits             int    `json:"hits"`
	MaxTotalBytes    int64  `json:"max_total_bytes"`
	TransferredBytes int64  `json:"transferred_bytes"`
	ExpiresAt        *int64 `json:"expires_at,omitempty"`
	RevokedAt        *int64 `json:"revoked_at,omitempty"`
	CreatedBy        string `json:"created_by"`
	CreatedAt        int64  `json:"created_at"`
	LastHitAt        *int64 `json:"last_hit_at,omitempty"`
}

// ShareCreateInput is the input of CreateShare.
type ShareCreateInput struct {
	FileID    string
	TTLSec    int64
	MaxHits   int
	CreatedBy string
}

func scanShare(scan func(dest ...any) error) (Share, error) {
	var sh Share
	var expires, revoked, lastHit int64
	err := scan(&sh.ID, &sh.TokenHash, &sh.FileID, &sh.MaxHits, &sh.Hits, &sh.MaxTotalBytes,
		&sh.TransferredBytes, &expires, &revoked, &sh.CreatedBy, &sh.CreatedAt, &lastHit)
	if err != nil {
		return Share{}, err
	}
	sh.ExpiresAt, sh.RevokedAt, sh.LastHitAt = expires, revoked, lastHit
	return sh, nil
}

func txShareOne(ctx context.Context, tx *store.DomainTx, query string, args []any) (Share, bool, error) {
	var sh Share
	found := false
	err := tx.Query(ctx, query, args, func(scan func(dest ...any) error) error {
		v, serr := scanShare(scan)
		if serr != nil {
			return serr
		}
		sh = v
		found = true
		return nil
	})
	if err != nil {
		return Share{}, false, err
	}
	return sh, found, nil
}

// MaskToken returns a log-safe masked form of a share token (never log the
// plaintext token itself).
func MaskToken(token string) string {
	if len(token) <= 4 {
		return "…"
	}
	return token[:2] + "…" + token[len(token)-2:]
}

func shareView(sh Share, token string) ShareView {
	prefix := sh.TokenHash
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	v := ShareView{
		ID: sh.ID, FileID: sh.FileID, Token: token, TokenHashPrefix: prefix + "…",
		MaxHits: sh.MaxHits, Hits: sh.Hits, MaxTotalBytes: sh.MaxTotalBytes,
		TransferredBytes: sh.TransferredBytes, CreatedBy: sh.CreatedBy, CreatedAt: sh.CreatedAt,
	}
	if sh.ExpiresAt > 0 {
		e := sh.ExpiresAt
		v.ExpiresAt = &e
	}
	if sh.RevokedAt > 0 {
		r := sh.RevokedAt
		v.RevokedAt = &r
	}
	if sh.LastHitAt > 0 {
		l := sh.LastHitAt
		v.LastHitAt = &l
	}
	return v
}

// CreateShare issues a new share link for a file. The token is 256-bit
// CSPRNG (base64url, 43 chars); only its SHA-256 hash is stored. max_hits
// defaults to 3 and is capped by settings.share_max_hits; ttl_sec defaults to
// settings.share_ttl_sec and may not exceed it. max_total_bytes is
// file_size × max_hits.
func (s *Service) CreateShare(ctx context.Context, in ShareCreateInput) (ShareView, *errors.Error) {
	sett := s.settings(ctx)
	if !sett.ShareEnabled {
		return ShareView{}, errCode("SV_AUT204", "URL sharing is disabled (files.share_enabled=false)")
	}
	fileID := strings.TrimSpace(in.FileID)
	if fileID == "" {
		return ShareView{}, errCode("SV_REQ102", "file_id is required")
	}
	maxHits := in.MaxHits
	if maxHits == 0 {
		maxHits = DefaultShareMaxHits
	}
	if maxHits < 1 || maxHits > sett.ShareMaxHits {
		return ShareView{}, errCode("SV_REQ102", "max_hits must be between 1 and share_max_hits")
	}
	ttl := in.TTLSec
	if ttl == 0 {
		ttl = sett.ShareTTLSec
	}
	if ttl < 0 || ttl > sett.ShareTTLSec {
		return ShareView{}, errCode("SV_REQ102", "ttl_sec must be between 0 and share_ttl_sec")
	}
	token, terr := platform.NewOpaqueToken()
	if terr != nil || len(token) < 32 {
		return ShareView{}, internalErr("files: share token generation failed")
	}
	tokenHash := sha256Hex([]byte(token))
	id, gerr := s.gen.New(platform.PrefixShare)
	if gerr != nil {
		return ShareView{}, internalErr("files: generate share id failed")
	}
	now := s.nowUnix()
	var out ShareView
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		f, found, err := txFileOne(ctx, tx, sqlFileGet, []any{fileID})
		if err != nil {
			return internalErr("files: file lookup failed")
		}
		if !found || f.DeletedAt != nil {
			return errCode("SV_FIL301", "file does not exist")
		}
		if f.Size < 0 || (f.Size > 0 && f.Size > (1<<62)/int64(maxHits)) {
			return errCode("SV_REQ102", "file size is too large for a share link")
		}
		maxTotal := f.Size * int64(maxHits)
		var expires any
		if ttl > 0 {
			expires = now + ttl
		}
		if _, err := tx.Exec(ctx, sqlShareInsert, id, tokenHash, f.ID, maxHits, maxTotal, expires, in.CreatedBy, now); err != nil {
			return internalErr("files: insert share link failed")
		}
		sh := Share{
			ID: id, TokenHash: tokenHash, FileID: f.ID, MaxHits: maxHits,
			MaxTotalBytes: maxTotal, CreatedBy: in.CreatedBy, CreatedAt: now,
		}
		if ttl > 0 {
			sh.ExpiresAt = now + ttl
		}
		out = shareView(sh, token)
		return nil
	})
	if txe != nil {
		return ShareView{}, txe
	}
	return out, nil
}

// ListShares returns every share link with the token masked.
func (s *Service) ListShares(ctx context.Context) ([]ShareView, *errors.Error) {
	out := []ShareView{}
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		return tx.Query(ctx, sqlShareList, nil, func(scan func(dest ...any) error) error {
			sh, err := scanShare(scan)
			if err != nil {
				return err
			}
			out = append(out, shareView(sh, ""))
			return nil
		})
	})
	if txe != nil {
		return nil, txe
	}
	return out, nil
}

// RevokeShare revokes a share link. Revoking an already-revoked link is
// idempotent; an unknown id is SV_SHR301.
func (s *Service) RevokeShare(ctx context.Context, id string) (ShareView, *errors.Error) {
	now := s.nowUnix()
	var out ShareView
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		sh, found, err := txShareOne(ctx, tx, sqlShareGet, []any{id})
		if err != nil {
			return internalErr("files: share lookup failed")
		}
		if !found {
			return errCode("SV_SHR301", "share link does not exist")
		}
		if sh.RevokedAt == 0 {
			if _, err := tx.Exec(ctx, sqlShareRevoke, now, id); err != nil {
				return internalErr("files: revoke share failed")
			}
			sh.RevokedAt = now
		}
		out = shareView(sh, "")
		return nil
	})
	if txe != nil {
		return ShareView{}, txe
	}
	return out, nil
}

// ShareHitInput describes one /f/{token} delivery attempt for the two-layer
// counter. The entry layer passes the response method/status/size it is about
// to send; HEAD, 304, 416 and error responses are never counted.
type ShareHitInput struct {
	Token          string
	Method         string
	Status         int
	SegLen         int64
	RemoteAddr     string
	XForwardedFor  []string
	CFConnectingIP string
	UserAgent      string
}

// ShareHitResult is the outcome of CountShareHit.
type ShareHitResult struct {
	ShareID          string
	FileID           string
	FileName         string
	MimeType         string
	FileSize         int64
	ModTime          int64
	BlobSHA256       string
	Counted          bool
	Hits             int
	MaxHits          int
	TransferredBytes int64
	MaxTotalBytes    int64
	ExpiresAt        int64
}

// resolveClientIP returns the client IP for share counting: X-Forwarded-For
// and CF-Connecting-IP are honoured only when the immediate peer is a trusted
// proxy (config trusted_proxies); otherwise RemoteAddr wins.
func (s *Service) resolveClientIP(in ShareHitInput) string {
	h := http.Header{}
	for _, v := range in.XForwardedFor {
		if strings.TrimSpace(v) != "" {
			h.Add("X-Forwarded-For", v)
		}
	}
	if strings.TrimSpace(in.CFConnectingIP) != "" {
		h.Set("CF-Connecting-IP", in.CFConnectingIP)
	}
	req := &http.Request{RemoteAddr: in.RemoteAddr, Header: h}
	addr := s.trust.ClientIP(req)
	if !addr.IsValid() {
		return strings.TrimSpace(in.RemoteAddr)
	}
	return addr.String()
}

// ShareEnabled reports whether the URL sharing feature (/f/{token}) is on.
// The runtime settings document (settings.share_enabled) and the static config
// (files.share_enabled) both feed this decision; either being false disables
// the feature (the entry answers 403 SV_AUT204, layer disabled).
func (s *Service) ShareEnabled(ctx context.Context) bool {
	return s.settings(ctx).ShareEnabled
}

// ValidateShare resolves a share token and its target file without mutating
// the two-layer counters. It applies the same existence, expiry, revocation
// and exhaustion checks as CountShareHit so HEAD, 304 and 416 flows can be
// answered without consuming a hit or bytes. An exhausted link (max_hits or
// total byte budget reached) is refused with SV_SHR304, which the public entry
// renders as the unified 404.
func (s *Service) ValidateShare(ctx context.Context, token string) (ShareHitResult, *errors.Error) {
	sett := s.settings(ctx)
	if !sett.ShareEnabled {
		return ShareHitResult{}, errCode("SV_AUT204", "URL sharing is disabled (files.share_enabled=false)")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return ShareHitResult{}, errCode("SV_SHR301", "share link does not exist")
	}
	tokenHash := sha256Hex([]byte(token))
	now := s.nowUnix()
	var out ShareHitResult
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		sh, found, err := txShareOne(ctx, tx, sqlShareByTokenHash, []any{tokenHash})
		if err != nil {
			return internalErr("files: share lookup failed")
		}
		if !found {
			return errCode("SV_SHR301", "share link does not exist")
		}
		if sh.RevokedAt > 0 {
			return errCode("SV_SHR303", "share link was revoked")
		}
		if sh.ExpiresAt > 0 && sh.ExpiresAt <= now {
			return errCode("SV_SHR302", "share link expired")
		}
		f, ffound, ferr := txFileOne(ctx, tx, sqlFileGet, []any{sh.FileID})
		if ferr != nil {
			return internalErr("files: file lookup failed")
		}
		if !ffound || f.DeletedAt != nil {
			return errCode("SV_SHR301", "share target does not exist")
		}
		if sh.Hits >= sh.MaxHits || (sh.MaxTotalBytes > 0 && sh.TransferredBytes >= sh.MaxTotalBytes) {
			return errCode("SV_SHR304", "share link usage limit reached")
		}
		out = ShareHitResult{
			ShareID: sh.ID, FileID: f.ID, FileName: f.Name, MimeType: f.MimeType,
			FileSize: f.Size, ModTime: f.UpdatedAt, BlobSHA256: f.BlobSHA256, Hits: sh.Hits, MaxHits: sh.MaxHits,
			TransferredBytes: sh.TransferredBytes, MaxTotalBytes: sh.MaxTotalBytes, ExpiresAt: sh.ExpiresAt,
		}
		return nil
	})
	if txe != nil {
		return ShareHitResult{}, txe
	}
	return out, nil
}

// CountShareHit performs the atomic two-layer count of a share delivery:
//
//	layer 1: (token_hash, ip_hash, ua_hash) 30-second window = 1 hit
//	layer 2: transferred_bytes + seg_len <= max_total_bytes (file_size × max_hits)
//
// The transaction is BEGIN IMMEDIATE with conditional UPDATEs, so concurrent
// GETs cannot overshoot hits or the byte budget. HEAD, 304, 416 and error
// responses are validated but never counted.
func (s *Service) CountShareHit(ctx context.Context, in ShareHitInput) (ShareHitResult, *errors.Error) {
	sett := s.settings(ctx)
	if !sett.ShareEnabled {
		return ShareHitResult{}, errCode("SV_AUT204", "URL sharing is disabled (files.share_enabled=false)")
	}
	token := strings.TrimSpace(in.Token)
	if token == "" {
		return ShareHitResult{}, errCode("SV_SHR301", "share link does not exist")
	}
	if in.SegLen < 0 {
		return ShareHitResult{}, errCode("SV_REQ102", "seg_len must not be negative")
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}
	nonCounting := method != http.MethodGet || in.Status == http.StatusNotModified ||
		in.Status == http.StatusRequestedRangeNotSatisfiable || in.Status >= 400
	tokenHash := sha256Hex([]byte(token))
	ipHash, herr := platform.HashIP(s.salt, s.resolveClientIP(in))
	if herr != nil {
		return ShareHitResult{}, internalErr("files: ip hash failed")
	}
	uaHash, uerr := platform.HashUserAgent(s.salt, in.UserAgent)
	if uerr != nil {
		return ShareHitResult{}, internalErr("files: ua hash failed")
	}
	now := s.nowUnix()
	window := (now / shareWindowSec) * shareWindowSec
	var out ShareHitResult
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		sh, found, err := txShareOne(ctx, tx, sqlShareByTokenHash, []any{tokenHash})
		if err != nil {
			return internalErr("files: share lookup failed")
		}
		if !found {
			return errCode("SV_SHR301", "share link does not exist")
		}
		if sh.RevokedAt > 0 {
			return errCode("SV_SHR303", "share link was revoked")
		}
		if sh.ExpiresAt > 0 && sh.ExpiresAt <= now {
			return errCode("SV_SHR302", "share link expired")
		}
		f, ffound, ferr := txFileOne(ctx, tx, sqlFileGet, []any{sh.FileID})
		if ferr != nil {
			return internalErr("files: file lookup failed")
		}
		if !ffound || f.DeletedAt != nil {
			return errCode("SV_SHR301", "share target does not exist")
		}
		out = ShareHitResult{
			ShareID: sh.ID, FileID: f.ID, FileName: f.Name, MimeType: f.MimeType,
			FileSize: f.Size, ModTime: f.UpdatedAt, BlobSHA256: f.BlobSHA256, Hits: sh.Hits, MaxHits: sh.MaxHits,
			TransferredBytes: sh.TransferredBytes, MaxTotalBytes: sh.MaxTotalBytes, ExpiresAt: sh.ExpiresAt,
		}
		if nonCounting {
			return nil
		}
		// Byte budget first (conditional UPDATE): a request that cannot fit
		// the remaining budget is refused without consuming a hit.
		if sh.TransferredBytes+in.SegLen > sh.MaxTotalBytes {
			return errCode("SV_SHR304", "share link byte budget exceeded")
		}
		// Layer 1: one hit per (token, IP, UA) 30-second window.
		_, _ = tx.Exec(ctx, sqlShareWindowPrune, now-2*shareWindowSec)
		if _, err := tx.Exec(ctx, sqlShareWindowInsert, tokenHash, ipHash, uaHash, window, now); err != nil {
			return internalErr("files: insert hit window failed")
		}
		var consumed int
		foundWin, werr := tx.QueryRow(ctx, sqlShareWindowGet, []any{tokenHash, ipHash, uaHash, window}, &consumed)
		if werr != nil || !foundWin {
			return internalErr("files: read hit window failed")
		}
		if consumed == 0 {
			n, cerr := tx.Exec(ctx, sqlShareConsumeHit, now, sh.ID)
			if cerr != nil {
				return internalErr("files: consume share hit failed")
			}
			if n == 0 {
				return errCode("SV_SHR304", "share link max_hits reached")
			}
			if _, merr := tx.Exec(ctx, sqlShareWindowMark, now, tokenHash, ipHash, uaHash, window); merr != nil {
				return internalErr("files: mark hit window failed")
			}
			sh.Hits++
			out.Hits = sh.Hits
		}
		if in.SegLen > 0 {
			n, berr := tx.Exec(ctx, sqlShareAddBytes, in.SegLen, now, sh.ID, in.SegLen)
			if berr != nil {
				return internalErr("files: add transferred bytes failed")
			}
			if n == 0 {
				return errCode("SV_SHR304", "share link byte budget exceeded")
			}
			sh.TransferredBytes += in.SegLen
			out.TransferredBytes = sh.TransferredBytes
		}
		if consumed == 0 {
			out.Counted = true
		}
		// Re-read the committed counters for an exact result.
		if cur, ok, rerr := txShareOne(ctx, tx, sqlShareGet, []any{sh.ID}); rerr == nil && ok {
			out.Hits = cur.Hits
			out.TransferredBytes = cur.TransferredBytes
			out.MaxHits = cur.MaxHits
			out.MaxTotalBytes = cur.MaxTotalBytes
		}
		return nil
	})
	if txe != nil {
		return ShareHitResult{}, txe
	}
	return out, nil
}

// PruneShareHitWindows deletes share_hit_windows rows whose 30 s window ended
// more than 60 s ago (plan §2.4: window_start < now - 60) and returns how many
// rows were removed. A nil Service or an unwired store is a no-op so the
// periodic sweep can call it safely.
func (s *Service) PruneShareHitWindows(ctx context.Context) (int64, *errors.Error) {
	if s == nil || s.st == nil {
		return 0, nil
	}
	now := s.nowUnix()
	var deleted int64
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		n, err := tx.Exec(ctx, sqlShareWindowPrune, now-2*shareWindowSec)
		if err != nil {
			return internalErr("files: prune share hit windows failed")
		}
		deleted = n
		return nil
	})
	if txe != nil {
		return 0, txe
	}
	return deleted, nil
}

// GetShare returns one share by id (admin view).
func (s *Service) GetShare(ctx context.Context, id string) (ShareView, *errors.Error) {
	var out ShareView
	txe := s.withTx(ctx, func(tx *store.DomainTx) error {
		sh, found, err := txShareOne(ctx, tx, sqlShareGet, []any{id})
		if err != nil {
			return internalErr("files: share lookup failed")
		}
		if !found {
			return errCode("SV_SHR301", "share link does not exist")
		}
		out = shareView(sh, "")
		return nil
	})
	if txe != nil {
		return ShareView{}, txe
	}
	return out, nil
}
