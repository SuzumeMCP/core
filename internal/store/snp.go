package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

// SNP domain repository (plan §2.3.4, PR-10): node pairings, nodes, node
// keys, node E2EE negotiation state, the signed-bundle state, the kill
// switch, the nonce replay cache for SNP signatures, revoked key ids and the
// Server's own SNP signing key. All SQL for these tables lives here.

// ---------------------------------------------------------------- pairings

// Pairing is one node_pairings row.
type Pairing struct {
	PairingID   string
	NodeCommit  string
	NodeKey     string // base64url SPKI after reveal ("" before)
	NodeNonce   string
	ServerNonce string
	ServerKeyID string
	Status      string
	Mismatches  int
	IPHash      string
	CreatedAt   int64
	ExpiresAt   int64
	RevealedAt  int64
	DecidedAt   int64
	DecidedBy   string
	NodeID      string
	// Descriptive fields of the POST /pair request, used at approval time.
	Name     string
	Platform string
	Software string
	Host     string
	TagsJSON string
}

// Pairing status values.
const (
	PairingCommitted = "committed"
	PairingRevealed  = "revealed"
	PairingApproved  = "approved"
	PairingDenied    = "denied"
	PairingExpired   = "expired"
	PairingDiscarded = "discarded"
)

// PairingCreate inserts a new committed pairing.
func (s *Store) PairingCreate(ctx context.Context, p Pairing) error {
	if p.Status == "" {
		p.Status = PairingCommitted
	}
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO node_pairings (pairing_id, node_commit, node_key, node_nonce, server_nonce,
			   server_key_id, status, mismatches, ip_hash, created_at, expires_at, name, platform,
			   software, host, tags_json)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.PairingID, p.NodeCommit, nullIfEmpty(p.NodeKey), p.NodeNonce, p.ServerNonce,
			p.ServerKeyID, p.Status, p.Mismatches, nullIfEmpty(p.IPHash), p.CreatedAt, p.ExpiresAt,
			nullIfEmpty(p.Name), nullIfEmpty(p.Platform), nullIfEmpty(p.Software), nullIfEmpty(p.Host), nullIfEmpty(p.TagsJSON)); err != nil {
			return convertError("insert node_pairings", err)
		}
		return nil
	})
}

const pairingColumns = `pairing_id, node_commit, COALESCE(node_key,''), node_nonce, server_nonce,
  server_key_id, status, mismatches, COALESCE(ip_hash,''), created_at, expires_at,
  COALESCE(revealed_at,0), COALESCE(decided_at,0), COALESCE(decided_by,''), COALESCE(node_id,''),
  COALESCE(name,''), COALESCE(platform,''), COALESCE(software,''), COALESCE(host,''), COALESCE(tags_json,'')`

func scanPairing(row *sql.Row) (Pairing, error) {
	var p Pairing
	err := row.Scan(&p.PairingID, &p.NodeCommit, &p.NodeKey, &p.NodeNonce, &p.ServerNonce,
		&p.ServerKeyID, &p.Status, &p.Mismatches, &p.IPHash, &p.CreatedAt, &p.ExpiresAt,
		&p.RevealedAt, &p.DecidedAt, &p.DecidedBy, &p.NodeID,
		&p.Name, &p.Platform, &p.Software, &p.Host, &p.TagsJSON)
	if err != nil {
		if err == sql.ErrNoRows {
			return Pairing{}, storeErr(KindNotFound, "pairing not found")
		}
		return Pairing{}, err
	}
	return p, nil
}

// PairingGet returns one pairing or KindNotFound.
func (s *Store) PairingGet(ctx context.Context, pairingID string) (Pairing, error) {
	p, err := scanPairing(s.read.QueryRowContext(ctx,
		`SELECT `+pairingColumns+` FROM node_pairings WHERE pairing_id = ?`, pairingID))
	if err != nil {
		if IsKind(err, KindNotFound) {
			return Pairing{}, err
		}
		return Pairing{}, convertError("select node_pairings", err)
	}
	return p, nil
}

// PairingExpireDue marks committed/revealed pairings whose 600 s deadline
// passed as expired (terminal, indistinguishable from discarded: 410 AUT206).
func (s *Store) PairingExpireDue(ctx context.Context, now int64) (int64, error) {
	var n int64
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE node_pairings SET status = ?, decided_at = ?
			  WHERE status IN ('committed','revealed') AND expires_at <= ?`,
			PairingExpired, now, now)
		if eerr != nil {
			return convertError("expire node_pairings", eerr)
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return n, err
}

// PairingCountPending counts pending (committed or revealed, unexpired)
// pairings; it is compared against pending_pairing_max (default 128).
func (s *Store) PairingCountPending(ctx context.Context, now int64) (int, error) {
	var n int
	if err := s.read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM node_pairings WHERE status IN ('committed','revealed') AND expires_at > ?`, now).Scan(&n); err != nil {
		return 0, convertError("count node_pairings", err)
	}
	return n, nil
}

// PairingMarkRevealed moves a committed, unexpired pairing to revealed and
// records the revealed node_key (base64url SPKI) and node_nonce. It returns
// false when the pairing is no longer committed or has expired.
func (s *Store) PairingMarkRevealed(ctx context.Context, pairingID, nodeKey, nodeNonce string, now int64) (bool, error) {
	var ok bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE node_pairings SET node_key = ?, node_nonce = ?, status = 'revealed', revealed_at = ?
			  WHERE pairing_id = ? AND status = 'committed' AND expires_at > ?`,
			nodeKey, nodeNonce, now, pairingID, now)
		if eerr != nil {
			return convertError("reveal node_pairings", eerr)
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

// PairingDiscard marks a pairing discarded (terminal: 410 AUT206).
func (s *Store) PairingDiscard(ctx context.Context, pairingID string, now int64) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE node_pairings SET status = 'discarded', decided_at = ?
			  WHERE pairing_id = ? AND status IN ('committed','revealed')`, now, pairingID); err != nil {
			return convertError("discard node_pairings", err)
		}
		return nil
	})
}

// PairingIncrementMismatch records one mismatched confirmation-code attempt
// for pairingID and discards the pairing at the third mismatch. It returns
// the new counter and whether the pairing is now discarded.
func (s *Store) PairingIncrementMismatch(ctx context.Context, pairingID string, now int64) (int, bool, error) {
	var mismatches int
	var discarded bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE node_pairings SET mismatches = mismatches + 1
			  WHERE pairing_id = ? AND status = 'revealed' AND expires_at > ?`, pairingID, now)
		if eerr != nil {
			return convertError("increment pairing mismatches", eerr)
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return nil
		}
		if serr := tx.q.QueryRowContext(ctx,
			`SELECT mismatches FROM node_pairings WHERE pairing_id = ?`, pairingID).Scan(&mismatches); serr != nil {
			return convertError("select pairing mismatches", serr)
		}
		if mismatches >= 3 {
			if _, uerr := tx.q.ExecContext(ctx,
				`UPDATE node_pairings SET status = 'discarded', decided_at = ? WHERE pairing_id = ?`, now, pairingID); uerr != nil {
				return convertError("discard pairing after mismatches", uerr)
			}
			discarded = true
		}
		return nil
	})
	return mismatches, discarded, err
}

// ApproveNodeParams carries everything needed to turn an approved pairing
// into a node, its active node_key and its free sign row inside one
// transaction.
type ApproveNodeParams struct {
	PairingID     string
	NodeID        string
	Name          string
	Platform      string
	SoftwareJSON  string
	Host          string
	TagsJSON      string
	KeyID         string // RFC 7638 thumbprint
	PublicKeySPKI []byte
	ApprovedBy    string
	Now           int64
}

// CreateNodeFromPairing atomically approves the revealed, unexpired pairing
// and creates the principals row, the nodes row, the active node_keys row and
// the default signs row. It returns a KindConflict error when the pairing is
// no longer approvable or the key is already bound to any node_id (including
// a revoked one).
func (s *Store) CreateNodeFromPairing(ctx context.Context, p ApproveNodeParams) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		var status string
		var expiresAt int64
		var nodeKey string
		if err := tx.q.QueryRowContext(ctx,
			`SELECT status, expires_at, COALESCE(node_key,'') FROM node_pairings WHERE pairing_id = ?`, p.PairingID).Scan(&status, &expiresAt, &nodeKey); err != nil {
			if err == sql.ErrNoRows {
				return storeErr(KindNotFound, "pairing not found")
			}
			return convertError("select pairing for approval", err)
		}
		if status != PairingRevealed || expiresAt <= p.Now {
			return storeErr(KindConflict, "pairing is not approvable")
		}
		var bound int
		if err := tx.q.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM node_keys WHERE key_id = ?`, p.KeyID).Scan(&bound); err != nil {
			return convertError("count node_keys by key id", err)
		}
		if bound > 0 {
			return storeErr(KindConflict, "node key is already bound to a node")
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO principals (id, kind, name, status, is_console_admin, wake_policy, created_at, updated_at)
			 VALUES (?, 'node', ?, 'active', 0, 'none', ?, ?)`,
			p.NodeID, p.Name, p.Now, p.Now); err != nil {
			return convertError("insert node principal", err)
		}
		if _, err := tx.q.ExecContext(ctx,
			// auto_approve_pending = 1 opens the one-shot pairing-approval window
			// (PR-11, plan §1.5 #1): only the first manifest PUT after this
			// approval may auto-approve std.* operations that exactly match the
			// official operations.json definition hash.
			`INSERT INTO nodes (node_id, name, platform, software_json, protocol_major, protocol_minor, spec_patch,
			   verified_protocol_major, verified_protocol_minor, verified_protocol_patch, status, connection_state,
			   paired_at, approved_by, auto_approve_pending)
			 VALUES (?, ?, ?, ?, 0, 2, 0, 0, 2, 0, 'active', 'offline', ?, ?, 1)`,
			p.NodeID, p.Name, nullIfEmpty(p.Platform), nullIfEmpty(p.SoftwareJSON), p.Now, nullIfEmpty(p.ApprovedBy)); err != nil {
			return convertError("insert nodes", err)
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO node_keys (node_id, key_id, public_key, alg, status, created_at)
			 VALUES (?, ?, ?, 'ecdsa-p256-sha256', 'active', ?)`,
			p.NodeID, p.KeyID, p.PublicKeySPKI, p.Now); err != nil {
			return convertError("insert node_keys", err)
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO signs (node_id, state, set_at) VALUES (?, 'free', ?)`, p.NodeID, p.Now); err != nil {
			return convertError("insert signs", err)
		}
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE node_pairings SET status = 'approved', node_id = ?, decided_at = ?, decided_by = ? WHERE pairing_id = ?`,
			p.NodeID, p.Now, nullIfEmpty(p.ApprovedBy), p.PairingID); err != nil {
			return convertError("approve node_pairings", err)
		}
		return nil
	})
}

// PairingDeny marks a revealed pending pairing as denied.
func (s *Store) PairingDeny(ctx context.Context, pairingID, decidedBy string, now int64) (bool, error) {
	var ok bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE node_pairings SET status = 'denied', decided_at = ?, decided_by = ?
			  WHERE pairing_id = ? AND status IN ('committed','revealed') AND expires_at > ?`,
			now, nullIfEmpty(decidedBy), pairingID, now)
		if eerr != nil {
			return convertError("deny node_pairings", eerr)
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

// ---------------------------------------------------------------- nodes / keys

// Node is one nodes row.
type Node struct {
	NodeID                 string
	Name                   string
	Platform               string
	SoftwareJSON           string
	ProtocolMajor          int
	ProtocolMinor          int
	SpecPatch              int
	VerifiedMajor          int
	VerifiedMinor          int
	VerifiedPatch          int
	ManifestHash           string
	GroupID                string
	Status                 string
	ConnectionState        string
	LastHeartbeatAt        int64
	SecurityReloadRequired bool
	ProtocolReloadRequired bool
	FeaturesJSON           string
	LimitsJSON             string
	PairedAt               int64
	ApprovedBy             string
}

// NodeKeyRef is a node_keys row joined with its node status.
type NodeKeyRef struct {
	NodeID       string
	NodeName     string
	KeyID        string
	PublicKey    []byte
	Alg          string
	KeyStatus    string
	NodeStatus   string
	KeyCreatedAt int64
}

// NodeManifestExists reports whether the node has a stored manifest.
func (s *Store) NodeManifestExists(ctx context.Context, nodeID string) (bool, error) {
	var n int
	if err := s.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_manifests WHERE node_id = ?`, nodeID).Scan(&n); err != nil {
		return false, convertError("count node_manifests", err)
	}
	return n > 0, nil
}

// NodeKeyByKeyID looks up a node key by its RFC 7638 thumbprint across all
// nodes (including revoked ones so the caller can answer 401 AUT201).
// Multiple rows with the same key id cannot be created by this package; when
// several exist the active key wins.
func (s *Store) NodeKeyByKeyID(ctx context.Context, keyID string) (NodeKeyRef, error) {
	row := s.read.QueryRowContext(ctx,
		`SELECT k.node_id, n.name, k.key_id, k.public_key, k.alg, k.status, n.status, k.created_at
		   FROM node_keys k JOIN nodes n ON n.node_id = k.node_id
		  WHERE k.key_id = ?
		  ORDER BY CASE k.status WHEN 'active' THEN 0 WHEN 'next' THEN 1 ELSE 2 END
		  LIMIT 1`, keyID)
	var r NodeKeyRef
	if err := row.Scan(&r.NodeID, &r.NodeName, &r.KeyID, &r.PublicKey, &r.Alg, &r.KeyStatus, &r.NodeStatus, &r.KeyCreatedAt); err != nil {
		if err == sql.ErrNoRows {
			return NodeKeyRef{}, storeErr(KindNotFound, "node key not found")
		}
		return NodeKeyRef{}, convertError("select node_keys", err)
	}
	return r, nil
}

// NodeKeyExists reports whether keyID is bound to any node (active, next,
// retired or revoked).
func (s *Store) NodeKeyExists(ctx context.Context, keyID string) (bool, error) {
	var n int
	if err := s.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_keys WHERE key_id = ?`, keyID).Scan(&n); err != nil {
		return false, convertError("count node_keys", err)
	}
	return n > 0, nil
}

// NodeGet returns one nodes row or KindNotFound.
func (s *Store) NodeGet(ctx context.Context, nodeID string) (Node, error) {
	row := s.read.QueryRowContext(ctx,
		`SELECT node_id, name, COALESCE(platform,''), COALESCE(software_json,''), protocol_major, protocol_minor, spec_patch,
		        verified_protocol_major, verified_protocol_minor, verified_protocol_patch, COALESCE(manifest_hash,''),
		        COALESCE(group_id,''), status, connection_state, COALESCE(last_heartbeat_at,0),
		        security_reload_required, protocol_reload_required, COALESCE(features_json,''), COALESCE(limits_json,''),
		        paired_at, COALESCE(approved_by,'')
		   FROM nodes WHERE node_id = ?`, nodeID)
	var n Node
	var sec, pro int
	if err := row.Scan(&n.NodeID, &n.Name, &n.Platform, &n.SoftwareJSON, &n.ProtocolMajor, &n.ProtocolMinor, &n.SpecPatch,
		&n.VerifiedMajor, &n.VerifiedMinor, &n.VerifiedPatch, &n.ManifestHash, &n.GroupID, &n.Status, &n.ConnectionState,
		&n.LastHeartbeatAt, &sec, &pro, &n.FeaturesJSON, &n.LimitsJSON, &n.PairedAt, &n.ApprovedBy); err != nil {
		if err == sql.ErrNoRows {
			return Node{}, storeErr(KindNotFound, "node not found")
		}
		return Node{}, convertError("select nodes", err)
	}
	n.SecurityReloadRequired = sec != 0
	n.ProtocolReloadRequired = pro != 0
	return n, nil
}

// NodeSetVerifiedProtocol persists the verified protocol version and the
// downgrade-protection columns. The caller (internal/nodes) enforces the
// monotonic (no downgrade) rule before calling.
func (s *Store) NodeSetVerifiedProtocol(ctx context.Context, nodeID string, major, minor, patch int) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE nodes SET protocol_major = ?, protocol_minor = ?, spec_patch = ?,
			   verified_protocol_major = ?, verified_protocol_minor = ?, verified_protocol_patch = ?
			  WHERE node_id = ?`, major, minor, patch, major, minor, patch, nodeID); err != nil {
			return convertError("update nodes verified protocol", err)
		}
		return nil
	})
}

// NodeHeartbeatParams is the persisted part of a POST /heartbeat.
type NodeHeartbeatParams struct {
	NodeID        string
	Now           int64
	Platform      string
	SoftwareJSON  string
	FeaturesJSON  string
	LimitsJSON    string
	ManifestHash  string
	ClearSecurity bool
	ClearProtocol bool
}

// NodeHeartbeat records liveness and optional state; it clears the one-shot
// reload flags when instructed and returns the flags as they were before the
// clear so the heartbeat response can deliver them.
func (s *Store) NodeHeartbeat(ctx context.Context, p NodeHeartbeatParams) (securityReload, protocolReload bool, err error) {
	err = s.WithImmediateTx(ctx, func(tx *Tx) error {
		var sec, pro int
		if qerr := tx.q.QueryRowContext(ctx,
			`SELECT security_reload_required, protocol_reload_required FROM nodes WHERE node_id = ?`, p.NodeID).Scan(&sec, &pro); qerr != nil {
			if qerr == sql.ErrNoRows {
				return storeErr(KindNotFound, "node not found")
			}
			return convertError("select node reload flags", qerr)
		}
		securityReload, protocolReload = sec != 0, pro != 0
		newSec, newPro := sec, pro
		if p.ClearSecurity {
			newSec = 0
		}
		if p.ClearProtocol {
			newPro = 0
		}
		if _, uerr := tx.q.ExecContext(ctx,
			`UPDATE nodes SET connection_state = 'online', last_heartbeat_at = ?,
			   platform = CASE WHEN ? != '' THEN ? ELSE platform END,
			   software_json = CASE WHEN ? != '' THEN ? ELSE software_json END,
			   features_json = CASE WHEN ? != '' THEN ? ELSE features_json END,
			   limits_json = CASE WHEN ? != '' THEN ? ELSE limits_json END,
			   manifest_hash = CASE WHEN ? != '' THEN ? ELSE manifest_hash END,
			   security_reload_required = ?, protocol_reload_required = ?
			  WHERE node_id = ?`,
			p.Now, p.Platform, p.Platform, p.SoftwareJSON, p.SoftwareJSON, p.FeaturesJSON, p.FeaturesJSON,
			p.LimitsJSON, p.LimitsJSON, p.ManifestHash, p.ManifestHash, newSec, newPro, p.NodeID); uerr != nil {
			return convertError("update node heartbeat", uerr)
		}
		return nil
	})
	return securityReload, protocolReload, err
}

// NodesSetReloadFlags sets the server-to-node reload notification flags for
// every active node (security_reload_required / protocol_reload_required).
func (s *Store) NodesSetReloadFlags(ctx context.Context, security, protocol bool) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE nodes SET security_reload_required = CASE WHEN ? THEN 1 ELSE security_reload_required END,
			   protocol_reload_required = CASE WHEN ? THEN 1 ELSE protocol_reload_required END
			  WHERE status = 'active'`, boolToInt(security), boolToInt(protocol)); err != nil {
			return convertError("set node reload flags", err)
		}
		return nil
	})
}

// NodeRevoke marks a node revoked (administrator revocation, AUT201 for
// every request signed by its keys from then on).
func (s *Store) NodeRevoke(ctx context.Context, nodeID, reason string, now int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		res, err := tx.q.ExecContext(ctx,
			`UPDATE nodes SET status = 'revoked', revoked_at = ?, revoke_reason = ?, connection_state = 'offline'
			  WHERE node_id = ? AND status = 'active'`, now, nullIfEmpty(reason), nodeID)
		if err != nil {
			return convertError("revoke node", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return storeErr(KindNotFound, "active node not found")
		}
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE node_keys SET status = 'revoked', revoked_at = ? WHERE node_id = ? AND status IN ('active','next')`, now, nodeID); err != nil {
			return convertError("revoke node keys", err)
		}
		return nil
	})
}

// NodeKeyRotate replaces the active key of nodeID with newKeyID. It fails
// with KindConflict when newKeyID is already bound to any node (including a
// revoked one) or when oldKeyID is not the active key of nodeID.
func (s *Store) NodeKeyRotate(ctx context.Context, nodeID, oldKeyID, newKeyID string, newPublicSPKI []byte, now int64) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		var bound int
		if err := tx.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_keys WHERE key_id = ?`, newKeyID).Scan(&bound); err != nil {
			return convertError("count rotated node key", err)
		}
		if bound > 0 {
			return storeErr(KindConflict, "new node key is already bound to a node")
		}
		var nodeStatus string
		if err := tx.q.QueryRowContext(ctx, `SELECT status FROM nodes WHERE node_id = ?`, nodeID).Scan(&nodeStatus); err != nil {
			if err == sql.ErrNoRows {
				return storeErr(KindNotFound, "node not found")
			}
			return convertError("select node for rotation", err)
		}
		if nodeStatus != "active" {
			return storeErr(KindConflict, "node is revoked")
		}
		res, err := tx.q.ExecContext(ctx,
			`UPDATE node_keys SET status = 'retired', rotated_at = ? WHERE node_id = ? AND key_id = ? AND status = 'active'`,
			now, nodeID, oldKeyID)
		if err != nil {
			return convertError("retire old node key", err)
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			return storeErr(KindConflict, "old node key is not the active key")
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO node_keys (node_id, key_id, public_key, alg, status, created_at)
			 VALUES (?, ?, ?, 'ecdsa-p256-sha256', 'active', ?)`,
			nodeID, newKeyID, newPublicSPKI, now); err != nil {
			return convertError("insert rotated node key", err)
		}
		return nil
	})
}

// NodeKeyList returns every key of nodeID ordered by creation.
func (s *Store) NodeKeyList(ctx context.Context, nodeID string) ([]NodeKeyRef, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT k.node_id, '', k.key_id, k.public_key, k.alg, k.status, '', k.created_at
		   FROM node_keys k WHERE k.node_id = ? ORDER BY k.created_at, k.key_id`, nodeID)
	if err != nil {
		return nil, convertError("select node_keys", err)
	}
	defer rows.Close()
	var out []NodeKeyRef
	for rows.Next() {
		var r NodeKeyRef
		if serr := rows.Scan(&r.NodeID, &r.NodeName, &r.KeyID, &r.PublicKey, &r.Alg, &r.KeyStatus, &r.NodeStatus, &r.KeyCreatedAt); serr != nil {
			return nil, convertError("scan node_keys", serr)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate node_keys", err)
	}
	return out, nil
}

// ---------------------------------------------------------------- node E2EE

// NodeE2EE is one node_e2ee row.
type NodeE2EE struct {
	NodeID               string
	PublicKey            []byte // 65-byte uncompressed P-256 point
	Kid                  string
	Suite                string
	Policy               string
	Supported            bool
	PreviousKid          string
	PreviousKey          []byte
	PreviousKeyExpiresAt int64
	UpdatedAt            int64
}

// NodeE2EEGet returns the Node's E2EE state, or KindNotFound when the Node
// has never called PUT /e2ee (treated as supported=false, policy=off).
func (s *Store) NodeE2EEGet(ctx context.Context, nodeID string) (NodeE2EE, error) {
	row := s.read.QueryRowContext(ctx,
		`SELECT node_id, public_key, COALESCE(kid,''), suite, policy, supported,
		        COALESCE(previous_kid,''), previous_key, COALESCE(previous_key_expires_at,0), updated_at
		   FROM node_e2ee WHERE node_id = ?`, nodeID)
	var e NodeE2EE
	var pub, prev []byte
	var sup int
	if err := row.Scan(&e.NodeID, &pub, &e.Kid, &e.Suite, &e.Policy, &sup, &e.PreviousKid, &prev, &e.PreviousKeyExpiresAt, &e.UpdatedAt); err != nil {
		if err == sql.ErrNoRows {
			return NodeE2EE{}, storeErr(KindNotFound, "node e2ee state not found")
		}
		return NodeE2EE{}, convertError("select node_e2ee", err)
	}
	e.PublicKey = append([]byte(nil), pub...)
	e.PreviousKey = append([]byte(nil), prev...)
	e.Supported = sup != 0
	return e, nil
}

// NodeE2EEPut stores the Node's E2EE declaration. When the kid changes, the
// previous key is retained for decrypting in-flight requests until now+300 s
// (the SNP rotation grace period). It returns the previous kid and its
// expiry so the caller can report them.
func (s *Store) NodeE2EEPut(ctx context.Context, n NodeE2EE, graceSeconds int64) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		var oldKid string
		var oldPub []byte
		err := tx.q.QueryRowContext(ctx,
			`SELECT COALESCE(kid,''), public_key FROM node_e2ee WHERE node_id = ?`, n.NodeID).Scan(&oldKid, &oldPub)
		hasOld := err == nil
		if err != nil && err != sql.ErrNoRows {
			return convertError("select previous node_e2ee", err)
		}
		prevKid, prevKey, prevUntil := n.PreviousKid, n.PreviousKey, n.PreviousKeyExpiresAt
		if hasOld && oldKid != "" && oldKid != n.Kid {
			prevKid = oldKid
			prevKey = oldPub
			prevUntil = n.UpdatedAt + graceSeconds
		}
		if !hasOld || oldKid == n.Kid {
			// Same kid: keep any existing grace record untouched.
			if hasOld {
				var pk string
				var pu int64
				var pkb []byte
				if serr := tx.q.QueryRowContext(ctx,
					`SELECT COALESCE(previous_kid,''), previous_key, COALESCE(previous_key_expires_at,0) FROM node_e2ee WHERE node_id = ?`, n.NodeID).Scan(&pk, &pkb, &pu); serr != nil {
					return convertError("select node_e2ee grace", serr)
				}
				prevKid, prevKey, prevUntil = pk, pkb, pu
			}
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO node_e2ee (node_id, public_key, kid, suite, policy, supported, previous_kid, previous_key,
			   previous_key_expires_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(node_id) DO UPDATE SET
			   public_key = excluded.public_key, kid = excluded.kid, suite = excluded.suite, policy = excluded.policy,
			   supported = excluded.supported, previous_kid = excluded.previous_kid, previous_key = excluded.previous_key,
			   previous_key_expires_at = excluded.previous_key_expires_at, updated_at = excluded.updated_at`,
			n.NodeID, nullBytes(n.PublicKey), nullIfEmpty(n.Kid), n.Suite, n.Policy, boolToInt(n.Supported),
			nullIfEmpty(prevKid), nullBytes(prevKey), nullIfZero(prevUntil), n.UpdatedAt); err != nil {
			return convertError("upsert node_e2ee", err)
		}
		return nil
	})
}

func nullBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// ---------------------------------------------------------------- kill switch / bundle state

// SNPSyncKillSwitch replaces snp_kill_switch with the verified bundle's
// disabled[] targets (one row per target, disabled=1) and records the source
// bundle digest. It is only called with a verified bundle; an unverified or
// failed reload never touches the table (sticky kill switch).
func (s *Store) SNPSyncKillSwitch(ctx context.Context, targets []string, sourceBundleSHA256 string, now int64) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM snp_kill_switch`); err != nil {
			return convertError("clear snp_kill_switch", err)
		}
		for _, target := range targets {
			if _, err := tx.q.ExecContext(ctx,
				`INSERT INTO snp_kill_switch (op_name, disabled, source_bundle_sha256, updated_at)
				 VALUES (?, 1, ?, ?) ON CONFLICT(op_name) DO UPDATE SET disabled = 1,
				   source_bundle_sha256 = excluded.source_bundle_sha256, updated_at = excluded.updated_at`,
				target, sourceBundleSHA256, now); err != nil {
				return convertError("insert snp_kill_switch", err)
			}
		}
		return nil
	})
}

// SNPKillSwitchList returns the disabled targets currently in force.
func (s *Store) SNPKillSwitchList(ctx context.Context) ([]string, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT op_name FROM snp_kill_switch WHERE disabled = 1 ORDER BY op_name`)
	if err != nil {
		return nil, convertError("select snp_kill_switch", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if serr := rows.Scan(&name); serr != nil {
			return nil, convertError("scan snp_kill_switch", serr)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate snp_kill_switch", err)
	}
	return out, nil
}

// SNPBundleState is the single snp_bundle_state row (id = 1).
type SNPBundleState struct {
	SpecRelease      string
	ProtocolMajor    int
	ProtocolMinor    int
	SpecPatch        int
	BundleSHA256     string
	VerifiedAt       int64
	PinnedKeyIDsJSON string
	NextServerKeyID  string
}

// SNPBundleStateGet returns the persisted verified bundle state or
// KindNotFound.
func (s *Store) SNPBundleStateGet(ctx context.Context) (SNPBundleState, error) {
	var b SNPBundleState
	err := s.read.QueryRowContext(ctx,
		`SELECT spec_release, protocol_major, protocol_minor, spec_patch, bundle_sha256, verified_at,
		        pinned_key_ids, COALESCE(next_server_key_id,'')
		   FROM snp_bundle_state WHERE id = 1`).Scan(&b.SpecRelease, &b.ProtocolMajor, &b.ProtocolMinor, &b.SpecPatch,
		&b.BundleSHA256, &b.VerifiedAt, &b.PinnedKeyIDsJSON, &b.NextServerKeyID)
	if err != nil {
		if err == sql.ErrNoRows {
			return SNPBundleState{}, storeErr(KindNotFound, "bundle state not found")
		}
		return SNPBundleState{}, convertError("select snp_bundle_state", err)
	}
	return b, nil
}

// SNPBundleStatePut upserts the single snp_bundle_state row.
func (s *Store) SNPBundleStatePut(ctx context.Context, b SNPBundleState) error {
	if b.PinnedKeyIDsJSON == "" {
		b.PinnedKeyIDsJSON = "[]"
	}
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO snp_bundle_state (id, spec_release, protocol_major, protocol_minor, spec_patch, bundle_sha256,
			   verified_at, pinned_key_ids, next_server_key_id)
			 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET
			   spec_release = excluded.spec_release, protocol_major = excluded.protocol_major,
			   protocol_minor = excluded.protocol_minor, spec_patch = excluded.spec_patch,
			   bundle_sha256 = excluded.bundle_sha256, verified_at = excluded.verified_at,
			   pinned_key_ids = excluded.pinned_key_ids, next_server_key_id = excluded.next_server_key_id`,
			b.SpecRelease, b.ProtocolMajor, b.ProtocolMinor, b.SpecPatch, b.BundleSHA256, b.VerifiedAt,
			b.PinnedKeyIDsJSON, nullIfEmpty(b.NextServerKeyID)); err != nil {
			return convertError("upsert snp_bundle_state", err)
		}
		return nil
	})
}

// ---------------------------------------------------------------- nonce replay

// UseSNPNonce records a single-use SNP nonce in the shared nonces table
// (kind snp_nonce / snp_pair_nonce). Expired rows are purged first; when the
// live cache already holds maxEntries rows the call fails closed (full=true)
// without evicting any old row. fresh=false means the nonce was already
// recorded (replay).
func (s *Store) UseSNPNonce(ctx context.Context, kind, keyID, nonceHash string, now, expiresAt int64, maxEntries int) (fresh, full bool, err error) {
	err = s.WithImmediateTx(ctx, func(tx *Tx) error {
		if _, eerr := tx.q.ExecContext(ctx, `DELETE FROM nonces WHERE expires_at <= ?`, now); eerr != nil {
			return convertError("purge nonces", eerr)
		}
		var count int
		if qerr := tx.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM nonces WHERE expires_at > ?`, now).Scan(&count); qerr != nil {
			return convertError("count nonces", qerr)
		}
		if maxEntries > 0 && count >= maxEntries {
			full = true
			return nil
		}
		res, eerr := tx.q.ExecContext(ctx,
			`INSERT OR IGNORE INTO nonces (kind, key_id, nonce_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
			kind, keyID, nonceHash, now, expiresAt)
		if eerr != nil {
			return convertError("insert nonces", eerr)
		}
		n, _ := res.RowsAffected()
		fresh = n == 1
		return nil
	})
	return fresh, full, err
}

// ---------------------------------------------------------------- revoked key ids

// RevokedKeyIDsList returns every key id in the append-only revoked_key_ids
// table.
func (s *Store) RevokedKeyIDsList(ctx context.Context) ([]string, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT key_id FROM revoked_key_ids ORDER BY key_id`)
	if err != nil {
		return nil, convertError("select revoked_key_ids", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if serr := rows.Scan(&id); serr != nil {
			return nil, convertError("scan revoked_key_ids", serr)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate revoked_key_ids", err)
	}
	return out, nil
}

// RevokedKeyIDAdd appends one revoked key id (INSERT OR IGNORE: the table is
// append-only and duplicate revocations are no-ops).
func (s *Store) RevokedKeyIDAdd(ctx context.Context, keyID, purpose, reason, source, bundleSHA256, specVersion string, now int64) error {
	if source == "" {
		source = "bundle"
	}
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT OR IGNORE INTO revoked_key_ids (key_id, purpose, revoked_at, reason, source, bundle_sha256, spec_version)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			keyID, purpose, now, nullIfEmpty(reason), source, nullIfEmpty(bundleSHA256), nullIfEmpty(specVersion)); err != nil {
			return convertError("insert revoked_key_ids", err)
		}
		return nil
	})
}

// ---------------------------------------------------------------- server SNP signing key

// SNPServerKey is one snp_server_keys row (Server ECDSA P-256 signing key).
type SNPServerKey struct {
	KeyID         string
	Alg           string
	PublicKey     []byte // SPKI DER
	PrivateKeyEnc []byte // AES-256-GCM(KEK, PKCS#8)
	KEKVersion    int64
	Status        string
	CreatedAt     int64
}

// SNPServerKeyGet returns the key with the given status ("active" or "next").
func (s *Store) SNPServerKeyGet(ctx context.Context, status string) (SNPServerKey, error) {
	var k SNPServerKey
	err := s.read.QueryRowContext(ctx,
		`SELECT key_id, alg, public_key, private_key_enc, kek_version, status, created_at
		   FROM snp_server_keys WHERE status = ? ORDER BY created_at DESC LIMIT 1`, status).
		Scan(&k.KeyID, &k.Alg, &k.PublicKey, &k.PrivateKeyEnc, &k.KEKVersion, &k.Status, &k.CreatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return SNPServerKey{}, storeErr(KindNotFound, "snp server key not found")
		}
		return SNPServerKey{}, convertError("select snp_server_keys", err)
	}
	return k, nil
}

// SNPServerKeyInsert inserts a new active SNP server signing key. The
// partial unique index allows at most one active (and one next) key.
func (s *Store) SNPServerKeyInsert(ctx context.Context, k SNPServerKey) error {
	if k.Status == "" {
		k.Status = KeyStatusActive
	}
	if k.KEKVersion == 0 {
		k.KEKVersion = DefaultKEKVersion
	}
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO snp_server_keys (key_id, alg, public_key, private_key_enc, kek_version, status, created_at)
			 VALUES (?, 'ecdsa-p256-sha256', ?, ?, ?, ?, ?)`,
			k.KeyID, k.PublicKey, k.PrivateKeyEnc, k.KEKVersion, k.Status, k.CreatedAt); err != nil {
			return convertError("insert snp_server_keys", err)
		}
		return nil
	})
}

// MarshalStringListJSON is the JSON encoding used for pinned_key_ids.
func MarshalStringListJSON(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}
