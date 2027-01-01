package store

import (
	"context"
	"database/sql"
	"strings"
)

// Node administration repository (PR-11): manifests, declared operations and
// docs with their approval status, mounts, node groups, signs, Node-originated
// requests and non-job node events. All SQL for these tables lives here.

// ---------------------------------------------------------------- manifest

// NodeManifest is one node_manifests row.
type NodeManifest struct {
	NodeID       string
	ManifestHash string
	RawJSON      string
	DocsJSON     string
	UpdatedAt    int64
}

// NodeMount is one node_mounts row.
type NodeMount struct {
	NodeID           string
	Mount            string
	PathStyle        string
	CaseSensitive    bool
	Access           string
	AllowedMime      string
	Backend          string
	MaxFileBytes     int64
	SupportsIfMatch  bool
	SupportsSymlinks bool
	DeclaredAt       int64
}

// NodeOperation is one node_operations row with its approval status. The
// execution-time invariant (plan §1.5 #1) is operation_hash == approved_hash
// while approval_status is approved.
type NodeOperation struct {
	NodeID           string
	OpName           string
	OperationHash    string
	ApprovedHash     string
	Risk             string
	ExclusiveGroup   string
	Idempotent       *bool
	Cancellable      *bool
	InputSchemaJSON  string
	OutputSchemaJSON string
	ApprovalStatus   string
	ApprovalReason   string
	ApprovedAt       int64
	ApprovedBy       string
	RejectedAt       int64
	FirstSeenAt      int64
	UpdatedAt        int64
}

// NodeDoc is one node_docs row (quarantined Node-supplied documentation).
type NodeDoc struct {
	NodeID         string
	DocID          string
	Hash           string
	Title          string
	Body           string
	ApprovalStatus string
	ApprovedBy     string
	ApprovedAt     int64
	UpdatedAt      int64
}

// Approval statuses shared by node_operations and node_docs.
const (
	NodeOpApproved = "approved"
	NodeOpPending  = "pending"
	NodeOpRejected = "rejected"

	// AutoApprovedBy is the approved_by marker of an operation auto-approved
	// inside the one-shot window opened by the pairing approval.
	AutoApprovedBy = "pairing_auto"
)

// ManifestOperationDecl is one declared operation handed to NodeManifestPut.
type ManifestOperationDecl struct {
	OpName           string
	OperationHash    string
	Risk             string
	ExclusiveGroup   string
	Idempotent       *bool
	Cancellable      *bool
	InputSchemaJSON  string
	OutputSchemaJSON string
	// OfficialHash is the JCS hash of the matching official operations.json
	// entry when the operation is a std.* whose name exists there ("" otherwise).
	OfficialHash string
}

// ManifestDocDecl is one declared doc handed to NodeManifestPut.
type ManifestDocDecl struct {
	DocID string
	Hash  string
	Title string
	Body  string
}

// ManifestPutParams is the atomic manifest replacement.
type ManifestPutParams struct {
	NodeID       string
	ManifestHash string
	RawJSON      string
	DocsJSON     string
	Now          int64
	Mounts       []NodeMount
	Operations   []ManifestOperationDecl
	Docs         []ManifestDocDecl
}

// NodeManifestGet returns the stored manifest or KindNotFound.
func (s *Store) NodeManifestGet(ctx context.Context, nodeID string) (NodeManifest, error) {
	var m NodeManifest
	err := s.read.QueryRowContext(ctx,
		`SELECT node_id, manifest_hash, raw_json, COALESCE(docs_json,''), updated_at FROM node_manifests WHERE node_id = ?`, nodeID).
		Scan(&m.NodeID, &m.ManifestHash, &m.RawJSON, &m.DocsJSON, &m.UpdatedAt)
	if err == sql.ErrNoRows {
		return NodeManifest{}, storeErr(KindNotFound, "node manifest not found")
	}
	if err != nil {
		return NodeManifest{}, convertError("select node_manifests", err)
	}
	return m, nil
}

func nullBoolPtr(p *bool) any {
	if p == nil {
		return nil
	}
	if *p {
		return 1
	}
	return 0
}

func boolPtrFromNull(nb sql.NullBool) *bool {
	if !nb.Valid {
		return nil
	}
	v := nb.Bool
	return &v
}

// NodeManifestPut replaces the Node's manifest atomically:
//
//   - node_manifests, node_mounts (full replacement) and nodes.manifest_hash
//     are rewritten;
//   - an operation keeps its approval status only while its operation_hash
//     is unchanged. A new or changed hash is always pending with
//     approved_hash NULL — the only exception is the one-shot
//     nodes.auto_approve_pending window opened by the pairing approval, where
//     a std.* operation whose operation_hash equals its official definition
//     hash is recorded approved with approved_hash = operation_hash;
//   - operations no longer declared are removed;
//   - a doc is keyed by (doc_id, hash): an unseen (doc_id, hash) becomes
//     pending and any content change is therefore pending again;
//   - the auto_approve_pending window is consumed by this call.
func (s *Store) NodeManifestPut(ctx context.Context, p ManifestPutParams) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		var autoApprove int
		var nodeStatus string
		if err := tx.q.QueryRowContext(ctx,
			`SELECT auto_approve_pending, status FROM nodes WHERE node_id = ?`, p.NodeID).Scan(&autoApprove, &nodeStatus); err != nil {
			if err == sql.ErrNoRows {
				return storeErr(KindNotFound, "node not found")
			}
			return convertError("select node manifest flags", err)
		}
		window := autoApprove != 0

		// Existing operations (hash + approval).
		type opRow struct {
			hash, status, approvedHash string
			approvedAt                 int64
			approvedBy                 string
		}
		existing := map[string]opRow{}
		rows, err := tx.q.QueryContext(ctx,
			`SELECT op_name, operation_hash, approval_status, COALESCE(approved_hash,''), COALESCE(approved_at,0), COALESCE(approved_by,'')
			   FROM node_operations WHERE node_id = ?`, p.NodeID)
		if err != nil {
			return convertError("select node_operations", err)
		}
		for rows.Next() {
			var name string
			var r opRow
			if serr := rows.Scan(&name, &r.hash, &r.status, &r.approvedHash, &r.approvedAt, &r.approvedBy); serr != nil {
				rows.Close()
				return convertError("scan node_operations", serr)
			}
			existing[name] = r
		}
		if rerr := rows.Err(); rerr != nil {
			rows.Close()
			return convertError("iterate node_operations", rerr)
		}
		rows.Close()

		keep := make(map[string]struct{}, len(p.Operations))
		for _, op := range p.Operations {
			keep[op.OpName] = struct{}{}
			prev, had := existing[op.OpName]
			status := NodeOpPending
			approvedHash := ""
			var approvedAt int64
			approvedBy := ""
			if had && prev.hash == op.OperationHash && prev.status == NodeOpApproved && prev.approvedHash == op.OperationHash {
				status, approvedHash, approvedAt, approvedBy = NodeOpApproved, prev.approvedHash, prev.approvedAt, prev.approvedBy
			} else if window && strings.HasPrefix(op.OpName, "std.") && op.OfficialHash != "" && op.OperationHash == op.OfficialHash {
				status, approvedHash, approvedAt, approvedBy = NodeOpApproved, op.OperationHash, p.Now, AutoApprovedBy
			}
			if _, err := tx.q.ExecContext(ctx,
				`INSERT INTO node_operations (node_id, op_name, operation_hash, approved_hash, risk, exclusive_group,
				   idempotent, cancellable, input_schema_json, output_schema_json, approval_status, approval_reason,
				   approved_at, approved_by, rejected_at, first_seen_at, updated_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, NULL, ?, ?)
				 ON CONFLICT(node_id, op_name) DO UPDATE SET
				   operation_hash = excluded.operation_hash, approved_hash = excluded.approved_hash,
				   risk = excluded.risk, exclusive_group = excluded.exclusive_group,
				   idempotent = excluded.idempotent, cancellable = excluded.cancellable,
				   input_schema_json = excluded.input_schema_json, output_schema_json = excluded.output_schema_json,
				   approval_status = excluded.approval_status, approval_reason = NULL,
				   approved_at = excluded.approved_at, approved_by = excluded.approved_by,
				   rejected_at = NULL, updated_at = excluded.updated_at`,
				p.NodeID, op.OpName, op.OperationHash, nullIfEmpty(approvedHash), nullIfEmpty(op.Risk),
				nullIfEmpty(op.ExclusiveGroup), nullBoolPtr(op.Idempotent), nullBoolPtr(op.Cancellable),
				nullIfEmpty(op.InputSchemaJSON), nullIfEmpty(op.OutputSchemaJSON), status,
				nullIfZero(approvedAt), nullIfEmpty(approvedBy), p.Now, p.Now); err != nil {
				return convertError("upsert node_operations", err)
			}
		}
		for name := range existing {
			if _, ok := keep[name]; ok {
				continue
			}
			if _, err := tx.q.ExecContext(ctx, `DELETE FROM node_operations WHERE node_id = ? AND op_name = ?`, p.NodeID, name); err != nil {
				return convertError("delete removed node_operations", err)
			}
		}

		// Quarantined node docs keyed by (doc_id, hash).
		for _, d := range p.Docs {
			if _, err := tx.q.ExecContext(ctx,
				`INSERT OR IGNORE INTO node_docs (node_id, doc_id, hash, title, body, approval_status, approved_at, approved_by, updated_at)
				 VALUES (?, ?, ?, ?, ?, 'pending', NULL, NULL, ?)`,
				p.NodeID, d.DocID, d.Hash, nullIfEmpty(d.Title), d.Body, p.Now); err != nil {
				return convertError("insert node_docs", err)
			}
		}

		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO node_manifests (node_id, manifest_hash, raw_json, docs_json, updated_at)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(node_id) DO UPDATE SET manifest_hash = excluded.manifest_hash, raw_json = excluded.raw_json,
			   docs_json = excluded.docs_json, updated_at = excluded.updated_at`,
			p.NodeID, p.ManifestHash, p.RawJSON, nullIfEmpty(p.DocsJSON), p.Now); err != nil {
			return convertError("upsert node_manifests", err)
		}
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM node_mounts WHERE node_id = ?`, p.NodeID); err != nil {
			return convertError("clear node_mounts", err)
		}
		for _, m := range p.Mounts {
			if _, err := tx.q.ExecContext(ctx,
				`INSERT INTO node_mounts (node_id, mount, path_style, case_sensitive, access, allowed_mime, backend,
				   max_file_bytes, supports_if_match, supports_symlinks, declared_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				p.NodeID, m.Mount, m.PathStyle, boolToInt(m.CaseSensitive), m.Access, nullIfEmpty(m.AllowedMime),
				nullIfEmpty(m.Backend), nullIfZero(m.MaxFileBytes), boolToInt(m.SupportsIfMatch), boolToInt(m.SupportsSymlinks), p.Now); err != nil {
				return convertError("insert node_mounts", err)
			}
		}
		if _, err := tx.q.ExecContext(ctx,
			`UPDATE nodes SET manifest_hash = ?, auto_approve_pending = 0 WHERE node_id = ?`, p.ManifestHash, p.NodeID); err != nil {
			return convertError("update nodes manifest hash", err)
		}
		return nil
	})
}

const nodeOperationColumns = `node_id, op_name, operation_hash, COALESCE(approved_hash,''), COALESCE(risk,''),
	COALESCE(exclusive_group,''), idempotent, cancellable, COALESCE(input_schema_json,''), COALESCE(output_schema_json,''),
	approval_status, COALESCE(approval_reason,''), COALESCE(approved_at,0), COALESCE(approved_by,''), COALESCE(rejected_at,0),
	first_seen_at, updated_at`

func scanNodeOperation(sc interface{ Scan(...any) error }) (NodeOperation, error) {
	var o NodeOperation
	var idem, canc sql.NullBool
	err := sc.Scan(&o.NodeID, &o.OpName, &o.OperationHash, &o.ApprovedHash, &o.Risk, &o.ExclusiveGroup, &idem, &canc,
		&o.InputSchemaJSON, &o.OutputSchemaJSON, &o.ApprovalStatus, &o.ApprovalReason, &o.ApprovedAt, &o.ApprovedBy,
		&o.RejectedAt, &o.FirstSeenAt, &o.UpdatedAt)
	o.Idempotent, o.Cancellable = boolPtrFromNull(idem), boolPtrFromNull(canc)
	return o, err
}

// NodeOperationList returns every declared operation of the node.
func (s *Store) NodeOperationList(ctx context.Context, nodeID string) ([]NodeOperation, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT `+nodeOperationColumns+` FROM node_operations WHERE node_id = ? ORDER BY op_name`, nodeID)
	if err != nil {
		return nil, convertError("select node_operations", err)
	}
	defer rows.Close()
	var out []NodeOperation
	for rows.Next() {
		o, serr := scanNodeOperation(rows)
		if serr != nil {
			return nil, convertError("scan node_operations", serr)
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate node_operations", err)
	}
	return out, nil
}

// NodeOperationGet returns one declared operation or KindNotFound.
func (s *Store) NodeOperationGet(ctx context.Context, nodeID, opName string) (NodeOperation, error) {
	o, err := scanNodeOperation(s.read.QueryRowContext(ctx,
		`SELECT `+nodeOperationColumns+` FROM node_operations WHERE node_id = ? AND op_name = ?`, nodeID, opName))
	if err == sql.ErrNoRows {
		return NodeOperation{}, storeErr(KindNotFound, "node operation not found")
	}
	if err != nil {
		return NodeOperation{}, convertError("select node_operation", err)
	}
	return o, nil
}

// NodeOperationDecide records a human approval or rejection of the operation's
// current declaration. Approving binds approved_hash to the current
// operation_hash; rejecting clears approved_hash.
func (s *Store) NodeOperationDecide(ctx context.Context, nodeID, opName, by string, approve bool, reason string, now int64) (NodeOperation, error) {
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		_, qerr := scanNodeOperation(tx.q.QueryRowContext(ctx,
			`SELECT `+nodeOperationColumns+` FROM node_operations WHERE node_id = ? AND op_name = ?`, nodeID, opName))
		if qerr == sql.ErrNoRows {
			return storeErr(KindNotFound, "node operation not found")
		}
		if qerr != nil {
			return convertError("select node_operation", qerr)
		}
		if approve {
			_, err := tx.q.ExecContext(ctx,
				`UPDATE node_operations SET approval_status = 'approved', approved_hash = operation_hash,
				   approval_reason = ?, approved_at = ?, approved_by = ?, rejected_at = NULL, updated_at = ?
				 WHERE node_id = ? AND op_name = ?`, nullIfEmpty(reason), now, nullIfEmpty(by), now, nodeID, opName)
			if err != nil {
				return convertError("approve node_operation", err)
			}
			return nil
		}
		_, err := tx.q.ExecContext(ctx,
			`UPDATE node_operations SET approval_status = 'rejected', approved_hash = NULL, approval_reason = ?,
			   rejected_at = ?, updated_at = ? WHERE node_id = ? AND op_name = ?`,
			nullIfEmpty(reason), now, now, nodeID, opName)
		if err != nil {
			return convertError("reject node_operation", err)
		}
		return nil
	})
	if err != nil {
		return NodeOperation{}, err
	}
	return s.NodeOperationGet(ctx, nodeID, opName)
}

// NodeMountsList returns the Node's declared mounts.
func (s *Store) NodeMountsList(ctx context.Context, nodeID string) ([]NodeMount, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT node_id, mount, path_style, case_sensitive, access, COALESCE(allowed_mime,''), COALESCE(backend,''),
		        COALESCE(max_file_bytes,0), supports_if_match, supports_symlinks, declared_at
		   FROM node_mounts WHERE node_id = ? ORDER BY length(mount) DESC, mount`, nodeID)
	if err != nil {
		return nil, convertError("select node_mounts", err)
	}
	defer rows.Close()
	var out []NodeMount
	for rows.Next() {
		var m NodeMount
		var cs, ifm, sym int
		if serr := rows.Scan(&m.NodeID, &m.Mount, &m.PathStyle, &cs, &m.Access, &m.AllowedMime, &m.Backend,
			&m.MaxFileBytes, &ifm, &sym, &m.DeclaredAt); serr != nil {
			return nil, convertError("scan node_mounts", serr)
		}
		m.CaseSensitive, m.SupportsIfMatch, m.SupportsSymlinks = cs != 0, ifm != 0, sym != 0
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate node_mounts", err)
	}
	return out, nil
}

const nodeDocColumns = `node_id, doc_id, hash, COALESCE(title,''), body, approval_status, COALESCE(approved_by,''), COALESCE(approved_at,0), updated_at`

func scanNodeDoc(sc interface{ Scan(...any) error }) (NodeDoc, error) {
	var d NodeDoc
	err := sc.Scan(&d.NodeID, &d.DocID, &d.Hash, &d.Title, &d.Body, &d.ApprovalStatus, &d.ApprovedBy, &d.ApprovedAt, &d.UpdatedAt)
	return d, err
}

// NodeDocList returns every quarantined doc version of the node, newest first.
func (s *Store) NodeDocList(ctx context.Context, nodeID string) ([]NodeDoc, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT `+nodeDocColumns+` FROM node_docs WHERE node_id = ? ORDER BY updated_at DESC, doc_id, hash`, nodeID)
	if err != nil {
		return nil, convertError("select node_docs", err)
	}
	defer rows.Close()
	var out []NodeDoc
	for rows.Next() {
		d, serr := scanNodeDoc(rows)
		if serr != nil {
			return nil, convertError("scan node_docs", serr)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate node_docs", err)
	}
	return out, nil
}

// NodeDocGet returns one (doc_id, hash) version or KindNotFound.
func (s *Store) NodeDocGet(ctx context.Context, nodeID, docID, hash string) (NodeDoc, error) {
	d, err := scanNodeDoc(s.read.QueryRowContext(ctx,
		`SELECT `+nodeDocColumns+` FROM node_docs WHERE node_id = ? AND doc_id = ? AND hash = ?`, nodeID, docID, hash))
	if err == sql.ErrNoRows {
		return NodeDoc{}, storeErr(KindNotFound, "node doc not found")
	}
	if err != nil {
		return NodeDoc{}, convertError("select node_doc", err)
	}
	return d, nil
}

// NodeDocDecide records a human approval or rejection of one (doc_id, hash)
// version. When hash is empty the most recently updated version of docID is
// decided. Returned doc is the decided row.
func (s *Store) NodeDocDecide(ctx context.Context, nodeID, docID, hash, by string, approve bool, now int64) (NodeDoc, error) {
	var out NodeDoc
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		var q string
		var args []any
		q = `SELECT ` + nodeDocColumns + ` FROM node_docs WHERE node_id = ? AND doc_id = ?`
		args = []any{nodeID, docID}
		if hash != "" {
			q += ` AND hash = ?`
			args = append(args, hash)
		}
		q += ` ORDER BY updated_at DESC, hash LIMIT 1`
		d, qerr := scanNodeDoc(tx.q.QueryRowContext(ctx, q, args...))
		if qerr == sql.ErrNoRows {
			return storeErr(KindNotFound, "node doc not found")
		}
		if qerr != nil {
			return convertError("select node_doc", qerr)
		}
		if approve {
			if _, err := tx.q.ExecContext(ctx,
				`UPDATE node_docs SET approval_status = 'approved', approved_at = ?, approved_by = ?, updated_at = ?
				 WHERE node_id = ? AND doc_id = ? AND hash = ?`, now, nullIfEmpty(by), now, nodeID, docID, d.Hash); err != nil {
				return convertError("approve node_doc", err)
			}
			d.ApprovalStatus, d.ApprovedAt, d.ApprovedBy = NodeOpApproved, now, by
		} else {
			if _, err := tx.q.ExecContext(ctx,
				`UPDATE node_docs SET approval_status = 'rejected', approved_at = NULL, approved_by = ?, updated_at = ?
				 WHERE node_id = ? AND doc_id = ? AND hash = ?`, nullIfEmpty(by), now, nodeID, docID, d.Hash); err != nil {
				return convertError("reject node_doc", err)
			}
			d.ApprovalStatus, d.ApprovedAt, d.ApprovedBy = NodeOpRejected, 0, by
		}
		d.UpdatedAt = now
		out = d
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------- node groups

// NodeGroup is one node_groups row.
type NodeGroup struct {
	ID        string
	Name      string
	CreatedAt int64
	UpdatedAt int64
}

// NodeGroupCreate inserts a group; a duplicate name is KindConstraint.
func (s *Store) NodeGroupCreate(ctx context.Context, g NodeGroup) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO node_groups (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)`,
			g.ID, g.Name, g.CreatedAt, g.UpdatedAt); err != nil {
			return convertError("insert node_groups", err)
		}
		return nil
	})
}

// NodeGroupGet returns one group or KindNotFound.
func (s *Store) NodeGroupGet(ctx context.Context, id string) (NodeGroup, error) {
	var g NodeGroup
	err := s.read.QueryRowContext(ctx, `SELECT id, name, created_at, updated_at FROM node_groups WHERE id = ?`, id).
		Scan(&g.ID, &g.Name, &g.CreatedAt, &g.UpdatedAt)
	if err == sql.ErrNoRows {
		return NodeGroup{}, storeErr(KindNotFound, "node group not found")
	}
	if err != nil {
		return NodeGroup{}, convertError("select node_groups", err)
	}
	return g, nil
}

// NodeGroupList returns every group ordered by name.
func (s *Store) NodeGroupList(ctx context.Context) ([]NodeGroup, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, name, created_at, updated_at FROM node_groups ORDER BY name, id`)
	if err != nil {
		return nil, convertError("select node_groups", err)
	}
	defer rows.Close()
	var out []NodeGroup
	for rows.Next() {
		var g NodeGroup
		if serr := rows.Scan(&g.ID, &g.Name, &g.CreatedAt, &g.UpdatedAt); serr != nil {
			return nil, convertError("scan node_groups", serr)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate node_groups", err)
	}
	return out, nil
}

// NodeGroupUpdate renames a group; a duplicate name is KindConstraint.
func (s *Store) NodeGroupUpdate(ctx context.Context, id, name string, now int64) (bool, error) {
	var found bool
	err := s.WithTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx, `UPDATE node_groups SET name = ?, updated_at = ? WHERE id = ?`, name, now, id)
		if eerr != nil {
			return convertError("update node_groups", eerr)
		}
		n, _ := res.RowsAffected()
		found = n == 1
		return nil
	})
	return found, err
}

// NodeGroupDelete removes a group and detaches its member nodes (group_id is
// set to NULL first so the foreign key holds).
func (s *Store) NodeGroupDelete(ctx context.Context, id string) (bool, error) {
	var found bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if _, eerr := tx.q.ExecContext(ctx, `UPDATE nodes SET group_id = NULL WHERE group_id = ?`, id); eerr != nil {
			return convertError("detach node group members", eerr)
		}
		res, eerr := tx.q.ExecContext(ctx, `DELETE FROM node_groups WHERE id = ?`, id)
		if eerr != nil {
			return convertError("delete node_groups", eerr)
		}
		n, _ := res.RowsAffected()
		found = n == 1
		return nil
	})
	return found, err
}

// NodeList returns nodes ordered by paired_at DESC. includeRevoked=false
// returns active nodes only; groupID != "" filters by group.
func (s *Store) NodeList(ctx context.Context, groupID string, includeRevoked bool) ([]Node, error) {
	q := `SELECT node_id, name, COALESCE(platform,''), COALESCE(software_json,''), protocol_major, protocol_minor, spec_patch,
	        verified_protocol_major, verified_protocol_minor, verified_protocol_patch, COALESCE(manifest_hash,''),
	        COALESCE(group_id,''), status, connection_state, COALESCE(last_heartbeat_at,0),
	        security_reload_required, protocol_reload_required, COALESCE(features_json,''), COALESCE(limits_json,''),
	        paired_at, COALESCE(approved_by,'')
	   FROM nodes WHERE 1 = 1`
	args := []any{}
	if !includeRevoked {
		q += ` AND status = 'active'`
	}
	if groupID != "" {
		q += ` AND group_id = ?`
		args = append(args, groupID)
	}
	q += ` ORDER BY paired_at DESC, node_id`
	rows, err := s.read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, convertError("select nodes", err)
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		var sec, pro int
		if serr := rows.Scan(&n.NodeID, &n.Name, &n.Platform, &n.SoftwareJSON, &n.ProtocolMajor, &n.ProtocolMinor, &n.SpecPatch,
			&n.VerifiedMajor, &n.VerifiedMinor, &n.VerifiedPatch, &n.ManifestHash, &n.GroupID, &n.Status, &n.ConnectionState,
			&n.LastHeartbeatAt, &sec, &pro, &n.FeaturesJSON, &n.LimitsJSON, &n.PairedAt, &n.ApprovedBy); serr != nil {
			return nil, convertError("scan nodes", serr)
		}
		n.SecurityReloadRequired, n.ProtocolReloadRequired = sec != 0, pro != 0
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate nodes", err)
	}
	return out, nil
}

// NodeSetGroup moves a node to groupID ("" clears the group).
func (s *Store) NodeSetGroup(ctx context.Context, nodeID, groupID string) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		var exists int
		if err := tx.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM nodes WHERE node_id = ?`, nodeID).Scan(&exists); err != nil {
			return convertError("select node for group", err)
		}
		if exists == 0 {
			return storeErr(KindNotFound, "node not found")
		}
		if groupID != "" {
			var g int
			if err := tx.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_groups WHERE id = ?`, groupID).Scan(&g); err != nil {
				return convertError("select node group", err)
			}
			if g == 0 {
				return storeErr(KindNotFound, "node group not found")
			}
		}
		if _, err := tx.q.ExecContext(ctx, `UPDATE nodes SET group_id = ? WHERE node_id = ?`, nullIfEmpty(groupID), nodeID); err != nil {
			return convertError("update node group", err)
		}
		return nil
	})
}

// ---------------------------------------------------------------- signs

// Sign is one signs row. ExpiresAt 0 means no expiry.
type Sign struct {
	NodeID    string
	State     string
	SetBy     string
	SetAt     int64
	ExpiresAt int64
}

// Sign states.
const (
	SignFree      = "free"
	SignInUse     = "in_use"
	SignForbidden = "forbidden"
)

// SignGet returns the node's sign or KindNotFound.
func (s *Store) SignGet(ctx context.Context, nodeID string) (Sign, error) {
	var sg Sign
	var by sql.NullString
	var exp sql.NullInt64
	err := s.read.QueryRowContext(ctx, `SELECT node_id, state, set_by, set_at, expires_at FROM signs WHERE node_id = ?`, nodeID).
		Scan(&sg.NodeID, &sg.State, &by, &sg.SetAt, &exp)
	if err == sql.ErrNoRows {
		return Sign{}, storeErr(KindNotFound, "sign not found")
	}
	if err != nil {
		return Sign{}, convertError("select signs", err)
	}
	sg.SetBy, sg.ExpiresAt = by.String, exp.Int64
	return sg, nil
}

// SignList returns every sign row with its node name.
type SignView struct {
	Sign
	NodeName string
}

// SignList returns all signs ordered by node name.
func (s *Store) SignList(ctx context.Context) ([]SignView, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT sg.node_id, n.name, sg.state, COALESCE(sg.set_by,''), sg.set_at, COALESCE(sg.expires_at,0)
		   FROM signs sg JOIN nodes n ON n.node_id = sg.node_id ORDER BY n.name, sg.node_id`)
	if err != nil {
		return nil, convertError("select signs", err)
	}
	defer rows.Close()
	var out []SignView
	for rows.Next() {
		var v SignView
		if serr := rows.Scan(&v.NodeID, &v.NodeName, &v.State, &v.SetBy, &v.SetAt, &v.ExpiresAt); serr != nil {
			return nil, convertError("scan signs", serr)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate signs", err)
	}
	return out, nil
}

// SignSet forces the node's sign state (upsert).
func (s *Store) SignSet(ctx context.Context, nodeID, state, by string, now, expiresAt int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO signs (node_id, state, set_by, set_at, expires_at) VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(node_id) DO UPDATE SET state = excluded.state, set_by = excluded.set_by,
			   set_at = excluded.set_at, expires_at = excluded.expires_at`,
			nodeID, state, nullIfEmpty(by), now, nullIfZero(expiresAt)); err != nil {
			return convertError("upsert signs", err)
		}
		return nil
	})
}

// SignClear returns the node's sign to the default free state.
func (s *Store) SignClear(ctx context.Context, nodeID string, now int64) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO signs (node_id, state, set_by, set_at, expires_at) VALUES (?, 'free', NULL, ?, NULL)
			 ON CONFLICT(node_id) DO UPDATE SET state = 'free', set_by = NULL, set_at = excluded.set_at, expires_at = NULL`,
			nodeID, now); err != nil {
			return convertError("clear sign", err)
		}
		return nil
	})
}

// ---------------------------------------------------------------- node requests

// NodeRequest is one node_requests row (Node-originated approval/input
// requests, SNP §10).
type NodeRequest struct {
	ID           string
	NodeID       string
	RequestKey   string
	Kind         string
	Status       string
	PayloadJSON  string
	ResponseJSON string
	CreatedAt    int64
	ExpiresAt    int64
	AnsweredAt   int64
	AnsweredBy   string
}

// Node request statuses.
const (
	NodeRequestPending   = "pending"
	NodeRequestApproved  = "approved"
	NodeRequestDenied    = "denied"
	NodeRequestWithdrawn = "withdrawn"
	NodeRequestExpired   = "expired"
)

const nodeRequestColumns = `id, node_id, COALESCE(request_key,''), kind, status, payload_json, COALESCE(response_json,''),
	created_at, COALESCE(expires_at,0), COALESCE(answered_at,0), COALESCE(answered_by,'')`

func scanNodeRequest(sc interface{ Scan(...any) error }) (NodeRequest, error) {
	var r NodeRequest
	err := sc.Scan(&r.ID, &r.NodeID, &r.RequestKey, &r.Kind, &r.Status, &r.PayloadJSON, &r.ResponseJSON,
		&r.CreatedAt, &r.ExpiresAt, &r.AnsweredAt, &r.AnsweredBy)
	return r, err
}

// NodeRequestCreate inserts a request. A repeated (node_id, request_key) is
// KindConstraint so the caller can compare payloads for idempotency.
func (s *Store) NodeRequestCreate(ctx context.Context, r NodeRequest) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO node_requests (id, node_id, request_key, kind, status, payload_json, response_json, created_at, expires_at, answered_at, answered_by)
			 VALUES (?, ?, ?, ?, 'pending', ?, NULL, ?, ?, NULL, NULL)`,
			r.ID, r.NodeID, nullIfEmpty(r.RequestKey), r.Kind, r.PayloadJSON, r.CreatedAt, nullIfZero(r.ExpiresAt)); err != nil {
			return convertError("insert node_requests", err)
		}
		return nil
	})
}

// NodeRequestGet returns one request or KindNotFound.
func (s *Store) NodeRequestGet(ctx context.Context, id string) (NodeRequest, error) {
	r, err := scanNodeRequest(s.read.QueryRowContext(ctx, `SELECT `+nodeRequestColumns+` FROM node_requests WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return NodeRequest{}, storeErr(KindNotFound, "node request not found")
	}
	if err != nil {
		return NodeRequest{}, convertError("select node_requests", err)
	}
	return r, nil
}

// NodeRequestGetByKey returns the request stored for (nodeID, requestKey).
func (s *Store) NodeRequestGetByKey(ctx context.Context, nodeID, key string) (NodeRequest, error) {
	r, err := scanNodeRequest(s.read.QueryRowContext(ctx,
		`SELECT `+nodeRequestColumns+` FROM node_requests WHERE node_id = ? AND request_key = ?`, nodeID, key))
	if err == sql.ErrNoRows {
		return NodeRequest{}, storeErr(KindNotFound, "node request not found")
	}
	if err != nil {
		return NodeRequest{}, convertError("select node_request by key", err)
	}
	return r, nil
}

// NodeRequestList returns requests newest first; status "" lists all.
func (s *Store) NodeRequestList(ctx context.Context, status string, limit int) ([]NodeRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := `SELECT ` + nodeRequestColumns + ` FROM node_requests`
	args := []any{}
	if status != "" {
		q += ` WHERE status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, convertError("select node_requests", err)
	}
	defer rows.Close()
	var out []NodeRequest
	for rows.Next() {
		r, serr := scanNodeRequest(rows)
		if serr != nil {
			return nil, convertError("scan node_requests", serr)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate node_requests", err)
	}
	return out, nil
}

// NodeRequestDecide answers a pending request (approved or denied) with the
// response JSON. Expired requests move to expired and return decided=false.
func (s *Store) NodeRequestDecide(ctx context.Context, id string, approve bool, responseJSON, by string, now int64) (NodeRequest, bool, error) {
	var out NodeRequest
	var decided bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		r, qerr := scanNodeRequest(tx.q.QueryRowContext(ctx, `SELECT `+nodeRequestColumns+` FROM node_requests WHERE id = ?`, id))
		if qerr == sql.ErrNoRows {
			return storeErr(KindNotFound, "node request not found")
		}
		if qerr != nil {
			return convertError("select node_request", qerr)
		}
		out = r
		if r.Status != NodeRequestPending {
			return nil
		}
		if r.ExpiresAt != 0 && r.ExpiresAt <= now {
			if _, uerr := tx.q.ExecContext(ctx, `UPDATE node_requests SET status = 'expired' WHERE id = ? AND status = 'pending'`, id); uerr != nil {
				return convertError("expire node_request", uerr)
			}
			out.Status = NodeRequestExpired
			return nil
		}
		status := NodeRequestDenied
		if approve {
			status = NodeRequestApproved
		}
		if _, uerr := tx.q.ExecContext(ctx,
			`UPDATE node_requests SET status = ?, response_json = ?, answered_at = ?, answered_by = ?
			  WHERE id = ? AND status = 'pending'`, status, nullIfEmpty(responseJSON), now, nullIfEmpty(by), id); uerr != nil {
			return convertError("decide node_request", uerr)
		}
		out.Status, out.ResponseJSON, out.AnsweredAt, out.AnsweredBy = status, responseJSON, now, by
		decided = true
		return nil
	})
	return out, decided, err
}

// NodeRequestWithdraw cancels a pending request (status withdrawn). A request
// already in a terminal state is returned unchanged with withdrawn=false.
func (s *Store) NodeRequestWithdraw(ctx context.Context, id string, now int64) (NodeRequest, bool, error) {
	var out NodeRequest
	var withdrawn bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		r, qerr := scanNodeRequest(tx.q.QueryRowContext(ctx, `SELECT `+nodeRequestColumns+` FROM node_requests WHERE id = ?`, id))
		if qerr == sql.ErrNoRows {
			return storeErr(KindNotFound, "node request not found")
		}
		if qerr != nil {
			return convertError("select node_request", qerr)
		}
		out = r
		if r.Status != NodeRequestPending {
			return nil
		}
		if _, uerr := tx.q.ExecContext(ctx,
			`UPDATE node_requests SET status = 'withdrawn', answered_at = ? WHERE id = ? AND status = 'pending'`, now, id); uerr != nil {
			return convertError("withdraw node_request", uerr)
		}
		out.Status, out.AnsweredAt = NodeRequestWithdrawn, now
		withdrawn = true
		return nil
	})
	return out, withdrawn, err
}

// NodeRequestsExpireDue moves pending requests whose expires_at has passed to
// expired.
func (s *Store) NodeRequestsExpireDue(ctx context.Context, now int64) (int64, error) {
	var n int64
	err := s.WithTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE node_requests SET status = 'expired' WHERE status = 'pending' AND expires_at IS NOT NULL AND expires_at <= ?`, now)
		if eerr != nil {
			return convertError("expire node_requests", eerr)
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return n, err
}

// ---------------------------------------------------------------- node events

// NodeEvent is one non-job notification (POST /node/v0/events, SNP §10).
type NodeEvent struct {
	NodeID      string
	EventID     string
	Type        string
	PayloadJSON string
	CreatedAt   int64
}

// NodeEventsInsert stores a validated batch deduplicated by (node_id,
// event_id). Duplicates are silently ignored (the endpoint is idempotent);
// the number of newly inserted rows is returned.
func (s *Store) NodeEventsInsert(ctx context.Context, nodeID string, events []NodeEvent, now int64) (int, error) {
	inserted := 0
	err := s.WithTx(ctx, func(tx *Tx) error {
		for _, ev := range events {
			res, eerr := tx.q.ExecContext(ctx,
				`INSERT OR IGNORE INTO node_events (node_id, event_id, type, payload_json, created_at) VALUES (?, ?, ?, ?, ?)`,
				nodeID, ev.EventID, ev.Type, ev.PayloadJSON, now)
			if eerr != nil {
				return convertError("insert node_events", eerr)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				inserted++
			}
		}
		return nil
	})
	return inserted, err
}

// NodeEventsList returns stored events of a node oldest first (diagnostics).
func (s *Store) NodeEventsList(ctx context.Context, nodeID string, limit int) ([]NodeEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.read.QueryContext(ctx,
		`SELECT node_id, event_id, type, payload_json, created_at FROM node_events WHERE node_id = ? ORDER BY created_at, event_id LIMIT ?`,
		nodeID, limit)
	if err != nil {
		return nil, convertError("select node_events", err)
	}
	defer rows.Close()
	var out []NodeEvent
	for rows.Next() {
		var ev NodeEvent
		if serr := rows.Scan(&ev.NodeID, &ev.EventID, &ev.Type, &ev.PayloadJSON, &ev.CreatedAt); serr != nil {
			return nil, convertError("scan node_events", serr)
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate node_events", err)
	}
	return out, nil
}
