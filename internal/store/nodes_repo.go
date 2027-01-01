package store

import "context"

// Direct nodes / node_mounts row inserts used by domain tests that need an
// active node without running the full pairing handshake. Production code
// creates nodes through CreateNodeFromPairing and node_mounts through
// NodeManifestPut; these helpers keep the SQL for those tables inside
// internal/store as well.
const (
	sqlNodeSeedInsert = `INSERT INTO nodes (node_id, name, platform, verified_protocol_major,
		verified_protocol_minor, verified_protocol_patch, status, auto_approve_pending, paired_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	sqlNodeMountSeedInsert = `INSERT INTO node_mounts (node_id, mount, path_style, case_sensitive, access,
		supports_if_match, supports_symlinks, declared_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
)

// NodeInsert inserts a nodes row directly.
func (t *DomainTx) NodeInsert(ctx context.Context, nodeID, name, platform string, major, minor, patch int, status string, autoApprovePending int, pairedAt int64) (int64, error) {
	return t.exec(ctx, sqlNodeSeedInsert, nodeID, name, platform, major, minor, patch, status, autoApprovePending, pairedAt)
}

// NodeMountInsert inserts a node_mounts row directly.
func (t *DomainTx) NodeMountInsert(ctx context.Context, nodeID, mount, pathStyle string, caseSensitive int, access string, supportsIfMatch, supportsSymlinks int, declaredAt int64) (int64, error) {
	return t.exec(ctx, sqlNodeMountSeedInsert, nodeID, mount, pathStyle, caseSensitive, access, supportsIfMatch, supportsSymlinks, declaredAt)
}
