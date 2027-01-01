package nodes

import (
	"context"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Console-facing node administration (PR-11): node list / detail / revoke /
// group assignment, node groups and node signs.

// NodeGroupView is the Console node group document.
type NodeGroupView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Members   int    `json:"members"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

// NodeView is the Console node document.
type NodeView struct {
	NodeID          string `json:"node_id"`
	Name            string `json:"name"`
	Platform        string `json:"platform,omitempty"`
	Software        string `json:"software,omitempty"`
	Protocol        string `json:"protocol"`
	ManifestHash    string `json:"manifest_hash,omitempty"`
	GroupID         string `json:"group_id,omitempty"`
	Status          string `json:"status"`
	ConnectionState string `json:"connection_state"`
	LastHeartbeatAt int64  `json:"last_heartbeat_at,omitempty"`
	PairedAt        int64  `json:"paired_at"`
	ApprovedBy      string `json:"approved_by,omitempty"`
	Sign            string `json:"sign"`
	SignExpiresAt   int64  `json:"sign_expires_at,omitempty"`
}

// SignView is the Console sign document.
type SignView struct {
	NodeID    string `json:"node_id"`
	NodeName  string `json:"node_name,omitempty"`
	State     string `json:"state"`
	SetBy     string `json:"set_by,omitempty"`
	SetAt     int64  `json:"set_at"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

func protocolString(major, minor, patch int) string {
	return itoa(major) + "." + itoa(minor) + "." + itoa(patch)
}

// ListNodes returns nodes with their sign state.
func (s *Service) ListNodes(ctx context.Context, groupID string, includeRevoked bool) ([]NodeView, *errors.Error) {
	rows, err := s.st.NodeList(ctx, groupID, includeRevoked)
	if err != nil {
		return nil, npErr("NP_SYS803", "node listing failed")
	}
	signs, _ := s.st.SignList(ctx)
	signByNode := map[string]SignView{}
	for _, sg := range signs {
		signByNode[sg.NodeID] = SignView{NodeID: sg.NodeID, NodeName: sg.NodeName, State: sg.State, SetBy: sg.SetBy, SetAt: sg.SetAt, ExpiresAt: sg.ExpiresAt}
	}
	out := make([]NodeView, 0, len(rows))
	for _, n := range rows {
		v := NodeView{
			NodeID: n.NodeID, Name: n.Name, Platform: n.Platform, ManifestHash: n.ManifestHash, GroupID: n.GroupID,
			Protocol: protocolString(n.ProtocolMajor, n.ProtocolMinor, n.SpecPatch), Status: n.Status,
			ConnectionState: n.ConnectionState, LastHeartbeatAt: n.LastHeartbeatAt, PairedAt: n.PairedAt,
			ApprovedBy: n.ApprovedBy, Sign: store.SignFree,
		}
		if sg, ok := signByNode[n.NodeID]; ok {
			v.Sign, v.SignExpiresAt = sg.State, sg.ExpiresAt
		}
		out = append(out, v)
	}
	return out, nil
}

// GetNode returns one node.
func (s *Service) GetNode(ctx context.Context, nodeID string) (*NodeView, *errors.Error) {
	n, err := s.st.NodeGet(ctx, nodeID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("node does not exist")
		}
		return nil, npErr("NP_SYS803", "node lookup failed")
	}
	v := &NodeView{
		NodeID: n.NodeID, Name: n.Name, Platform: n.Platform, ManifestHash: n.ManifestHash, GroupID: n.GroupID,
		Protocol: protocolString(n.ProtocolMajor, n.ProtocolMinor, n.SpecPatch), Status: n.Status,
		ConnectionState: n.ConnectionState, LastHeartbeatAt: n.LastHeartbeatAt, PairedAt: n.PairedAt,
		ApprovedBy: n.ApprovedBy, Sign: store.SignFree,
	}
	if sg, serr := s.st.SignGet(ctx, nodeID); serr == nil {
		v.Sign, v.SignExpiresAt = sg.State, sg.ExpiresAt
	}
	return v, nil
}

// RevokeNode revokes an active node (its keys stop authenticating).
func (s *Service) RevokeNode(ctx context.Context, nodeID, reason string) *errors.Error {
	if len(reason) > 1000 {
		return errors.New("SV_REQ102").WithDetail("reason is too long")
	}
	if err := s.st.NodeRevoke(ctx, nodeID, reason, s.now().Unix()); err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return errors.New("CO_RES301").WithDetail("active node does not exist")
		}
		return npErr("NP_SYS803", "node revoke failed")
	}
	return nil
}

// NodeGroup returns one group.
func (s *Service) NodeGroup(ctx context.Context, id string) (*NodeGroupView, *errors.Error) {
	g, err := s.st.NodeGroupGet(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("node group does not exist")
		}
		return nil, npErr("NP_SYS803", "node group lookup failed")
	}
	members, _ := s.st.NodeList(ctx, id, true)
	return &NodeGroupView{ID: g.ID, Name: g.Name, Members: len(members), CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt}, nil
}

// ListNodeGroups returns every node group with member counts.
func (s *Service) ListNodeGroups(ctx context.Context) ([]NodeGroupView, *errors.Error) {
	rows, err := s.st.NodeGroupList(ctx)
	if err != nil {
		return nil, npErr("NP_SYS803", "node group listing failed")
	}
	counts := map[string]int{}
	if nodes, nerr := s.st.NodeList(ctx, "", true); nerr == nil {
		for _, n := range nodes {
			if n.GroupID != "" {
				counts[n.GroupID]++
			}
		}
	}
	out := make([]NodeGroupView, 0, len(rows))
	for _, g := range rows {
		out = append(out, NodeGroupView{ID: g.ID, Name: g.Name, Members: counts[g.ID], CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt})
	}
	return out, nil
}

func validGroupName(name string) (string, *errors.Error) {
	n := strings.TrimSpace(name)
	if n == "" || len(n) > 128 {
		return "", errors.New("SV_REQ102").WithDetail("name is required and must be at most 128 characters")
	}
	for i := 0; i < len(n); i++ {
		if n[i] < 0x20 || n[i] == 0x7f {
			return "", errors.New("SV_REQ102").WithDetail("name contains a control character")
		}
	}
	return n, nil
}

// CreateNodeGroup creates a group; a duplicate name is 409 SV_REQ401.
func (s *Service) CreateNodeGroup(ctx context.Context, name string) (*NodeGroupView, *errors.Error) {
	n, e := validGroupName(name)
	if e != nil {
		return nil, e
	}
	id, gerr := s.gen.New(platform.PrefixNodeGroup)
	if gerr != nil {
		return nil, npErr("NP_SYS803", "node group id generation failed")
	}
	now := s.now().Unix()
	if err := s.st.NodeGroupCreate(ctx, store.NodeGroup{ID: id, Name: n, CreatedAt: now, UpdatedAt: now}); err != nil {
		if store.IsKind(err, store.KindConstraint) {
			return nil, errors.New("SV_REQ401").WithDetail("a node group with that name already exists")
		}
		return nil, npErr("NP_SYS803", "node group creation failed")
	}
	return &NodeGroupView{ID: id, Name: n, CreatedAt: now, UpdatedAt: now}, nil
}

// RenameNodeGroup updates a group name.
func (s *Service) RenameNodeGroup(ctx context.Context, id, name string) (*NodeGroupView, *errors.Error) {
	n, e := validGroupName(name)
	if e != nil {
		return nil, e
	}
	found, err := s.st.NodeGroupUpdate(ctx, id, n, s.now().Unix())
	if err != nil {
		if store.IsKind(err, store.KindConstraint) {
			return nil, errors.New("SV_REQ401").WithDetail("a node group with that name already exists")
		}
		return nil, npErr("NP_SYS803", "node group update failed")
	}
	if !found {
		return nil, errors.New("CO_RES301").WithDetail("node group does not exist")
	}
	return s.NodeGroup(ctx, id)
}

// DeleteNodeGroup removes a group and detaches its members.
func (s *Service) DeleteNodeGroup(ctx context.Context, id string) *errors.Error {
	found, err := s.st.NodeGroupDelete(ctx, id)
	if err != nil {
		return npErr("NP_SYS803", "node group delete failed")
	}
	if !found {
		return errors.New("CO_RES301").WithDetail("node group does not exist")
	}
	return nil
}

// SetNodeGroup moves a node into a group ("" clears it).
func (s *Service) SetNodeGroup(ctx context.Context, nodeID, groupID string) (*NodeView, *errors.Error) {
	if len(groupID) > 128 {
		return nil, errors.New("SV_REQ102").WithDetail("group_id is too long")
	}
	if err := s.st.NodeSetGroup(ctx, nodeID, groupID); err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("node or node group does not exist")
		}
		return nil, npErr("NP_SYS803", "node group change failed")
	}
	return s.GetNode(ctx, nodeID)
}

// ListSigns returns every node sign.
func (s *Service) ListSigns(ctx context.Context) ([]SignView, *errors.Error) {
	rows, err := s.st.SignList(ctx)
	if err != nil {
		return nil, npErr("NP_SYS803", "sign listing failed")
	}
	out := make([]SignView, 0, len(rows))
	for _, sg := range rows {
		out = append(out, SignView{NodeID: sg.NodeID, NodeName: sg.NodeName, State: sg.State, SetBy: sg.SetBy, SetAt: sg.SetAt, ExpiresAt: sg.ExpiresAt})
	}
	return out, nil
}

// SetSign forces a node sign state (free | in_use | forbidden).
func (s *Service) SetSign(ctx context.Context, nodeID, state, by string, expiresAt int64) (*SignView, *errors.Error) {
	switch state {
	case store.SignFree, store.SignInUse, store.SignForbidden:
	default:
		return nil, errors.New("SV_REQ102").WithDetail("state must be free, in_use or forbidden")
	}
	n, err := s.st.NodeGet(ctx, nodeID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("node does not exist")
		}
		return nil, npErr("NP_SYS803", "node lookup failed")
	}
	now := s.now().Unix()
	if expiresAt != 0 && expiresAt <= now {
		return nil, errors.New("SV_REQ102").WithDetail("expires_at must be in the future")
	}
	if err := s.st.SignSet(ctx, nodeID, state, by, now, expiresAt); err != nil {
		return nil, npErr("NP_SYS803", "sign update failed")
	}
	return &SignView{NodeID: nodeID, NodeName: n.Name, State: state, SetBy: by, SetAt: now, ExpiresAt: expiresAt}, nil
}

// ClearSign returns a node sign to the default free state.
func (s *Service) ClearSign(ctx context.Context, nodeID string) (*SignView, *errors.Error) {
	n, err := s.st.NodeGet(ctx, nodeID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("node does not exist")
		}
		return nil, npErr("NP_SYS803", "node lookup failed")
	}
	now := s.now().Unix()
	if err := s.st.SignClear(ctx, nodeID, now); err != nil {
		return nil, npErr("NP_SYS803", "sign update failed")
	}
	return &SignView{NodeID: nodeID, NodeName: n.Name, State: store.SignFree, SetAt: now}, nil
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
