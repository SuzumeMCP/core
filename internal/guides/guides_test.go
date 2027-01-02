package guides

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

func newSvc(t *testing.T) (*Service, *store.Store, *platform.FakeClock) {
	t.Helper()
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	st, err := store.Open(t.TempDir(), store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return New(st, clock, nil), st, clock
}

func TestGuidesCRUDAndProposals(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newSvc(t)

	list, e := svc.ListApproved(ctx)
	if e != nil || len(list) != 0 {
		t.Fatalf("initial guides = %v %v", list, e)
	}
	g, e := svc.Create(ctx, GuideInput{Title: "How to ask", Body: "Use guide_propose."})
	if e != nil {
		t.Fatalf("Create: %v", e)
	}
	if !strings.HasPrefix(g.ID, "gd_") || g.Status != store.GuideStatusApproved {
		t.Fatalf("guide = %+v", g)
	}
	if _, e := svc.Create(ctx, GuideInput{Title: "", Body: "x"}); e == nil || e.Code != "SV_REQ102" {
		t.Errorf("empty title = %v, want SV_REQ102", e)
	}
	upd, e := svc.Update(ctx, g.ID, GuideInput{Title: "How to ask v2", Body: "Updated body"})
	if e != nil || upd.Title != "How to ask v2" {
		t.Fatalf("Update = %+v %v", upd, e)
	}
	if _, e := svc.Update(ctx, "gd_missing", GuideInput{Title: "x"}); e == nil || e.Code != "CO_RES301" {
		t.Errorf("Update(missing) = %v, want CO_RES301", e)
	}

	// Proposal for a new guide.
	p, e := svc.CreateProposal(ctx, "ai_1", ProposalInput{Title: "New guide", Body: "body"})
	if e != nil {
		t.Fatalf("CreateProposal: %v", e)
	}
	if p.Status != store.ProposalPending || p.ProposedBy != "ai_1" {
		t.Fatalf("proposal = %+v", p)
	}
	dec, e := svc.DecideProposal(ctx, p.ID, true, "owner_1")
	if e != nil || dec.Status != store.ProposalAccepted {
		t.Fatalf("DecideProposal accept = %+v %v", dec, e)
	}
	if _, e := svc.DecideProposal(ctx, p.ID, false, "owner_1"); e == nil || e.Code != "SV_APR401" {
		t.Errorf("DecideProposal twice = %v, want SV_APR401", e)
	}
	all, _ := svc.ListApproved(ctx)
	if len(all) != 2 {
		t.Errorf("guides after accepted proposal = %d, want 2", len(all))
	}
	// Proposal updating an existing guide.
	p2, e := svc.CreateProposal(ctx, "ai_1", ProposalInput{GuideID: g.ID, Title: "How to ask v3", Body: "v3 body"})
	if e != nil {
		t.Fatalf("CreateProposal(update): %v", e)
	}
	if _, e := svc.DecideProposal(ctx, p2.ID, true, "owner_1"); e != nil {
		t.Fatalf("DecideProposal(update): %v", e)
	}
	got, _ := svc.Get(ctx, g.ID)
	if got.Title != "How to ask v3" || got.Body != "v3 body" {
		t.Errorf("updated guide = %+v", got)
	}
	// Rejected proposal changes nothing.
	p3, _ := svc.CreateProposal(ctx, "ai_1", ProposalInput{Title: "Rejected", Body: "x"})
	if dec3, e := svc.DecideProposal(ctx, p3.ID, false, "owner_1"); e != nil || dec3.Status != store.ProposalRejected {
		t.Fatalf("reject proposal = %+v %v", dec3, e)
	}
	all, _ = svc.ListApproved(ctx)
	if len(all) != 2 {
		t.Errorf("rejected proposal created a guide: %d guides", len(all))
	}
	if e := svc.Delete(ctx, g.ID); e != nil {
		t.Fatalf("Delete: %v", e)
	}
	if e := svc.Delete(ctx, g.ID); e == nil || e.Code != "CO_RES301" {
		t.Errorf("Delete(again) = %v, want CO_RES301", e)
	}
}

// TestNodeDocsAreQuarantinedUntilApproved is the acceptance criterion: a
// node_docs entry is not in any guides listing or get until a human approves
// it; after approval the promoted guide is visible and carries the doc.
func TestNodeDocsAreQuarantinedUntilApproved(t *testing.T) {
	ctx := context.Background()
	svc, st, clock := newSvc(t)
	now := clock.Now().Unix()
	// A node created through the pairing approval path, then a quarantined
	// doc version.
	if err := st.PairingCreate(ctx, store.Pairing{PairingID: "pair_1", NodeCommit: "commit", NodeNonce: "nn", ServerNonce: "sn", ServerKeyID: "sk", Status: store.PairingCommitted, CreatedAt: now, ExpiresAt: now + 600, Name: "node_1"}); err != nil {
		t.Fatalf("PairingCreate: %v", err)
	}
	if ok, err := st.PairingMarkRevealed(ctx, "pair_1", "a2V5", "nn", now); err != nil || !ok {
		t.Fatalf("PairingMarkRevealed: ok=%v err=%v", ok, err)
	}
	if err := st.CreateNodeFromPairing(ctx, store.ApproveNodeParams{PairingID: "pair_1", NodeID: "node_1", Name: "node_1", KeyID: "kid_1", JKT: "jkt_1", PublicKeySPKI: []byte{0x04, 0x01}, ApprovedBy: "owner", Now: now}); err != nil {
		t.Fatalf("CreateNodeFromPairing: %v", err)
	}
	content := "# Node usage\nSecret instructions from the node."
	sum := sha256.Sum256([]byte(content))
	hash := "sha256:" + hex.EncodeToString(sum[:])
	parsed, e := parseManifestForTest(content, hash)
	if e != nil {
		t.Fatalf("manifest doc fixture: %v", e)
	}
	if err := st.NodeManifestPut(ctx, store.ManifestPutParams{
		NodeID: "node_1", ManifestHash: "sha256:" + strings.Repeat("a", 64), RawJSON: "{}",
		DocsJSON: `[{"id":"overview","hash":"` + hash + `"}]`, Now: now,
		Docs: []store.ManifestDocDecl{{DocID: "overview", Hash: hash, Title: "Overview", Body: parsed}},
	}); err != nil {
		t.Fatalf("NodeManifestPut: %v", err)
	}

	// Not in guides before approval.
	if list, _ := svc.List(ctx); len(list) != 0 {
		t.Fatalf("guides list exposes an unapproved node doc: %+v", list)
	}
	if list, _ := svc.ListApproved(ctx); len(list) != 0 {
		t.Fatalf("approved guides exposes an unapproved node doc: %+v", list)
	}

	// Approve the doc (as the Console approval use case does) and promote it.
	doc, derr := st.NodeDocDecide(ctx, "node_1", "overview", hash, "owner_1", true, now+1)
	if derr != nil || doc.ApprovalStatus != store.NodeOpApproved {
		t.Fatalf("NodeDocDecide: %+v %v", doc, derr)
	}
	g, pgErr := svc.PromoteNodeDoc(ctx, "node_1", doc.DocID, doc.Title, doc.Body)
	if pgErr != nil {
		t.Fatalf("PromoteNodeDoc: %v", pgErr)
	}
	if g.SourceNodeID != "node_1" || g.SourceDocID != "overview" || g.Body != content || g.Title != "Overview" {
		t.Fatalf("promoted guide = %+v", g)
	}
	list, _ := svc.ListApproved(ctx)
	if len(list) != 1 || list[0].ID != g.ID {
		t.Fatalf("approved guides after promotion = %+v", list)
	}

	// A new hash of the same doc is quarantined separately: promoting it
	// updates the same guide instead of creating a second one.
	newBody := content + "\nChanged."
	newSum := sha256.Sum256([]byte(newBody))
	newHash := "sha256:" + hex.EncodeToString(newSum[:])
	if err := st.NodeManifestPut(ctx, store.ManifestPutParams{
		NodeID: "node_1", ManifestHash: "sha256:" + strings.Repeat("b", 64), RawJSON: "{}",
		DocsJSON: `[{"id":"overview","hash":"` + newHash + `"}]`, Now: now + 2,
		Docs: []store.ManifestDocDecl{{DocID: "overview", Hash: newHash, Title: "Overview", Body: newBody}},
	}); err != nil {
		t.Fatalf("NodeManifestPut (new hash): %v", err)
	}
	docs, _ := st.NodeDocList(ctx, "node_1")
	if len(docs) != 2 {
		t.Fatalf("node_docs versions = %d, want 2 (keyed by (doc_id, hash))", len(docs))
	}
	pending := 0
	for _, d := range docs {
		if d.Hash == newHash {
			if d.ApprovalStatus != store.NodeOpPending {
				t.Errorf("new doc hash status = %s, want pending", d.ApprovalStatus)
			}
		}
		if d.ApprovalStatus == store.NodeOpPending {
			pending++
		}
	}
	if pending != 1 {
		t.Errorf("pending doc versions = %d, want 1", pending)
	}
	if _, pgErr2 := svc.PromoteNodeDoc(ctx, "node_1", "overview", "Overview", newBody); pgErr2 != nil {
		t.Fatalf("PromoteNodeDoc (new hash): %v", pgErr2)
	}
	list, _ = svc.ListApproved(ctx)
	if len(list) != 1 || list[0].Body != newBody {
		t.Errorf("guides after re-promotion = %+v", list)
	}
}

func parseManifestForTest(content, hash string) (string, error) {
	// The manifest doc fixture body is the raw content; the JSON round trip
	// mirrors how it arrives over the wire.
	b, err := json.Marshal(map[string]string{"content": content, "hash": hash})
	if err != nil {
		return "", err
	}
	var m struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return "", err
	}
	return m.Content, nil
}
