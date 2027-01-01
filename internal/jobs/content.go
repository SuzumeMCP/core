package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// ContentStateOf extracts the content declaration of a job's args
// (args.content: {direction, size, sha256, mime_type}).
type contentDecl struct {
	Direction string
	Size      int64 // -1 when undeclared
	SHA256    string
}

func contentDeclOf(argsJSON string) contentDecl {
	out := contentDecl{Direction: "download", Size: -1}
	var obj struct {
		Content *struct {
			Direction string `json:"direction"`
			Size      *int64 `json:"size"`
			SHA256    string `json:"sha256"`
		} `json:"content"`
	}
	if json.Unmarshal([]byte(argsJSON), &obj) != nil || obj.Content == nil {
		return out
	}
	if obj.Content.Direction == "download" || obj.Content.Direction == "upload" {
		out.Direction = obj.Content.Direction
	}
	if obj.Content.Size != nil && *obj.Content.Size >= 0 {
		out.Size = *obj.Content.Size
	}
	out.SHA256 = normalizeSHA256(obj.Content.SHA256)
	return out
}

func normalizeSHA256(s string) string {
	v := strings.ToLower(strings.TrimSpace(s))
	return strings.TrimPrefix(v, "sha256:")
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ContentHead implements HEAD /node/v0/jobs/{id}/content: the number of
// plaintext bytes the Server has already received and stored for the job.
func (s *Service) ContentHead(ctx context.Context, nodeID, jobID string) (*ContentState, *errors.Error) {
	if !validJobID(jobID) {
		return nil, jobErr("NP_TRN106", "job not found")
	}
	var out *ContentState
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found || j.NodeID != nodeID {
			return jobErr("NP_TRN106", "job not found")
		}
		decl := contentDeclOf(j.ArgsJSON)
		st := &ContentState{
			Direction: decl.Direction, DeclaredSize: decl.Size, DeclaredSHA: decl.SHA256,
			Total: j.ContentTotalBytes, Received: j.ContentReceivedBytes,
			Complete: j.ContentSHA256 != "" && j.ContentReceivedBytes >= j.ContentTotalBytes,
		}
		out = st
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, jobErr("NP_SYS803", "content state lookup failed")
	}
	return out, nil
}

// ContentPut implements PUT /node/v0/jobs/{id}/content for a Node → Server
// transfer (args.content.direction = "download"). plain is the decrypted
// plaintext chunk. The Node-Range header is required on every chunk.
//
//   - a chunk beyond the already received offset (gap), with a total that
//     differs from the declared content size, or with start > end is
//     416 NP_DAT602 with Node-Offset = the offset to resume from;
//   - exceeding content_max_bytes or chunk_max_bytes is 413 NP_TRN103;
//   - re-sending the same plaintext range is an idempotent 202/204;
//   - the final chunk is checked against args.content.sha256 over the whole
//     file (streaming SHA-256); a mismatch is 422 NP_DAT601 and the chunk is
//     rolled back so the sender can resend it.
func (s *Service) ContentPut(ctx context.Context, nodeID, jobID string, rng NodeRange, plain []byte) (*ContentPutResult, *errors.Error) {
	if !validJobID(jobID) {
		return nil, jobErr("NP_TRN106", "job not found")
	}
	limits := s.limits(ctx)
	var out *ContentPutResult
	path, perr := s.contentFilePath(jobID)
	if perr != nil {
		return nil, perr
	}
	now := s.nowUnix()
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found || j.NodeID != nodeID {
			return jobErr("NP_TRN106", "job not found")
		}
		switch j.State {
		case StateDelivered, StateAcked, StateRunning:
		case StateCancelled:
			return jobErr("NP_JOB505", "job was cancelled")
		default:
			return jobErr("NP_JOB506", "job is not accepting content")
		}
		decl := contentDeclOf(j.ArgsJSON)
		received := j.ContentReceivedBytes
		if rng.Total > limits.ContentMaxBytes {
			return jobErr("NP_TRN103", "content exceeds content_max_bytes")
		}
		if decl.Size >= 0 && rng.Total != decl.Size {
			out = &ContentPutResult{Received: received, Total: j.ContentTotalBytes}
			return jobErr("NP_DAT602", "Node-Range total differs from the declared content size")
		}
		if j.ContentTotalBytes > 0 && j.ContentTotalBytes != rng.Total {
			out = &ContentPutResult{Received: received, Total: j.ContentTotalBytes}
			return jobErr("NP_DAT602", "Node-Range total differs from the previously declared content size")
		}
		if rng.Zero {
			if len(plain) != 0 {
				return jobErr("NP_DAT601", "a zero-length Node-Range requires an empty body")
			}
			if decl.SHA256 != "" && decl.SHA256 != sha256Hex(nil) {
				return jobErr("NP_DAT601", "content sha256 does not match args.content.sha256")
			}
			if _, err := tx.JobSetContentTotal(ctx, int64(0), j.ID); err != nil {
				return err
			}
			if _, err := tx.JobSetContentProgress(ctx, int64(0), nullStr(decl.SHA256), j.ID); err != nil {
				return err
			}
			if err := txExtendLease(ctx, tx, j, now); err != nil {
				return err
			}
			out = &ContentPutResult{Status: 204, Received: 0, Total: 0}
			return nil
		}
		chunkLen := rng.End - rng.Start + 1
		if chunkLen > ChunkMaxBytes {
			return jobErr("NP_TRN103", "a content chunk exceeds chunk_max_bytes")
		}
		if int64(len(plain)) != chunkLen {
			return jobErr("NP_DAT601", "body length does not match Node-Range")
		}
		chunkSHA := sha256Hex(plain)
		chunkNo := rng.Start
		// Idempotent re-send of an already stored range.
		var exOff, exLen int64
		var exSHA string
		exFound, exErr := tx.JobChunkGet(ctx, j.ID, "download", chunkNo, &exOff, &exLen, &exSHA)
		if exErr != nil {
			return exErr
		}
		if exFound {
			if exOff == rng.Start && exLen == chunkLen && exSHA == chunkSHA {
				status := 202
				if rng.End+1 == rng.Total {
					status = 204
				}
				if err := txExtendLease(ctx, tx, j, now); err != nil {
					return err
				}
				out = &ContentPutResult{Status: status, Received: received, Total: rng.Total}
				return nil
			}
			return jobErr("NP_DAT601", "chunk conflicts with previously received content")
		}
		if rng.Start > received {
			out = &ContentPutResult{Received: received, Total: j.ContentTotalBytes}
			return jobErr("NP_DAT602", "Node-Range starts beyond the received offset")
		}
		if rng.Start < received {
			out = &ContentPutResult{Received: received, Total: j.ContentTotalBytes}
			return jobErr("NP_DAT602", "Node-Range overlaps already received content")
		}
		// Append the chunk at the received offset.
		f, oerr := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if oerr != nil {
			return jobErr("NP_DAT605", "content storage is unavailable")
		}
		_, werr := f.WriteAt(plain, rng.Start)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return jobErr("NP_DAT605", "content could not be stored")
		}
		newReceived := rng.End + 1
		final := newReceived == rng.Total
		contentSHA := ""
		if final {
			sum, herr := hashFile(path)
			if herr != nil {
				return jobErr("NP_DAT605", "content could not be read back")
			}
			if decl.SHA256 != "" && decl.SHA256 != sum {
				// Roll back this chunk so the sender can resend it.
				_ = os.Truncate(path, received)
				return jobErr("NP_DAT601", "content sha256 does not match args.content.sha256")
			}
			contentSHA = sum
		}
		if _, ierr := tx.JobChunkInsert(ctx, j.ID, "download", chunkNo, rng.Start, chunkLen, chunkSHA, nil, now); ierr != nil {
			_ = os.Truncate(path, received)
			return ierr
		}
		if _, uerr := tx.JobSetContentTotal(ctx, rng.Total, j.ID); uerr != nil {
			return uerr
		}
		if _, uerr := tx.JobSetContentProgress(ctx, newReceived, nullStr(contentSHA), j.ID); uerr != nil {
			return uerr
		}
		if err := txExtendLease(ctx, tx, j, now); err != nil {
			return err
		}
		status := 202
		if final {
			status = 204
		}
		out = &ContentPutResult{Status: status, Received: newReceived, Total: rng.Total}
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return out, e
		}
		return out, jobErr("NP_DAT605", "content persistence failed")
	}
	return out, nil
}

// stageUploadContent stages the Server → Node plaintext payload of a
// std.fs.write job (args.content.direction="upload") as the job's /content
// file and records it as complete content in the same transaction (PR-E5).
// The returned cleanup removes the staged file; Enqueue keeps it only when
// the job row transaction commits and drops it otherwise.
func (s *Service) stageUploadContent(ctx context.Context, tx *store.DomainTx, jobID string, data []byte) (func(), *errors.Error) {
	path, perr := s.contentFilePath(jobID)
	if perr != nil {
		return nil, perr
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".upload-*.tmp")
	if err != nil {
		return nil, jobErr("NP_DAT605", "content storage is unavailable")
	}
	tmp := f.Name()
	closed := false
	cleanupTmp := func() {
		if !closed {
			_ = f.Close()
		}
		_ = os.Remove(tmp)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanupTmp()
		return nil, jobErr("NP_DAT605", "content could not be stored")
	}
	if len(data) > 0 {
		if _, err := f.Write(data); err != nil {
			cleanupTmp()
			return nil, jobErr("NP_DAT605", "content could not be stored")
		}
	}
	if err := f.Sync(); err != nil {
		cleanupTmp()
		return nil, jobErr("NP_DAT605", "content could not be stored")
	}
	if err := f.Close(); err != nil {
		closed = true
		_ = os.Remove(tmp)
		return nil, jobErr("NP_DAT605", "content could not be stored")
	}
	closed = true
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, jobErr("NP_DAT605", "content could not be stored")
	}
	cleanup := func() { _ = os.Remove(path) }
	if _, err := tx.JobSetContentTotal(ctx, int64(len(data)), jobID); err != nil {
		cleanup()
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, jobErr("SV_SYS902", "content staging failed")
	}
	if _, err := tx.JobSetContentProgress(ctx, int64(len(data)), sha256Hex(data), jobID); err != nil {
		cleanup()
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, jobErr("SV_SYS902", "content staging failed")
	}
	return cleanup, nil
}

// hashFile computes the lowercase hex SHA-256 of a file by streaming it.
func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, (1<<30)+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ContentGet implements GET /node/v0/jobs/{id}/content for a Server → Node
// transfer (args.content.direction = "upload"). rng nil requests the whole
// file. A file larger than chunk_max_bytes is 413 NP_TRN103; a range with
// start >= size or a different total is 416 NP_DAT602 (the handler sets
// Node-Offset to the returned Total).
func (s *Service) ContentGet(ctx context.Context, nodeID, jobID string, rng *NodeRange) (*ContentSlice, *errors.Error) {
	if !validJobID(jobID) {
		return nil, jobErr("NP_TRN106", "job not found")
	}
	var out *ContentSlice
	path, perr := s.contentFilePath(jobID)
	if perr != nil {
		return nil, perr
	}
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found || j.NodeID != nodeID {
			return jobErr("NP_TRN106", "job not found")
		}
		info, serr := os.Stat(path)
		if serr != nil {
			return jobErr("NP_TRN106", "job has no content")
		}
		size := info.Size()
		if rng == nil {
			if size > ChunkMaxBytes {
				return jobErr("NP_TRN103", "content exceeds chunk_max_bytes; request it by Node-Range")
			}
			data, rerr := readFileBounded(path, size)
			if rerr != nil {
				return jobErr("NP_DAT605", "content could not be read")
			}
			out = &ContentSlice{Data: data, Start: 0, End: size - 1, Total: size, Ranged: false}
			return nil
		}
		if rng.Total != size || rng.Start >= size || rng.End >= size {
			out = &ContentSlice{Total: size}
			return jobErr("NP_DAT602", "Node-Range cannot be satisfied")
		}
		if rng.End-rng.Start+1 > ChunkMaxBytes {
			return jobErr("NP_TRN103", "range exceeds chunk_max_bytes")
		}
		f, oerr := os.Open(path)
		if oerr != nil {
			return jobErr("NP_DAT605", "content could not be read")
		}
		defer f.Close()
		buf := make([]byte, rng.End-rng.Start+1)
		if _, rerr := f.ReadAt(buf, rng.Start); rerr != nil && rerr != io.EOF {
			return jobErr("NP_DAT605", "content could not be read")
		}
		out = &ContentSlice{Data: buf, Start: rng.Start, End: rng.End, Total: size, Ranged: true}
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return out, e
		}
		return out, jobErr("NP_DAT605", "content lookup failed")
	}
	return out, nil
}

// ReceivedContent returns the plaintext content a Node has delivered for a
// job (PUT /node/v0/jobs/{id}/content, args.content.direction = "download").
// The content must be complete: an incomplete or missing content is
// NP_TRN106, and content above chunk_max_bytes is NP_TRN103.
func (s *Service) ReceivedContent(ctx context.Context, jobID string) ([]byte, *errors.Error) {
	if !validJobID(jobID) {
		return nil, jobErr("NP_TRN106", "job not found")
	}
	path, perr := s.contentFilePath(jobID)
	if perr != nil {
		return nil, perr
	}
	var out []byte
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found {
			return jobErr("NP_TRN106", "job not found")
		}
		if j.ContentTotalBytes == 0 && j.ContentReceivedBytes == 0 && j.ContentSHA256 != "" {
			// A zero-byte file delivered through the rng.Zero path has no file
			// on disk; its complete state is the recorded digest.
			out = []byte{}
			return nil
		}
		if j.ContentTotalBytes <= 0 || j.ContentReceivedBytes < j.ContentTotalBytes || j.ContentSHA256 == "" {
			return jobErr("NP_TRN106", "job has no complete content")
		}
		if j.ContentTotalBytes > ChunkMaxBytes {
			return jobErr("NP_TRN103", "content exceeds chunk_max_bytes")
		}
		data, rerr := readFileBounded(path, j.ContentTotalBytes)
		if rerr != nil {
			if rerr == io.ErrShortBuffer {
				return jobErr("NP_TRN103", "content exceeds chunk_max_bytes")
			}
			return jobErr("NP_DAT605", "content could not be read")
		}
		out = data
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, jobErr("NP_DAT605", "content lookup failed")
	}
	return out, nil
}

// ReceivedContentUpTo returns the complete plaintext content a Node delivered
// for a job when it is no larger than maxBytes. Unlike ReceivedContent it is
// not bounded by chunk_max_bytes: it serves the PR-E4 screenshot save hook,
// whose images may exceed one content chunk (up to screenshot_max_bytes).
func (s *Service) ReceivedContentUpTo(ctx context.Context, jobID string, maxBytes int64) ([]byte, *errors.Error) {
	if !validJobID(jobID) {
		return nil, jobErr("NP_TRN106", "job not found")
	}
	if maxBytes <= 0 {
		return nil, jobErr("NP_TRN103", "content exceeds the allowed size")
	}
	path, perr := s.contentFilePath(jobID)
	if perr != nil {
		return nil, perr
	}
	var out []byte
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found {
			return jobErr("NP_TRN106", "job not found")
		}
		if j.ContentTotalBytes <= 0 || j.ContentReceivedBytes < j.ContentTotalBytes || j.ContentSHA256 == "" {
			return jobErr("NP_TRN106", "job has no complete content")
		}
		if j.ContentTotalBytes > maxBytes {
			return jobErr("NP_TRN103", "content exceeds the allowed size")
		}
		data, rerr := readFileBoundedLimit(path, j.ContentTotalBytes, maxBytes)
		if rerr != nil {
			if rerr == io.ErrShortBuffer {
				return jobErr("NP_TRN103", "content exceeds the allowed size")
			}
			return jobErr("NP_DAT605", "content could not be read")
		}
		out = data
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, jobErr("NP_DAT605", "content lookup failed")
	}
	return out, nil
}

func readFileBounded(path string, size int64) ([]byte, error) {
	return readFileBoundedLimit(path, size, ChunkMaxBytes)
}

func readFileBoundedLimit(path string, size, limit int64) ([]byte, error) {
	if size < 0 || size > limit {
		return nil, io.ErrShortBuffer
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, size)
	if _, err := io.ReadFull(f, buf); err != nil && err != io.EOF {
		return nil, err
	}
	return buf, nil
}
