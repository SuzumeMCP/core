package board

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

func txGetAttachment(ctx context.Context, tx *store.DomainTx, id string) (Attachment, bool, error) {
	var a Attachment
	var msgID, postID string
	found, err := tx.QueryRow(ctx, sqlAttachmentGet, []any{id}, &a.ID, &a.OwnerID, &a.BlobSHA256, &a.Filename,
		&a.MimeType, &a.Size, &msgID, &postID, &a.CreatedAt)
	if err != nil || !found {
		return Attachment{}, found, err
	}
	if msgID != "" {
		a.MessageID = &msgID
	}
	if postID != "" {
		a.PostID = &postID
	}
	return a, true, nil
}

func readAttachment(ctx context.Context, rx *store.DomainRead, id string) (Attachment, bool, error) {
	var a Attachment
	var msgID, postID string
	found, err := rx.QueryRow(ctx, sqlAttachmentGet, []any{id}, &a.ID, &a.OwnerID, &a.BlobSHA256, &a.Filename,
		&a.MimeType, &a.Size, &msgID, &postID, &a.CreatedAt)
	if err != nil || !found {
		return Attachment{}, found, err
	}
	if msgID != "" {
		a.MessageID = &msgID
	}
	if postID != "" {
		a.PostID = &postID
	}
	return a, true, nil
}

func validFilename(name string) bool {
	if name == "" || len(name) > 255 || !utf8.ValidString(name) {
		return false
	}
	if name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return false
		}
	}
	return true
}

func validMimeType(m string) bool {
	if m == "" {
		return true
	}
	if len(m) > 128 {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if c < 0x21 || c > 0x7e || c == ';' || c == ',' || c == '"' {
			return false
		}
	}
	return true
}

func randomToken() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// UploadAttachment streams one attachment into the shared CAS blob store and
// records the attachments row. The reader is bounded by MaxAttachmentBytes
// with an io.LimitReader; a larger stream is 413 BO_REQ501.
func (s *Service) UploadAttachment(ctx context.Context, principalID string, in UploadAttachmentInput) (*Attachment, *errors.Error) {
	if e := s.authorize(ctx, principalID, ResourceAttach); e != nil {
		return nil, e
	}
	filename := strings.TrimSpace(in.Filename)
	if !validFilename(filename) {
		return nil, errCode("SV_REQ102", "filename is missing or contains an invalid character")
	}
	mimeType := strings.TrimSpace(in.MimeType)
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	if !validMimeType(mimeType) {
		return nil, errCode("SV_REQ102", "mime_type is invalid")
	}
	if in.Size > MaxAttachmentBytes {
		return nil, payloadTooLarge("attachment exceeds the size limit")
	}
	if in.MessageID != nil && *in.MessageID != "" && !validMailID(*in.MessageID) {
		return nil, errCode("SV_REQ102", "message_id is invalid")
	}
	if in.PostID != nil && *in.PostID != "" && !validPostID(*in.PostID) {
		return nil, errCode("SV_REQ102", "post_id is invalid")
	}
	if in.Content == nil {
		return nil, errCode("SV_REQ101", "attachment content is required")
	}
	attID, gerr := s.gen.New(platform.PrefixAttachment)
	if gerr != nil {
		return nil, internalErr("attachment id generation failed")
	}

	sha, size, stored, e := s.storeBlobStream(in.Content)
	if e != nil {
		return nil, e
	}
	_ = stored

	now := s.nowUnix()
	var out Attachment
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		if in.MessageID != nil && *in.MessageID != "" {
			if _, found, gerr := txGetMail(ctx, tx, *in.MessageID); gerr != nil {
				return gerr
			} else if !found {
				return resourceNotFound().WithLocation("message_id")
			}
		}
		if in.PostID != nil && *in.PostID != "" {
			if _, found, gerr := txGetPost(ctx, tx, *in.PostID); gerr != nil {
				return gerr
			} else if !found {
				return resourceNotFound().WithLocation("post_id")
			}
		}
		if _, berr := tx.Exec(ctx, sqlBlobEnsure, sha, size, now); berr != nil {
			return berr
		}
		if _, ierr := tx.Exec(ctx, sqlAttachmentInsert, attID, principalID, sha, filename, mimeType, size,
			nullIfEmpty(deref(in.MessageID)), nullIfEmpty(deref(in.PostID)), now); ierr != nil {
			return ierr
		}
		if _, eerr := s.ev.PublishTx(ctx, tx, events.PublishInput{
			Type:       events.TypeBoardUpdated,
			Visibility: events.Visibility{Board: true},
			Data:       boardUpdatedData{Action: "attachment.created", AttachmentID: attID, AuthorID: principalID},
		}); eerr != nil {
			return eerr
		}
		out = Attachment{
			ID: attID, OwnerID: principalID, BlobSHA256: sha, Filename: filename, MimeType: mimeType,
			Size: size, MessageID: strPtrOrNil(deref(in.MessageID)), PostID: strPtrOrNil(deref(in.PostID)), CreatedAt: now,
		}
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, internalErr("attachment could not be stored")
	}
	return &out, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// storeBlobStream writes r into the CAS blob store at <sha[:2]>/<sha>,
// streaming through an io.LimitReader capped at MaxAttachmentBytes+1 so an
// oversized body is rejected with BO_REQ501 without buffering it.
func (s *Service) storeBlobStream(r io.Reader) (string, int64, bool, *errors.Error) {
	root, err := s.blobRoot()
	if err != nil {
		return "", 0, false, internalErr("blob storage is unavailable")
	}
	defer root.Close()
	if err := root.MkdirAll("tmp", 0o750); err != nil {
		return "", 0, false, internalErr("blob temp directory could not be created")
	}
	name, err := randomToken()
	if err != nil {
		return "", 0, false, internalErr("blob temp name could not be generated")
	}
	tmp := "tmp/" + name + ".part"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, false, internalErr("blob temp file could not be created")
	}
	h := sha256.New()
	limited := io.LimitReader(r, MaxAttachmentBytes+1)
	written, cerr := io.Copy(io.MultiWriter(f, h), limited)
	if cerr != nil {
		_ = f.Close()
		_ = root.Remove(tmp)
		return "", 0, false, errCode("SV_REQ101", "attachment content could not be read")
	}
	if written > MaxAttachmentBytes {
		_ = f.Close()
		_ = root.Remove(tmp)
		return "", 0, false, payloadTooLarge("attachment exceeds the size limit")
	}
	if serr := f.Sync(); serr != nil {
		_ = f.Close()
		_ = root.Remove(tmp)
		return "", 0, false, internalErr("attachment could not be flushed")
	}
	if cerr := f.Close(); cerr != nil {
		_ = root.Remove(tmp)
		return "", 0, false, internalErr("attachment could not be closed")
	}
	sha := hex.EncodeToString(h.Sum(nil))
	if merr := root.MkdirAll(sha[:2], 0o750); merr != nil {
		_ = root.Remove(tmp)
		return "", 0, false, internalErr("blob directory could not be created")
	}
	final := sha[:2] + "/" + sha
	if _, statErr := root.Lstat(final); statErr == nil {
		_ = root.Remove(tmp)
		return sha, written, false, nil
	}
	if rerr := root.Rename(tmp, final); rerr != nil {
		if _, statErr := root.Lstat(final); statErr == nil {
			_ = root.Remove(tmp)
			return sha, written, false, nil
		}
		_ = root.Remove(tmp)
		return "", 0, false, internalErr("attachment blob could not be installed")
	}
	return sha, written, true, nil
}

// GetAttachment returns attachment metadata to a Board reader.
func (s *Service) GetAttachment(ctx context.Context, principalID, id string) (*Attachment, *errors.Error) {
	if e := s.authorize(ctx, principalID, ResourceRead); e != nil {
		return nil, e
	}
	return s.getAttachmentMeta(ctx, id)
}

func (s *Service) getAttachmentMeta(ctx context.Context, id string) (*Attachment, *errors.Error) {
	if !validAttachmentID(id) {
		return nil, errors.New("BO_RES303").WithDetail("attachment not found")
	}
	var out Attachment
	var found bool
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		var rerr error
		out, found, rerr = readAttachment(ctx, rx, id)
		return rerr
	})
	if err != nil {
		return nil, internalErr("attachment could not be read")
	}
	if !found {
		return nil, errors.New("BO_RES303").WithDetail("attachment not found")
	}
	return &out, nil
}

// OpenAttachment returns the metadata and the stored bytes of an attachment
// (bounded by MaxAttachmentBytes).
func (s *Service) OpenAttachment(ctx context.Context, principalID, id string) (*Attachment, []byte, *errors.Error) {
	meta, e := s.GetAttachment(ctx, principalID, id)
	if e != nil {
		return nil, nil, e
	}
	data, e := s.readBlob(meta.BlobSHA256)
	if e != nil {
		return nil, nil, e
	}
	return meta, data, nil
}

func (s *Service) readBlob(sha string) ([]byte, *errors.Error) {
	if !validBlobSHAHex(sha) {
		return nil, internalErr("stored blob reference is invalid")
	}
	root, err := s.blobRoot()
	if err != nil {
		return nil, internalErr("blob storage is unavailable")
	}
	defer root.Close()
	f, err := root.Open(sha[:2] + "/" + sha)
	if err != nil {
		return nil, errors.New("BO_RES303").WithDetail("attachment content is missing")
	}
	defer f.Close()
	data, rerr := io.ReadAll(io.LimitReader(f, MaxAttachmentBytes+1))
	if rerr != nil {
		return nil, internalErr("attachment content could not be read")
	}
	if len(data) > MaxAttachmentBytes {
		return nil, internalErr("stored attachment exceeds the size limit")
	}
	return data, nil
}

// validBlobSHAHex reports whether sha is 64 lowercase hex characters (the
// only form ever stored in attachments.blob_sha256 / blobs.sha256).
func validBlobSHAHex(sha string) bool {
	if len(sha) != 64 {
		return false
	}
	for i := 0; i < len(sha); i++ {
		c := sha[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// DeleteAttachment soft-deletes an attachment owned by principalID (or a
// moderator) and releases one blob reference.
func (s *Service) DeleteAttachment(ctx context.Context, principalID, id string) *errors.Error {
	if e := s.authorize(ctx, principalID, ResourceAttach); e != nil {
		return e
	}
	if !validAttachmentID(id) {
		return errors.New("BO_RES303").WithDetail("attachment not found")
	}
	now := s.nowUnix()
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		a, found, gerr := txGetAttachment(ctx, tx, id)
		if gerr != nil {
			return gerr
		}
		if !found {
			return errors.New("BO_RES303").WithDetail("attachment not found")
		}
		if a.OwnerID != principalID && !s.allowModerate(ctx, principalID) {
			return boardDenied().WithDetail("attachment belongs to another principal")
		}
		if _, derr := tx.Exec(ctx, sqlAttachmentSoftDelete, now, id); derr != nil {
			return derr
		}
		if _, berr := tx.Exec(ctx, sqlBlobRelease, a.BlobSHA256); berr != nil {
			return berr
		}
		_, eerr := s.ev.PublishTx(ctx, tx, events.PublishInput{
			Type:       events.TypeBoardUpdated,
			Visibility: events.Visibility{Board: true},
			Data:       boardUpdatedData{Action: "attachment.deleted", AttachmentID: id, AuthorID: a.OwnerID},
		})
		return eerr
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return e
		}
		return internalErr("attachment could not be deleted")
	}
	return nil
}
