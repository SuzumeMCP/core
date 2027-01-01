package board

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// mailReceivedData is the factual payload of a mail.received event.
type mailReceivedData struct {
	MailID        string   `json:"mail_id"`
	From          string   `json:"from"`
	To            []string `json:"to"`
	Subject       string   `json:"subject"`
	Urgency       string   `json:"urgency"`
	ThreadID      string   `json:"thread_id,omitempty"`
	AttachmentIDs []string `json:"attachment_ids,omitempty"`
}

func scanMail(scan func(dest ...any) error) (Mail, error) {
	var m Mail
	var toJSON, notifyJSON, refsJSON, threadID string
	if err := scan(&m.ID, &m.From, &toJSON, &m.Subject, &m.Body, &m.Urgency,
		&notifyJSON, &refsJSON, &threadID, &m.CreatedAt); err != nil {
		return Mail{}, err
	}
	if toJSON != "" {
		_ = json.Unmarshal([]byte(toJSON), &m.To)
	}
	if m.To == nil {
		m.To = []string{}
	}
	if strings.TrimSpace(notifyJSON) != "" && notifyJSON != "null" {
		m.Notify = json.RawMessage(notifyJSON)
	}
	if strings.TrimSpace(refsJSON) != "" && refsJSON != "null" {
		m.Refs = json.RawMessage(refsJSON)
	}
	if threadID != "" {
		m.ThreadID = &threadID
	}
	return m, nil
}

func txGetMail(ctx context.Context, tx *store.DomainTx, id string) (Mail, bool, error) {
	var m Mail
	var toJSON, notifyJSON, refsJSON, threadID string
	found, err := tx.QueryRow(ctx, sqlMailGet, []any{id}, &m.ID, &m.From, &toJSON, &m.Subject, &m.Body, &m.Urgency,
		&notifyJSON, &refsJSON, &threadID, &m.CreatedAt)
	if err != nil || !found {
		return Mail{}, found, err
	}
	if toJSON != "" {
		_ = json.Unmarshal([]byte(toJSON), &m.To)
	}
	if m.To == nil {
		m.To = []string{}
	}
	if strings.TrimSpace(notifyJSON) != "" && notifyJSON != "null" {
		m.Notify = json.RawMessage(notifyJSON)
	}
	if strings.TrimSpace(refsJSON) != "" && refsJSON != "null" {
		m.Refs = json.RawMessage(refsJSON)
	}
	if threadID != "" {
		m.ThreadID = &threadID
	}
	return m, true, nil
}

func mailVisibleTo(m *Mail, principalID string) bool {
	if m.From == principalID {
		return true
	}
	for _, to := range m.To {
		if to == principalID {
			return true
		}
	}
	return false
}

func validUrgency(u string) bool {
	switch u {
	case UrgencyLow, UrgencyNormal, UrgencyHigh, UrgencyUrgent:
		return true
	}
	return false
}

// SendMail validates recipients, stores the message and emits mail.received in
// the same transaction.
func (s *Service) SendMail(ctx context.Context, principalID string, in SendMailInput) (*Mail, *errors.Error) {
	if e := s.authorize(ctx, principalID, ResourceMail); e != nil {
		return nil, e
	}
	return s.sendMail(ctx, principalID, in)
}

// ConsoleSendMail sends a mail on behalf of the Console administrator.
func (s *Service) ConsoleSendMail(ctx context.Context, adminID string, in SendMailInput) (*Mail, *errors.Error) {
	return s.sendMail(ctx, adminID, in)
}

func (s *Service) sendMail(ctx context.Context, senderID string, in SendMailInput) (*Mail, *errors.Error) {
	if e := checkText("subject", in.Subject, MaxMailSubjectBytes, true); e != nil {
		return nil, e
	}
	if e := checkText("body", in.Body, MaxMailBodyBytes, true); e != nil {
		return nil, e
	}
	urgency := in.Urgency
	if urgency == "" {
		urgency = UrgencyNormal
	}
	if !validUrgency(urgency) {
		return nil, errCode("SV_REQ102", "urgency must be low, normal, high or urgent")
	}
	if len(in.To) == 0 {
		return nil, errors.New("BO_RES302").WithDetail("at least one recipient is required")
	}
	if len(in.To) > MaxRecipients {
		return nil, payloadTooLarge("too many recipients")
	}
	recipients := make([]string, 0, len(in.To))
	seen := map[string]struct{}{}
	for _, r := range in.To {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		recipients = append(recipients, r)
	}
	if len(recipients) == 0 {
		return nil, errors.New("BO_RES302").WithDetail("at least one recipient is required")
	}
	if len(in.AttachmentIDs) > MaxAttachmentsPerMail {
		return nil, payloadTooLarge("too many attachments")
	}
	for _, raw := range []json.RawMessage{in.Notify, in.Refs} {
		if len(raw) > 0 && !json.Valid(raw) {
			return nil, errCode("SV_REQ102", "notify and refs must be valid JSON")
		}
	}
	var notifyJSON, refsJSON string
	if len(in.Notify) > 0 && string(in.Notify) != "null" {
		notifyJSON = string(in.Notify)
	}
	if len(in.Refs) > 0 && string(in.Refs) != "null" {
		refsJSON = string(in.Refs)
	}
	threadID := ""
	if in.ThreadID != nil {
		threadID = strings.TrimSpace(*in.ThreadID)
	}
	mailID, gerr := s.gen.New(platform.PrefixMail)
	if gerr != nil {
		return nil, internalErr("mail id generation failed")
	}
	now := s.nowUnix()
	toJSON, _ := json.Marshal(recipients)
	var out Mail
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		// Recipients must exist and be able to receive (active).
		for _, r := range recipients {
			var status string
			found, qerr := tx.QueryRow(ctx, sqlPrincipalStatus, []any{r}, &status)
			if qerr != nil {
				return qerr
			}
			if !found || status != "active" {
				return errors.New("BO_RES302").WithDetail("recipient principal not found or cannot receive").WithLocation("to")
			}
		}
		if threadID != "" {
			if _, found, terr := txGetThread(ctx, tx, threadID); terr != nil {
				return terr
			} else if !found {
				return resourceNotFound().WithLocation("thread_id")
			}
		}
		// Validate and link attachments owned by the sender.
		for _, attID := range in.AttachmentIDs {
			if !validAttachmentID(attID) {
				return errors.New("BO_RES303").WithLocation("attachment_ids")
			}
			att, found, aerr := txGetAttachment(ctx, tx, attID)
			if aerr != nil {
				return aerr
			}
			if !found || att.MessageID != nil {
				return errors.New("BO_RES303").WithDetail("attachment not found or already linked")
			}
			if att.OwnerID != senderID {
				return boardDenied().WithDetail("attachment belongs to another principal")
			}
		}
		if re := rateLimit(ctx, tx, "board.mail:"+senderID, RateLimitMail, now); re != nil {
			return re
		}
		if _, ierr := tx.Exec(ctx, sqlMailInsert, mailID, senderID, string(toJSON), in.Subject, in.Body, urgency,
			nullIfEmpty(notifyJSON), nullIfEmpty(refsJSON), nullIfEmpty(threadID), now); ierr != nil {
			return ierr
		}
		for _, attID := range in.AttachmentIDs {
			if _, lerr := tx.Exec(ctx, sqlAttachmentLink, mailID, attID); lerr != nil {
				return lerr
			}
		}
		visPrincipals := make([]string, 0, len(recipients)+1)
		visPrincipals = append(visPrincipals, recipients...)
		visPrincipals = append(visPrincipals, senderID)
		data := mailReceivedData{
			MailID: mailID, From: senderID, To: recipients, Subject: in.Subject, Urgency: urgency,
			ThreadID: threadID, AttachmentIDs: in.AttachmentIDs,
		}
		if _, eerr := s.ev.PublishTx(ctx, tx, events.PublishInput{
			Type:       events.TypeMailReceived,
			Visibility: events.Visibility{Principals: visPrincipals},
			Data:       data,
		}); eerr != nil {
			return eerr
		}
		out = Mail{
			ID: mailID, From: senderID, To: recipients, Subject: in.Subject, Body: in.Body, Urgency: urgency,
			Notify:        rawOrNil(notifyJSON),
			Refs:          rawOrNil(refsJSON),
			ThreadID:      strPtrOrNil(threadID),
			CreatedAt:     now,
			AttachmentIDs: in.AttachmentIDs,
		}
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, internalErr("mail could not be sent")
	}
	return &out, nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func rawOrNil(s string) json.RawMessage {
	if s == "" {
		return nil
	}
	return json.RawMessage(s)
}

func strPtrOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (s *Service) listMail(ctx context.Context, principalID string, limit int, all bool) ([]Mail, *errors.Error) {
	n, e := ClampLimit(limit)
	if e != nil {
		return nil, e
	}
	out := []Mail{}
	now := s.nowUnix()
	_ = now
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		return rx.Query(ctx, sqlMailListAll, []any{1000}, func(scan func(dest ...any) error) error {
			m, serr := scanMail(scan)
			if serr != nil {
				return serr
			}
			if !all && !mailVisibleTo(&m, principalID) {
				return nil
			}
			if len(out) >= n {
				return nil
			}
			out = append(out, m)
			return nil
		})
	})
	if err != nil {
		return nil, internalErr("mail could not be listed")
	}
	if err := s.attachIDsToMails(ctx, out, all); err != nil {
		return nil, internalErr("mail attachments could not be read")
	}
	if len(out) > n {
		out = out[:n]
	}
	return out, nil
}

// attachIDsToMails fills AttachmentIDs for each message.
func (s *Service) attachIDsToMails(ctx context.Context, mails []Mail, _ bool) error {
	if len(mails) == 0 {
		return nil
	}
	return s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		for i := range mails {
			var ids []string
			if err := rx.Query(ctx, sqlAttachmentListByMail, []any{mails[i].ID}, func(scan func(dest ...any) error) error {
				var id string
				if err := scan(&id); err != nil {
					return err
				}
				ids = append(ids, id)
				return nil
			}); err != nil {
				return err
			}
			mails[i].AttachmentIDs = ids
		}
		return nil
	})
}

// ListMail lists the messages visible to principalID (sender or recipient).
func (s *Service) ListMail(ctx context.Context, principalID string, limit int) ([]Mail, *errors.Error) {
	if e := s.authorize(ctx, principalID, ResourceMail); e != nil {
		return nil, e
	}
	return s.listMail(ctx, principalID, limit, false)
}

// ConsoleListMail lists every live message for the Console.
func (s *Service) ConsoleListMail(ctx context.Context, limit int) ([]Mail, *errors.Error) {
	return s.listMail(ctx, "", limit, true)
}

func (s *Service) getMail(ctx context.Context, principalID, id string, console bool) (*Mail, *errors.Error) {
	if !validMailID(id) {
		return nil, resourceNotFound()
	}
	var m Mail
	var toJSON, notifyJSON, refsJSON, threadID string
	var found bool
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		var qerr error
		found, qerr = rx.QueryRow(ctx, sqlMailGet, []any{id}, &m.ID, &m.From, &toJSON, &m.Subject, &m.Body, &m.Urgency,
			&notifyJSON, &refsJSON, &threadID, &m.CreatedAt)
		return qerr
	})
	if err != nil {
		return nil, internalErr("mail could not be read")
	}
	if !found {
		return nil, resourceNotFound()
	}
	if toJSON != "" {
		_ = json.Unmarshal([]byte(toJSON), &m.To)
	}
	if m.To == nil {
		m.To = []string{}
	}
	if strings.TrimSpace(notifyJSON) != "" && notifyJSON != "null" {
		m.Notify = json.RawMessage(notifyJSON)
	}
	if strings.TrimSpace(refsJSON) != "" && refsJSON != "null" {
		m.Refs = json.RawMessage(refsJSON)
	}
	if threadID != "" {
		m.ThreadID = &threadID
	}
	if !console && !mailVisibleTo(&m, principalID) {
		// Do not reveal the existence of another principal's message.
		return nil, resourceNotFound()
	}
	one := []Mail{m}
	if aerr := s.attachIDsToMails(ctx, one, console); aerr != nil {
		return nil, internalErr("mail attachments could not be read")
	}
	m = one[0]
	return &m, nil
}

// GetMail returns one message visible to principalID.
func (s *Service) GetMail(ctx context.Context, principalID, id string) (*Mail, *errors.Error) {
	if e := s.authorize(ctx, principalID, ResourceMail); e != nil {
		return nil, e
	}
	return s.getMail(ctx, principalID, id, false)
}

// ConsoleGetMail returns one message for the Console.
func (s *Service) ConsoleGetMail(ctx context.Context, id string) (*Mail, *errors.Error) {
	return s.getMail(ctx, "", id, true)
}

func (s *Service) deleteMail(ctx context.Context, principalID, id string, console bool) *errors.Error {
	if !validMailID(id) {
		return resourceNotFound()
	}
	now := s.nowUnix()
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		m, found, gerr := txGetMail(ctx, tx, id)
		if gerr != nil {
			return gerr
		}
		if !found {
			return resourceNotFound()
		}
		if !console && m.From != principalID && !s.allowModerate(ctx, principalID) {
			return boardDenied().WithDetail("only the sender can delete this message")
		}
		if _, derr := tx.Exec(ctx, sqlMailSoftDelete, now, id); derr != nil {
			return derr
		}
		_, eerr := s.ev.PublishTx(ctx, tx, events.PublishInput{
			Type:       events.TypeBoardUpdated,
			Visibility: events.Visibility{Board: true},
			Data:       boardUpdatedData{Action: "mail.deleted", MailID: id, AuthorID: m.From},
		})
		return eerr
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return e
		}
		return internalErr("mail could not be deleted")
	}
	return nil
}

// DeleteMail soft-deletes a message (sender or board.moderate).
func (s *Service) DeleteMail(ctx context.Context, principalID, id string) *errors.Error {
	if e := s.authorize(ctx, principalID, ResourceMail); e != nil {
		return e
	}
	return s.deleteMail(ctx, principalID, id, false)
}

// ConsoleDeleteMail soft-deletes a message from the Console.
func (s *Service) ConsoleDeleteMail(ctx context.Context, adminID, id string) *errors.Error {
	return s.deleteMail(ctx, adminID, id, true)
}
