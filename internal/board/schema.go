package board

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/store"
)

// schemaChangedData is the factual data of a schema.changed event (§4.2).
// It deliberately carries facts only: there is no instruction, advice or
// prompt field, and callers cannot attach one.
type schemaChangedData struct {
	Profile               string         `json:"profile"`
	Schema                string         `json:"schema"`
	SchemaVersion         string         `json:"schema_version"`
	PreviousSchemaVersion *string        `json:"previous_schema_version"`
	Compat                string         `json:"compat"`
	Changes               []SchemaChange `json:"changes"`
	AnnouncedAt           string         `json:"announced_at"`
}

type schemaRow struct {
	Name      string
	Version   string
	Previous  string
	UpdatedAt int64
}

func readSchemaRow(ctx context.Context, rx *store.DomainRead) (schemaRow, bool, error) {
	var row schemaRow
	found, err := rx.QueryRow(ctx, sqlSchemaSelect, nil, &row.Name, &row.Version, &row.Previous, &row.UpdatedAt)
	if err != nil || !found {
		return schemaRow{}, found, err
	}
	return row, true, nil
}

func (s *Service) schemaView(ctx context.Context) (*SchemaView, *errors.Error) {
	var row schemaRow
	var found bool
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		var rerr error
		row, found, rerr = readSchemaRow(ctx, rx)
		return rerr
	})
	if err != nil {
		return nil, internalErr("board schema could not be read")
	}
	if !found {
		row = schemaRow{Name: SchemaName, Version: DefaultSchemaVersion}
	}
	s.setSchemaVersion(row.Version)
	view := &SchemaView{
		Schema:                row.Name,
		SchemaVersion:         row.Version,
		PreviousSchemaVersion: strPtrOrNil(row.Previous),
		Changes:               []SchemaChange{},
		Compat:                CompatAdditive,
		UpdatedAt:             row.UpdatedAt,
		History:               []SchemaHistoryEntry{},
	}
	evs, herr := s.ev.EventsOfType(ctx, events.TypeSchemaChanged, 1000)
	if herr != nil {
		return nil, internalErr("schema history could not be read")
	}
	for _, ev := range evs {
		var data schemaChangedData
		if jerr := json.Unmarshal(ev.Data, &data); jerr != nil {
			continue
		}
		entry := SchemaHistoryEntry{
			Seq:                   ev.Seq,
			SchemaVersion:         data.SchemaVersion,
			PreviousSchemaVersion: data.PreviousSchemaVersion,
			Compat:                data.Compat,
			Changes:               data.Changes,
			AnnouncedAt:           data.AnnouncedAt,
		}
		if entry.Changes == nil {
			entry.Changes = []SchemaChange{}
		}
		view.History = append(view.History, entry)
	}
	if n := len(view.History); n > 0 {
		last := view.History[n-1]
		view.Changes = last.Changes
		view.Compat = last.Compat
	}
	return view, nil
}

// GetSchema returns the current Board schema to a Board reader.
func (s *Service) GetSchema(ctx context.Context, principalID string) (*SchemaView, *errors.Error) {
	if e := s.authorize(ctx, principalID, ResourceRead); e != nil {
		return nil, e
	}
	return s.schemaView(ctx)
}

// ConsoleSchema returns the current Board schema to the Console.
func (s *Service) ConsoleSchema(ctx context.Context) (*SchemaView, *errors.Error) {
	return s.schemaView(ctx)
}

func validSchemaVersion(v string) bool {
	if len(v) != 10 {
		return false
	}
	_, err := time.Parse("2006-01-02", v)
	return err == nil
}

// validateSchemaChange checks one factual change entry.
func validateSchemaChange(c SchemaChange) *errors.Error {
	if !ValidSchemaChangeKind(c.Kind) {
		return errCode("SV_REQ102", "changes[].kind is not in the closed enumeration")
	}
	if strings.TrimSpace(c.Target) == "" || len(c.Target) > 256 || !utf8.ValidString(c.Target) {
		return errCode("SV_REQ102", "changes[].target must be a non-empty string of at most 256 bytes")
	}
	for _, r := range c.Target {
		if r < 0x20 || r == 0x7f {
			return errCode("SV_REQ102", "changes[].target contains a control character")
		}
	}
	return nil
}

// UpdateSchema bumps board_schema.schema_version and emits exactly one
// schema.changed event in the same transaction. The event data is factual
// only (§4.2). The caller is the Console administrator (reauth enforced by
// the Console entry).
func (s *Service) UpdateSchema(ctx context.Context, adminID string, in SchemaUpdateInput) (*SchemaView, *errors.Error) {
	if !validSchemaVersion(in.SchemaVersion) {
		return nil, errCode("SV_REQ102", "schema_version must be a YYYY-MM-DD date")
	}
	if in.Compat != CompatAdditive && in.Compat != CompatBreaking {
		return nil, errCode("SV_REQ102", "compat must be additive or breaking")
	}
	if len(in.Changes) > 500 {
		return nil, payloadTooLarge("too many schema changes")
	}
	changes := make([]SchemaChange, 0, len(in.Changes))
	for _, c := range in.Changes {
		if e := validateSchemaChange(c); e != nil {
			return nil, e
		}
		changes = append(changes, c)
	}
	now := s.nowUnix()
	announcedAt := time.Unix(now, 0).UTC().Format(time.RFC3339)
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		var row schemaRow
		found, rerr := tx.QueryRow(ctx, sqlSchemaSelect, nil, &row.Name, &row.Version, &row.Previous, &row.UpdatedAt)
		if rerr != nil {
			return rerr
		}
		if !found {
			return internalErr("board schema row is missing")
		}
		if row.Version == in.SchemaVersion {
			return errCode("SV_REQ102", "schema_version is unchanged")
		}
		if _, uerr := tx.Exec(ctx, sqlSchemaUpdate, row.Version, in.SchemaVersion, now); uerr != nil {
			return uerr
		}
		data := schemaChangedData{
			Profile:               SchemaProfile,
			Schema:                row.Name,
			SchemaVersion:         in.SchemaVersion,
			PreviousSchemaVersion: strPtrOrNil(row.Version),
			Compat:                in.Compat,
			Changes:               changes,
			AnnouncedAt:           announcedAt,
		}
		if _, eerr := s.ev.PublishTx(ctx, tx, events.PublishInput{
			Type:       events.TypeSchemaChanged,
			Visibility: events.Visibility{Board: true},
			Data:       data,
		}); eerr != nil {
			return eerr
		}
		tx.AfterCommit(func() { s.setSchemaVersion(in.SchemaVersion) })
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, internalErr("board schema could not be updated")
	}
	_ = adminID
	return s.schemaView(ctx)
}
