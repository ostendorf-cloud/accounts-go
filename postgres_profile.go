// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	db "github.com/ostendorf-cloud/accounts-go/internal/postgres"
)

func readProfile(ctx context.Context, q *db.Queries, id uuid.UUID) (Profile, error) {
	row, err := q.ReadProfile(ctx, id)
	if err != nil {
		return Profile{}, lookupError(err)
	}
	profile := Profile{Account: Account{row.ID, row.Email}, FirstName: row.FirstName, LastName: row.LastName, DisplayName: row.DisplayName}
	if row.PictureVersion.Valid {
		v := uuid.UUID(row.PictureVersion.Bytes)
		profile.PictureVersion = &v
	}
	return profile, nil
}

func (p postgresStore) ReadProfile(ctx context.Context, id uuid.UUID) (Profile, error) {
	return readProfile(ctx, p.schema.Queries(p.pool), id)
}

func (p postgresStore) ReadPicture(ctx context.Context, id, v uuid.UUID) ([]byte, error) {
	data, err := p.schema.Queries(p.pool).ReadPicture(ctx, db.ReadPictureParams{ID: id, PictureVersion: pgtype.UUID{Bytes: v, Valid: true}})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrPictureMissing
	}
	return data, err
}

func (p postgresStore) ExportProfile(ctx context.Context, id uuid.UUID) (ProfileExport, error) {
	row, err := p.schema.Queries(p.pool).ExportProfile(ctx, id)
	return ProfileExport{FirstName: row.FirstName, LastName: row.LastName, DisplayName: row.DisplayName, JPEG: row.Picture}, lookupError(err)
}

type postgresProfileWriter struct {
	store postgresStore
	guard *mobileWrite
}

func (p postgresProfileWriter) manage(ctx context.Context, c Credential, h [32]byte, clock Clock, idle time.Duration, fn func(*db.Queries, time.Time) error) error {
	if p.guard == nil {
		return p.store.manageLive(ctx, c, h, clock, idle, func(q *db.Queries, _ uuid.UUID, now time.Time) error { return fn(q, now) })
	}
	return p.store.manage(ctx, c, h, clock, func(q *db.Queries, id uuid.UUID, now time.Time) error {
		if err := p.guard.check(ctx, q, c.ID, id, clock); err != nil {
			return err
		}
		return fn(q, now)
	})
}

func (p postgresStore) SaveDisplayName(ctx context.Context, c Credential, h [32]byte, clock Clock, name *string) (Profile, error) {
	return postgresProfileWriter{p, nil}.SaveDisplayName(ctx, c, h, clock, name)
}

func (p postgresProfileWriter) SaveDisplayName(ctx context.Context, c Credential, h [32]byte, clock Clock, name *string) (Profile, error) {
	return p.SaveProfile(ctx, c, h, clock, 0, ProfileUpdate{SetDisplayName: true, DisplayName: name})
}

func (p postgresStore) SavePicture(ctx context.Context, c Credential, h [32]byte, clock Clock, data []byte, version *uuid.UUID) (Profile, error) {
	return postgresProfileWriter{p, nil}.SavePicture(ctx, c, h, clock, data, version)
}

func (p postgresProfileWriter) SavePicture(ctx context.Context, c Credential, h [32]byte, clock Clock, data []byte, version *uuid.UUID) (Profile, error) {
	var result Profile
	err := p.manage(ctx, c, h, clock, 0, func(q *db.Queries, now time.Time) error {
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		arg := db.SavePictureParams{ID: id, AccountID: c.ID, Picture: data, CreatedAt: now}
		if version != nil {
			arg.PictureVersion = pgtype.UUID{Bytes: *version, Valid: true}
		}
		if err = q.SavePicture(ctx, arg); err != nil {
			return err
		}
		result, err = readProfile(ctx, q, c.ID)
		return err
	})
	return result, err
}

func saveNames(ctx context.Context, q *db.Queries, account uuid.UUID, now time.Time, u ProfileUpdate) error {
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	return q.SaveProfile(ctx, db.SaveProfileParams{ID: id, AccountID: account, CreatedAt: now, DisplayName: u.DisplayName, FirstName: u.FirstName, LastName: u.LastName, SetDisplay: u.SetDisplayName, SetFirst: u.SetFirstName, SetLast: u.SetLastName})
}

func (p postgresStore) SaveProfile(ctx context.Context, c Credential, h [32]byte, clock Clock, idle time.Duration, u ProfileUpdate) (Profile, error) {
	return postgresProfileWriter{p, nil}.SaveProfile(ctx, c, h, clock, idle, u)
}

func (p postgresProfileWriter) SaveProfile(ctx context.Context, c Credential, h [32]byte, clock Clock, idle time.Duration, u ProfileUpdate) (Profile, error) {
	var result Profile
	err := p.manage(ctx, c, h, clock, idle, func(q *db.Queries, now time.Time) error {
		if err := saveNames(ctx, q, c.ID, now, u); err != nil {
			return err
		}
		var err error
		result, err = readProfile(ctx, q, c.ID)
		return err
	})
	return result, err
}
