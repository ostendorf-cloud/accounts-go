// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Profile keeps presentation fields separate from authentication responses.
type Profile struct {
	FirstName, LastName *string
	Account
	DisplayName    *string
	PictureVersion *uuid.UUID
}

// Label returns the display name, joined structured name or entire email address.
func (p Profile) Label() string {
	if p.DisplayName != nil {
		return *p.DisplayName
	}
	var parts []string
	for _, n := range []*string{p.FirstName, p.LastName} {
		if n != nil {
			parts = append(parts, *n)
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, " ")
	}
	return p.Email
}

// ProfileExport contains the stored values from one snapshot.
type ProfileExport struct {
	FirstName, LastName *string
	DisplayName         *string
	JPEG                []byte
}

// ErrPictureMissing hides the distinction between absent and denied pictures.
var ErrPictureMissing = errors.New("picture unavailable")

type profileService struct {
	ProfileStore
	seed    ProfileIdentityStore
	visible func(context.Context, Account, uuid.UUID) bool
}

// WithProfiles enables profile operations on a copy. visible must authorize
// every picture read, including the viewer's own picture.
func (s *Service) WithProfiles(visible func(context.Context, Account, uuid.UUID) bool) (*Service, error) {
	store, ok := s.cfg.Store.(ProfileStore)
	seed, _ := s.cfg.Store.(ProfileIdentityStore)
	if !ok || visible == nil || s.oidc != nil && seed == nil {
		return nil, ErrInvalid
	}
	next := *s
	next.profiles = &profileService{store, seed, visible}
	return &next, nil
}

// ValidateDisplayName normalizes a supplied name for edits and imports.
func ValidateDisplayName(raw string) (string, error) {
	if !utf8.ValidString(raw) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "", ErrInvalid
	}
	name := strings.TrimSpace(raw)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return "", ErrInvalid
	}
	return name, nil
}

// Profile returns the signed-in person's profile.
func (s *Service) Profile(ctx context.Context, token string) (Profile, error) {
	return s.profile(ctx, s.browserAuth(token, nil))
}

func (s *Service) profile(ctx context.Context, auth accountAuth) (Profile, error) {
	if s.profiles == nil {
		return Profile{}, ErrInvalid
	}
	a, _, err := auth(ctx)
	if err != nil {
		return Profile{}, err
	}
	return s.profiles.ReadProfile(ctx, a.ID)
}

// ExportProfile is for trusted callers. The app must authorize the export.
func (s *Service) ExportProfile(ctx context.Context, id uuid.UUID) (ProfileExport, error) {
	if s.profiles == nil {
		return ProfileExport{}, ErrInvalid
	}
	return s.profiles.ExportProfile(ctx, id)
}

type (
	mobileWriteKey struct{}
	mobileWrite    struct {
		access [32]byte
		idle   time.Duration
	}
)

func (s *Service) authorizeProfileWrite(ctx context.Context, auth accountAuth) (Credential, [32]byte, ProfileWriter, error) {
	c, h, err := auth(ctx)
	if err != nil {
		return c, h, nil, err
	}
	m, mobile := ctx.Value(mobileWriteKey{}).(mobileWrite)
	if !mobile {
		return c, h, s.profiles.ProfileStore, nil
	}
	if store, ok := s.profiles.ProfileStore.(MobileProfileStore); ok {
		if writer := store.MobileProfileWriter(m.access, m.idle); writer != nil {
			return c, h, writer, nil
		}
	}
	return c, h, nil, ErrUnauthorized
}

// SetDisplayName updates the name. A nil name clears it.
func (s *Service) SetDisplayName(ctx context.Context, token, csrf string, name *string) (Profile, error) {
	return s.UpdateProfile(ctx, token, csrf, ProfileUpdate{SetDisplayName: true, DisplayName: name})
}

// ProfileUpdate preserves absent names. A set flag with a nil value clears the field.
type ProfileUpdate struct {
	SetDisplayName, SetFirstName, SetLastName bool
	DisplayName, FirstName, LastName          *string
}

// UpdateProfile validates all supplied names before applying any changes.
func (s *Service) UpdateProfile(ctx context.Context, token, csrf string, u ProfileUpdate) (Profile, error) {
	return s.updateProfile(ctx, s.browserAuth(token, &csrf), u)
}

func (s *Service) updateProfile(ctx context.Context, auth accountAuth, u ProfileUpdate) (Profile, error) {
	if s.profiles == nil || !u.SetFirstName && !u.SetLastName && !u.SetDisplayName {
		return Profile{}, ErrInvalid
	}
	c, h, writer, err := s.authorizeProfileWrite(ctx, auth)
	if err != nil {
		return Profile{}, err
	}
	for _, f := range []struct {
		set   bool
		value **string
	}{{u.SetDisplayName, &u.DisplayName}, {u.SetFirstName, &u.FirstName}, {u.SetLastName, &u.LastName}} {
		if !f.set {
			*f.value = nil
			continue
		}
		if *f.value != nil {
			name, err := ValidateDisplayName(**f.value)
			if err != nil {
				return Profile{}, err
			}
			*f.value = &name
		}
	}
	if !u.SetFirstName && !u.SetLastName {
		return writer.SaveDisplayName(ctx, c, h, s.cfg.Clock, u.DisplayName)
	}
	store, ok := writer.(ProfileUpdateStore)
	if !ok {
		return Profile{}, ErrInvalid
	}
	return store.SaveProfile(ctx, c, h, s.cfg.Clock, s.cfg.IdleTimeout, u)
}

// PutPicture reads a bounded image after authorization and saves a fresh JPEG.
func (s *Service) PutPicture(ctx context.Context, token, csrf, media string, r io.Reader) (Profile, error) {
	return s.putPicture(ctx, s.browserAuth(token, &csrf), media, r)
}

func (s *Service) putPicture(ctx context.Context, auth accountAuth, media string, r io.Reader) (Profile, error) {
	if s.profiles == nil || r == nil {
		return Profile{}, ErrInvalid
	}
	c, h, writer, err := s.authorizeProfileWrite(ctx, auth)
	if err != nil {
		return Profile{}, err
	}
	data, err := picture(media, r)
	if err != nil {
		return Profile{}, err
	}
	version, err := uuid.NewV7()
	if err != nil {
		return Profile{}, err
	}
	return writer.SavePicture(ctx, c, h, s.cfg.Clock, data, &version)
}

// DeletePicture clears both the image and its version.
func (s *Service) DeletePicture(ctx context.Context, token, csrf string) (Profile, error) {
	return s.deletePicture(ctx, s.browserAuth(token, &csrf))
}

func (s *Service) deletePicture(ctx context.Context, auth accountAuth) (Profile, error) {
	if s.profiles == nil {
		return Profile{}, ErrInvalid
	}
	c, h, writer, err := s.authorizeProfileWrite(ctx, auth)
	if err != nil {
		return Profile{}, err
	}
	return writer.SavePicture(ctx, c, h, s.cfg.Clock, nil, nil)
}

// Picture returns only the target's current JPEG to an authorized viewer.
func (s *Service) Picture(ctx context.Context, token string, target, version uuid.UUID) ([]byte, error) {
	return s.picture(ctx, s.browserAuth(token, nil), target, version)
}

func (s *Service) picture(ctx context.Context, auth accountAuth, target, version uuid.UUID) ([]byte, error) {
	if s.profiles == nil {
		return nil, ErrInvalid
	}
	viewer, _, err := auth(ctx)
	if err != nil {
		return nil, err
	}
	if !s.profiles.visible(ctx, viewer.Account, target) {
		return nil, ErrPictureMissing
	}
	return s.profiles.ReadPicture(ctx, target, version)
}
