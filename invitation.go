// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/ostendorf-cloud/accounts-go/internal/api"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

// SignupMode controls new accounts independently of sign-in methods.
type SignupMode = api.OfferedMethodsSignupMode

const (
	SignupOpen             SignupMode  = "open"
	SignupClosed           SignupMode  = "closed"
	SignupInvitationOnly   SignupMode  = "invitation_only"
	InvitationMail         MailPurpose = "invitation"
	InvitationConfirmation MailPurpose = "invitation_confirmation"
)

func (s *Service) signupMode() SignupMode {
	if s.policy.DisableSignup {
		return SignupClosed
	}
	if s.policy.SignupMode == "" {
		return SignupOpen
	}
	return s.policy.SignupMode
}

func (s *Service) canSignup(invited bool) bool {
	return s.signupMode() != SignupClosed && (invited && s.invitations != nil || !invited && s.signupMode() == SignupOpen)
}

type (
	InvitationInput    = api.InvitationInput
	InvitationMetadata = api.InvitationMetadata
	InvitationPage     = api.InvitationPage
	CreatedInvitation  = api.CreatedInvitation
	InvitationPreview  = api.InvitationPreview
	InvitationLocale   = api.InvitationInputLocale
	InvitationDelivery = api.InvitationInputDelivery
)

// InvitedSignup holds bearer proofs. An empty token resumes only for preview and acceptance.
type InvitedSignup struct {
	Token, Confirmation string `json:"-"`
}

func (InvitedSignup) Format(w fmt.State, _ rune) { _, _ = w.Write([]byte("[invitation]")) }

// Acceptance identifies one grant. Payload is the original JSON.
type Acceptance struct {
	ID, InvitationID, AccountID uuid.UUID
	Payload                     json.RawMessage
}

// ManagedInvitation gives app policy the proposed or stored object without proofs.
type ManagedInvitation struct {
	InvitationMetadata
	Email   *string
	Payload json.RawMessage
}

// InvitationConfig fixes the destination and app policy. Authorize receives
// create, list or revoke. List uses a nil input for the issuer-wide check.
// Revoke calls Authorize inside the transaction. It must not acquire another
// connection from the same pool.
// Apply must use only tx and must never commit it or cause external effects.
type InvitationConfig struct {
	Destination string
	Authorize   func(context.Context, Account, string, *ManagedInvitation) bool
	Apply       func(context.Context, pgx.Tx, Acceptance) error
}

type invitationService struct {
	InvitationConfig
	InvitationStore
}

// WithInvitations enables invitations on a copy. Apply before WithSignInPolicy.
func (s Service) WithInvitations(cfg InvitationConfig) (*Service, error) {
	store, ok := s.cfg.Store.(InvitationStore)
	if !ok || cfg.Authorize == nil || cfg.Apply == nil || !secureURL(cfg.Destination) {
		return nil, ErrInvalid
	}
	s.invitations = &invitationService{cfg, store}
	return &s, nil
}

// InvitationError describes a safe refusal without identifying a recipient.
type InvitationError string

func (e InvitationError) Error() string { return "invitation_" + string(e) }

const (
	ErrInvitationInvalid      InvitationError = "invalid"
	ErrInvitationExpired      InvitationError = "expired"
	ErrInvitationRevoked      InvitationError = "revoked"
	ErrInvitationExhausted    InvitationError = "exhausted"
	ErrInvitationMismatch     InvitationError = "mismatch"
	ErrInvitationConfirmation InvitationError = "confirmation"
)

type invitationRef struct {
	kind   string
	digest [32]byte
	proof  []byte
}

func (s *Service) inviteLimit(ctx context.Context, key string) error {
	if s.invitations == nil {
		return ErrForbidden
	}
	if !s.cfg.Allow(ctx, "invitation_"+key) {
		return ErrLimited
	}
	return nil
}

func (s *Service) invitationReference(ctx context.Context, v InvitedSignup) (invitationRef, error) {
	if err := s.inviteLimit(ctx, "redeem"); err != nil {
		return invitationRef{}, err
	}
	return proofReference(v)
}

func proofReference(v InvitedSignup) (invitationRef, error) {
	h, ok := session.Digest(v.Token)
	if !ok {
		return invitationRef{}, ErrInvitationInvalid
	}
	ref := invitationRef{digest: h}
	if v.Confirmation != "" {
		d, ok := session.Digest(v.Confirmation)
		if !ok {
			return invitationRef{}, ErrInvitationInvalid
		}
		ref.proof = d[:]
	}
	return ref, nil
}

func (s *Service) actor(ctx context.Context, token string, csrf *string, op string) (Credential, [32]byte, error) {
	if err := s.inviteLimit(ctx, op); err != nil {
		return Credential{}, [32]byte{}, err
	}
	return s.authorize(ctx, token, csrf)
}

func validInvitation(v *InvitationInput, now time.Time) bool {
	if v.MaxUses == nil {
		n := int32(1)
		v.MaxUses = &n
	}
	if v.Locale == nil {
		locale := InvitationLocale("en")
		v.Locale = &locale
	}
	if v.Email != nil {
		key := strings.ToLower(strings.TrimSpace(*v.Email))
		if len(*v.Email) > 254 || !validAddress(strings.TrimSpace(*v.Email)) || !validAddress(key) {
			return false
		}
		v.Email = &key
	}
	_, offset := v.ExpiresAt.Zone()
	v.ExpiresAt = v.ExpiresAt.UTC().Truncate(time.Microsecond)
	return offset == 0 && v.ExpiresAt.After(now) && v.Delivery.Valid() && (v.Delivery != "mail" || v.Email != nil) && v.Locale.Valid() && *v.MaxUses > 0 &&
		keyLabel(v.Inviter) && keyLabel(v.Purpose) && utf8.RuneCountInString(v.Inviter) <= 100 && utf8.RuneCountInString(v.Purpose) <= 100 &&
		len(v.Payload) <= 2048 && utf8.Valid(v.Payload) && json.Valid(v.Payload)
}

// CreateInvitation returns a hand link once. Mail goes only to Send.
func (s *Service) CreateInvitation(ctx context.Context, token, csrf string, v InvitationInput) (CreatedInvitation, error) {
	c, h, err := s.actor(ctx, token, &csrf, "create")
	if err != nil {
		return CreatedInvitation{}, err
	}
	now := s.cfg.Clock.Now().UTC().Truncate(time.Microsecond)
	if !validInvitation(&v, now) || v.Delivery == "mail" && s.notices == nil {
		return CreatedInvitation{}, ErrInvalid
	}
	if v.Delivery == "mail" && !s.cfg.Allow(ctx, *v.Email) {
		return CreatedInvitation{}, ErrLimited
	}
	id, err := uuid.NewV7()
	if err != nil {
		return CreatedInvitation{}, err
	}
	secret := session.New()
	digest, _ := session.Digest(secret)
	m := InvitationMetadata{Id: id, Delivery: string(v.Delivery), Inviter: v.Inviter, Purpose: v.Purpose, CreatedAt: now, ExpiresAt: v.ExpiresAt, MaxUses: *v.MaxUses}
	if err = s.saveInvitation(ctx, c, h, m, v, digest); err != nil {
		return CreatedInvitation{}, err
	}
	result := CreatedInvitation{Invitation: m}
	link := s.invitations.Destination + "#" + secret
	if v.Delivery == "link" {
		result.Link = &link
		return result, nil
	}
	msg := invitationMessage(InvitationMail, *v.Email, secret, link, *v.Locale, m, now, m.ExpiresAt)
	forget := func(ctx context.Context, _ [32]byte) error { return s.cancelDelivery(ctx, id, nil) }
	if !s.notices.Submit(func(ctx context.Context) { s.sendLink(ctx, msg, digest, forget) }) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err = forget(cleanup, digest); err != nil {
			return CreatedInvitation{}, err
		}
		return CreatedInvitation{}, ErrLimited
	}
	return result, nil
}

// ListInvitations returns only the actor's authorized invitations.
func (s *Service) ListInvitations(ctx context.Context, token, status string, limit int32, cursor string) (InvitationPage, error) {
	c, h, err := s.actor(ctx, token, nil, "list")
	if err != nil {
		return InvitationPage{}, err
	}
	var after uuid.UUID
	if cursor != "" {
		after, err = uuid.Parse(cursor)
		if err != nil || after.Version() != 7 || after.String() != cursor {
			return InvitationPage{}, ErrInvalid
		}
	}
	if limit < 1 || limit > 64 || status != "open" && status != "used" {
		return InvitationPage{}, ErrInvalid
	}
	return s.invitationPage(ctx, c, h, status == "used", limit, after)
}

// RevokeInvitation ignores missing and foreign IDs.
func (s *Service) RevokeInvitation(ctx context.Context, token, csrf string, id uuid.UUID) error {
	c, h, err := s.actor(ctx, token, &csrf, "revoke")
	if err != nil {
		return err
	}
	return s.withdrawInvitation(ctx, c, h, id)
}

func continuation(v InvitedSignup, h [32]byte) (invitationRef, error) {
	if v.Token != "" {
		return proofReference(v)
	}
	if h == ([32]byte{}) || v.Confirmation != "" {
		return invitationRef{}, ErrInvitationInvalid
	}
	return invitationRef{kind: "session", digest: h}, nil
}

// PreviewInvitation reads labels and availability without consuming a proof.
func (s *Service) PreviewInvitation(ctx context.Context, token string, v InvitedSignup) (InvitationPreview, error) {
	if err := s.inviteLimit(ctx, "preview"); err != nil {
		return InvitationPreview{}, err
	}
	var c Credential
	var h [32]byte
	var err error
	if token != "" {
		c, h, err = s.authorize(ctx, token, nil)
		if err != nil {
			if v.Token == "" || (!errors.Is(err, ErrUnauthorized) && !errors.Is(err, ErrForbidden)) {
				return InvitationPreview{}, err
			}
			c, h = Credential{}, [32]byte{}
		}
	}
	ref, err := continuation(v, h)
	var out InvitationPreview
	if err == nil {
		out, err = s.preview(ctx, c, ref)
	}
	var refusal InvitationError
	if errors.As(err, &refusal) {
		out.Status = api.InvitationPreviewStatus(refusal)
		err = nil
	}
	return out, err
}

// AcceptInvitation grants the current account access once.
func (s *Service) AcceptInvitation(ctx context.Context, token, csrf string, v InvitedSignup) error {
	c, h, err := s.actor(ctx, token, &csrf, "accept")
	if err != nil {
		return err
	}
	ref, err := continuation(v, h)
	if err != nil {
		return err
	}
	return s.accept(ctx, c, h, ref)
}

// RequestInvitationConfirmation never reports address eligibility.
func (s *Service) RequestInvitationConfirmation(ctx context.Context, token string, locale InvitationLocale) error {
	if s.invitations == nil {
		return ErrForbidden
	}
	if locale == "" {
		locale = "en"
	}
	if !locale.Valid() {
		return ErrInvalid
	}
	if s.notices == nil || s.inviteLimit(ctx, "confirmation") != nil {
		return nil
	}
	h, ok := session.Digest(token)
	if !ok {
		return nil
	}
	s.notices.Submit(func(ctx context.Context) {
		secret := session.New()
		digest, _ := session.Digest(secret)
		msg, err := s.prepareConfirmation(ctx, h, digest, locale, secret)
		if err == nil {
			s.sendLink(ctx, msg, digest, func(ctx context.Context, h [32]byte) error { return s.cancelDelivery(ctx, uuid.Nil, h[:]) })
		}
	})
	return nil
}
