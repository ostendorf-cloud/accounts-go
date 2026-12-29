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
//
// Scoped enables invitations that belong to an app scope instead of their
// issuer. Set it only when Authorize checks Scope. List and revoke then first
// pass an input with nothing but Scope, and afterwards each stored invitation.
// Apply must use only tx and must never commit it or cause external effects.
type InvitationConfig struct {
	// AcceptAddressed accepts up to 100 open invitations at first email signup.
	AcceptAddressed bool
	Destination     string
	Authorize       func(context.Context, Account, string, *ManagedInvitation) bool
	Apply           func(context.Context, pgx.Tx, Acceptance) error
	Scoped          bool
}

type invitationService struct {
	InvitationConfig
	InvitationStore
}

// WithInvitations enables invitations on a copy. Apply before WithSignInPolicy.
func (s Service) WithInvitations(cfg InvitationConfig) (*Service, error) {
	store, ok := s.cfg.Store.(InvitationStore)
	if !ok || cfg.Authorize == nil || cfg.Apply == nil || !allowedURL(cfg.Destination, s.cfg.AllowLoopbackHTTP) {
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
	trusted bool
	kind    string
	digest  [32]byte
	proof   []byte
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

func validScope(v string) bool { return keyLabel(v) && utf8.RuneCountInString(v) <= 100 }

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
	// Both timestamps appear in JSON, which requires four-digit years.
	if now.Year() < 0 || v.ExpiresAt.Year() > 9999 {
		return false
	}
	return offset == 0 && v.ExpiresAt.After(now) && v.Delivery.Valid() && (v.Delivery != "mail" || v.Email != nil) && v.Locale.Valid() && *v.MaxUses > 0 &&
		keyLabel(v.Inviter) && keyLabel(v.Purpose) && utf8.RuneCountInString(v.Inviter) <= 100 && utf8.RuneCountInString(v.Purpose) <= 100 &&
		(v.Scope == nil || validScope(*v.Scope)) && len(v.Payload) <= 2048 && utf8.Valid(v.Payload) && json.Valid(v.Payload)
}

// deliverInvitation saves a validated invitation and hands out its link once.
func (s *Service) deliverInvitation(ctx context.Context, v InvitationInput, now time.Time, save func(InvitationMetadata, [32]byte) error) (CreatedInvitation, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return CreatedInvitation{}, err
	}
	secret := session.New()
	digest, _ := session.Digest(secret)
	m := InvitationMetadata{Id: id, Delivery: string(v.Delivery), Inviter: v.Inviter, Purpose: v.Purpose, Scope: v.Scope, CreatedAt: now, ExpiresAt: v.ExpiresAt, MaxUses: *v.MaxUses}
	if err = save(m, digest); err != nil {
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
	if err = s.submitLink(ctx, msg, digest, forget); err != nil {
		return CreatedInvitation{}, err
	}
	return result, nil
}

// CreateInvitation returns a hand link once. Mail goes only to Send.
// A scope needs InvitationConfig.Scoped.
func (s *Service) CreateInvitation(ctx context.Context, token, csrf string, v InvitationInput) (CreatedInvitation, error) {
	c, h, err := s.actor(ctx, token, &csrf, "create")
	if err != nil {
		return CreatedInvitation{}, err
	}
	if v.Scope != nil && !s.invitations.Scoped {
		return CreatedInvitation{}, ErrForbidden
	}
	now := s.cfg.Clock.Now().UTC().Truncate(time.Microsecond)
	if !validInvitation(&v, now) || v.Delivery == "mail" && s.notices == nil {
		return CreatedInvitation{}, ErrInvalid
	}
	if v.Delivery == "mail" && !s.cfg.Allow(ctx, *v.Email) {
		return CreatedInvitation{}, ErrLimited
	}
	return s.deliverInvitation(ctx, v, now, func(m InvitationMetadata, d [32]byte) error {
		return s.saveInvitation(ctx, c, h, m, v, d)
	})
}

type invitationQuery struct {
	used  bool
	limit int32
	after uuid.UUID
}

func parseInvitationQuery(status string, limit int32, cursor string) (invitationQuery, error) {
	q := invitationQuery{used: status == "used", limit: limit}
	if cursor != "" {
		var err error
		q.after, err = uuid.Parse(cursor)
		if err != nil || q.after.Version() != 7 || q.after.String() != cursor {
			return q, ErrInvalid
		}
	}
	if limit < 1 || limit > 64 || status != "open" && status != "used" {
		return q, ErrInvalid
	}
	return q, nil
}

// ListInvitations returns only the actor's authorized unscoped invitations.
func (s *Service) ListInvitations(ctx context.Context, token, status string, limit int32, cursor string) (InvitationPage, error) {
	c, h, err := s.actor(ctx, token, nil, "list")
	if err != nil {
		return InvitationPage{}, err
	}
	q, err := parseInvitationQuery(status, limit, cursor)
	if err != nil {
		return InvitationPage{}, err
	}
	return s.invitationPage(ctx, c, h, q)
}

// scopeActor admits the actor to a scope before any invitation is read, so a
// refusal never tells whether an ID exists.
func (s *Service) scopeActor(ctx context.Context, token string, csrf *string, op, scope string) (Credential, [32]byte, error) {
	c, h, err := s.actor(ctx, token, csrf, op)
	if err != nil {
		return c, h, err
	}
	if !s.invitations.Scoped {
		return c, h, ErrForbidden
	}
	if !validScope(scope) {
		return c, h, ErrInvalid
	}
	if !s.invitations.Authorize(ctx, c.Account, op, &ManagedInvitation{InvitationMetadata: InvitationMetadata{Scope: &scope}}) {
		return c, h, ErrForbidden
	}
	return c, h, nil
}

// ListScopedInvitations returns the authorized invitations of a scope from
// every issuer, with address and payload. It needs InvitationConfig.Scoped.
func (s *Service) ListScopedInvitations(ctx context.Context, token, scope, status string, limit int32, cursor string) (InvitationPage, error) {
	q, invalid := parseInvitationQuery(status, limit, cursor)
	c, h, err := s.scopeActor(ctx, token, nil, "list", scope)
	if err != nil {
		return InvitationPage{}, err
	}
	if invalid != nil {
		return InvitationPage{}, invalid
	}
	return s.scopedInvitationPage(ctx, c, h, scope, q)
}

// RevokeInvitation ignores missing, foreign and scoped IDs.
func (s *Service) RevokeInvitation(ctx context.Context, token, csrf string, id uuid.UUID) error {
	c, h, err := s.actor(ctx, token, &csrf, "revoke")
	if err != nil {
		return err
	}
	return s.withdrawInvitation(ctx, c, h, id, nil)
}

// RevokeScopedInvitation revokes an invitation of the scope from any issuer.
// It ignores missing IDs and IDs outside the scope and needs
// InvitationConfig.Scoped.
func (s *Service) RevokeScopedInvitation(ctx context.Context, token, csrf, scope string, id uuid.UUID) error {
	c, h, err := s.scopeActor(ctx, token, &csrf, "revoke", scope)
	if err != nil {
		return err
	}
	return s.withdrawInvitation(ctx, c, h, id, &scope)
}

// CreateServerInvitation creates an invitation without an issuer from trusted
// server code. It calls neither Authorize nor Allow and works for any scope.
// Record the call in the app's audit log.
func (s *Service) CreateServerInvitation(ctx context.Context, v InvitationInput) (CreatedInvitation, error) {
	if s.invitations == nil {
		return CreatedInvitation{}, ErrForbidden
	}
	now := s.cfg.Clock.Now().UTC().Truncate(time.Microsecond)
	if !validInvitation(&v, now) || v.Delivery == "mail" && s.notices == nil {
		return CreatedInvitation{}, ErrInvalid
	}
	return s.deliverInvitation(ctx, v, now, func(m InvitationMetadata, d [32]byte) error {
		return s.saveServerInvitation(ctx, m, v, d)
	})
}

// ListServerInvitations returns invitations of every issuer with address and
// payload to trusted server code. A nil scope lists the unscoped ones.
func (s *Service) ListServerInvitations(ctx context.Context, scope *string, status string, limit int32, cursor string) (InvitationPage, error) {
	if s.invitations == nil {
		return InvitationPage{}, ErrForbidden
	}
	q, err := parseInvitationQuery(status, limit, cursor)
	if err != nil {
		return InvitationPage{}, err
	}
	if scope != nil && !validScope(*scope) {
		return InvitationPage{}, ErrInvalid
	}
	return s.serverInvitationPage(ctx, scope, q)
}

// RevokeServerInvitation revokes any invitation from trusted server code and
// ignores missing and revoked IDs. Record the call in the app's audit log.
func (s *Service) RevokeServerInvitation(ctx context.Context, id uuid.UUID) error {
	return s.cancelDelivery(ctx, id, nil)
}

// ImportedInvitation carries an invitation from another store. TokenHash is
// the SHA-256 digest of the token text as it appears in the link, not of its
// decoded bytes. Times are UTC. A zero UpdatedAt means CreatedAt.
// CreatedAt, ExpiresAt and RevokedAt must fit the JSON year range 0000 to 9999.
type ImportedInvitation struct {
	ID        uuid.UUID
	IssuerID  *uuid.UUID
	Scope     *string
	TokenHash [32]byte `json:"-"`
	Delivery  InvitationDelivery
	Email     *string
	Inviter   string
	Purpose   string
	Payload   json.RawMessage
	CreatedAt time.Time
	UpdatedAt time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
	MaxUses   int32
	Uses      int32
}

// Format hides the token digest.
func (ImportedInvitation) Format(w fmt.State, _ rune) { _, _ = w.Write([]byte("[invitation]")) }

func storedTime(t time.Time) (time.Time, bool) {
	_, offset := t.Zone()
	return t.UTC().Truncate(time.Microsecond), offset == 0 && !t.IsZero()
}

func validImport(v *ImportedInvitation) bool {
	if v.UpdatedAt.IsZero() {
		v.UpdatedAt = v.CreatedAt
	}
	var created, updated bool
	v.CreatedAt, created = storedTime(v.CreatedAt)
	v.UpdatedAt, updated = storedTime(v.UpdatedAt)
	if !created || !updated || v.UpdatedAt.Before(v.CreatedAt) {
		return false
	}
	if v.RevokedAt != nil {
		at, ok := storedTime(*v.RevokedAt)
		if !ok || at.Year() > 9999 || at.Before(v.CreatedAt) {
			return false
		}
		v.RevokedAt = &at
	}
	in := InvitationInput{Delivery: v.Delivery, Email: v.Email, ExpiresAt: v.ExpiresAt, Inviter: v.Inviter, MaxUses: &v.MaxUses, Payload: v.Payload, Purpose: v.Purpose, Scope: v.Scope}
	if !validInvitation(&in, v.CreatedAt) {
		return false
	}
	v.Email, v.ExpiresAt = in.Email, in.ExpiresAt
	return v.ID.Version() == 7 && v.ID.Variant() == uuid.RFC4122 && v.TokenHash != [32]byte{} &&
		(v.IssuerID == nil || *v.IssuerID != uuid.Nil) && v.Uses >= 0 && v.Uses <= v.MaxUses
}

// ImportInvitation stores an existing invitation from trusted server code. It
// returns ErrConflict for a known ID or digest and ErrUnauthorized when the
// issuer is missing or deleted. Record the call in the app's audit log.
func (s *Service) ImportInvitation(ctx context.Context, v ImportedInvitation) error {
	if s.invitations == nil {
		return ErrForbidden
	}
	if !validImport(&v) {
		return ErrInvalid
	}
	return s.importInvitation(ctx, v)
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
