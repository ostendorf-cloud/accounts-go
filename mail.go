// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/password"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

// Mail delivers an app-rendered message. Handle diagnostics inside Send.
type Mail interface {
	Send(context.Context, Message) error
}

// Message carries a single-use secret for confirmation, sign-in, password reset
// or account deletion. NewSignIn and DeletionCompleted are notices without a token.
// Build links from a trusted app origin. Never log the fields.
type Message struct {
	Subject, Body, Link string `json:"-"`
	Purpose             MailPurpose
	Recipient           string
	EventTime           time.Time
	Token               string `json:"-"`
	ExpiresAt           time.Time
}

// String hides the recipient and bearer secret.
func (Message) String() string { return "[mail]" }

// GoString hides the recipient and bearer secret.
func (Message) GoString() string { return "[mail]" }

// Format redacts the message for every formatting verb.
func (m Message) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte(m.String()))
}

// MailConfig leaves recovery off by default. Submit must enqueue without
// waiting, run accepted work once with an independent bounded context,
// and return false without executing when full.
type MailConfig struct {
	Mail          Mail
	PasswordReset bool
	Submit        func(func(context.Context)) bool
}

type mailService struct {
	MailConfig
	MailStore
}

// NewWithMail enables mailbox confirmation and notices on a MailStore.
func NewWithMail(c Config, m MailConfig) (*Service, error) {
	s, err := New(c)
	if err != nil {
		return nil, err
	}
	return s.WithMail(m)
}

// WithMail returns a copy with mail enabled, including on a TOTP service.
func (s Service) WithMail(m MailConfig) (*Service, error) {
	store, ok := s.cfg.Store.(MailStore)
	if !ok || m.Mail == nil || m.Submit == nil {
		return nil, ErrInvalid
	}
	s.notices = &mailService{m, store}
	return &s, nil
}

func (m *mailService) signIn(a Account, now time.Time) {
	m.Submit(func(ctx context.Context) {
		email, verified, err := m.MailAddress(ctx, a.ID)
		if err == nil && verified && email == a.Email {
			// Delivery is best effort. Retrying could duplicate a notice.
			_ = m.Mail.Send(ctx, Message{Purpose: NewSignIn, Recipient: email, EventTime: now})
		}
	})
}

// The account is gone, so nothing can look up the address or retry later.
func (m *mailService) deleted(recipient string, now time.Time) {
	m.Submit(func(ctx context.Context) {
		_ = m.Mail.Send(ctx, Message{Purpose: DeletionCompleted, Recipient: recipient, EventTime: now})
	})
}

// RequestEmailConfirmation schedules proof for the session's current address.
func (s *Service) RequestEmailConfirmation(ctx context.Context, token, csrf string) error {
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return err
	}
	if s.notices == nil {
		return ErrInvalid
	}
	if !s.cfg.Allow(ctx, c.EmailKey) {
		return ErrLimited
	}
	s.notices.Submit(func(ctx context.Context) { s.deliver(ctx, c, Confirmation, h) })
	return nil
}

// RequestPasswordReset returns the same result for every valid address.
// The app's worker performs all account-dependent work.
func (s *Service) RequestPasswordReset(ctx context.Context, email string) error {
	if len(email) > 254 {
		return ErrInvalid
	}
	email = strings.TrimSpace(email)
	if !validAddress(email) {
		return ErrInvalid
	}
	key := strings.ToLower(email)
	if !s.cfg.Allow(ctx, key) || s.notices == nil || !s.notices.PasswordReset {
		return nil
	}
	s.notices.Submit(func(ctx context.Context) {
		c, err := s.cfg.Store.Find(ctx, key)
		if err == nil && c.PasswordHash != nil && s.cfg.Admit(ctx, c.Account) {
			s.deliver(ctx, c, PasswordReset, [32]byte{})
		}
	})
	return nil
}

func (s *Service) deliver(ctx context.Context, c Credential, purpose MailPurpose, h [32]byte) {
	lifetime := 24 * time.Hour
	if purpose == PasswordReset {
		lifetime = 30 * time.Minute
	}
	now := s.cfg.Clock.Now().UTC()
	msg := Message{Purpose: purpose, Recipient: c.Email, EventTime: now, Token: session.New(), ExpiresAt: now.Add(lifetime)}
	digest, _ := session.Digest(msg.Token)
	m := s.notices
	if m.IssueMail(ctx, c, MailLink{purpose, digest, now, msg.ExpiresAt}, h, s.cfg.Clock) != nil {
		return
	}
	s.sendLink(ctx, msg, digest, m.ForgetMail)
}

func (s *Service) sendLink(ctx context.Context, msg Message, digest [32]byte, forget func(context.Context, [32]byte) error) {
	// A transport timeout can leave delivery uncertain. Invalidate this
	// digest with a separate deadline and let the user request a fresh link.
	if s.notices.Mail.Send(ctx, msg) != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = forget(cleanup, digest)
	}
}

// submitLink queues a link that is already stored. A full queue invalidates
// that link and returns ErrLimited.
func (s *Service) submitLink(ctx context.Context, msg Message, digest [32]byte, forget func(context.Context, [32]byte) error) error {
	if s.notices.Submit(func(ctx context.Context) { s.sendLink(ctx, msg, digest, forget) }) {
		return nil
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := forget(cleanup, digest); err != nil {
		return err
	}
	return ErrLimited
}

// ConfirmEmail verifies mailbox possession without starting a session.
func (s *Service) ConfirmEmail(ctx context.Context, token string) error {
	return s.redeem(ctx, token, Confirmation, "")
}

// ResetPassword changes an existing password, ends all sessions and revokes all API keys.
// Enrolled factors remain required.
func (s *Service) ResetPassword(ctx context.Context, token, newPassword string) error {
	if !valid(newPassword, 10) {
		return ErrInvalid
	}
	return s.redeem(ctx, token, PasswordReset, newPassword)
}

func (s *Service) redeem(ctx context.Context, token string, purpose MailPurpose, value string) error {
	h, ok := session.Digest(token)
	m := s.notices
	if !ok || m == nil || purpose == PasswordReset && !m.PasswordReset {
		return ErrInvalid
	}
	if !s.cfg.Allow(ctx, string(purpose)) {
		return ErrLimited
	}
	c, err := m.MailCandidate(ctx, h, purpose, s.cfg.Clock.Now())
	if errors.Is(err, ErrUnauthorized) {
		return ErrInvalid
	}
	if err != nil {
		return err
	}
	if !s.cfg.Admit(ctx, c.Account) {
		return ErrInvalid
	}
	hash := ""
	if purpose == PasswordReset {
		hash = password.Hash(value)
	}
	err = m.RedeemMail(ctx, c, h, purpose, hash, s.cfg.Clock)
	if errors.Is(err, ErrUnauthorized) {
		return ErrInvalid
	}
	return err
}

// WithEmailSignIn enables 15-minute links on a copy. Call after WithMail
// and before WithSignInPolicy. Existing accounts require prior verification.
func (s Service) WithEmailSignIn() (*Service, error) {
	store, ok := s.cfg.Store.(EmailSignInStore)
	if !ok || s.notices == nil {
		return nil, ErrInvalid
	}
	s.emailLinks = store
	return &s, nil
}

// RequestEmailSignIn queues a link without revealing eligibility or queue state.
// Allow must limit both the client and the normalized address.
func (s *Service) RequestEmailSignIn(ctx context.Context, email string) error {
	return s.requestEmailSignIn(ctx, email, nil)
}

// RequestEmailSignInInvited binds the proposal or existing login to a link.
func (s *Service) RequestEmailSignInInvited(ctx context.Context, email string, v InvitedSignup) error {
	return s.requestEmailSignIn(ctx, email, &v)
}

func (s *Service) requestEmailSignIn(ctx context.Context, email string, input *InvitedSignup) error {
	if len(email) > 254 {
		return ErrInvalid
	}
	email = strings.TrimSpace(email)
	if !validAddress(email) {
		return ErrInvalid
	}
	key := strings.ToLower(email)
	if !s.cfg.Allow(ctx, key) || s.emailLinks == nil {
		return nil
	}
	var ref invitationRef
	if input != nil {
		var err error
		ref, err = s.invitationReference(ctx, *input)
		if err != nil {
			return nil
		}
	}
	now := s.cfg.Clock.Now().UTC().Truncate(time.Microsecond)
	id, err := uuid.NewV7()
	if err != nil {
		return nil
	}
	s.notices.Submit(func(ctx context.Context) {
		a, err := s.emailLinks.ResolveEmailSignIn(ctx, key)
		if err != nil {
			return
		}
		signup := a.ID == uuid.Nil
		if signup {
			if !s.canSignup(input != nil) {
				return
			}
			a.ID, err = uuid.NewV7()
			if err != nil {
				return
			}
			a.Email = email
		}
		if !s.cfg.Admit(ctx, a) {
			return
		}
		msg := Message{Purpose: EmailSignIn, Recipient: a.Email, EventTime: now, Token: session.New(), ExpiresAt: now.Add(15 * time.Minute)}
		digest, _ := session.Digest(msg.Token)
		if input != nil {
			digest = invitedBinding(digest)
		}
		link := MailLink{EmailSignIn, digest, now, msg.ExpiresAt}
		save := func(store Store) error {
			links, ok := store.(EmailSignInStore)
			if !ok {
				return ErrInvalid
			}
			return links.IssueEmailSignIn(ctx, EmailSignInTarget{a, key, signup}, id, link, s.cfg.Clock)
		}
		var issueErr error
		if input != nil {
			issueErr = s.bindLogin(ctx, ref, "email", key, digest, msg.ExpiresAt, save)
		} else {
			issueErr = save(s.cfg.Store)
		}
		if issueErr == nil {
			s.sendLink(ctx, msg, digest, s.emailLinks.ForgetEmailSignIn)
		}
	})
	return nil
}

// ConfirmEmailSignIn consumes a link for a session, *ChallengeRequired or *EmailPasskeyRequired.
// Limit this operation by client. Unusable links return ErrInvalid.
func (s *Service) ConfirmEmailSignIn(ctx context.Context, token string) (Grant, error) {
	if !s.cfg.Allow(ctx, string(EmailSignIn)) {
		return Grant{}, ErrLimited
	}
	digest, ok := session.Digest(token)
	if !ok || s.emailLinks == nil {
		return Grant{}, ErrInvalid
	}
	target, err := s.emailLinks.EmailSignInCandidate(ctx, digest, s.cfg.Clock.Now())
	var ref *invitationRef
	if errors.Is(err, ErrUnauthorized) && s.invitations != nil {
		digest = invitedBinding(digest)
		target, err = s.emailLinks.EmailSignInCandidate(ctx, digest, s.cfg.Clock.Now())
		ref = &invitationRef{kind: "email", digest: digest}
	}
	if err != nil {
		return Grant{}, emailLinkError(err)
	}
	if target.Signup && !s.canSignup(ref != nil) || !s.cfg.Admit(ctx, target.Account) {
		return Grant{}, ErrInvalid
	}
	return s.issue(ctx, !target.Signup, Credential{Account: target.Account, EmailKey: target.EmailKey}, func(ctx context.Context, c Credential, g Session) error {
		save := func(store Store) error {
			links, ok := store.(EmailSignInStore)
			if !ok {
				return ErrInvalid
			}
			challenge := session.New()
			var h *[32]byte
			if s.factors != nil {
				d, _ := session.Digest(challenge)
				h = &d
			}
			var pending bool
			var err error
			if s.emailKeys != nil {
				keys, ok := store.(EmailPasskeyStore)
				if !ok {
					return ErrInvalid
				}
				d, _ := session.Digest(challenge)
				var required bool
				pending, required, err = keys.RedeemEmailWithPasskeys(ctx, target, digest, s.cfg.Clock, d, s.factors != nil, ref != nil, g)
				if err == nil && required {
					return &EmailPasskeyRequired{challenge, g.CreatedAt.Add(5 * time.Minute), pending}
				}
			} else {
				pending, err = links.RedeemEmailSignIn(ctx, target, digest, s.cfg.Clock, h, g)
			}
			if err != nil {
				return emailLinkError(err)
			}
			if pending {
				return &ChallengeRequired{challenge, g.CreatedAt.Add(5 * time.Minute)}
			}
			return nil
		}
		if target.Signup && s.invitations != nil && s.invitations.AcceptAddressed {
			return emailLinkError(s.addressedSignup(ctx, ref, c, g, save))
		}
		if ref != nil {
			return emailLinkError(s.invitedLogin(ctx, *ref, c, g, target.Signup, save))
		}
		return save(s.cfg.Store)
	})
}

func emailLinkError(err error) error {
	if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrConflict) {
		return ErrInvalid
	}
	return err
}

func invitationMessage(p MailPurpose, email, secret, link string, locale InvitationLocale, m InvitationMetadata, now, expiry time.Time) Message {
	msg := Message{Purpose: p, Recipient: email, Token: secret, Link: link, EventTime: now, ExpiresAt: expiry}
	deadline := expiry.UTC().Format(time.RFC3339)
	msg.Subject = "Invitation from " + m.Inviter
	action := "Open the invitation and choose Accept."
	if p == InvitationConfirmation {
		msg.Subject = "Confirm your email for " + m.Inviter
		action = "Open the confirmation link and confirm your email."
	}
	if locale == "de" {
		msg.Subject = "Einladung von " + m.Inviter
		action = "Öffne die Einladung und wähle „Annehmen“."
		if p == InvitationConfirmation {
			msg.Subject = "Bestätige deine E-Mail-Adresse für " + m.Inviter
			action = "Öffne den Link und bestätige deine E-Mail-Adresse."
		}
		msg.Body = fmt.Sprintf("%s lädt dich ein (%s). %s Der Link gilt bis %s.", m.Inviter, m.Purpose, action, deadline)
	} else {
		msg.Body = fmt.Sprintf("%s invited you to %s. %s The link expires at %s.", m.Inviter, m.Purpose, action, deadline)
	}
	return msg
}
