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

// Message carries a single-use secret for confirmation, sign-in or password reset.
// Build links from a trusted app origin. Never log the fields.
type Message struct {
	Purpose   MailPurpose
	Recipient string
	EventTime time.Time
	Token     string `json:"-"`
	ExpiresAt time.Time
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
	msg := Message{purpose, c.Email, now, session.New(), now.Add(lifetime)}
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
			if s.policy.DisableSignup {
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
		msg := Message{EmailSignIn, a.Email, now, session.New(), now.Add(15 * time.Minute)}
		digest, _ := session.Digest(msg.Token)
		link := MailLink{EmailSignIn, digest, now, msg.ExpiresAt}
		if s.emailLinks.IssueEmailSignIn(ctx, EmailSignInTarget{a, key, signup}, id, link, s.cfg.Clock) == nil {
			s.sendLink(ctx, msg, digest, s.emailLinks.ForgetEmailSignIn)
		}
	})
	return nil
}

// ConfirmEmailSignIn consumes a link for a session or *ChallengeRequired.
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
	if err != nil {
		return Grant{}, emailLinkError(err)
	}
	if target.Signup && s.policy.DisableSignup || !s.cfg.Admit(ctx, target.Account) {
		return Grant{}, ErrInvalid
	}
	return s.issue(ctx, !target.Signup, Credential{Account: target.Account, EmailKey: target.EmailKey}, func(ctx context.Context, _ Credential, g Session) error {
		challenge := session.New()
		var h *[32]byte
		if s.factors != nil {
			d, _ := session.Digest(challenge)
			h = &d
		}
		pending, err := s.emailLinks.RedeemEmailSignIn(ctx, target, digest, s.cfg.Clock, h, g)
		if err != nil {
			return emailLinkError(err)
		}
		if pending {
			return &ChallengeRequired{challenge, g.CreatedAt.Add(5 * time.Minute)}
		}
		return nil
	})
}

func emailLinkError(err error) error {
	if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrConflict) {
		return ErrInvalid
	}
	return err
}
