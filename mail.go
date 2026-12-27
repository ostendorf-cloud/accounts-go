// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ostendorf-cloud/accounts-go/internal/password"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

// Mail delivers an app-rendered message. Handle diagnostics inside Send.
type Mail interface {
	Send(context.Context, Message) error
}

// Message carries a single-use secret only for confirmation and password reset.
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
	// A transport timeout can leave delivery uncertain. Invalidate this
	// digest with a separate deadline and let the user request a fresh link.
	if m.Mail.Send(ctx, msg) != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = m.ForgetMail(cleanup, digest)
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
