// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type exampleClock struct{}

func (exampleClock) Now() time.Time { return time.Now() }

// This example exercises origin rejection before any storage access.
func ExampleService_Handler() {
	pool, err := pgxpool.New(context.Background(), "host=localhost dbname=example")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer pool.Close()
	s, err := New(Config{
		Store: NewPostgres(pool), Clock: exampleClock{}, Lifetime: time.Hour, FreshAuthMaxAge: 3 * time.Minute,
		Admit: func(context.Context, Account) bool { return false },
		Allow: func(context.Context, string) bool { return false },
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	handler, err := s.Handler("https://example.org", "__Host-session", "__Host-csrf")
	if err != nil {
		fmt.Println(err)
		return
	}
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/v1/accounts", nil)
	http.StripPrefix("/auth", handler).ServeHTTP(recorder, req)
	fmt.Println(recorder.Code)
	// Output: 403
}

// A caller supplies keys from private storage and prompts only on a challenge.
func ExampleService_CompleteLogin() {
	login := func(ctx context.Context, cfg Config, keys map[string][]byte, email, value string, prompt func() Proof) (Grant, error) {
		s, err := NewWithTOTP(cfg, TOTPConfig{
			Issuer: "Example", CurrentVersion: "v2", Key: func(version string) []byte { return keys[version] },
		})
		if err != nil {
			return Grant{}, err
		}
		g, err := s.Login(ctx, email, value)
		var challenge *ChallengeRequired
		if errors.As(err, &challenge) {
			return s.CompleteLogin(ctx, challenge.Challenge, prompt())
		}
		return g, err
	}
	_ = login
}

// Register the exact callback with the realm before starting the app.
func ExampleService_WithOIDC() {
	configure := func(ctx context.Context, s *Service, secret string) (*Service, error) {
		return s.WithOIDC(ctx, "__Host-oidc", OIDCProvider{
			ID: "work", Issuer: "https://id.example.org/realms/work", Kind: "keycloak",
			ClientID: "example", ClientSecret: secret, AuthMethod: "client_secret_basic",
			RedirectURI: "https://app.example.org/auth/v1/oidc/work/callback",
		})
	}
	_ = configure
}

// A test adapter lets the app exercise delivery without an SMTP server.
type exampleInbox chan Message

func (inbox exampleInbox) Send(ctx context.Context, m Message) error {
	select {
	case inbox <- m:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func ExampleNewWithMail() {
	configure := func(cfg Config, submit func(func(context.Context)) bool) (*Service, <-chan Message, error) {
		inbox := make(exampleInbox, 4)
		s, err := NewWithMail(cfg, MailConfig{Mail: inbox, PasswordReset: true, Submit: submit})
		return s, inbox, err
	}
	_ = configure
}

// Give the owner the secret once through a private, uncached response.
func ExampleService_CreateAPIKey() {
	issue := func(ctx context.Context, s *Service, g Grant, prove func(CredentialOperation) CredentialProof, show func(string)) error {
		until := time.Now().Add(time.Hour)
		key, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "Daily report", "reports", &until, CredentialProof{})
		if errors.Is(err, ErrFreshAuthenticationRequired) {
			key, err = s.CreateAPIKey(ctx, g.Token, g.CSRF, "Daily report", "reports", &until, prove(CreateAPIKey))
		}
		if err != nil {
			return err
		}
		show(key.Secret())
		return nil
	}
	_ = issue
}

// The route determines both authorization inputs.
func ExampleService_VerifyAPIKey() {
	export := func(ctx context.Context, s *Service, bearer string) (APIKeyPrincipal, error) {
		return s.VerifyAPIKey(ctx, bearer, "export", "read")
	}
	_ = export
}

// An app can safely repeat a delete by the old UUID after a crash.
func ExampleService_WithDeletion() {
	configure := func(s *Service, pool *pgxpool.Pool) (*Service, error) {
		return s.WithDeletion(DeletionConfig{Cleanup: func(ctx context.Context, id uuid.UUID, _ time.Time) (bool, error) {
			_, err := pool.Exec(ctx, "DELETE FROM app_preferences WHERE account_id=$1", id)
			return err == nil, err
		}})
	}
	run := func(ctx context.Context, s *Service, report func(error)) {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			if err := s.RunPendingDeletions(ctx); err != nil {
				report(err)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}
	_, _ = configure, run
}

// Fetch installation settings before login and the first page after login.
func ExampleService_AccountSignInMethods() {
	inspect := func(ctx context.Context, s *Service, token string) (OfferedMethods, AccountMethods, error) {
		offered := s.SignInMethods()
		if token == "" {
			return offered, AccountMethods{}, nil
		}
		current, err := s.AccountSignInMethods(ctx, token, 64, "")
		return offered, current, err
	}
	_ = inspect
}

// The app chooses the locale and renders the button on a trusted page.
// Opening the email link only loads that page.
func ExampleService_WithEmailSignIn() {
	configure := func(s *Service, mail MailConfig) (*Service, error) {
		s, err := s.WithMail(mail)
		if err != nil {
			return nil, err
		}
		s, err = s.WithEmailSignIn()
		if err != nil {
			return nil, err
		}
		return s.WithSignInPolicy(SignInPolicy{DisablePasswordLogin: true})
	}
	_ = configure
	render := func(m Message, locale string) (subject, body, button string) {
		if m.Purpose != EmailSignIn {
			return "", "", ""
		}
		until := m.ExpiresAt.UTC().Format("15:04 UTC")
		if locale == "de" {
			return "Deine Anmeldung", "Bestätige die Anmeldung bis " + until + ". Falls du den Link nicht angefordert hast, ignoriere diese E-Mail.", "Anmeldung bestätigen"
		}
		return "Your sign-in link", "Confirm your sign-in by " + until + ". If you did not request this link, ignore this email.", "Confirm sign-in"
	}
	for _, locale := range []string{"en", "de"} {
		fmt.Println(render(Message{Purpose: EmailSignIn, ExpiresAt: time.Date(2030, 1, 1, 12, 15, 0, 0, time.UTC)}, locale))
	}
	// Output:
	// Your sign-in link Confirm your sign-in by 12:15 UTC. If you did not request this link, ignore this email. Confirm sign-in
	// Deine Anmeldung Bestätige die Anmeldung bis 12:15 UTC. Falls du den Link nicht angefordert hast, ignoriere diese E-Mail. Anmeldung bestätigen
}
