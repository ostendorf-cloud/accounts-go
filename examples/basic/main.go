// SPDX-License-Identifier: Apache-2.0

// Command basic runs a local HTTPS account server against a supplied database.
package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ostendorf-cloud/accounts-go"
)

const (
	appName = "Example"
	origin  = "https://localhost:8443"
)

type clock struct{}

func (clock) Now() time.Time { return time.Now() }

// One shared budget bounds work in this single-user demonstration.
type budget struct {
	mu    sync.Mutex
	reset time.Time
	used  int
}

func (b *budget) allow(context.Context, string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if !now.Before(b.reset) {
		b.used = 0
		b.reset = now.Add(time.Minute)
	}
	if b.used >= 20 {
		return false
	}
	b.used++
	return true
}

// This demo reads one version. A production lookup also needs older keys.
func service(cfg accounts.Config) (*accounts.Service, error) {
	value, configured := os.LookupEnv("ACCOUNTS_TOTP_KEY")
	if path, ok := os.LookupEnv("ACCOUNTS_TOTP_KEY_FILE"); ok {
		if configured {
			return nil, accounts.ErrInvalid
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		value = strings.TrimSpace(string(data))
	} else if !configured {
		return accounts.New(cfg)
	}
	key, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		return nil, accounts.ErrInvalid
	}
	return accounts.NewWithTOTP(cfg, accounts.TOTPConfig{
		Issuer: appName, CurrentVersion: "v1",
		Key: func(version string) []byte {
			if version == "v1" {
				return key
			}
			return nil
		},
	})
}

// A nil delivery turns mail off. At most four mail jobs run at once.
func run(ctx context.Context, delivery accounts.Mail) error {
	pool, err := pgxpool.New(ctx, "")
	if err != nil {
		return err
	}
	defer pool.Close()
	storage := accounts.PostgresConfig{}
	if err := storage.Migrate(ctx, pool); err != nil {
		return err
	}
	store, err := storage.NewPostgres(pool)
	if err != nil {
		return err
	}
	s, err := service(accounts.Config{
		Store: store, Clock: clock{}, Lifetime: time.Hour,
		Admit: func(context.Context, accounts.Account) bool { return true },
		Allow: new(budget).allow,
	})
	if err != nil {
		return err
	}
	s, err = s.WithProfiles(func(_ context.Context, viewer accounts.Account, target uuid.UUID) bool {
		return viewer.ID == target
	})
	if err != nil {
		return err
	}
	s, err = s.WithAPIKeys(accounts.APIKeyConfig{
		Prefix: "demo_", Limit: 4,
		Create: func(_ context.Context, _ accounts.Account, scope string, expiry *time.Time) bool {
			return scope == "reports" && expiry != nil
		},
		Use: func(_ context.Context, _ accounts.Account, key accounts.APIKey, channel, permission string) bool {
			return key.Scope == "reports" && channel == "export" && permission == "read"
		},
	})
	if err != nil {
		return err
	}
	if delivery != nil {
		slots := make(chan struct{}, 4)
		s, err = s.WithMail(accounts.MailConfig{
			Mail:          delivery,
			PasswordReset: os.Getenv("ACCOUNTS_PASSWORD_RESET") == "true",
			Submit: func(work func(context.Context)) bool {
				select {
				case slots <- struct{}{}:
					go func() {
						defer func() { <-slots }()
						job, cancel := context.WithTimeout(ctx, 10*time.Second)
						defer cancel()
						work(job)
					}()
					return true
				default:
					return false
				}
			},
		})
		if err != nil {
			return err
		}
	}
	s, err = s.WithPasskeys(accounts.PasskeyConfig{
		RPID: "localhost", DisplayName: appName, Origins: []string{origin}, CookieName: "__Host-passkey",
		RequireUserVerification: true,
	})
	if err != nil {
		return err
	}
	if file, enabled := os.LookupEnv("ACCOUNTS_GOOGLE_SECRET_FILE"); enabled {
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		s, err = s.WithOIDC(ctx, "__Host-oidc", accounts.OIDCProvider{
			ID: "google", DisplayName: "Google", Issuer: "https://accounts.google.com",
			ClientID: os.Getenv("ACCOUNTS_GOOGLE_CLIENT_ID"), ClientSecret: strings.TrimSpace(string(data)),
			AuthMethod: "client_secret_post", RedirectURI: origin + "/v1/oidc/google/callback",
		})
		if err != nil {
			return err
		}
	}
	// The app owns the grants table and selects one existing manager.
	manager, invitations := os.LookupEnv("ACCOUNTS_INVITATION_MANAGER")
	var managerID uuid.UUID
	if invitations {
		managerID, err = uuid.Parse(manager)
		if err != nil || managerID == uuid.Nil {
			return fmt.Errorf("invalid invitation manager")
		}
		s, err = s.WithInvitations(accounts.InvitationConfig{
			Destination: origin + "/join",
			Authorize: func(_ context.Context, actor accounts.Account, _ string, _ *accounts.ManagedInvitation) bool {
				return actor.ID == managerID
			},
			Apply: func(ctx context.Context, tx pgx.Tx, a accounts.Acceptance) error {
				_, err := tx.Exec(ctx, `INSERT INTO public.demo_grants(id,invitation_id,account_id,payload) VALUES ($1,$2,$3,$4)`, a.ID, a.InvitationID, a.AccountID, []byte(a.Payload))
				return err
			},
		})
		if err != nil {
			return err
		}
	}
	s, err = s.WithDeletion(accounts.DeletionConfig{
		// One configured manager never changes, so this check needs no lock.
		Check: func(_ context.Context, _ pgx.Tx, id uuid.UUID) error {
			if invitations && id == managerID {
				return accounts.DeletionRefusal("invitation_manager")
			}
			return nil
		},
		Cleanup: func(ctx context.Context, id uuid.UUID, _ time.Time) (bool, error) {
			if invitations {
				if _, err := pool.Exec(ctx, "DELETE FROM public.demo_grants WHERE account_id=$1", id); err != nil {
					return false, err
				}
			}
			return true, ctx.Err()
		},
	})
	if err != nil {
		return err
	}
	s, err = s.WithSignInPolicy(accounts.SignInPolicy{
		SignupMode:           accounts.SignupMode(os.Getenv("ACCOUNTS_SIGNUP_MODE")),
		DisablePasswordLogin: os.Getenv("ACCOUNTS_DISABLE_PASSWORD_LOGIN") == "true",
		DisableSignup:        os.Getenv("ACCOUNTS_DISABLE_SIGNUP") == "true",
	})
	if err != nil {
		return err
	}
	h, err := s.Handler(origin, "__Host-session", "__Host-csrf")
	if err != nil {
		return err
	}
	worker, cancel := context.WithCancel(ctx)
	defer cancel()
	go processDeletions(worker, s)
	server := http.Server{Addr: "127.0.0.1:8443", Handler: h, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute}
	return server.ListenAndServeTLS(os.Getenv("ACCOUNTS_CERT"), os.Getenv("ACCOUNTS_KEY"))
}

func processDeletions(ctx context.Context, s *accounts.Service) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		pass, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := s.RunPendingDeletions(pass)
		cancel()
		if err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "Account cleanup failed. Pending requests will retry.")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func main() {
	delivery, err := smtpFromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if run(context.Background(), delivery) != nil {
		fmt.Fprintln(os.Stderr, "Account server failed. Check PostgreSQL settings, migrations, certificate, TOTP key, Google settings and port.")
		os.Exit(1)
	}
}
