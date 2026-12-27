// SPDX-License-Identifier: Apache-2.0

// Command basic runs a local HTTPS account server against a supplied database.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ostendorf-cloud/accounts-go"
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

func run(ctx context.Context) error {
	pool, err := pgxpool.New(ctx, "")
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := accounts.Migrate(ctx, pool); err != nil {
		return err
	}
	s, err := accounts.New(accounts.Config{
		Store: accounts.NewPostgres(pool), Clock: clock{}, Lifetime: time.Hour,
		Admit: func(context.Context, accounts.Account) bool { return true },
		Allow: new(budget).allow,
	})
	if err != nil {
		return err
	}
	h, err := s.Handler("https://localhost:8443", "__Host-session", "__Host-csrf")
	if err != nil {
		return err
	}
	server := http.Server{Addr: "127.0.0.1:8443", Handler: h, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute}
	return server.ListenAndServeTLS(os.Getenv("ACCOUNTS_CERT"), os.Getenv("ACCOUNTS_KEY"))
}

func main() {
	if run(context.Background()) != nil {
		fmt.Fprintln(os.Stderr, "Account server failed. Check PostgreSQL settings, migrations, certificate and port.")
		os.Exit(1)
	}
}
