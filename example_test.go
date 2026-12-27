// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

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
		Store: NewPostgres(pool), Clock: exampleClock{}, Lifetime: time.Hour,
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
