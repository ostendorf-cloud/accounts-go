// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ostendorf-cloud/accounts-go"
)

func TestMobileBrowser(t *testing.T) {
	t.Parallel()
	base, err := accounts.New(accounts.Config{Store: accounts.NewPostgres(nil), Clock: clock{}, Lifetime: time.Hour, Admit: func(context.Context, accounts.Account) bool { return false }, Allow: new(budget).allow})
	if err != nil {
		t.Fatal(err)
	}
	s, err := base.WithMobileClients(map[string][]string{"my-wishes": {"my-wishes://auth/callback"}})
	if err != nil {
		t.Fatal(err)
	}
	h := mobileBrowser(s, http.NotFoundHandler())
	start := "/mobile/sign-in?response_type=code&client_id=my-wishes&redirect_uri=my-wishes%3A%2F%2Fauth%2Fcallback&state=unique-browser-request-state&code_challenge_method=S256&code_challenge=" + strings.Repeat("A", 43)
	for target, status := range map[string]int{start: 200, start + "&state=other": 400, strings.Replace(start, "S256", "plain", 1): 400, strings.Replace(start, "callback", "other", 1): 400, "/mobile/sign-in": 400} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
		if w.Code != status || w.Header().Get("Location") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" || strings.Contains(w.Body.String(), "unique-browser-request-state") {
			t.Fatal("handoff", w.Code)
		}
	}
}
