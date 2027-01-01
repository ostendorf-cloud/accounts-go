// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	db "github.com/ostendorf-cloud/accounts-go/internal/postgres"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

func invitationPolicy() InvitationConfig {
	return InvitationConfig{
		Destination: "https://example.org/join",
		Authorize:   func(context.Context, Account, string, *ManagedInvitation) bool { return true },
		Apply: func(ctx context.Context, tx pgx.Tx, a Acceptance) error {
			_, err := tx.Exec(ctx, "INSERT INTO grants(id,invitation_id,account_id,payload) VALUES ($1,$2,$3,$4)", a.ID, a.InvitationID, a.AccountID, []byte(a.Payload))
			return err
		},
	}
}

func invitationInput(s *Service) InvitationInput {
	return InvitationInput{Delivery: "link", Inviter: "Alex", Purpose: "Workshop", Payload: json.RawMessage(`{"team": 123}`), ExpiresAt: s.cfg.Clock.Now().Add(30 * time.Minute)}
}

func TestInvitationPolicy(t *testing.T) {
	t.Parallel()
	base, err := New(config(NewPostgres(nil)))
	must(t, err)
	legacy, err := New(config(struct{ Store }{base.cfg.Store}))
	must(t, err)
	_, err = legacy.WithInvitations(invitationPolicy())
	expectError(t, err, ErrInvalid)
	for name, edit := range map[string]func(*InvitationConfig){
		"missing hook":   func(v *InvitationConfig) { v.Apply = nil },
		"missing policy": func(v *InvitationConfig) { v.Authorize = nil },
		"insecure":       func(v *InvitationConfig) { v.Destination = "http://example.org/join" },
		"fragment":       func(v *InvitationConfig) { v.Destination += "#here" },
	} {
		t.Run(name, func(t *testing.T) {
			v := invitationPolicy()
			edit(&v)
			_, err := base.WithInvitations(v)
			expectError(t, err, ErrInvalid)
		})
	}
	only := SignInPolicy{SignupMode: SignupInvitationOnly}
	_, err = base.WithSignInPolicy(only)
	expectError(t, err, ErrInvalid)
	enabled, err := base.WithInvitations(invitationPolicy())
	must(t, err)
	for _, p := range []SignInPolicy{{SignupMode: "unknown"}, {SignupMode: SignupOpen, DisableSignup: true}, {SignupMode: SignupInvitationOnly, DisableSignup: true}} {
		_, err = enabled.WithSignInPolicy(p)
		expectError(t, err, ErrInvalid)
	}
	for _, mode := range []SignupMode{SignupOpen, SignupClosed, SignupInvitationOnly} {
		t.Run(string(mode), func(t *testing.T) {
			s, err := enabled.WithSignInPolicy(SignInPolicy{SignupMode: mode})
			must(t, err)
			methods := s.SignInMethods()
			if methods.SignupMode != mode || methods.Signup != (mode == SignupOpen) || !methods.Password || !base.SignInMethods().Signup {
				t.Fatal("mode changed offered methods")
			}
			if mode != SignupOpen {
				_, err = s.Signup(t.Context(), factorEmail, factorPassword)
				expectError(t, err, ErrForbidden)
			}
			_, err = s.SignupInvited(t.Context(), factorEmail, factorPassword, InvitedSignup{})
			if mode == SignupClosed {
				expectError(t, err, ErrForbidden)
			} else {
				expectError(t, err, ErrInvitationInvalid)
			}
		})
	}
}

func TestInvitationValidation(t *testing.T) {
	t.Parallel()
	s, err := New(config(NewPostgres(nil)))
	must(t, err)
	now := s.cfg.Clock.Now()
	for name, edit := range map[string]func(*InvitationInput){
		"past":        func(v *InvitationInput) { v.ExpiresAt = now },
		"zone":        func(v *InvitationInput) { v.ExpiresAt = v.ExpiresAt.In(time.FixedZone("local", 3600)) },
		"mail":        func(v *InvitationInput) { v.Delivery = "mail" },
		"label":       func(v *InvitationInput) { v.Inviter = "Alex\r\n" },
		"purpose":     func(v *InvitationInput) { v.Purpose = strings.Repeat("ü", 101) },
		"locale":      func(v *InvitationInput) { l := InvitationLocale("xx"); v.Locale = &l },
		"limit":       func(v *InvitationInput) { v.MaxUses = new(int32) },
		"blank scope": func(v *InvitationInput) { v.Scope = new(string) },
		"long scope":  func(v *InvitationInput) { scope := strings.Repeat("ü", 101); v.Scope = &scope },
		"payload":     func(v *InvitationInput) { v.Payload = json.RawMessage(strings.Repeat(" ", 2048) + "0") },
	} {
		t.Run(name, func(t *testing.T) {
			v := invitationInput(s)
			edit(&v)
			if validInvitation(&v, now) {
				t.Fatal("accepted invalid invitation")
			}
		})
	}
	key := "person@example.org"
	r := db.Invitation{Delivery: "link", EmailKey: &key}
	secret := session.New()
	d, _ := session.Digest(secret)
	r.ConfirmationHash = d[:]
	r.ConfirmationExpiresAt.Time = now
	expectError(t, addressProof(r, key, false, d[:], now), ErrInvitationConfirmation)
	must(t, addressProof(r, key, false, d[:], now.Add(-time.Second)))
	expectError(t, addressProof(r, "other@example.org", true, nil, now), ErrInvitationMismatch)
	for _, locale := range []InvitationLocale{"en", "de"} {
		for _, purpose := range []MailPurpose{InvitationMail, InvitationConfirmation} {
			msg := invitationMessage(purpose, key, secret, "https://example.org/#"+secret, locale, InvitationMetadata{Inviter: "Alex", Purpose: "Workshop"}, now, now.Add(time.Hour))
			if !strings.Contains(msg.Subject, "Alex") || !strings.Contains(msg.Body, "Workshop") || !strings.Contains(msg.Body, "2030-01-01T01:00:00Z") || strings.Contains(fmt.Sprintf("%#v %v", msg, InvitedSignup{Token: secret}), secret) {
				t.Fatal("mail copy or redaction")
			}
		}
	}
}

func TestInvitationBoundary(t *testing.T) {
	t.Parallel()
	cfg := config(NewPostgres(nil))
	cfg.Allow = func(context.Context, string) bool { return false }
	base, err := New(cfg)
	must(t, err)
	s, err := base.WithInvitations(invitationPolicy())
	must(t, err)
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{"/v1/accounts", `{"email":"a@example.org","password":"example password","invited_signup":null}`, 400},
		{"/v1/accounts", `{"invited_signup":{"token":"one","token":"two"}}`, 400},
		{"/v1/invitations/preview", `{}`, 429},
		{"/v1/invitations/confirmations", `{"token":"bad"}`, 202},
		{"/v1/invitations/accept", `{}`, 429},
		{"/v1/invitations", strings.Repeat(" ", 4097), 413},
	} {
		r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", appOrigin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(tc.path, w.Code)
		}
	}
	id := uuid.NewString()
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "", 429},
		{http.MethodGet, "?scope=team", 429},
		{http.MethodGet, "?scope=", 400},
		{http.MethodGet, "?scope=team&scope=team", 400},
		{http.MethodDelete, "/" + id, 429},
		{http.MethodDelete, "/" + id + "?scope=team", 429},
		{http.MethodDelete, "/" + id + "?scope=", 400},
		{http.MethodDelete, "/" + id + "?scope=team&scope=other", 400},
	} {
		r := httptest.NewRequest(tc.method, "/v1/invitations"+tc.path, nil)
		r.Header.Set("Origin", appOrigin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(tc.method, tc.path, w.Code)
		}
	}
}

func invitationSetup(t *testing.T) (*Service, *pgxpool.Pool, Grant) {
	t.Helper()
	pool := database(t)
	_, err := pool.Exec(t.Context(), "CREATE TABLE grants(id uuid PRIMARY KEY,invitation_id uuid,account_id uuid,payload json)")
	must(t, err)
	s, err := NewWithTOTP(config(NewPostgres(pool)), testKeys())
	must(t, err)
	s, err = s.WithInvitations(invitationPolicy())
	must(t, err)
	g, err := s.Signup(t.Context(), factorEmail, factorPassword)
	must(t, err)
	return s, pool, g
}

func handLink(t *testing.T, s *Service, g Grant, v InvitationInput) InvitedSignup {
	t.Helper()
	out, err := s.CreateInvitation(t.Context(), g.Token, g.CSRF, v)
	must(t, err)
	return linkToken(t, out)
}

func linkToken(t *testing.T, out CreatedInvitation) InvitedSignup {
	t.Helper()
	if out.Link == nil || !strings.HasPrefix(*out.Link, invitationPolicy().Destination+"#") {
		t.Fatal("missing hand link")
	}
	return InvitedSignup{Token: strings.SplitN(*out.Link, "#", 2)[1]}
}

func TestInvitationAtomicSignup(t *testing.T) {
	ctx := t.Context()
	s, pool, issuer := invitationSetup(t)
	b := new(mailbox)
	s = emailService(t, s, b)
	s, err := s.WithSignInPolicy(SignInPolicy{SignupMode: SignupInvitationOnly})
	must(t, err)
	v := invitationInput(s)
	email := "Member@example.org"
	v.Delivery, v.Email = "mail", &email
	out, err := s.CreateInvitation(ctx, issuer.Token, issuer.CSRF, v)
	must(t, err)
	msg := b.take(t, InvitationMail, strings.ToLower(email))
	if out.Link != nil || !strings.HasSuffix(msg.Link, "#"+msg.Token) {
		t.Fatal("mailed link boundary")
	}
	input := InvitedSignup{Token: msg.Token}
	preview, err := s.PreviewInvitation(ctx, "", input)
	must(t, err)
	if preview.Status != "open" {
		t.Fatal("preview")
	}
	page, err := s.ListInvitations(ctx, issuer.Token, "open", 1, "")
	must(t, err)
	raw, err := json.Marshal([]any{out, page, preview})
	must(t, err)
	for _, private := range []string{msg.Token, "example.org", "team", "confirmation_hash"} {
		if strings.Contains(string(raw), private) {
			t.Fatal("private invitation data exposed")
		}
	}
	_, err = s.SignupInvited(ctx, "other@example.org", factorPassword, input)
	expectError(t, err, ErrInvitationMismatch)
	fail := invitationPolicy()
	fail.Apply = func(ctx context.Context, tx pgx.Tx, a Acceptance) error {
		if err := invitationPolicy().Apply(ctx, tx, a); err != nil {
			return err
		}
		return errors.New("refused")
	}
	broken, err := s.WithInvitations(fail)
	must(t, err)
	if g, err := broken.SignupInvited(ctx, email, factorPassword, input); err == nil || g.Token != "" {
		t.Fatal("hook failure granted access")
	}
	var clean bool
	must(t, pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM accounts)=1 AND (SELECT count(*) FROM sessions)=1 AND NOT EXISTS(TABLE grants) AND NOT EXISTS(TABLE invitation_acceptances) AND (SELECT uses=0 FROM invitations)`).Scan(&clean))
	if !clean {
		t.Fatal("partial grant")
	}
	g, err := s.SignupInvited(ctx, email, factorPassword, input)
	must(t, err)
	must(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, input))
	must(t, pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM accounts WHERE email_verified_at IS NOT NULL)=1 AND (SELECT count(*) FROM sessions)=2 AND (SELECT uses=1 FROM invitations) AND (SELECT count(*) FROM grants g JOIN invitation_acceptances a USING(id,account_id,invitation_id) WHERE account_id=$1 AND payload::text=$2)=1`, g.Account.ID, string(v.Payload)).Scan(&clean))
	if !clean || len(b.messages) != 0 {
		t.Fatal("incomplete or repeated grant")
	}
}

func TestInvitationProof(t *testing.T) {
	ctx := t.Context()
	s, _, g := invitationSetup(t)
	v := invitationInput(s)
	address := "new@example.org"
	v.Email = &address
	input := handLink(t, s, g, v)
	_, err := s.SignupInvited(ctx, address, factorPassword, input)
	expectError(t, err, ErrInvitationConfirmation)
	b := new(mailbox)
	s = emailService(t, s, b)
	request := func() string {
		t.Helper()
		must(t, s.RequestInvitationConfirmation(ctx, input.Token, "de"))
		return b.take(t, InvitationConfirmation, address).Token
	}
	input.Confirmation = request()
	newer := request()
	_, err = s.SignupInvited(ctx, address, factorPassword, input)
	expectError(t, err, ErrInvitationConfirmation)
	input.Confirmation = newer
	member, err := s.SignupInvited(ctx, address, factorPassword, input)
	must(t, err)
	must(t, s.AcceptInvitation(ctx, member.Token, member.CSRF, input))
	input = handLink(t, s, g, v)
	must(t, s.AcceptInvitation(ctx, member.Token, member.CSRF, input))
	expectError(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, input), ErrInvitationExhausted)
}

func TestInvitationLastUse(t *testing.T) {
	ctx := t.Context()
	s, pool, g := invitationSetup(t)
	other, err := s.Signup(ctx, "other@example.org", factorPassword)
	must(t, err)
	v := invitationInput(s)
	input := handLink(t, s, g, v)
	result := make(chan error, 2)
	for _, user := range []Grant{g, other} {
		go func() { result <- s.AcceptInvitation(ctx, user.Token, user.CSRF, input) }()
	}
	a, b := <-result, <-result
	if a != nil {
		a, b = b, a
	}
	must(t, a)
	expectError(t, b, ErrInvitationExhausted)
	var n int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM grants").Scan(&n))
	if n != 1 {
		t.Fatal("last use lost")
	}
	count := int32(2)
	v.MaxUses = &count
	input = handLink(t, s, g, v)
	must(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, input))
	must(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, input))
	page, err := s.ListInvitations(ctx, g.Token, "open", 1, "")
	must(t, err)
	if len(page.Items) != 1 || page.Items[0].Uses != 1 {
		t.Fatal("partial use")
	}
	used, err := s.ListInvitations(ctx, g.Token, "used", 1, "")
	must(t, err)
	if len(used.Items) != 1 || used.NextCursor == "" {
		t.Fatal("missing cursor")
	}
	next, err := s.ListInvitations(ctx, g.Token, "used", 1, used.NextCursor)
	must(t, err)
	if len(next.Items) != 1 || next.Items[0].Id == used.Items[0].Id || next.NextCursor != "" {
		t.Fatal("second page")
	}
	id := page.Items[0].Id
	must(t, s.RevokeInvitation(ctx, other.Token, other.CSRF, id))
	preview, err := s.PreviewInvitation(ctx, other.Token, input)
	must(t, err)
	if preview.Status != "open" {
		t.Fatal("foreign revocation")
	}
	must(t, s.RevokeInvitation(ctx, g.Token, g.CSRF, id))
	expectError(t, s.AcceptInvitation(ctx, other.Token, other.CSRF, input), ErrInvitationRevoked)
}

func TestInvitationDeliveryFailure(t *testing.T) {
	ctx := t.Context()
	base, _, g := invitationSetup(t)
	b := new(mailbox)
	cfg := b.config(ctx)
	cfg.Submit = func(func(context.Context)) bool { return false }
	s, err := base.WithMail(cfg)
	must(t, err)
	v := invitationInput(s)
	email := "member@example.org"
	v.Delivery, v.Email = "mail", &email
	_, err = s.CreateInvitation(ctx, g.Token, g.CSRF, v)
	expectError(t, err, ErrLimited)
	b.send = func(m Message) error { return errors.New(m.Link) }
	s, err = base.WithMail(b.config(ctx))
	must(t, err)
	_, err = s.CreateInvitation(ctx, g.Token, g.CSRF, v)
	must(t, err)
	msg := b.take(t, InvitationMail, email)
	preview, err := s.PreviewInvitation(ctx, "", InvitedSignup{Token: msg.Token})
	must(t, err)
	if preview.Status != "revoked" {
		t.Fatal("failed delivery remained usable")
	}
	page, err := s.ListInvitations(ctx, g.Token, "open", 64, "")
	must(t, err)
	if len(page.Items) != 0 {
		t.Fatal("refused mail remained usable")
	}
}

func TestInvitationFilteredPage(t *testing.T) {
	ctx := t.Context()
	s, pool, g := invitationSetup(t)
	checkPool := func() {
		t.Helper()
		if pool.Stat().AcquiredConns() != 0 {
			t.Fatal("management policy holds a connection")
		}
	}
	s.cfg.Admit = func(context.Context, Account) bool {
		checkPool()
		return true
	}
	s.invitations.Authorize = func(_ context.Context, _ Account, op string, v *ManagedInvitation) bool {
		if op != "revoke" {
			checkPool()
		}
		return op != "list" || v == nil || v.Purpose != "Hidden"
	}
	v := invitationInput(s)
	v.Purpose = "Hidden"
	hidden, err := s.CreateInvitation(ctx, g.Token, g.CSRF, v)
	must(t, err)
	visible, err := s.CreateInvitation(ctx, g.Token, g.CSRF, invitationInput(s))
	must(t, err)
	page, err := s.ListInvitations(ctx, g.Token, "open", 1, "")
	must(t, err)
	if len(page.Items) != 0 || page.NextCursor != hidden.Invitation.Id.String() {
		t.Fatal("filtered page did not advance")
	}
	page, err = s.ListInvitations(ctx, g.Token, "open", 1, page.NextCursor)
	must(t, err)
	if len(page.Items) != 1 || page.Items[0].Id != visible.Invitation.Id || page.NextCursor != "" {
		t.Fatal("missing authorized invitation")
	}
	must(t, s.RevokeInvitation(ctx, g.Token, g.CSRF, visible.Invitation.Id))
}

func TestInvitationHTTP(t *testing.T) {
	base, _, g := invitationSetup(t)
	b := new(mailbox)
	s := emailService(t, base, b)
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	call := func(method, path, body string, actor Grant, status int) string {
		t.Helper()
		r := httptest.NewRequest(method, "/v1/"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", appOrigin)
		if actor.Token != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: actor.Token})
			r.AddCookie(&http.Cookie{Name: "__Host-proof", Value: actor.CSRF})
			r.Header.Set("X-CSRF-Token", actor.CSRF)
		} else {
			r.Header.Set("Authorization", "Bearer "+session.New())
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || (len(w.Result().Cookies()) == 2) != (path == "accounts" && status == 201) {
			t.Fatal(path, w.Code)
		}
		return w.Body.String()
	}
	v := invitationInput(s)
	body, err := json.Marshal(v)
	must(t, err)
	call("POST", "invitations", string(body), Grant{}, 401)
	var hand CreatedInvitation
	must(t, json.Unmarshal([]byte(call("POST", "invitations", string(body), g, 201)), &hand))
	if hand.Link == nil {
		t.Fatal("missing hand link")
	}
	token := strings.SplitN(*hand.Link, "#", 2)[1]
	if strings.Contains(call("GET", "invitations", "", g, 200), token) {
		t.Fatal("repeated hand link")
	}
	proof := `{"token":"` + token + `"}`
	anonymous := call("POST", "invitations/preview", proof, Grant{}, 200)
	stale := Grant{Token: session.New()}
	if call("POST", "invitations/preview", proof, stale, 200) != anonymous {
		t.Fatal("stale session changed preview")
	}
	call("POST", "invitations/preview", "{}", stale, 401)
	admit := s.cfg.Admit
	s.cfg.Admit = func(context.Context, Account) bool { return false }
	if call("POST", "invitations/preview", proof, g, 200) != anonymous {
		t.Fatal("denied session changed preview")
	}
	call("POST", "invitations/preview", "{}", g, 403)
	s.cfg.Admit = admit
	call("POST", "invitations/accept", proof, g, 204)
	call("POST", "invitations/accept", proof, g, 204)
	call("DELETE", "invitations/"+hand.Invitation.Id.String(), "", g, 204)
	address := "new@example.org"
	v.Email = &address
	v.Delivery = "mail"
	body, err = json.Marshal(v)
	must(t, err)
	response := call("POST", "invitations", string(body), g, 201)
	msg := b.take(t, InvitationMail, address)
	if strings.Contains(response, msg.Token) || strings.Contains(response, "link") || strings.Contains(response, address) {
		t.Fatal("mail proof disclosed")
	}
	signup := `{"email":"new@example.org","password":"example password","invited_signup":{"token":"` + msg.Token + `"}}`
	call("POST", "accounts", signup, Grant{}, 201)
	if len(b.messages) != 0 {
		t.Fatal("second mail")
	}

	const refused = `"team-1"`
	call("POST", "invitations", strings.Replace(string(body), "{", `{"scope":`+refused+`,`, 1), g, 403)
	call("GET", "invitations?scope=team-1", "", g, 403)
	policy := invitationPolicy()
	policy.Scoped = true
	policy.Authorize = func(_ context.Context, _ Account, _ string, v *ManagedInvitation) bool {
		return v == nil || v.Scope == nil || *v.Scope != "closed"
	}
	s, err = s.WithInvitations(policy)
	must(t, err)
	h, err = s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	v = invitationInput(s)
	v.Email = &address
	scope := "team-1"
	v.Scope = &scope
	body, err = json.Marshal(v)
	must(t, err)
	var scoped CreatedInvitation
	must(t, json.Unmarshal([]byte(call("POST", "invitations", string(body), g, 201)), &scoped))
	if scoped.Invitation.Scope == nil || *scoped.Invitation.Scope != scope {
		t.Fatal("missing scope")
	}
	list := func(query string) InvitationPage {
		t.Helper()
		var page InvitationPage
		must(t, json.Unmarshal([]byte(call("GET", "invitations"+query, "", g, 200)), &page))
		return page
	}
	page := list("?scope=team-1")
	if len(page.Items) != 1 || page.Items[0].Email == nil || *page.Items[0].Email != address || string(page.Items[0].Payload) != `{"team":123}` {
		t.Fatal("scoped list lacks address or payload")
	}
	raw := call("GET", "invitations?status=used", "", g, 200)
	for _, private := range []string{`"email"`, `"payload"`, `"scope"`, scoped.Invitation.Id.String()} {
		if strings.Contains(raw, private) {
			t.Fatal("unscoped list shows", private)
		}
	}
	if !strings.Contains(raw, hand.Invitation.Id.String()) {
		t.Fatal("missing unscoped invitation")
	}
	path := "invitations/" + scoped.Invitation.Id.String()
	for _, query := range []string{"?scope=", "?scope=team-1&scope=team-1", "?scope=%20"} {
		call("GET", "invitations"+query, "", g, 400)
		call("DELETE", path+query, "", g, 400)
	}
	call("GET", "invitations?scope=closed", "", g, 403)
	call("DELETE", path+"?scope=closed", "", g, 403)
	call("DELETE", path+"?scope=team-2", "", g, 204)
	call("DELETE", path, "", g, 204)
	if len(list("?scope=team-1").Items) != 1 {
		t.Fatal("revoked outside the scope")
	}
	call("DELETE", path+"?scope=team-1", "", g, 204)
	if len(list("?scope=team-1").Items) != 0 {
		t.Fatal("scoped invitation still open")
	}
}

func TestScopedInvitationsDisabled(t *testing.T) {
	ctx := t.Context()
	s, _, g := invitationSetup(t)
	scope := "team"
	v := invitationInput(s)
	v.Scope = &scope
	_, err := s.CreateInvitation(ctx, g.Token, g.CSRF, v)
	expectError(t, err, ErrForbidden)
	_, err = s.ListScopedInvitations(ctx, g.Token, scope, "open", 64, "")
	expectError(t, err, ErrForbidden)
	server, err := s.CreateServerInvitation(ctx, v)
	must(t, err)
	expectError(t, s.RevokeScopedInvitation(ctx, g.Token, g.CSRF, scope, server.Invitation.Id), ErrForbidden)
	must(t, s.RevokeInvitation(ctx, g.Token, g.CSRF, server.Invitation.Id))
	must(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, linkToken(t, server)))
}

func TestScopedInvitationIsolation(t *testing.T) {
	ctx := t.Context()
	base, _, alice := invitationSetup(t)
	bob, err := base.Signup(ctx, "bob@example.org", factorPassword)
	must(t, err)
	carol, err := base.Signup(ctx, "carol@example.org", factorPassword)
	must(t, err)
	red, blue := "red", "blue"
	admins := map[string][]string{red: {alice.Account.Email, bob.Account.Email}, blue: {carol.Account.Email}}
	policy := invitationPolicy()
	policy.Scoped = true
	policy.Authorize = func(_ context.Context, a Account, _ string, v *ManagedInvitation) bool {
		return v == nil || v.Scope == nil || slices.Contains(admins[*v.Scope], a.Email)
	}
	s, err := base.WithInvitations(policy)
	must(t, err)
	address := "member@example.org"
	invite := func(g Grant, scope *string) (CreatedInvitation, error) {
		v := invitationInput(s)
		v.Scope, v.Email = scope, &address
		return s.CreateInvitation(ctx, g.Token, g.CSRF, v)
	}
	list := func(g Grant, scope, status string, limit int32, cursor string) InvitationPage {
		t.Helper()
		page, err := s.ListScopedInvitations(ctx, g.Token, scope, status, limit, cursor)
		must(t, err)
		return page
	}
	first, err := invite(alice, &red)
	must(t, err)
	second, err := invite(bob, &red)
	must(t, err)
	own, err := invite(alice, nil)
	must(t, err)
	_, err = invite(carol, &red)
	expectError(t, err, ErrForbidden)

	page := list(bob, red, "open", 1, "")
	if len(page.Items) != 1 || page.Items[0].Id != first.Invitation.Id || page.NextCursor != first.Invitation.Id.String() {
		t.Fatal("first page")
	}
	if m := page.Items[0]; m.Scope == nil || *m.Scope != red || m.Email == nil || *m.Email != address || string(m.Payload) != `{"team": 123}` {
		t.Fatal("scoped list lacks details")
	}
	page = list(bob, red, "open", 1, page.NextCursor)
	if len(page.Items) != 1 || page.Items[0].Id != second.Invitation.Id || page.NextCursor != "" {
		t.Fatal("second page")
	}
	page, err = s.ListInvitations(ctx, alice.Token, "open", 64, "")
	must(t, err)
	if len(page.Items) != 1 || page.Items[0].Id != own.Invitation.Id || page.Items[0].Email != nil || page.Items[0].Payload != nil {
		t.Fatal("unscoped list")
	}
	if len(list(carol, blue, "open", 64, "").Items) != 0 {
		t.Fatal("listed another scope")
	}
	_, err = s.ListScopedInvitations(ctx, carol.Token, red, "open", 64, "")
	expectError(t, err, ErrForbidden)
	_, err = s.ListScopedInvitations(ctx, alice.Token, " ", "open", 64, "")
	expectError(t, err, ErrInvalid)
	_, err = s.ListScopedInvitations(ctx, alice.Token, red, "open", 65, "")
	expectError(t, err, ErrInvalid)

	// An existing and a missing ID get the same refusal, and a wrong scope is silent.
	for _, id := range []uuid.UUID{first.Invitation.Id, uuid.New()} {
		expectError(t, s.RevokeScopedInvitation(ctx, carol.Token, carol.CSRF, red, id), ErrForbidden)
		must(t, s.RevokeScopedInvitation(ctx, carol.Token, carol.CSRF, blue, id))
	}
	must(t, s.RevokeScopedInvitation(ctx, alice.Token, alice.CSRF, red, own.Invitation.Id))
	if len(list(bob, red, "open", 64, "").Items) != 2 {
		t.Fatal("revoked from another scope")
	}

	admins[red] = []string{bob.Account.Email}
	_, err = s.ListScopedInvitations(ctx, alice.Token, red, "open", 64, "")
	expectError(t, err, ErrForbidden)
	expectError(t, s.RevokeScopedInvitation(ctx, alice.Token, alice.CSRF, red, first.Invitation.Id), ErrForbidden)
	must(t, s.RevokeInvitation(ctx, alice.Token, alice.CSRF, first.Invitation.Id))
	v := invitationInput(s)
	v.Scope = &red
	server, err := s.CreateServerInvitation(ctx, v)
	must(t, err)
	if len(list(bob, red, "open", 64, "").Items) != 3 {
		t.Fatal("former admin revoked an invitation")
	}
	must(t, s.AcceptInvitation(ctx, carol.Token, carol.CSRF, linkToken(t, server)))
	used := list(bob, red, "used", 64, "")
	if len(used.Items) != 1 || used.Items[0].Id != server.Invitation.Id {
		t.Fatal("used invitations")
	}
	server, err = s.CreateServerInvitation(ctx, v)
	must(t, err)
	for _, id := range []uuid.UUID{first.Invitation.Id, server.Invitation.Id} {
		must(t, s.RevokeScopedInvitation(ctx, bob.Token, bob.CSRF, red, id))
	}
	page = list(bob, red, "open", 64, "")
	if len(page.Items) != 1 || page.Items[0].Id != second.Invitation.Id {
		t.Fatal("second admin could not revoke")
	}
	expectError(t, s.AcceptInvitation(ctx, carol.Token, carol.CSRF, linkToken(t, server)), ErrInvitationRevoked)
	must(t, s.RevokeInvitation(ctx, alice.Token, alice.CSRF, own.Invitation.Id))
}

func TestServerInvitations(t *testing.T) {
	ctx := t.Context()
	base, pool, g := invitationSetup(t)
	policy := invitationPolicy()
	policy.Authorize = func(context.Context, Account, string, *ManagedInvitation) bool {
		t.Error("asked the app policy")
		return false
	}
	base, err := base.WithInvitations(policy)
	must(t, err)
	unset, err := New(base.cfg)
	must(t, err)
	_, err = unset.CreateServerInvitation(ctx, invitationInput(base))
	expectError(t, err, ErrForbidden)
	_, err = unset.ListServerInvitations(ctx, nil, "open", 64, "")
	expectError(t, err, ErrForbidden)
	expectError(t, unset.RevokeServerInvitation(ctx, uuid.New()), ErrForbidden)
	b := new(mailbox)
	s := emailService(t, base, b)
	scope, address := "team", "new@example.org"
	for _, target := range []*string{nil, &scope} {
		v := invitationInput(s)
		v.Scope = target
		link, err := s.CreateServerInvitation(ctx, v)
		must(t, err)
		v.Delivery, v.Email = "mail", &address
		mailed, err := s.CreateServerInvitation(ctx, v)
		must(t, err)
		msg := b.take(t, InvitationMail, address)
		if mailed.Link != nil {
			t.Fatal("mailed link returned")
		}
		page, err := s.ListServerInvitations(ctx, target, "open", 1, "")
		must(t, err)
		if len(page.Items) != 1 || page.Items[0].Id != link.Invitation.Id || page.NextCursor == "" || string(page.Items[0].Payload) != `{"team": 123}` {
			t.Fatal("first page")
		}
		page, err = s.ListServerInvitations(ctx, target, "open", 1, page.NextCursor)
		must(t, err)
		if len(page.Items) != 1 || page.Items[0].Id != mailed.Invitation.Id || page.NextCursor != "" || page.Items[0].Email == nil || *page.Items[0].Email != address {
			t.Fatal("second page")
		}
		admit := s.cfg.Admit
		s.cfg.Admit = func(context.Context, Account) bool { return false }
		_, err = s.SignupInvited(ctx, "refused@example.org", factorPassword, linkToken(t, link))
		expectError(t, err, ErrForbidden)
		s.cfg.Admit = admit
		must(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, linkToken(t, link)))
		for range 2 {
			must(t, s.RevokeServerInvitation(ctx, mailed.Invitation.Id))
		}
		_, err = s.SignupInvited(ctx, address, factorPassword, InvitedSignup{Token: msg.Token})
		expectError(t, err, ErrInvitationRevoked)
	}
	var granted bool
	must(t, pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM grants)=2 AND bool_and(issuer_id IS NULL) FROM invitations").Scan(&granted))
	if !granted {
		t.Fatal("missing grant or unexpected issuer")
	}
	must(t, s.RevokeServerInvitation(ctx, uuid.New()))

	allowed, err := base.WithInvitations(invitationPolicy())
	must(t, err)
	issued := handLink(t, allowed, g, invitationInput(s))
	page, err := s.ListServerInvitations(ctx, nil, "open", 64, "")
	must(t, err)
	if len(page.Items) != 1 {
		t.Fatal("missing invitation of an account")
	}
	must(t, s.RevokeServerInvitation(ctx, page.Items[0].Id))
	expectError(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, issued), ErrInvitationRevoked)

	blank := " "
	_, err = s.ListServerInvitations(ctx, &blank, "open", 64, "")
	expectError(t, err, ErrInvalid)
	_, err = s.ListServerInvitations(ctx, nil, "all", 64, "")
	expectError(t, err, ErrInvalid)
	v := invitationInput(s)
	v.Delivery, v.Email = "mail", &address
	_, err = base.CreateServerInvitation(ctx, v)
	expectError(t, err, ErrInvalid)
	cfg := b.config(ctx)
	cfg.Submit = func(func(context.Context)) bool { return false }
	full, err := base.WithMail(cfg)
	must(t, err)
	_, err = full.CreateServerInvitation(ctx, v)
	expectError(t, err, ErrLimited)
	page, err = s.ListServerInvitations(ctx, nil, "open", 64, "")
	must(t, err)
	if len(page.Items) != 0 {
		t.Fatal("failed delivery remained usable")
	}
}

func imported(t *testing.T, s *Service) (ImportedInvitation, InvitedSignup) {
	t.Helper()
	token := session.New()
	id, err := uuid.NewV7()
	must(t, err)
	now := s.cfg.Clock.Now()
	return ImportedInvitation{ID: id, TokenHash: sha256.Sum256([]byte(token)), Delivery: "link", Inviter: "Alex", Purpose: "Workshop", Payload: json.RawMessage(`{"team": 123}`), CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(30 * time.Minute), MaxUses: 1}, InvitedSignup{Token: token}
}

func TestInvitationImportValidation(t *testing.T) {
	t.Parallel()
	s, err := New(config(NewPostgres(nil)))
	must(t, err)
	valid, _ := imported(t, s)
	expectError(t, s.ImportInvitation(t.Context(), valid), ErrForbidden)
	s, err = s.WithInvitations(invitationPolicy())
	must(t, err)
	if !validImport(&valid) || valid.UpdatedAt != valid.CreatedAt {
		t.Fatal("refused valid import")
	}
	if text := fmt.Sprintf("%v %+v %#v %s %x", valid, valid, valid, &valid, valid); strings.Contains(text, fmt.Sprintf("%x", valid.TokenHash)) || strings.Contains(text, "Alex") {
		t.Fatal("printed import")
	}
	raw, err := json.Marshal(valid)
	must(t, err)
	if strings.Contains(string(raw), "TokenHash") {
		t.Fatal("marshaled digest")
	}
	early := valid.CreatedAt.Add(-time.Second)
	blank, bad := " ", "bad"
	for name, edit := range map[string]func(*ImportedInvitation){
		"version": func(v *ImportedInvitation) { v.ID = uuid.New() },
		"variant": func(v *ImportedInvitation) { v.ID[8] = 0 },
		"digest":  func(v *ImportedInvitation) { v.TokenHash = [32]byte{} },
		"issuer":  func(v *ImportedInvitation) { v.IssuerID = new(uuid.UUID) },
		"scope":   func(v *ImportedInvitation) { v.Scope = &blank },
		"email":   func(v *ImportedInvitation) { v.Email = &bad },
		"mail":    func(v *ImportedInvitation) { v.Delivery = "mail" },
		"payload": func(v *ImportedInvitation) { v.Payload = nil },
		"created": func(v *ImportedInvitation) { v.CreatedAt = time.Time{} },
		"zone":    func(v *ImportedInvitation) { v.CreatedAt = v.CreatedAt.In(time.FixedZone("local", 3600)) },
		"updated": func(v *ImportedInvitation) { v.UpdatedAt = early },
		"expires": func(v *ImportedInvitation) { v.ExpiresAt = v.CreatedAt },
		"revoked": func(v *ImportedInvitation) { v.RevokedAt = &early },
		"limit":   func(v *ImportedInvitation) { v.MaxUses = 0 },
		"uses":    func(v *ImportedInvitation) { v.Uses = 2 },
		"unused":  func(v *ImportedInvitation) { v.Uses = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			v, _ := imported(t, s)
			edit(&v)
			expectError(t, s.ImportInvitation(t.Context(), v), ErrInvalid)
		})
	}
}

func TestInvitationJSONDates(t *testing.T) {
	ctx := t.Context()
	s, _, g := invitationSetup(t)
	late := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	input := invitationInput(s)
	input.ExpiresAt = late
	_, err := s.CreateInvitation(ctx, g.Token, g.CSRF, input)
	expectError(t, err, ErrInvalid)
	_, err = s.CreateServerInvitation(ctx, input)
	expectError(t, err, ErrInvalid)

	v, _ := imported(t, s)
	v.IssuerID = &g.Account.ID
	bad := v
	bad.CreatedAt = time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC)
	expectError(t, s.ImportInvitation(ctx, bad), ErrInvalid)
	bad = v
	bad.RevokedAt = &late
	expectError(t, s.ImportInvitation(ctx, bad), ErrInvalid)
	v.ExpiresAt = late
	expectError(t, s.ImportInvitation(ctx, v), ErrInvalid)

	v.ExpiresAt = late.Add(-time.Microsecond)
	must(t, s.ImportInvitation(ctx, v))
	page, err := s.ListInvitations(ctx, g.Token, "open", 64, "")
	must(t, err)
	if len(page.Items) != 1 || page.Items[0].Id != v.ID || !page.Items[0].ExpiresAt.Equal(v.ExpiresAt) {
		t.Fatal("expected only the corrected invitation")
	}
	_, err = json.Marshal(page)
	must(t, err)
}

func TestInvitationImport(t *testing.T) {
	ctx := t.Context()
	base, pool, g := invitationSetup(t)
	s := deleting(t, base)
	scope, address := "team", " Member@example.org "
	open, link := imported(t, s)
	open.Scope, open.Email, open.IssuerID = &scope, &address, &g.Account.ID
	open.Delivery, open.MaxUses, open.Uses = "mail", 3, 1
	open.UpdatedAt = open.CreatedAt.Add(time.Minute)
	must(t, s.ImportInvitation(ctx, open))
	page, err := s.ListServerInvitations(ctx, &scope, "open", 64, "")
	must(t, err)
	if len(page.Items) != 1 {
		t.Fatal("missing import")
	}
	m := page.Items[0]
	if m.Id != open.ID || m.Uses != 1 || m.MaxUses != 3 || !m.ExpiresAt.Equal(open.ExpiresAt) || !m.CreatedAt.Equal(open.CreatedAt) || m.RevokedAt != nil || m.Email == nil || *m.Email != "member@example.org" || string(m.Payload) != string(open.Payload) {
		t.Fatal("changed import")
	}
	var stored bool
	must(t, pool.QueryRow(ctx, "SELECT issuer_id=$1 AND updated_at=$2 FROM invitations", g.Account.ID, open.UpdatedAt).Scan(&stored))
	if !stored {
		t.Fatal("changed issuer or time")
	}
	preview, err := s.PreviewInvitation(ctx, "", link)
	must(t, err)
	if preview.Status != "open" {
		t.Fatal("import not redeemable")
	}
	_, err = s.SignupInvited(ctx, "member@example.org", factorPassword, link)
	must(t, err)

	plain, link := imported(t, s)
	must(t, s.ImportInvitation(ctx, plain))
	must(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, link))
	for _, same := range []func(*ImportedInvitation){
		func(v *ImportedInvitation) { v.ID = plain.ID },
		func(v *ImportedInvitation) { v.TokenHash = plain.TokenHash },
	} {
		v, _ := imported(t, s)
		same(&v)
		expectError(t, s.ImportInvitation(ctx, v), ErrConflict)
	}
	revoked, link := imported(t, s)
	at := revoked.CreatedAt.Add(time.Minute)
	revoked.RevokedAt = &at
	must(t, s.ImportInvitation(ctx, revoked))
	expectError(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, link), ErrInvitationRevoked)
	expired, link := imported(t, s)
	expired.ExpiresAt = expired.CreatedAt.Add(time.Minute)
	must(t, s.ImportInvitation(ctx, expired))
	expectError(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, link), ErrInvitationExpired)

	orphan, _ := imported(t, s)
	missing := uuid.New()
	orphan.IssuerID = &missing
	expectError(t, s.ImportInvitation(ctx, orphan), ErrUnauthorized)
	must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Password: factorPassword})))
	orphan.IssuerID = &g.Account.ID
	expectError(t, s.ImportInvitation(ctx, orphan), ErrUnauthorized)
}

type previewStore struct {
	Store
	sessionErr error
}

func (p previewStore) Active(context.Context, [32]byte, time.Time) (Credential, [32]byte, error) {
	return Credential{}, [32]byte{}, p.sessionErr
}

func (previewStore) InvitationTransaction(context.Context, func(pgx.Tx, Store, string) error) error {
	return ErrInvitationInvalid
}

func TestInvitationPreviewSession(t *testing.T) {
	t.Parallel()
	for _, sessionErr := range []error{ErrUnauthorized, ErrForbidden, context.Canceled} {
		base, err := New(config(previewStore{sessionErr: sessionErr}))
		must(t, err)
		s, err := base.WithInvitations(invitationPolicy())
		must(t, err)
		token := session.New()
		_, err = s.PreviewInvitation(t.Context(), token, InvitedSignup{})
		expectError(t, err, sessionErr)
		out, err := s.PreviewInvitation(t.Context(), token, InvitedSignup{Token: session.New()})
		if errors.Is(sessionErr, context.Canceled) {
			expectError(t, err, sessionErr)
			continue
		}
		must(t, err)
		if out.Status != "invalid" {
			t.Fatal("expected anonymous invitation lookup")
		}
	}
}

func TestAddressedSignup(t *testing.T) {
	ctx := t.Context()
	s, pool, g := invitationSetup(t)
	b := new(mailbox)
	s = emailService(t, s, b)
	cfg := invitationPolicy()
	cfg.Scoped = true
	cfg.AcceptAddressed = true
	var order []uuid.UUID
	fail := true
	apply := cfg.Apply
	cfg.Apply = func(ctx context.Context, tx pgx.Tx, a Acceptance) error {
		order = append(order, a.InvitationID)
		if fail && len(order) == 3 {
			return errors.New("membership refused")
		}
		return apply(ctx, tx, a)
	}
	s, err := s.WithInvitations(cfg)
	must(t, err)
	address := "join@example.org"
	create := func(scope, email, delivery string, life time.Duration) CreatedInvitation {
		t.Helper()
		v := invitationInput(s)
		v.Email = &email
		v.ExpiresAt = s.cfg.Clock.Now().Add(life)
		if scope != "" {
			v.Scope = &scope
		}
		if delivery == "mail" {
			v.Delivery = "mail"
		}
		out, err := s.CreateInvitation(ctx, g.Token, g.CSRF, v)
		must(t, err)
		if delivery == "mail" {
			b.take(t, InvitationMail, email)
		}
		return out
	}
	a := create("alpha", address, "mail", time.Hour)
	d := create("beta", address, "link", time.Hour)
	create("", "other@example.org", "link", time.Hour)
	create("", address, "link", time.Minute)
	revoked := create("", address, "link", time.Hour)
	must(t, s.RevokeInvitation(ctx, g.Token, g.CSRF, revoked.Invitation.Id))
	s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(time.Minute)
	first := create("", address, "link", time.Hour)
	must(t, s.RequestEmailSignInInvited(ctx, address, linkToken(t, first)))
	token := b.take(t, EmailSignIn, address).Token
	if _, err = s.ConfirmEmailSignIn(ctx, token); err == nil {
		t.Fatal("partial acceptance")
	}
	_, err = s.cfg.Store.Find(ctx, address)
	expectError(t, err, ErrUnauthorized)
	var n int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM grants").Scan(&n))
	if n != 0 {
		t.Fatal("partial grants")
	}
	fail = false
	order = nil
	_, err = s.ConfirmEmailSignIn(ctx, token)
	must(t, err)
	if !slices.Equal(order, []uuid.UUID{first.Invitation.Id, a.Invitation.Id, d.Invitation.Id}) {
		t.Fatal(order)
	}
	create("", address, "link", time.Hour)
	must(t, s.RequestEmailSignIn(ctx, address))
	_, err = s.ConfirmEmailSignIn(ctx, b.take(t, EmailSignIn, address).Token)
	must(t, err)
	if len(order) != 3 {
		t.Fatal("automatic acceptance at later login")
	}
}

func TestAddressedRedemptionRace(t *testing.T) {
	ctx := t.Context()
	s, pool, g := invitationSetup(t)
	b := new(mailbox)
	s = emailService(t, s, b)
	s.invitations.AcceptAddressed = true
	address := "join@example.org"
	v := invitationInput(s)
	v.Email = &address
	for range 2 {
		handLink(t, s, g, v)
	}
	must(t, s.RequestEmailSignIn(ctx, address))
	token := b.take(t, EmailSignIn, address).Token
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := s.ConfirmEmailSignIn(ctx, token); results <- err }()
	}
	a, d := <-results, <-results
	if a != nil {
		a, d = d, a
	}
	must(t, a)
	expectError(t, d, ErrInvalid)
	var n int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM grants").Scan(&n))
	if n != 2 {
		t.Fatal(n)
	}
}

func TestAddressedIssuerDeletion(t *testing.T) {
	ctx := t.Context()
	s, pool, g := invitationSetup(t)
	b := new(mailbox)
	s = deleting(t, emailService(t, s, b))
	s.invitations.AcceptAddressed = true
	address := "join@example.org"
	v := invitationInput(s)
	v.Email = &address
	for range 3 {
		handLink(t, s, g, v)
	}
	must(t, s.RequestEmailSignIn(ctx, address))
	token := b.take(t, EmailSignIn, address).Token
	result := make(chan error, 1)
	go func() {
		result <- accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Password: factorPassword}))
	}()
	_, err := s.ConfirmEmailSignIn(ctx, token)
	must(t, err)
	must(t, <-result)
	var n int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM grants").Scan(&n))
	if n != 0 && n != 3 {
		t.Fatal(n)
	}
}

func TestTrustedProviderInvitation(t *testing.T) {
	ctx := t.Context()
	s, pool, g := invitationSetup(t)
	b := new(mailbox)
	s = emailService(t, s, b)
	s, f := testProvider(t, s, googleIssuer)
	address := "new@example.org"
	v := invitationInput(s)
	v.Email = &address
	login := func() (Grant, error) {
		t.Helper()
		start, err := s.StartOIDCInvited(ctx, "demo", handLink(t, s, g, v))
		must(t, err)
		f.prepare(t, start.URL)
		return s.CompleteOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved")
	}
	_, err := login()
	expectError(t, err, ErrInvitationConfirmation)
	s.oidc.providers["demo"].TrustEmail = true
	f.claims["email_verified"] = false
	_, err = login()
	expectError(t, err, ErrInvitationConfirmation)
	f.claims["email_verified"] = true
	f.claims["email"] = "wrong@example.org"
	_, err = login()
	expectError(t, err, ErrInvitationMismatch)
	f.claims["email"] = address
	member, err := login()
	must(t, err)
	must(t, s.RequestEmailSignIn(ctx, address))
	if len(b.messages) != 0 {
		t.Fatal("provider unlocked mailbox login")
	}
	s = deleting(t, s)
	must(t, s.DeleteAccountAsOperator(ctx, member.Account.ID))
	must(t, s.RunPendingDeletions(ctx))
	var n int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM invitations WHERE email_key=$1", address).Scan(&n))
	if n != 3 {
		t.Fatal("expected only the three unaccepted invitations", n)
	}
}

func TestAddressedSignupLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		want    int
	}{{"default", false, 1}, {"enabled", true, 100}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s, pool, g := invitationSetup(t)
			b := new(mailbox)
			s = emailService(t, s, b)
			s.invitations.AcceptAddressed = tc.enabled
			address := "limit@example.org"
			used, _ := imported(t, s)
			used.Email = &address
			used.Uses = used.MaxUses
			must(t, s.ImportInvitation(ctx, used))
			v := invitationInput(s)
			v.Email = &address
			for range 100 {
				_, err := s.CreateServerInvitation(ctx, v)
				must(t, err)
			}
			last, err := s.CreateInvitation(ctx, g.Token, g.CSRF, v)
			must(t, err)
			must(t, s.RequestEmailSignInInvited(ctx, address, linkToken(t, last)))
			_, err = s.ConfirmEmailSignIn(ctx, b.take(t, EmailSignIn, address).Token)
			must(t, err)
			var count int
			var included bool
			must(t, pool.QueryRow(ctx, "SELECT count(*),bool_or(invitation_id=$1) FROM grants", last.Invitation.Id).Scan(&count, &included))
			if count != tc.want || !included {
				t.Fatal("wrong batch", count, included)
			}
		})
	}
}

func testTrustedURLs(t *testing.T, check func(*testing.T, bool, string, error)) {
	t.Helper()
	for _, enabled := range []bool{false, true} {
		for _, tc := range []struct {
			raw   string
			valid bool
		}{
			{"https://example.org", true},
			{"http://localhost:3000/invite", enabled},
			{"http://localhost:9000", enabled},
			{"http://LOCALHOST", enabled},
			{"http://127.23.4.5:8080", enabled},
			{"http://[::1]:8080", enabled},
			{"http://example.org", false},
			{"http://10.0.0.1", false},
			{"http://a.localhost", false},
			{"http://localhost.example.org", false},
			{"http://localhoſt", false},
			{"http://[::ffff:127.0.0.1]", false},
			{"http://user@localhost", false},
			{"http://localhost:", false},
			{"http://localhost:bad", false},
			{"http://localhost:65536", false},
			{"http://localhost/a/../b", false},
			{"http://localhost/%61", false},
			{"http://localhost/?a", false},
			{"http://localhost/#a", false},
		} {
			t.Run(fmt.Sprintf("%t/%s", enabled, tc.raw), func(t *testing.T) {
				var want error
				if !tc.valid {
					want = ErrInvalid
				}
				check(t, enabled, tc.raw, want)
			})
		}
	}
}

func TestInvitationLoopbackHTTP(t *testing.T) {
	t.Parallel()
	testTrustedURLs(t, func(t *testing.T, enabled bool, raw string, want error) {
		cfg := config(NewPostgres(nil))
		cfg.AllowLoopbackHTTP = enabled
		s, err := New(cfg)
		must(t, err)
		policy := invitationPolicy()
		policy.Destination = raw
		_, err = s.WithInvitations(policy)
		expectError(t, err, want)
	})
}

func TestInvitedEmailPasskeyRevocation(t *testing.T) {
	ctx := t.Context()
	s, pool, g := invitationSetup(t)
	b := new(mailbox)
	s, err := verifiedEmailService(t, s, g, b).WithPasskeys(rpConfig())
	must(t, err)
	s, err = s.WithEmailPasskeyFactor()
	must(t, err)
	f := fixture(g.Account.ID)
	must(t, enrollKey(t, s, g, f))
	selectForEmail(t, s, g, f)
	invite, err := s.CreateInvitation(ctx, g.Token, g.CSRF, invitationInput(s))
	must(t, err)
	must(t, s.RequestEmailSignInInvited(ctx, g.Account.Email, linkToken(t, invite)))
	link := b.take(t, EmailSignIn, g.Account.Email)
	_, err = s.ConfirmEmailSignIn(ctx, link.Token)
	var pending *EmailPasskeyRequired
	if !errors.As(err, &pending) {
		t.Fatal("expected passkey", err)
	}
	options, err := s.BeginEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin)
	must(t, err)
	must(t, s.RevokeInvitation(ctx, g.Token, g.CSRF, invite.Invitation.Id))
	_, _, err = s.FinishEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin, options.Browser, f.ceremonyResponse(t, options.Options, 13, 2, true), Proof{})
	expectError(t, err, ErrInvitationRevoked)
	var n int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&n))
	if n != 1 || len(b.messages) != 0 {
		t.Fatal("grant for revoked invitation")
	}
}
