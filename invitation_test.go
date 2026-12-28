// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
		"past":    func(v *InvitationInput) { v.ExpiresAt = now },
		"zone":    func(v *InvitationInput) { v.ExpiresAt = v.ExpiresAt.In(time.FixedZone("local", 3600)) },
		"mail":    func(v *InvitationInput) { v.Delivery = "mail" },
		"label":   func(v *InvitationInput) { v.Inviter = "Alex\r\n" },
		"purpose": func(v *InvitationInput) { v.Purpose = strings.Repeat("ü", 101) },
		"locale":  func(v *InvitationInput) { l := InvitationLocale("xx"); v.Locale = &l },
		"limit":   func(v *InvitationInput) { v.MaxUses = new(int32) },
		"payload": func(v *InvitationInput) { v.Payload = json.RawMessage(strings.Repeat(" ", 2048) + "0") },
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
