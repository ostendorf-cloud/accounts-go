// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"net/http"
	"net/url"

	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/api"
)

func invitationDetail(e InvitationError) string {
	switch e {
	case ErrInvitationExpired:
		return "This invitation has expired."
	case ErrInvitationRevoked:
		return "The sender revoked this invitation."
	case ErrInvitationExhausted:
		return "This invitation has reached its use limit."
	case ErrInvitationConfirmation:
		return "Confirm your email address first."
	case ErrInvitationMismatch:
		return "Use the address that received this invitation."
	default:
		return "This invitation is invalid."
	}
}

func invitedInput(v *api.InvitedSignup) *InvitedSignup {
	if v == nil {
		return nil
	}
	input := &InvitedSignup{Token: v.Token}
	if v.Confirmation != nil {
		input.Confirmation = *v.Confirmation
	}
	return input
}

func readInvitation(w http.ResponseWriter, r *http.Request) (InvitedSignup, bool) {
	var v api.InvitationProof
	if !readBody(w, r, &v, "token", "confirmation") {
		return InvitedSignup{}, false
	}
	var input InvitedSignup
	if v.Token != nil {
		input.Token = *v.Token
	}
	if v.Confirmation != nil {
		input.Confirmation = *v.Confirmation
	}
	return input, true
}

// validScopeQuery accepts one nonempty scope or none.
func validScopeQuery(r *http.Request) bool {
	query, err := url.ParseQuery(r.URL.RawQuery)
	return err == nil && (!query.Has("scope") || len(query["scope"]) == 1 && query.Get("scope") != "")
}

func (a *adapter) CreateInvitation(w http.ResponseWriter, r *http.Request, _ api.CreateInvitationParams) {
	var v InvitationInput
	if !readBody(w, r, &v, "delivery", "email", "locale", "max_uses", "expires_at", "inviter", "purpose", "payload", "scope") {
		return
	}
	out, err := a.service.CreateInvitation(r.Context(), cookie(r, a.token), a.proof(r), v)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 201, out)
}

func (a *adapter) ListInvitations(w http.ResponseWriter, r *http.Request, p api.ListInvitationsParams) {
	if !validPage(r) || !validScopeQuery(r) || len(r.URL.Query()["status"]) > 1 {
		failure(w, ErrInvalid)
		return
	}
	status := "open"
	if p.Status != nil {
		status = string(*p.Status)
	}
	limit, cursor := pageValues(p.Limit, p.Cursor)
	var out InvitationPage
	var err error
	if p.Scope != nil {
		out, err = a.service.ListScopedInvitations(r.Context(), cookie(r, a.token), *p.Scope, status, limit, cursor)
	} else {
		out, err = a.service.ListInvitations(r.Context(), cookie(r, a.token), status, limit, cursor)
	}
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, out)
}

func (a *adapter) RevokeInvitation(w http.ResponseWriter, r *http.Request, id uuid.UUID, p api.RevokeInvitationParams) {
	if !validScopeQuery(r) {
		failure(w, ErrInvalid)
		return
	}
	if p.Scope != nil {
		mailResult(w, 204, a.service.RevokeScopedInvitation(r.Context(), cookie(r, a.token), a.proof(r), *p.Scope, id))
		return
	}
	mailResult(w, 204, a.service.RevokeInvitation(r.Context(), cookie(r, a.token), a.proof(r), id))
}

func (a *adapter) PreviewInvitation(w http.ResponseWriter, r *http.Request, _ api.PreviewInvitationParams) {
	v, ok := readInvitation(w, r)
	if !ok {
		return
	}
	out, err := a.service.PreviewInvitation(r.Context(), cookie(r, a.token), v)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, out)
}

func (a *adapter) RequestInvitationConfirmation(w http.ResponseWriter, r *http.Request, _ api.RequestInvitationConfirmationParams) {
	var v api.InvitationConfirmationInput
	if !readBody(w, r, &v, "token", "locale") {
		return
	}
	var locale InvitationLocale
	if v.Locale != nil {
		locale = InvitationLocale(*v.Locale)
	}
	mailResult(w, 202, a.service.RequestInvitationConfirmation(r.Context(), v.Token, locale))
}

func (a *adapter) AcceptInvitation(w http.ResponseWriter, r *http.Request, _ api.AcceptInvitationParams) {
	v, ok := readInvitation(w, r)
	if !ok {
		return
	}
	mailResult(w, 204, a.service.AcceptInvitation(r.Context(), cookie(r, a.token), a.proof(r), v))
}
