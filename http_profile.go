// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"encoding/json"
	"encoding/json/jsontext"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/api"
)

func profileResult(w http.ResponseWriter, p Profile, err error) {
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, api.Profile{AccountId: p.ID, Email: p.Email, DisplayName: p.DisplayName, PictureVersion: p.PictureVersion})
}

func (a *adapter) GetProfile(w http.ResponseWriter, r *http.Request) {
	p, err := a.service.Profile(r.Context(), cookie(r, a.token))
	profileResult(w, p, err)
}

func (a *adapter) SetDisplayName(w http.ResponseWriter, r *http.Request, _ api.SetDisplayNameParams) {
	var raw json.RawMessage
	if !readBody(w, r, &raw) {
		return
	}
	var body api.SetDisplayNameJSONBody
	var fields map[string]json.RawMessage
	if !jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &fields) != nil || len(fields) != 1 || fields["display_name"] == nil || json.Unmarshal(raw, &body) != nil {
		failure(w, ErrInvalid)
		return
	}
	p, err := a.service.SetDisplayName(r.Context(), cookie(r, a.token), a.proof(r), body.DisplayName)
	profileResult(w, p, err)
}

func (a *adapter) PutPicture(w http.ResponseWriter, r *http.Request, _ api.PutPictureParams) {
	media := ""
	if len(r.Header.Values("Content-Type")) == 1 {
		media = r.Header.Get("Content-Type")
	}
	p, err := a.service.PutPicture(r.Context(), cookie(r, a.token), a.proof(r), media, r.Body)
	profileResult(w, p, err)
}

func (a *adapter) DeletePicture(w http.ResponseWriter, r *http.Request, _ api.DeletePictureParams) {
	p, err := a.service.DeletePicture(r.Context(), cookie(r, a.token), a.proof(r))
	profileResult(w, p, err)
}

func (a *adapter) GetPicture(w http.ResponseWriter, r *http.Request, id, version uuid.UUID, _ api.GetPictureParams) {
	b, err := a.service.Picture(r.Context(), cookie(r, a.token), id, version)
	if err != nil {
		failure(w, err)
		return
	}
	tag := "\"" + version.String() + "\""
	h := w.Header()
	h.Set("ETag", tag)
	h.Set("Vary", "Cookie")
	h.Set("Cache-Control", "private, no-cache")
	h.Set("X-Content-Type-Options", "nosniff")
	for part := range strings.SplitSeq(r.Header.Get("If-None-Match"), ",") {
		value := strings.TrimSpace(part)
		if value == "*" || strings.TrimPrefix(value, "W/") == tag {
			w.WriteHeader(304)
			return
		}
	}
	h.Set("Content-Type", "image/jpeg")
	_, _ = w.Write(b)
}
