// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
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

// Exercise the served page logic with the pinned Node runtime. A second tab
// signs in by setting cookies. It never sees the initiating page's query.
func TestMobileBrowserContinuation(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"cancel", "allow"} {
		t.Run(action, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "node", "--input-type=module", "-", action)
			cmd.Stdin = strings.NewReader(`
import assert from "node:assert/strict";
import {setImmediate as settle} from "node:timers/promises";
const original = {client_id:"my-wishes", redirect_uri:"my-wishes://auth/callback",
  state:"unique-browser-request-state", response_type:"code",
  code_challenge_method:"S256", code_challenge:"A".repeat(43)};
const navigations = [], submissions = [], elements = {};
const location = {search:"?" + new URLSearchParams(original), pathname:"/mobile/sign-in",
  origin:"https://example.org", replace: url => navigations.push(url)};
const history = {replaceState: (_, title, path) => { assert.equal(path, location.pathname); location.search = ""; }};
const document = {cookie:"", querySelector: id => elements[id] ??= {click() {return this.onclick()}}};
const callback = original.redirect_uri + "?code=example&state=" + original.state;
async function fetch(path, options) {
  if (path === "/v1/sessions/current") {
    return {ok: !!document.cookie, json: async () => ({email:"reader@example.org"})};
  }
  submissions.push({path, ...options});
  return {ok:true, json: async () => ({callback_url:callback})};
}
` + confirmMobile + `
await settle();
assert.equal(location.search, "");
document.cookie = "__Host-csrf=example";
await elements["#resume"].click();
assert.equal(elements["#allow"].hidden, false);
assert.match(elements["#message"].textContent, /my-wishes.*reader@example.org/);
assert.equal(submissions.length, 0);
assert.deepEqual(navigations, []);
const action = process.argv[2];
await elements["#" + action].click();
await settle();
if (action === "cancel") {
  assert.equal(submissions.length, 0);
  assert.deepEqual(navigations, ["about:blank"]);
} else {
  assert.equal(submissions.length, 1);
  assert.equal(submissions[0].path, "/v1/mobile/authorizations");
  assert.equal(submissions[0].method, "POST");
  assert.equal(submissions[0].headers["X-CSRF-Token"], "example");
  assert.deepEqual(JSON.parse(submissions[0].body), original);
  assert.deepEqual(navigations, [callback]);
}
`)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("browser continuation: %v\n%s", err, out)
			}
		})
	}
}
