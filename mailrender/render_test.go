// SPDX-License-Identifier: Apache-2.0

package mailrender_test

import (
	"fmt"
	"html"
	"regexp"
	"strings"
	"testing"

	"github.com/ostendorf-cloud/accounts-go/mailrender"
)

func fixture() (mailrender.Brand, mailrender.Message) {
	return mailrender.Brand{Name: "Example", LogoURL: "https://example.com/logo.png", Accent: "#003366"}, mailrender.Message{
		Language: "en", Heading: "Calendar invitation", Paragraphs: []string{"A calendar was shared.", "Sign in to accept."},
		Action: mailrender.Link{Label: "View calendar", URL: "https://example.com/share#dummy"}, Fallback: "Or copy this address", Notes: []string{"Expires January 3.", "Ignore unexpected invitations."},
	}
}

func TestRender(t *testing.T) {
	b, m := fixture()
	de := mailrender.Message{Language: "de", Heading: "Einladung", Paragraphs: []string{"Ein Kalender für dich.", "Melde dich an."}, Action: mailrender.Link{Label: "Öffnen", URL: m.Action.URL}, Fallback: "Oder kopiere diesen Link", Notes: []string{"Gültig bis 3. Januar.", "Im Zweifel ignorieren."}}
	for _, tc := range []struct {
		name, accent, fg, operator string
		legal                      bool
		msg                        mailrender.Message
	}{
		{"Example", b.Accent, "#ffffff", "", false, m},
		{"Kalender & Co", "#ffdd00", "#000000", "Beispiel GmbH", true, de},
		{"Other", "#757575", "#ffffff", "Example Ltd", false, m},
		{"Test", "#767676", "#000000", "", true, de},
	} {
		t.Run(tc.name, func(t *testing.T) {
			brand := b
			brand.Name, brand.Accent, brand.Operator = tc.name, tc.accent, tc.operator
			if tc.legal {
				brand.LegalLinks = []mailrender.Link{{Label: "Datenschutz", URL: "https://example.com/privacy?a=1&b=2"}, {Label: "Impressum", URL: "http://example.com/legal"}}
			}
			msg := tc.msg
			if tc.name == "Other" {
				msg.Notes = nil
			}
			h, p, err := mailrender.Render(brand, msg)
			if err != nil {
				t.Fatal(err)
			}
			for _, part := range []string{`lang="` + msg.Language + `"`, `src="` + brand.LogoURL + `"`, `alt=""`, "background-color:" + brand.Accent + ";color:" + tc.fg, "word-break:break-all"} {
				if !strings.Contains(h, part) {
					t.Errorf("missing %q", part)
				}
			}
			if strings.Contains(h, "border-top:") != (tc.operator != "" || tc.legal) {
				t.Error("wrong footer visibility")
			}
			copyParts := []string{brand.Name, msg.Heading}
			copyParts = append(copyParts, msg.Paragraphs...)
			copyParts = append(copyParts, msg.Action.Label, msg.Fallback, msg.Action.URL)
			copyParts = append(copyParts, msg.Notes...)
			copyParts = append(copyParts, brand.Operator)
			for _, link := range brand.LegalLinks {
				copyParts = append(copyParts, link.Label)
				if !strings.Contains(h, `href="`+html.EscapeString(link.URL)+`"`) || !strings.Contains(p, link.Label+"\n"+link.URL) {
					t.Error("missing legal destination")
				}
			}
			for _, body := range []string{html.UnescapeString(h), p} {
				for _, part := range copyParts {
					_, rest, ok := strings.Cut(body, part)
					if !ok {
						t.Fatalf("missing or misplaced %q", part)
					}
					body = rest
				}
			}
		})
	}
}

func TestActionAddress(t *testing.T) {
	long := "https://example.com/" + strings.Repeat("abc", 500) + "%2f?a=1&a=2&b=%26#dummy%2B"
	for _, tc := range []struct{ raw, want string }{
		{long, long},
		{"https://[2001:db8::1]:8443/share", "https://[2001:db8::1]:8443/share"},
		{"http://example.com/ä(a)?b=ü&b='x'#日", "http://example.com/%C3%A4%28a%29?b=%C3%BC&b=%27x%27#%E6%97%A5"},
	} {
		b, m := fixture()
		m.Action.URL = tc.raw
		h, p, err := mailrender.Render(b, m)
		if err != nil {
			t.Fatal(err)
		}
		links := regexp.MustCompile(`href="([^"]+)"[^>]*>([^<]+)</a>`).FindAllStringSubmatch(h, -1)
		if len(links) != 2 || html.UnescapeString(links[0][1]) != tc.want || html.UnescapeString(links[1][1]) != tc.want || html.UnescapeString(links[1][2]) != tc.want || !strings.Contains(p, "\n"+tc.want+"\n") {
			t.Errorf("address mismatch for %q", tc.raw)
		}
	}
}

func TestPlainCopy(t *testing.T) {
	b, m := fixture()
	const input = `"><script>alert('a & b')</script>`
	b.Name, b.Operator, m.Heading, m.Action.Label, m.Fallback = input, input, input, input, input
	b.LegalLinks = []mailrender.Link{{Label: input, URL: m.Action.URL}}
	m.Paragraphs, m.Notes = []string{input}, []string{input}
	h, p, err := mailrender.Render(b, m)
	if err != nil || strings.Contains(h, "<script") || strings.Count(html.UnescapeString(h), input) != 9 || strings.Count(p, input) != 8 {
		t.Fatalf("unsafe or lost copy: %v", err)
	}
}

func TestInvalidFields(t *testing.T) {
	for _, field := range []string{"brand name", "logo", "accent", "language", "heading", "paragraphs", "paragraph", "action label", "action URL", "fallback", "legal label", "legal URL"} {
		b, m := fixture()
		b.LegalLinks = []mailrender.Link{m.Action}
		switch field {
		case "brand name":
			b.Name = " "
		case "logo":
			b.LogoURL = "http://example.com"
		case "accent":
			b.Accent = "#ffffff;background:url(private)"
		case "language":
			m.Language = ""
		case "heading":
			m.Heading = ""
		case "paragraphs":
			m.Paragraphs = nil
		case "paragraph":
			m.Paragraphs[1] = " "
		case "action label":
			m.Action.Label = ""
		case "action URL":
			m.Action.URL = ""
		case "fallback":
			m.Fallback = ""
		case "legal label":
			b.LegalLinks[0].Label = " "
		case "legal URL":
			b.LegalLinks[0].URL = "mailto:private@example.com"
		}
		checkFailure(t, b, m, field)
	}
}

func checkFailure(t *testing.T, b mailrender.Brand, m mailrender.Message, field string) {
	t.Helper()
	h, p, err := mailrender.Render(b, m)
	if h != "" || p != "" || err == nil || !strings.Contains(err.Error(), field) || strings.Contains(err.Error(), "private") {
		t.Errorf("expected redacted %s error and empty bodies, got %v", field, err)
	}
}

func TestInvalidAddresses(t *testing.T) {
	for _, raw := range []string{
		"javascript:private",
		"/private",
		"https:///private",
		"https://:443/private",
		"https://private@example.com",
		"https://example.com:99999/private",
		"https://example.com/private\n",
		"https://example.com/private%0d",
		"https://example.com/?private=%00",
		"https://example.com/#private%7F",
		"https://example.com/?private=%zz",
		"https://[private",
		"https://example.com]/private",
		"https://exam[ple.com/private",
		"https://exam<ple.com/private",
		"https://exam>ple.com/private",
		"https://exam\"ple.com/private",
	} {
		b, m := fixture()
		m.Action.URL = raw
		checkFailure(t, b, m, "action URL")
		b.LegalLinks = []mailrender.Link{m.Action}
		m.Action.URL = "https://example.com"
		checkFailure(t, b, m, "legal URL")
		b.LogoURL = raw
		b.LegalLinks = nil
		checkFailure(t, b, m, "logo")
	}
}

func TestIsolation(t *testing.T) {
	for i := range 16 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			b, m := fixture()
			b.Name = fmt.Sprintf("Brand-%02d", i)
			b.LegalLinks = []mailrender.Link{{Label: "Terms", URL: "https://example.com/(terms)"}}
			for range 4 {
				h, p, err := mailrender.Render(b, m)
				if err != nil || !strings.Contains(h, b.Name) || !strings.HasPrefix(p, b.Name) || strings.Count(h, "Brand-") != 1 || strings.Count(p, "Brand-") != 1 || b.LegalLinks[0].URL != "https://example.com/(terms)" {
					t.Fatal("render state leaked")
				}
			}
		})
	}
}
