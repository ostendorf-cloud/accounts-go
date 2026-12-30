// SPDX-License-Identifier: Apache-2.0

// Package mailrender produces matching HTML and plain text email bodies.
// Callers supply localized plain copy and decide which destinations to trust.
package mailrender

import (
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Brand identifies the sender. LogoURL must be a caller-trusted white mark served over HTTPS.
// Accent is a #RRGGBB color. Operator and LegalLinks are independently optional.
type Brand struct {
	Name, LogoURL, Accent, Operator string
	LegalLinks                      []Link
}

// Link pairs a plain text label with an absolute HTTP or HTTPS address.
type Link struct{ Label, URL string }

// Fact is one localized row of the optional details table.
type Fact struct{ Label, Value string }

// Message holds one localized email. Supply a language tag, a short heading,
// at least one paragraph, one action and a short fallback link label.
// Facts appear in order before the action. Notes can include expiry
// dates and safety advice in reading order.
type Message struct {
	Language, Heading string
	Paragraphs        []string
	Facts             []Fact
	Action            Link
	Fallback          string
	Notes             []string
}

// Render escapes copy for HTML and leaves it literal in text. It never fetches
// assets or sends mail. Invalid fields and rendering failures return two empty
// bodies and an error that omits caller data.
func Render(brand Brand, message Message) (htmlBody, textBody string, err error) {
	for _, field := range []struct{ name, value string }{
		{"brand name", brand.Name},
		{"language", message.Language},
		{"heading", message.Heading},
		{"action label", message.Action.Label},
		{"fallback", message.Fallback},
	} {
		if strings.TrimSpace(field.value) == "" {
			return "", "", errors.New("mailrender: missing " + field.name)
		}
	}
	if len(message.Paragraphs) == 0 {
		return "", "", errors.New("mailrender: missing paragraphs")
	}
	for _, p := range message.Paragraphs {
		if strings.TrimSpace(p) == "" {
			return "", "", errors.New("mailrender: empty paragraph")
		}
	}
	for _, fact := range message.Facts {
		if strings.TrimSpace(fact.Label) == "" || strings.TrimSpace(fact.Value) == "" {
			return "", "", errors.New("mailrender: missing fact label or value")
		}
	}
	if !color.MatchString(brand.Accent) {
		return "", "", errors.New("mailrender: invalid accent")
	}
	var ok bool
	if brand.LogoURL, ok = address(brand.LogoURL, true); !ok {
		return "", "", errors.New("mailrender: invalid logo URL")
	}
	if message.Action.URL, ok = address(message.Action.URL, false); !ok {
		return "", "", errors.New("mailrender: invalid action URL")
	}
	links := make([]Link, len(brand.LegalLinks))
	for i, link := range brand.LegalLinks {
		if strings.TrimSpace(link.Label) == "" {
			return "", "", errors.New("mailrender: missing legal label")
		}
		if link.URL, ok = address(link.URL, false); !ok {
			return "", "", errors.New("mailrender: invalid legal URL")
		}
		links[i] = link
	}
	brand.LegalLinks = links
	var body strings.Builder
	base, highlight := headerColors(brand.Accent)
	data := struct {
		Brand
		Message
		Background, Highlight, Tint string
	}{brand, message, base, highlight, tint(brand.Accent)}
	if err := layout.Execute(&body, data); err != nil {
		return "", "", errors.New("mailrender: cannot render email")
	}
	return body.String(), plain(brand, message), nil
}

var color = regexp.MustCompile("^#[a-fA-F0-9]{6}$")

// Match html/template's URL normalization without rebuilding escaped paths
// or parsing and reordering query parameters.
var escapeURL = regexp.MustCompile(`[^a-zA-Z0-9!#$%&*+,/:;=?@\[\]_.~-]`)

func address(raw string, logo bool) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || (u.Scheme != "https" && (logo || u.Scheme != "http")) {
		return "", false
	}
	// Hostname strips IPv6 brackets, so any remaining brackets are misplaced.
	if host := u.Hostname(); host == "" || strings.ContainsAny(host, `[]<>"`) {
		return "", false
	}
	if strings.HasSuffix(u.Host, ":") || strings.Contains(raw, "\\") || strings.IndexFunc(raw, unicode.IsSpace) >= 0 || !utf8.ValidString(raw) {
		return "", false
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return "", false
		}
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.IndexFunc(decoded, unicode.IsControl) >= 0 {
		return "", false
	}
	return escapeURL.ReplaceAllStringFunc(raw, url.QueryEscape), true
}

// Reduce all channels together until white text reaches WCAG AA contrast.
func headerColors(accent string) (string, string) {
	r, g, b := channels(accent)
	linear := func(n int) float64 {
		v := float64(n) / 255
		if v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	readable := func(r, g, b int) bool {
		return 1.05/(0.05+0.2126*linear(r)+0.7152*linear(g)+0.0722*linear(b)) >= 4.5
	}
	for !readable(r, g, b) {
		r, g, b = r*95/100, g*95/100, b*95/100
	}
	base := fmt.Sprintf("#%02x%02x%02x", r, g, b)
	for scale := 150; scale > 100; scale -= 5 {
		boost := func(n int) int { return min(255, n*scale/100) }
		x, y, z := boost(r), boost(g), boost(b)
		if readable(x, y, z) {
			return base, fmt.Sprintf("#%02x%02x%02x", x, y, z)
		}
	}
	return base, base
}

func channels(accent string) (int, int, int) {
	n, _ := strconv.ParseUint(accent[1:], 16, 24)
	return int(n >> 16), int(n >> 8 & 255), int(n & 255)
}

func tint(accent string) string {
	r, g, b := channels(accent)
	return fmt.Sprintf("#%02x%02x%02x", 160+r*95/255, 160+g*95/255, 160+b*95/255)
}

func plain(b Brand, m Message) string {
	var out strings.Builder
	block := func(s string) { out.WriteString(s); out.WriteString("\n\n") }
	block(b.Name)
	block(m.Heading)
	for _, p := range m.Paragraphs {
		block(p)
	}
	for _, fact := range m.Facts {
		out.WriteString(fact.Label + ": " + fact.Value + "\n")
	}
	if len(m.Facts) > 0 {
		out.WriteByte('\n')
	}
	block(m.Action.Label + "\n" + m.Fallback + "\n" + m.Action.URL)
	for _, note := range m.Notes {
		block(note)
	}
	if b.Operator != "" {
		block(b.Operator)
	}
	for _, link := range b.LegalLinks {
		block(link.Label + "\n" + link.URL)
	}
	return strings.TrimSuffix(out.String(), "\n")
}

var layout = template.Must(template.New("mail").Parse(`<!doctype html>
<html lang="{{.Language}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{{.Heading}}</title>
<style>
@media (prefers-color-scheme: dark) {
  .page { background:#0e110a !important }
  .card { background:#1a1f13 !important; color:#eff3e6 !important }
  .facts { background:#242b19 !important; color:#eff3e6 !important }
  .secondary { color:#a9b29b !important }
  .rule { border-color:#323a26 !important }
  .button { background-color:{{.Tint}} !important; color:#171c06 !important }
  .link { color:{{.Tint}} !important }
}
</style>
</head>
<body class="page" style="margin:0;background:#eef1ea">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" class="page" style="background:#eef1ea;table-layout:fixed">
<tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" class="card" style="max-width:560px;table-layout:fixed;background:#ffffff;color:#1b2114;border-radius:18px;font:16px/1.55 system-ui,Arial,sans-serif;overflow-wrap:anywhere;word-wrap:break-word">
<tr><td bgcolor="{{.Background}}" style="padding:30px 6% 34px;border-radius:18px 18px 0 0;background-color:{{.Background}};color:#ffffff;background-image:linear-gradient(120deg,{{.Background}},{{.Highlight}})">
<div style="font-size:18px;font-weight:700"><img src="{{.LogoURL}}" alt="{{.Name}}" width="34" aria-hidden="true" style="font-size:0;vertical-align:middle;margin-right:12px">{{.Name}}</div>
<h1 style="font-size:30px;line-height:1.18;letter-spacing:-0.02em;margin:34px 0 0">{{.Heading}}</h1>
</td></tr>
<tr><td style="padding:28px 6%">
{{range .Paragraphs}}<p style="margin:0 0 22px">{{.}}</p>
{{end}}
{{if .Facts}}<table width="100%" cellpadding="0" cellspacing="0" class="facts" style="table-layout:fixed;margin-bottom:22px;background:#f3f6ea;color:#1b2114;border-radius:12px;font:inherit">
{{range $i, $fact := .Facts}}<tr>
<th scope="row" align="left" width="38%" class="secondary rule" style="box-sizing:border-box;padding:11px 4%;font-weight:400;color:#5c6552;{{if $i}}border-top:1px solid #dfe4d6{{end}}">{{.Label}}</th>
<td class="rule" style="padding:11px 4%;font-weight:600;{{if $i}}border-top:1px solid #dfe4d6{{end}}">{{.Value}}</td>
</tr>{{end}}</table>{{end}}
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="table-layout:fixed;font:inherit">
<tr><td class="button" align="center" bgcolor="{{.Background}}" style="background-color:{{.Background}};border-radius:12px;mso-padding-alt:15px 26px">
<a href="{{.Action.URL}}" class="button" style="display:block;padding:15px 26px;border-radius:12px;background-color:{{.Background}};color:#ffffff;font-weight:700;text-decoration:none">{{.Action.Label}}</a>
</td></tr></table>
<p class="secondary" style="margin:18px 0 0;font-size:14.5px;color:#5c6552"><a class="link" style="color:{{.Background}};text-decoration:underline" href="{{.Action.URL}}">{{.Fallback}}</a></p>
</td></tr>
{{if or .Notes .Operator .LegalLinks}}<tr><td class="secondary rule" style="border-top:1px solid #dfe4d6;padding:22px 6%;font-size:13.5px;color:#5c6552">
{{range .Notes}}<p style="margin:0">{{.}}</p>{{end}}
{{if .Operator}}<div>{{.Operator}}</div>{{end}}
{{range .LegalLinks}}<a class="link" style="color:{{$.Background}};margin-right:12px;text-decoration:underline" href="{{.URL}}">{{.Label}}</a> {{end}}
</td></tr>{{end}}
</table></td></tr></table>
</body></html>`))
