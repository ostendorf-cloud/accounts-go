// SPDX-License-Identifier: Apache-2.0

// Package mailrender produces matching HTML and plain text email bodies.
// Callers supply localized plain copy and decide which destinations to trust.
package mailrender

import (
	"errors"
	"html/template"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Brand identifies the sender. LogoURL must be a caller-trusted HTTPS asset.
// Accent is a #RRGGBB color. Operator and LegalLinks are independently optional.
type Brand struct {
	Name, LogoURL, Accent, Operator string
	LegalLinks                      []Link
}

// Link pairs a plain text label with an absolute HTTP or HTTPS address.
type Link struct{ Label, URL string }

// Message holds one localized email. Supply a language tag, a short heading,
// at least one paragraph, one action and instructions for using the fallback
// address. Notes can include expiry dates and safety advice in reading order.
type Message struct {
	Language, Heading string
	Paragraphs        []string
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
	data := struct {
		Brand
		Message
		Foreground string
	}{brand, message, foreground(brand.Accent)}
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

// Choose the larger WCAG contrast ratio using linearized sRGB channels.
func foreground(accent string) string {
	channel := func(start int) float64 {
		n, _ := strconv.ParseUint(accent[start:start+2], 16, 8)
		v := float64(n) / 255
		if v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	luminance := 0.2126*channel(1) + 0.7152*channel(3) + 0.0722*channel(5)
	if 1.05/(luminance+0.05) > (luminance+0.05)/0.05 {
		return "#ffffff"
	}
	return "#000000"
}

func plain(b Brand, m Message) string {
	var out strings.Builder
	block := func(s string) { out.WriteString(s); out.WriteString("\n\n") }
	block(b.Name)
	block(m.Heading)
	for _, p := range m.Paragraphs {
		block(p)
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
  .page { background:#10141c !important }
  .card { background:#1c2330 !important; color:#f4f6fb !important }
  .secondary { color:#c4cdda !important; border-color:#394456 !important }
  .link { color:#a8cdff !important }
}
</style>
</head>
<body class="page" style="margin:0;background:#f2f5f9">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" class="page" style="background:#f2f5f9;table-layout:fixed">
<tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:580px;table-layout:fixed">
<tr><td class="card" style="padding:32px 7%;background:#ffffff;color:#192333;border-radius:16px;font:16px/1.6 system-ui,Arial,sans-serif;overflow-wrap:anywhere;word-wrap:break-word">
<div style="font-size:18px;font-weight:700"><img src="{{.LogoURL}}" alt="" width="36" style="vertical-align:middle;margin-right:10px">{{.Name}}</div>
<h1 style="font-size:26px;line-height:1.25;margin:28px 0 16px">{{.Heading}}</h1>
{{range .Paragraphs}}<p style="margin:0 0 16px">{{.}}</p>
{{end}}
<a href="{{.Action.URL}}" style="display:inline-block;padding:13px 22px;margin:6px 0 20px;border-radius:8px;background-color:{{.Accent}};color:{{.Foreground}};font-weight:700;text-decoration:none">{{.Action.Label}}</a>
<p class="secondary" style="margin:0 0 24px;font-size:14px;color:#48576c">{{.Fallback}}<br>
<a class="link" style="color:#175ca5;word-break:break-all;overflow-wrap:anywhere" href="{{.Action.URL}}">{{.Action.URL}}</a></p>
{{range .Notes}}<p class="secondary" style="margin:10px 0 0;font-size:14px;color:#48576c">{{.}}</p>
{{end}}
{{if or .Operator .LegalLinks}}<div class="secondary" style="border-top:1px solid #dce2eb;margin-top:24px;padding-top:16px;font-size:13px;color:#48576c">
{{if .Operator}}<div>{{.Operator}}</div>{{end}}
{{range .LegalLinks}}<a class="link" style="color:#175ca5;margin-right:12px" href="{{.URL}}">{{.Label}}</a> {{end}}
</div>{{end}}
</td></tr></table>
</td></tr></table>
</body></html>`))
