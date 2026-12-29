// SPDX-License-Identifier: Apache-2.0

// The SMTP conversation and the message headers are adapted from
// ostendorf-cloud/burnlink, internal/notify/mail (Apache-2.0).

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ostendorf-cloud/accounts-go"
)

// secret is a function because fmt prints a string in an unexported field
// without calling its String method.
type secret func() string

// smtpMail sends each message over its own connection, always with TLS.
type smtpMail struct {
	host, port  string
	implicitTLS bool
	user        string
	password    secret
	from        mail.Address
	roots       *x509.CertPool // Nil means the system roots.
	failures    io.Writer
	now         func() time.Time
}

// smtpFromEnv returns nil without ACCOUNTS_SMTP_HOST. Its errors name the
// variable and never the value.
func smtpFromEnv() (accounts.Mail, error) {
	host := os.Getenv("ACCOUNTS_SMTP_HOST")
	if host == "" {
		return nil, nil
	}
	if strings.ContainsAny(host, "[]/ \t\r\n") || strings.Count(host, ":") == 1 {
		return nil, errors.New("ACCOUNTS_SMTP_HOST must be a host name without a port")
	}
	m := &smtpMail{host: host, port: "587", failures: os.Stderr, now: time.Now}
	if port := os.Getenv("ACCOUNTS_SMTP_PORT"); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, errors.New("ACCOUNTS_SMTP_PORT must be a number from 1 to 65535")
		}
		m.port = port
	}
	switch os.Getenv("ACCOUNTS_SMTP_TLS") {
	case "", "starttls":
	case "tls":
		m.implicitTLS = true
	default:
		return nil, errors.New("ACCOUNTS_SMTP_TLS must be starttls or tls")
	}
	password, err := smtpPassword()
	if err != nil {
		return nil, err
	}
	m.user = os.Getenv("ACCOUNTS_SMTP_USER")
	if (m.user == "") != (password == "") {
		return nil, errors.New("set ACCOUNTS_SMTP_USER together with ACCOUNTS_SMTP_PASSWORD or ACCOUNTS_SMTP_PASSWORD_FILE")
	}
	m.password = func() string { return password }
	if m.from, err = parseSender(os.Getenv("ACCOUNTS_SMTP_FROM")); err != nil {
		return nil, err
	}
	return m, nil
}

func smtpPassword() (string, error) {
	password := os.Getenv("ACCOUNTS_SMTP_PASSWORD")
	path := os.Getenv("ACCOUNTS_SMTP_PASSWORD_FILE")
	if path == "" {
		return password, nil
	}
	if password != "" {
		return "", errors.New("set only one of ACCOUNTS_SMTP_PASSWORD and ACCOUNTS_SMTP_PASSWORD_FILE")
	}
	data, err := os.ReadFile(path)
	password = strings.TrimSpace(string(data))
	if err != nil || password == "" {
		return "", errors.New("ACCOUNTS_SMTP_PASSWORD_FILE must name a readable file with a password")
	}
	return password, nil
}

func parseSender(value string) (mail.Address, error) {
	from, err := mail.ParseAddress(value)
	// An encoded name can still decode to a line break.
	if err != nil || strings.ContainsFunc(from.Name+from.Address, unicode.IsControl) {
		return mail.Address{}, errors.New("ACCOUNTS_SMTP_FROM must be one address, such as Name <address>, with quotes around a name that has a comma")
	}
	if strings.TrimSpace(from.Name) == "" {
		from.Name = appName
	}
	return *from, nil
}

// Send reports a failure itself because the library drops the error. Neither
// the line nor the error holds the server's reply, which can repeat the recipient.
func (m *smtpMail) Send(ctx context.Context, msg accounts.Message) error {
	stage := "compose"
	data, err := m.compose(msg)
	if err == nil {
		stage, err = m.deliver(ctx, msg.Recipient, data)
	}
	if err != nil {
		_, _ = fmt.Fprintf(m.failures, "Mail delivery failed. Purpose: %s. Stage: %s.\n", msg.Purpose, stage)
		return errors.New("mail delivery failed: " + stage)
	}
	return nil
}

// deliver returns the stage that failed next to the error.
func (m *smtpMail) deliver(ctx context.Context, recipient string, data []byte) (string, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(m.host, m.port))
	if err != nil {
		return "connect", err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return "connect", err
		}
	}
	raw := conn
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()

	config := &tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12, RootCAs: m.roots}
	if m.implicitTLS {
		secure := tls.Client(conn, config)
		if err := secure.HandshakeContext(ctx); err != nil {
			return "TLS", err
		}
		conn = secure
	}
	client, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return "connect", err
	}
	if err := client.Hello("localhost"); err != nil {
		return "connect", err
	}
	if !m.implicitTLS {
		// Never fall back to plain text. The mails carry sign-in secrets.
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return "TLS", errors.New("no STARTTLS")
		}
		if err := client.StartTLS(config); err != nil {
			return "TLS", err
		}
	}
	if m.user != "" {
		if err := client.Auth(smtp.PlainAuth("", m.user, m.password(), m.host)); err != nil {
			return "login", err
		}
	}
	// The envelope takes the plain address, without the name.
	if err := client.Mail(m.from.Address); err != nil {
		return "send", err
	}
	if err := client.Rcpt(recipient); err != nil {
		return "send", err
	}
	w, err := client.Data()
	if err != nil {
		return "send", err
	}
	if _, err := w.Write(data); err != nil {
		return "send", err
	}
	if err := w.Close(); err != nil {
		return "send", err
	}
	// The server has accepted the mail, so a failed goodbye changes nothing.
	_ = client.Quit()
	return "", nil
}

func (m *smtpMail) compose(msg accounts.Message) ([]byte, error) {
	subject, text, err := render(msg)
	if err != nil {
		return nil, err
	}
	domain := m.from.Address[strings.LastIndex(m.from.Address, "@")+1:]
	var b bytes.Buffer
	for _, header := range [][2]string{
		{"From", m.from.String()},
		{"To", (&mail.Address{Address: msg.Recipient}).String()},
		// The subject can hold the app name, which need not be ASCII.
		{"Subject", mime.QEncoding.Encode("utf-8", subject)},
		{"Date", m.now().UTC().Format(time.RFC1123Z)},
		{"Message-ID", "<" + rand.Text() + "@" + domain + ">"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
		{"Auto-Submitted", "auto-generated"},
	} {
		b.WriteString(header[0] + ": " + header[1] + "\r\n")
	}
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	if _, err := io.WriteString(w, text); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// render refuses a purpose it does not know, so none goes out as an empty mail.
func render(msg accounts.Message) (subject, text string, err error) {
	const minute = "2006-01-02 15:04 UTC"
	link := func(path, action string) string {
		return fmt.Sprintf("%s\n\n%s%s#%s\n\nThe link expires at %s. If you did not ask for this mail, ignore it.\n",
			action, origin, path, msg.Token, msg.ExpiresAt.UTC().Format(minute))
	}
	switch msg.Purpose {
	case accounts.Confirmation:
		return "Confirm your email address", link("/confirm-email", "Open this link to confirm your email address for "+appName+"."), nil
	case accounts.PasswordReset:
		return "Reset your password", link("/reset-password", "Open this link to choose a new password for "+appName+"."), nil
	case accounts.EmailSignIn:
		return "Sign in to " + appName, link("/sign-in", "Open this link to sign in to "+appName+"."), nil
	case accounts.NewSignIn:
		return "New sign-in to " + appName, fmt.Sprintf("Someone signed in to your %s account at %s.\n\nIf this was not you, change your password. This ends all sessions.\n",
			appName, msg.EventTime.UTC().Format(minute)), nil
	case accounts.DeletionConfirmation:
		return "Confirm the deletion of your account", fmt.Sprintf("Open this link to confirm the deletion of your %s account.\n\n%s/confirm-deletion#%s\n\nThe link expires at %s. If you did not ask for this, change your password.\n",
			appName, origin, msg.Token, msg.ExpiresAt.UTC().Format(minute)), nil
	case accounts.DeletionCompleted:
		return "Your account is deleted", fmt.Sprintf("Your %s account is deleted. This is the last mail about it.\n", appName), nil
	case accounts.InvitationMail:
		return "Invitation to " + appName, "You have an invitation to " + appName + ".\n\n" + msg.Link + "\n", nil
	case accounts.InvitationConfirmation:
		return "Confirm your email for " + appName, "Confirm your email address for your invitation to " + appName + ".\n\n" + msg.Link + "\n", nil
	default:
		return "", "", errors.New("unknown mail purpose")
	}
}
