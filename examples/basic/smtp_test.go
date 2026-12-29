// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ostendorf-cloud/accounts-go"
)

const (
	testSender    = "My App <no-reply@example.com>"
	testRecipient = "reader@example.org"
	testToken     = "synthetic-token"
	testPassword  = "synthetic-password"
)

var testTime = time.Date(2026, 12, 29, 10, 30, 0, 0, time.FixedZone("", 3600))

// setSMTP sets the given variables and clears the others.
func setSMTP(t *testing.T, env map[string]string) {
	t.Helper()
	names := []string{"HOST", "PORT", "USER", "PASSWORD", "PASSWORD_FILE", "TLS", "FROM"}
	for name := range env {
		if !slices.Contains(names, name) {
			t.Fatalf("unknown setting %s", name)
		}
	}
	for _, name := range names {
		t.Setenv("ACCOUNTS_SMTP_"+name, env[name])
	}
}

func newMailer(t *testing.T, env map[string]string) *smtpMail {
	t.Helper()
	setSMTP(t, env)
	delivery, err := smtpFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	m, ok := delivery.(*smtpMail)
	if !ok {
		t.Fatalf("adapter has type %T", delivery)
	}
	return m
}

func passwordFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSMTPSettings(t *testing.T) {
	t.Run("no host", func(t *testing.T) {
		setSMTP(t, map[string]string{"PORT": "bad", "FROM": "bad"})
		if delivery, err := smtpFromEnv(); delivery != nil || err != nil {
			t.Fatalf("got %v, %v, want a nil interface", delivery, err)
		}
	})
	t.Run("defaults", func(t *testing.T) {
		m := newMailer(t, map[string]string{"HOST": "smtp.example.com", "FROM": testSender})
		if m.port != "587" || m.implicitTLS || m.user != "" || m.roots != nil {
			t.Fatalf("port %s, implicit TLS %t, user %q", m.port, m.implicitTLS, m.user)
		}
	})
	t.Run("password file", func(t *testing.T) {
		m := newMailer(t, map[string]string{
			"HOST": "smtp.example.com", "FROM": testSender, "USER": "mailer",
			"PASSWORD_FILE": passwordFile(t, " "+testPassword+"\n"),
		})
		if m.password() != testPassword {
			t.Fatal("password differs from the trimmed file")
		}
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			printed := fmt.Sprintf(format, m) + fmt.Sprintf(format, *m)
			if strings.Contains(printed, testPassword) || strings.Contains(printed, fmt.Sprintf("%x", testPassword)) {
				t.Errorf("%s prints the password", format)
			}
		}
	})
}

func TestSMTPSettingsRefused(t *testing.T) {
	file := passwordFile(t, testPassword)
	tests := []struct {
		name, variable, value string
		env                   map[string]string
	}{
		{"host with port", "HOST", "smtp.example.com:25", nil},
		{"missing sender", "FROM", "", nil},
		{"invalid sender", "FROM", "nobody", nil},
		{"two addresses", "FROM", "a@example.com, b@example.com", nil},
		{"line break", "FROM", "App\r\nBcc: b@example.com <a@example.com>", nil},
		{"encoded line break", "FROM", "=?utf-8?q?a=0D=0AX?= <a@example.com>", nil},
		{"comma without quotes", "FROM", "Acme, Inc. <a@example.com>", nil},
		{"port zero", "PORT", "0", nil},
		{"port too high", "PORT", "65536", nil},
		{"port name", "PORT", "submission", nil},
		{"TLS value", "TLS", "none", nil},
		{"user alone", "USER", "mailer", nil},
		{"password alone", "PASSWORD", testPassword, nil},
		{"password twice", "PASSWORD_FILE", file, map[string]string{"USER": "mailer", "PASSWORD": testPassword}},
		{"missing file", "PASSWORD_FILE", file + "-missing", map[string]string{"USER": "mailer"}},
		{"empty file", "PASSWORD_FILE", passwordFile(t, "\n"), nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			env := map[string]string{"HOST": "smtp.example.com", "FROM": testSender}
			for name, value := range test.env {
				env[name] = value
			}
			env[test.variable] = test.value
			setSMTP(t, env)
			delivery, err := smtpFromEnv()
			if err == nil || delivery != nil {
				t.Fatalf("got %v, %v, want a refusal", delivery, err)
			}
			if !strings.Contains(err.Error(), "ACCOUNTS_SMTP_"+test.variable) {
				t.Errorf("error %q does not name the variable", err)
			}
			if test.value != "" && strings.Contains(err.Error(), test.value) || strings.Contains(err.Error(), testPassword) {
				t.Errorf("error %q holds a value", err)
			}
		})
	}
}

// fakeSMTP serves one connection and records it. Read the fields after wait.
type fakeSMTP struct {
	implicit, noStartTLS, rejectRecipient bool

	host, port string
	roots      *x509.CertPool
	done       chan struct{}

	commands                  []string
	login, sender, recipient  string
	data                      string
	plainLogin, plainEnvelope bool
}

func (f *fakeSMTP) start(t *testing.T) {
	t.Helper()
	// The certificate of httptest is valid for 127.0.0.1.
	web := httptest.NewTLSServer(nil)
	t.Cleanup(web.Close)
	f.roots = x509.NewCertPool()
	f.roots.AddCert(web.Certificate())
	config := &tls.Config{Certificates: web.TLS.Certificates, MinVersion: tls.VersionTLS12}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.host, f.port, err = net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	f.done = make(chan struct{})
	go func() {
		defer close(f.done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if f.implicit {
			conn = tls.Server(conn, config)
		}
		f.serve(conn, config)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-f.done
	})
}

func (f *fakeSMTP) serve(conn net.Conn, config *tls.Config) {
	secure := f.implicit
	in := bufio.NewReader(conn)
	say := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
	say("220 fake")
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		verb, argument, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
		f.commands = append(f.commands, verb)
		switch verb {
		case "EHLO":
			if secure || f.noStartTLS {
				say("250-fake\r\n250 AUTH PLAIN")
			} else {
				say("250-fake\r\n250 STARTTLS")
			}
		case "STARTTLS":
			say("220 go")
			conn = tls.Server(conn, config)
			in = bufio.NewReader(conn)
			secure = true
		case "AUTH":
			login, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(argument, "PLAIN "))
			f.login = string(login)
			f.plainLogin = !secure
			say("235 ok")
		case "MAIL":
			f.sender = argument
			f.plainEnvelope = !secure
			say("250 ok")
		case "RCPT":
			f.recipient = argument
			if f.rejectRecipient {
				say("550 no mailbox " + argument)
				continue
			}
			say("250 ok")
		case "DATA":
			say("354 go")
			for {
				line, err := in.ReadString('\n')
				if err != nil {
					return
				}
				if line == ".\r\n" {
					break
				}
				f.data += strings.TrimPrefix(line, ".")
			}
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("502 unknown")
		}
	}
}

func (f *fakeSMTP) wait(t *testing.T) {
	t.Helper()
	select {
	case <-f.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection stayed open")
	}
}

// mailer returns an adapter for the server and the buffer with its failures.
func (f *fakeSMTP) mailer(t *testing.T, env map[string]string) (*smtpMail, *bytes.Buffer) {
	t.Helper()
	f.start(t)
	all := map[string]string{"HOST": f.host, "PORT": f.port, "FROM": testSender}
	if f.implicit {
		all["TLS"] = "tls"
	}
	for name, value := range env {
		all[name] = value
	}
	m := newMailer(t, all)
	var failures bytes.Buffer
	m.roots, m.failures = f.roots, &failures
	m.now = func() time.Time { return testTime }
	return m, &failures
}

func testMessage(purpose accounts.MailPurpose) accounts.Message {
	return accounts.Message{
		Purpose: purpose, Recipient: testRecipient, Token: testToken,
		EventTime: testTime, ExpiresAt: testTime.Add(30 * time.Minute),
	}
}

func send(t *testing.T, m *smtpMail, f *fakeSMTP, msg accounts.Message) (*mail.Message, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := m.Send(ctx, msg); err != nil {
		t.Fatal(err)
	}
	f.wait(t)
	received, err := mail.ReadMessage(strings.NewReader(f.data))
	if err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(quotedprintable.NewReader(received.Body))
	if err != nil {
		t.Fatal(err)
	}
	return received, strings.ReplaceAll(string(text), "\r\n", "\n")
}

func checkSender(t *testing.T, f *fakeSMTP, received *mail.Message, name string) {
	t.Helper()
	from, err := received.Header.AddressList("From")
	if err != nil {
		t.Fatal(err)
	}
	if len(from) != 1 || from[0].Name != name || from[0].Address != "no-reply@example.com" {
		t.Errorf("header From is %v, want the name %q", from, name)
	}
	if f.sender != "FROM:<no-reply@example.com>" {
		t.Errorf("envelope sender is %q", f.sender)
	}
}

func TestSMTPSender(t *testing.T) {
	for _, test := range []struct{ name, value, want string }{
		{"ASCII name", testSender, "My App"},
		{"encoded name", "Müller App <no-reply@example.com>", "Müller App"},
		{"quoted comma", `"Acme, Inc." <no-reply@example.com>`, "Acme, Inc."},
		{"no name", "no-reply@example.com", "Example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := &fakeSMTP{}
			m, _ := f.mailer(t, map[string]string{"FROM": test.value})
			received, _ := send(t, m, f, testMessage(accounts.Confirmation))
			checkSender(t, f, received, test.want)
			for _, r := range received.Header.Get("From") {
				if r > 0x7e {
					t.Fatalf("raw header From %q is not ASCII", received.Header.Get("From"))
				}
			}
		})
	}
}

func TestSMTPPurposes(t *testing.T) {
	invitation := testMessage(accounts.InvitationMail)
	invitation.Subject, invitation.Body, invitation.Link = "Einladung von Jörg", "Jörg lädt dich zum Lesekreis ein.", origin+"/join#invitation"
	confirmation := invitation
	confirmation.Purpose = accounts.InvitationConfirmation
	confirmation.Subject, confirmation.Link = "Confirm your email for Jörg", origin+"/join#confirmation"
	for _, test := range []struct {
		msg                 accounts.Message
		subject, text, link string
	}{
		{testMessage(accounts.Confirmation), "Confirm your email address", "expires at 2026-12-29 10:00 UTC", origin + "/confirm-email#" + testToken},
		{testMessage(accounts.PasswordReset), "Reset your password", "expires at 2026-12-29 10:00 UTC", origin + "/reset-password#" + testToken},
		{testMessage(accounts.EmailSignIn), "Sign in to Example", "expires at 2026-12-29 10:00 UTC", origin + "/sign-in#" + testToken},
		{testMessage(accounts.NewSignIn), "New sign-in to Example", "at 2026-12-29 09:30 UTC", ""},
		{testMessage(accounts.DeletionConfirmation), "Confirm the deletion of your account", "expires at 2026-12-29 10:00 UTC", origin + "/confirm-deletion#" + testToken},
		{testMessage(accounts.DeletionCompleted), "Your account is deleted", "Your Example account is deleted.", ""},
		{invitation, "Invitation to Example", "You have an invitation to Example.", invitation.Link},
		{confirmation, "Confirm your email for Example", "Confirm your email address for your invitation to Example.", confirmation.Link},
	} {
		t.Run(string(test.msg.Purpose), func(t *testing.T) {
			f := &fakeSMTP{}
			m, failures := f.mailer(t, nil)
			received, text := send(t, m, f, test.msg)
			checkSender(t, f, received, "My App")
			if f.recipient != "TO:<"+testRecipient+">" || received.Header.Get("To") != "<"+testRecipient+">" {
				t.Errorf("recipient is %q in the envelope and %q in the header", f.recipient, received.Header.Get("To"))
			}
			subject, err := new(mime.WordDecoder).DecodeHeader(received.Header.Get("Subject"))
			if err != nil || subject != test.subject {
				t.Errorf("subject is %q, %v, want %q", subject, err, test.subject)
			}
			if test.msg.Purpose == accounts.InvitationMail || test.msg.Purpose == accounts.InvitationConfirmation {
				if text != test.text+"\n\n"+test.link+"\n" {
					t.Errorf("unexpected invitation body %q", text)
				}
			} else if !strings.Contains(text, test.text) {
				t.Errorf("text %q lacks %q", text, test.text)
			}
			if test.link == "" {
				if strings.Contains(text, "https://") || strings.Contains(text, testToken) {
					t.Errorf("text %q has a link", text)
				}
			} else if !slices.Contains(strings.Split(text, "\n"), test.link) {
				t.Errorf("text %q lacks a line with %q", text, test.link)
			}
			if date, err := received.Header.Date(); err != nil || !date.Equal(testTime) {
				t.Errorf("date is %v, %v", date, err)
			}
			if id := received.Header.Get("Message-ID"); !strings.HasSuffix(id, "@example.com>") {
				t.Errorf("message ID is %q", id)
			}
			for name, want := range map[string]string{
				"MIME-Version": "1.0", "Content-Type": "text/plain; charset=utf-8",
				"Content-Transfer-Encoding": "quoted-printable", "Auto-Submitted": "auto-generated",
			} {
				if got := received.Header.Get(name); got != want {
					t.Errorf("header %s is %q, want %q", name, got, want)
				}
			}
			if failures.Len() != 0 {
				t.Errorf("unexpected report %q", failures)
			}
		})
	}
}

func TestSMTPUnknownPurpose(t *testing.T) {
	f := &fakeSMTP{}
	m, failures := f.mailer(t, nil)
	if err := m.Send(t.Context(), testMessage("future")); err == nil || err.Error() != "mail delivery failed: compose" {
		t.Fatalf("got %v, want a refusal", err)
	}
	if got := failures.String(); got != "Mail delivery failed. Purpose: future. Stage: compose.\n" {
		t.Errorf("report is %q", got)
	}
	// The server handles one connection, so this mail is only recorded when
	// the refused one never connected.
	received, _ := send(t, m, f, testMessage(accounts.NewSignIn))
	if got := received.Header.Get("Subject"); got != "New sign-in to Example" {
		t.Errorf("first mail has the subject %q", got)
	}
}

func TestSMTPIgnoresSuppliedText(t *testing.T) {
	link := origin + "/join#x"
	for _, test := range []struct {
		purpose       accounts.MailPurpose
		subject, text string
	}{
		{accounts.InvitationMail, "Invitation to Example", "You have an invitation to Example.\n\n" + link + "\n"},
		{accounts.InvitationConfirmation, "Confirm your email for Example", "Confirm your email address for your invitation to Example.\n\n" + link + "\n"},
	} {
		t.Run(string(test.purpose), func(t *testing.T) {
			f := &fakeSMTP{}
			m, _ := f.mailer(t, nil)
			msg := testMessage(test.purpose)
			msg.Subject, msg.Body, msg.Link = "Invitation from A\r\nBcc: other@example.org", "Open evil.example now", link
			received, text := send(t, m, f, msg)
			if _, ok := received.Header["Bcc"]; ok {
				t.Error("the supplied subject added a header")
			}
			if subject, err := new(mime.WordDecoder).DecodeHeader(received.Header.Get("Subject")); err != nil || subject != test.subject {
				t.Errorf("subject is %q, %v, want %q", subject, err, test.subject)
			}
			if text != test.text {
				t.Errorf("text is %q, want %q", text, test.text)
			}
		})
	}
}

func TestSMTPTransport(t *testing.T) {
	login := map[string]string{"USER": "mailer", "PASSWORD": testPassword}
	for _, implicit := range []bool{false, true} {
		t.Run(fmt.Sprintf("implicit TLS %t", implicit), func(t *testing.T) {
			f := &fakeSMTP{implicit: implicit}
			m, _ := f.mailer(t, login)
			send(t, m, f, testMessage(accounts.Confirmation))
			if f.login != "\x00mailer\x00"+testPassword {
				t.Errorf("login is %q", f.login)
			}
			if f.plainLogin || f.plainEnvelope {
				t.Error("login or envelope without TLS")
			}
		})
	}
	t.Run("no STARTTLS", func(t *testing.T) {
		f := &fakeSMTP{noStartTLS: true}
		m, failures := f.mailer(t, login)
		if err := m.Send(t.Context(), testMessage(accounts.Confirmation)); err == nil {
			t.Fatal("sent without TLS")
		}
		f.wait(t)
		if !slices.Equal(f.commands, []string{"EHLO"}) {
			t.Errorf("server got %v", f.commands)
		}
		if !strings.HasSuffix(failures.String(), "Stage: TLS.\n") {
			t.Errorf("report is %q", failures)
		}
	})
	t.Run("untrusted certificate", func(t *testing.T) {
		f := &fakeSMTP{}
		m, failures := f.mailer(t, login)
		m.roots = x509.NewCertPool()
		if err := m.Send(t.Context(), testMessage(accounts.Confirmation)); err == nil {
			t.Fatal("sent to an untrusted server")
		}
		f.wait(t)
		if slices.Contains(f.commands, "AUTH") || slices.Contains(f.commands, "MAIL") {
			t.Errorf("server got %v", f.commands)
		}
		if !strings.HasSuffix(failures.String(), "Stage: TLS.\n") {
			t.Errorf("report is %q", failures)
		}
	})
}

func TestSMTPSilentServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	m := newMailer(t, map[string]string{"HOST": host, "PORT": port, "FROM": testSender})
	m.failures = io.Discard
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan struct{})
	go func() {
		defer close(served)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		cancel()
		// Say nothing until the client hangs up.
		_, _ = io.Copy(io.Discard, conn)
		_ = conn.Close()
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-served
	})
	sent := make(chan error, 1)
	go func() { sent <- m.Send(ctx, testMessage(accounts.Confirmation)) }()
	select {
	case err := <-sent:
		if err == nil {
			t.Fatal("a silent server accepted the mail")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Send outlived its context")
	}
}

func TestSMTPFailureLine(t *testing.T) {
	f := &fakeSMTP{rejectRecipient: true}
	m, failures := f.mailer(t, nil)
	err := m.Send(t.Context(), testMessage(accounts.PasswordReset))
	if err == nil {
		t.Fatal("a rejected recipient is no error")
	}
	f.wait(t)
	if f.recipient != "TO:<"+testRecipient+">" {
		t.Fatalf("server got the recipient %q", f.recipient)
	}
	if got := failures.String(); got != "Mail delivery failed. Purpose: password_reset. Stage: send.\n" {
		t.Errorf("report is %q", got)
	}
	for _, private := range []string{testRecipient, testToken, "550"} {
		if strings.Contains(err.Error()+failures.String(), private) {
			t.Errorf("failure holds %q", private)
		}
	}
}
