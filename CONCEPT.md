# Concept of accounts-go

## Purpose

Give a Go app a password, authenticator and browser session flow that it can mount alongside
its own routes. The app keeps its database and decides who may enter.

## Users

Go developers integrate the library. People using their apps create accounts,
sign in, inspect their current account, sign out and change passwords.

## What it does

A password signup creates an account and a session together. Login checks the
stored password. People who confirm an authenticator also need a fresh
authenticator code or an unused recovery code to start a session. Confirmation
ends other sessions. Turning off the authenticator requires the current
password and a second factor. Logout ends one session. Changing
the password ends all sessions. PostgreSQL stores credentials and session
digests. The app runs migrations explicitly.

## What it does not do

The app controls invitations, tenant membership and authorization because a
valid account alone grants no business permissions. It owns presentation,
language, retention and deployment. Signup proves no mailbox ownership.
The app supplies encryption keys and displays recovery codes.
Passkeys, providers, mail, API keys and account deletion
are [planned](docs/design.md).

## Basics

- An account UUID is stable across changes of address or credentials.
- Apps check admission at signup, login and each authenticated request.
- A session and its CSRF proof use independent random values.
- Credential changes and revocations share one transaction.
- The [HTTP contract](api/openapi.yaml) is relative to the app mount point.
  Compatibility starts at 1.0.0.
