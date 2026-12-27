-- SPDX-License-Identifier: Apache-2.0

-- name: CreateAccount :execrows
INSERT INTO public.accounts (id,email,email_key,password_hash,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$5) ON CONFLICT (email_key) DO NOTHING;

-- name: CreateSession :exec
INSERT INTO public.sessions (id,account_id,token_hash,csrf_hash,expires_at,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$6);

-- name: Find :one
SELECT id,email,email_key,password_hash FROM public.accounts
WHERE email_key=$1 AND deleted_at IS NULL;

-- name: LockAccount :one
SELECT id FROM public.accounts WHERE id=$1 AND password_hash=$2 AND deleted_at IS NULL FOR UPDATE;

-- name: Active :one
SELECT a.id,a.email,a.email_key,a.password_hash,s.csrf_hash FROM public.sessions s
JOIN public.accounts a ON a.id=s.account_id
WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>$2 AND a.deleted_at IS NULL;

-- name: LockSession :one
SELECT id FROM public.sessions WHERE account_id=$1 AND token_hash=$2
AND revoked_at IS NULL AND expires_at>$3 FOR UPDATE;

-- name: Revoke :exec
UPDATE public.sessions SET revoked_at=sqlc.arg(at_time)::timestamptz,updated_at=sqlc.arg(at_time)
WHERE token_hash=$1 AND revoked_at IS NULL;

-- name: Replace :exec
UPDATE public.accounts SET password_hash=$2,updated_at=$3 WHERE id=$1;

-- name: RevokeAll :exec
UPDATE public.sessions SET revoked_at=sqlc.arg(at_time)::timestamptz,updated_at=sqlc.arg(at_time)
WHERE account_id=$1 AND revoked_at IS NULL;
