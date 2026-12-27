-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('accounts_go_rollback.accounts') IS NOT NULL THEN
        ALTER TABLE accounts_go_rollback.accounts SET SCHEMA public;
        ALTER TABLE accounts_go_rollback.sessions SET SCHEMA public;
        DROP SCHEMA accounts_go_rollback;
    ELSIF to_regclass('public.accounts') IS NOT NULL OR to_regclass('public.sessions') IS NOT NULL THEN
        RAISE EXCEPTION 'accounts tables already exist';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.accounts (
    id uuid PRIMARY KEY,
    email text NOT NULL CHECK (btrim(email) <> ''),
    email_key text NOT NULL UNIQUE CHECK (btrim(email_key) <> ''),
    password_hash text,
    email_verified_at timestamptz,
    deleted_at timestamptz,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS public.sessions (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES public.accounts(id),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    csrf_hash bytea NOT NULL CHECK (octet_length(csrf_hash) = 32),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    revoked_at timestamptz,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS sessions_account_id_idx ON public.sessions(account_id);

-- +goose Down
CREATE SCHEMA accounts_go_rollback;
REVOKE ALL ON SCHEMA accounts_go_rollback FROM PUBLIC;
ALTER TABLE public.sessions SET SCHEMA accounts_go_rollback;
ALTER TABLE public.accounts SET SCHEMA accounts_go_rollback;
