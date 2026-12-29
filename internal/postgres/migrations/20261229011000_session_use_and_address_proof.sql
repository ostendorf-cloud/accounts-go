-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.invitations_email_idx') IS NOT NULL THEN
        RAISE EXCEPTION 'invitations_email_idx already exists';
    END IF;
    IF to_regnamespace('accounts_go_session_use_rollback') IS NOT NULL
       AND obj_description(to_regnamespace('accounts_go_session_use_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go session use rollback' THEN
        RAISE EXCEPTION 'session use rollback schema already exists';
    END IF;
END $$;
-- +goose StatementEnd

ALTER TABLE public.sessions ADD COLUMN last_used_at timestamptz;
ALTER TABLE public.sessions ADD CONSTRAINT sessions_last_used_at_check
    CHECK (last_used_at >= created_at) NOT VALID;
ALTER TABLE public.sessions VALIDATE CONSTRAINT sessions_last_used_at_check;
ALTER TABLE public.oidc_returns ADD COLUMN email_verified boolean NOT NULL DEFAULT false;
ALTER TABLE public.oidc_returns ADD CONSTRAINT oidc_returns_email_verified_check
    CHECK (NOT email_verified OR email IS NOT NULL) NOT VALID;
ALTER TABLE public.oidc_returns VALIDATE CONSTRAINT oidc_returns_email_verified_check;
CREATE INDEX invitations_email_idx ON public.invitations(email_key,id) WHERE email_key IS NOT NULL;

-- +goose StatementBegin
DO $$
BEGIN
    IF to_regnamespace('accounts_go_session_use_rollback') IS NOT NULL THEN
        UPDATE public.sessions s SET last_used_at=b.last_used_at
        FROM accounts_go_session_use_rollback.sessions b WHERE s.id=b.id;
        UPDATE public.oidc_returns r SET email_verified=true
        FROM accounts_go_session_use_rollback.oidc_returns b WHERE r.id=b.id;
        DROP TABLE accounts_go_session_use_rollback.sessions, accounts_go_session_use_rollback.oidc_returns;
        DROP SCHEMA accounts_go_session_use_rollback;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
CREATE SCHEMA accounts_go_session_use_rollback;
COMMENT ON SCHEMA accounts_go_session_use_rollback IS 'accounts-go session use rollback';
REVOKE ALL ON SCHEMA accounts_go_session_use_rollback FROM PUBLIC;
CREATE TABLE accounts_go_session_use_rollback.sessions AS
    SELECT id,last_used_at FROM public.sessions WHERE last_used_at IS NOT NULL;
CREATE TABLE accounts_go_session_use_rollback.oidc_returns AS
    SELECT id FROM public.oidc_returns WHERE email_verified;
DROP INDEX public.invitations_email_idx;
ALTER TABLE public.sessions DROP CONSTRAINT sessions_last_used_at_check, DROP COLUMN last_used_at;
ALTER TABLE public.oidc_returns DROP CONSTRAINT oidc_returns_email_verified_check, DROP COLUMN email_verified;
