-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.totp_enrollments') IS NOT NULL
       OR to_regclass('public.totp_recovery_codes') IS NOT NULL
       OR to_regclass('public.totp_challenges') IS NOT NULL THEN
        RAISE EXCEPTION 'TOTP tables already exist';
    END IF;
    IF to_regnamespace('accounts_go_totp_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_totp_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go TOTP rollback' THEN
            RAISE EXCEPTION 'TOTP rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_totp_rollback.totp_enrollments SET SCHEMA public;
        ALTER TABLE accounts_go_totp_rollback.totp_recovery_codes SET SCHEMA public;
        ALTER TABLE accounts_go_totp_rollback.totp_challenges SET SCHEMA public;
        DROP SCHEMA accounts_go_totp_rollback;
    ELSIF to_regclass('public.totp_current_idx') IS NOT NULL
       OR to_regclass('public.totp_account_idx') IS NOT NULL
       OR to_regclass('public.totp_session_idx') IS NOT NULL
       OR to_regclass('public.totp_challenge_enrollment_idx') IS NOT NULL THEN
        RAISE EXCEPTION 'TOTP index name taken';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.totp_enrollments (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES public.accounts(id),
    session_id uuid REFERENCES public.sessions(id),
    key_version text NOT NULL CHECK (btrim(key_version) <> ''),
    secret_ciphertext bytea NOT NULL CHECK (octet_length(secret_ciphertext) = 48),
    pending_expires_at timestamptz NOT NULL CHECK (pending_expires_at > created_at),
    confirmed_at timestamptz,
    retired_at timestamptz,
    last_used_step bigint NOT NULL DEFAULT 0 CHECK (last_used_step >= 0),
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    locked_until timestamptz,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK (confirmed_at IS NOT NULL OR retired_at IS NOT NULL OR session_id IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS totp_current_idx ON public.totp_enrollments(account_id) WHERE retired_at IS NULL;
CREATE INDEX IF NOT EXISTS totp_account_idx ON public.totp_enrollments(account_id);
CREATE INDEX IF NOT EXISTS totp_session_idx ON public.totp_enrollments(session_id);

CREATE TABLE IF NOT EXISTS public.totp_recovery_codes (
    id uuid PRIMARY KEY,
    enrollment_id uuid NOT NULL REFERENCES public.totp_enrollments(id),
    code_hash bytea NOT NULL CHECK (octet_length(code_hash) = 32),
    used_at timestamptz,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    UNIQUE (enrollment_id, code_hash)
);

CREATE TABLE IF NOT EXISTS public.totp_challenges (
    id uuid PRIMARY KEY,
    enrollment_id uuid NOT NULL REFERENCES public.totp_enrollments(id),
    challenge_hash bytea NOT NULL UNIQUE CHECK (octet_length(challenge_hash) = 32),
    password_digest bytea NOT NULL CHECK (octet_length(password_digest) = 32),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    consumed_at timestamptz,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS totp_challenge_enrollment_idx ON public.totp_challenges(enrollment_id);

-- +goose Down
CREATE SCHEMA accounts_go_totp_rollback;
COMMENT ON SCHEMA accounts_go_totp_rollback IS 'accounts-go TOTP rollback';
REVOKE ALL ON SCHEMA accounts_go_totp_rollback FROM PUBLIC;
ALTER TABLE public.totp_recovery_codes SET SCHEMA accounts_go_totp_rollback;
ALTER TABLE public.totp_challenges SET SCHEMA accounts_go_totp_rollback;
ALTER TABLE public.totp_enrollments SET SCHEMA accounts_go_totp_rollback;
