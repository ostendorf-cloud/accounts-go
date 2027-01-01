-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.email_passkey_policies') IS NOT NULL
       OR to_regclass('public.email_passkey_selections') IS NOT NULL
       OR to_regclass('public.email_passkey_selections_account_id_idx') IS NOT NULL
       OR to_regclass('public.email_passkey_codes') IS NOT NULL
       OR to_regclass('public.email_passkey_codes_account_id_idx') IS NOT NULL
       OR to_regclass('public.email_passkey_challenges') IS NOT NULL
       OR to_regclass('public.email_passkey_challenges_account_id_idx') IS NOT NULL
       OR to_regclass('public.email_passkey_challenges_expires_at_idx') IS NOT NULL
       OR to_regclass('public.email_passkey_challenges_session_id_idx') IS NOT NULL
       OR to_regclass('public.email_passkey_challenges_enrollment_id_idx') IS NOT NULL THEN
        RAISE EXCEPTION 'email passkey relation already exists';
    END IF;
    IF to_regnamespace('accounts_go_email_passkeys_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_email_passkeys_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go email passkeys rollback' THEN
            RAISE EXCEPTION 'email passkey rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_email_passkeys_rollback.email_passkey_policies SET SCHEMA public;
        ALTER TABLE accounts_go_email_passkeys_rollback.email_passkey_selections SET SCHEMA public;
        ALTER TABLE accounts_go_email_passkeys_rollback.email_passkey_codes SET SCHEMA public;
        ALTER TABLE accounts_go_email_passkeys_rollback.email_passkey_challenges SET SCHEMA public;
        DROP SCHEMA accounts_go_email_passkeys_rollback;
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.email_passkey_policies (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL UNIQUE REFERENCES public.accounts(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS public.email_passkey_selections (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES public.accounts(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    credential_id bytea NOT NULL UNIQUE REFERENCES public.passkey_credentials(credential_id) CHECK (octet_length(credential_id)>0),
    FOREIGN KEY (account_id) REFERENCES public.email_passkey_policies(account_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS email_passkey_selections_account_id_idx ON public.email_passkey_selections(account_id);

CREATE TABLE IF NOT EXISTS public.email_passkey_codes (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES public.accounts(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    code_hash bytea NOT NULL UNIQUE CHECK (octet_length(code_hash)=32),
    consumed_at timestamptz,
    FOREIGN KEY (account_id) REFERENCES public.email_passkey_policies(account_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS email_passkey_codes_account_id_idx ON public.email_passkey_codes(account_id);

CREATE TABLE IF NOT EXISTS public.email_passkey_challenges (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES public.accounts(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    challenge_hash bytea NOT NULL UNIQUE CHECK (octet_length(challenge_hash)=32),
    stage text NOT NULL CHECK (stage IN ('selection','login','registration','replacement')),
    expires_at timestamptz NOT NULL CHECK (expires_at>created_at),
    session_id uuid REFERENCES public.sessions(id) ON DELETE CASCADE,
    email_binding bytea CHECK (octet_length(email_binding)=32),
    enrollment_id uuid REFERENCES public.totp_enrollments(id) ON DELETE CASCADE,
    target bytea CHECK (octet_length(target)>0),
    browser_hash bytea UNIQUE CHECK (octet_length(browser_hash)=32),
    ceremony jsonb,
    invited boolean NOT NULL DEFAULT false,
    CHECK ((stage='selection')=(session_id IS NOT NULL)),
    CHECK ((stage='selection')=(email_binding IS NULL)),
    CHECK (stage<>'selection' OR (enrollment_id IS NULL AND NOT invited)),
    CHECK ((stage IN ('selection','replacement'))=(target IS NOT NULL)),
    CHECK (browser_hash IS NULL OR ceremony IS NOT NULL),
    CHECK (stage='login' OR ceremony IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS email_passkey_challenges_account_id_idx ON public.email_passkey_challenges(account_id);
CREATE INDEX IF NOT EXISTS email_passkey_challenges_expires_at_idx ON public.email_passkey_challenges(expires_at);
CREATE INDEX IF NOT EXISTS email_passkey_challenges_session_id_idx ON public.email_passkey_challenges(session_id);
CREATE INDEX IF NOT EXISTS email_passkey_challenges_enrollment_id_idx ON public.email_passkey_challenges(enrollment_id);

-- +goose Down
CREATE SCHEMA accounts_go_email_passkeys_rollback;
COMMENT ON SCHEMA accounts_go_email_passkeys_rollback IS 'accounts-go email passkeys rollback';
REVOKE ALL ON SCHEMA accounts_go_email_passkeys_rollback FROM PUBLIC;
ALTER TABLE public.email_passkey_policies SET SCHEMA accounts_go_email_passkeys_rollback;
ALTER TABLE public.email_passkey_selections SET SCHEMA accounts_go_email_passkeys_rollback;
ALTER TABLE public.email_passkey_codes SET SCHEMA accounts_go_email_passkeys_rollback;
ALTER TABLE public.email_passkey_challenges SET SCHEMA accounts_go_email_passkeys_rollback;
