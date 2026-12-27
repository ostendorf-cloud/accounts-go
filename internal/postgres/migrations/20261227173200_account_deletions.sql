-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.account_deletions') IS NOT NULL OR to_regclass('public.deletion_challenges') IS NOT NULL THEN
        RAISE EXCEPTION 'account_deletions table already exists';
    END IF;
    IF to_regnamespace('accounts_go_account_deletions_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_account_deletions_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go account_deletions rollback' THEN
            RAISE EXCEPTION 'account_deletions rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_account_deletions_rollback.account_deletions SET SCHEMA public;
        ALTER TABLE accounts_go_account_deletions_rollback.deletion_challenges SET SCHEMA public;
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.account_deletions (
    account_id uuid PRIMARY KEY,
    requested_at timestamptz NOT NULL,
    completed_at timestamptz CHECK (completed_at >= requested_at)
);
CREATE INDEX IF NOT EXISTS account_deletions_pending_idx
ON public.account_deletions(requested_at, account_id) WHERE completed_at IS NULL;

CREATE TABLE IF NOT EXISTS public.deletion_challenges (
    challenge_hash bytea PRIMARY KEY CHECK (octet_length(challenge_hash)=32),
    account_id uuid NOT NULL REFERENCES public.accounts(id),
    session_id uuid NOT NULL REFERENCES public.sessions(id),
    credential_digest bytea NOT NULL CHECK (octet_length(credential_digest)=32),
    verified boolean NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS deletion_challenges_account_idx ON public.deletion_challenges(account_id);
CREATE INDEX IF NOT EXISTS deletion_challenges_session_idx ON public.deletion_challenges(session_id);
CREATE INDEX IF NOT EXISTS deletion_challenges_expiry_idx ON public.deletion_challenges(expires_at);

ALTER TABLE public.passkey_ceremonies
    DROP CONSTRAINT passkey_ceremonies_kind_check,
    DROP CONSTRAINT passkey_ceremonies_check1,
    ADD CONSTRAINT passkey_ceremonies_kind_check CHECK (kind IN ('login','register','deletion')),
    ADD CONSTRAINT passkey_ceremonies_check1 CHECK ((kind<>'login')=(account_id IS NOT NULL) AND (kind<>'login')=(session_id IS NOT NULL));

ALTER TABLE public.oidc_attempts
    DROP CONSTRAINT oidc_attempts_kind_check,
    DROP CONSTRAINT oidc_attempts_check3,
    ADD CONSTRAINT oidc_attempts_kind_check CHECK (kind IN ('login','link','deletion')),
    ADD CONSTRAINT oidc_attempts_check3 CHECK ((kind<>'login')=(account_id IS NOT NULL) AND (kind<>'login')=(session_id IS NOT NULL));

-- +goose StatementBegin
DO $$
BEGIN
    IF to_regnamespace('accounts_go_account_deletions_rollback') IS NOT NULL THEN
        INSERT INTO public.passkey_ceremonies TABLE accounts_go_account_deletions_rollback.passkey_ceremonies;
        INSERT INTO public.oidc_attempts TABLE accounts_go_account_deletions_rollback.oidc_attempts;
        DROP TABLE accounts_go_account_deletions_rollback.passkey_ceremonies, accounts_go_account_deletions_rollback.oidc_attempts;
        DROP SCHEMA accounts_go_account_deletions_rollback;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
CREATE SCHEMA accounts_go_account_deletions_rollback;
COMMENT ON SCHEMA accounts_go_account_deletions_rollback IS 'accounts-go account_deletions rollback';
REVOKE ALL ON SCHEMA accounts_go_account_deletions_rollback FROM PUBLIC;
ALTER TABLE public.account_deletions SET SCHEMA accounts_go_account_deletions_rollback;
ALTER TABLE public.deletion_challenges SET SCHEMA accounts_go_account_deletions_rollback;

CREATE TABLE accounts_go_account_deletions_rollback.passkey_ceremonies AS
TABLE public.passkey_ceremonies WITH NO DATA;
WITH moved AS (DELETE FROM public.passkey_ceremonies WHERE kind='deletion' RETURNING *)
INSERT INTO accounts_go_account_deletions_rollback.passkey_ceremonies TABLE moved;

ALTER TABLE public.passkey_ceremonies
    DROP CONSTRAINT passkey_ceremonies_kind_check,
    DROP CONSTRAINT passkey_ceremonies_check1,
    ADD CONSTRAINT passkey_ceremonies_kind_check CHECK (kind IN ('register','login')),
    ADD CONSTRAINT passkey_ceremonies_check1 CHECK ((kind='register')=(account_id IS NOT NULL) AND (kind='register')=(session_id IS NOT NULL));

CREATE TABLE accounts_go_account_deletions_rollback.oidc_attempts AS
TABLE public.oidc_attempts WITH NO DATA;
WITH moved AS (DELETE FROM public.oidc_attempts WHERE kind='deletion' RETURNING *)
INSERT INTO accounts_go_account_deletions_rollback.oidc_attempts TABLE moved;

ALTER TABLE public.oidc_attempts
    DROP CONSTRAINT oidc_attempts_kind_check,
    DROP CONSTRAINT oidc_attempts_check3,
    ADD CONSTRAINT oidc_attempts_kind_check CHECK (kind IN ('login','link')),
    ADD CONSTRAINT oidc_attempts_check3 CHECK ((kind='link')=(account_id IS NOT NULL) AND (kind='link')=(session_id IS NOT NULL));
