-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.oidc_identity_emails') IS NOT NULL THEN
        RAISE EXCEPTION 'identity emails table already exists';
    END IF;
    IF to_regnamespace('accounts_go_identity_emails_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_identity_emails_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go identity emails rollback' THEN
            RAISE EXCEPTION 'identity emails rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_identity_emails_rollback.oidc_identity_emails SET SCHEMA public;
        DROP SCHEMA accounts_go_identity_emails_rollback;
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.oidc_identity_emails (
    id uuid PRIMARY KEY,
    issuer text COLLATE "C" NOT NULL,
    subject text COLLATE "C" NOT NULL,
    email text NOT NULL CHECK (email ~ '[^[:space:]]'),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    UNIQUE (issuer,subject),
    FOREIGN KEY (issuer,subject) REFERENCES public.oidc_identities(issuer,subject) ON DELETE CASCADE
);

-- +goose Down
CREATE SCHEMA accounts_go_identity_emails_rollback;
COMMENT ON SCHEMA accounts_go_identity_emails_rollback IS 'accounts-go identity emails rollback';
REVOKE ALL ON SCHEMA accounts_go_identity_emails_rollback FROM PUBLIC;
ALTER TABLE public.oidc_identity_emails SET SCHEMA accounts_go_identity_emails_rollback;
