-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.account_mail_tokens') IS NOT NULL THEN
        RAISE EXCEPTION 'mail table already exists';
    END IF;
    IF to_regnamespace('accounts_go_mail_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_mail_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go mail rollback' THEN
            RAISE EXCEPTION 'mail rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_mail_rollback.account_mail_tokens SET SCHEMA public;
        DROP SCHEMA accounts_go_mail_rollback;
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.account_mail_tokens (
    account_id uuid NOT NULL REFERENCES public.accounts(id),
    purpose text NOT NULL CHECK (purpose IN ('confirmation','password_reset')),
    email_key text NOT NULL CHECK (email_key ~ '[^[:space:]]'),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash)=32),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at>created_at),
    PRIMARY KEY (account_id,purpose)
);

-- +goose Down
CREATE SCHEMA accounts_go_mail_rollback;
COMMENT ON SCHEMA accounts_go_mail_rollback IS 'accounts-go mail rollback';
REVOKE ALL ON SCHEMA accounts_go_mail_rollback FROM PUBLIC;
ALTER TABLE public.account_mail_tokens SET SCHEMA accounts_go_mail_rollback;
