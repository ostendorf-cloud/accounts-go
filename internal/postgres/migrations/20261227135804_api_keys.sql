-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.api_keys') IS NOT NULL THEN
        RAISE EXCEPTION 'api_keys table already exists';
    END IF;
    IF to_regnamespace('accounts_go_api_keys_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_api_keys_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go api_keys rollback' THEN
            RAISE EXCEPTION 'api_keys rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_api_keys_rollback.api_keys SET SCHEMA public;
        DROP SCHEMA accounts_go_api_keys_rollback;
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.api_keys (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES public.accounts(id),
    name text NOT NULL CHECK (name ~ '[^[:space:]]'),
    scope text NOT NULL CHECK (scope ~ '[^[:space:]]'),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash)=32),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    last_used_at timestamptz,
    revoked_at timestamptz,
    expires_at timestamptz CHECK (expires_at > created_at)
);
CREATE INDEX IF NOT EXISTS api_keys_account_idx ON public.api_keys(account_id, id);

-- +goose Down
CREATE SCHEMA accounts_go_api_keys_rollback;
COMMENT ON SCHEMA accounts_go_api_keys_rollback IS 'accounts-go api_keys rollback';
REVOKE ALL ON SCHEMA accounts_go_api_keys_rollback FROM PUBLIC;
ALTER TABLE public.api_keys SET SCHEMA accounts_go_api_keys_rollback;
