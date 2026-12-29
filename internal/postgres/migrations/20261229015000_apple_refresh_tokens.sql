-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regnamespace('accounts_go_apple_tokens_rollback') IS NOT NULL AND
       obj_description(to_regnamespace('accounts_go_apple_tokens_rollback'),'pg_namespace')
       IS DISTINCT FROM 'accounts-go apple tokens rollback' THEN
        RAISE EXCEPTION 'apple tokens rollback schema already exists';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE public.apple_refresh_tokens (
    id uuid PRIMARY KEY,
    -- No cascade. Even an older worker must fail before losing a token.
    -- An identity can be unlinked while its token remains.
    account_id uuid NOT NULL REFERENCES public.accounts(id),
    client_id text NOT NULL CHECK (client_id <> ''),
    subject text NOT NULL CHECK (subject <> ''),
    key_version text NOT NULL CHECK (key_version <> ''),
    secret_ciphertext bytea NOT NULL CHECK (octet_length(secret_ciphertext) BETWEEN 29 AND 4124),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL CHECK (updated_at >= created_at),
    UNIQUE (client_id, subject)
);
CREATE INDEX apple_refresh_tokens_account_idx ON public.apple_refresh_tokens(account_id);

ALTER TABLE public.oidc_returns
    ADD COLUMN refresh_key_version text,
    ADD COLUMN refresh_ciphertext bytea,
    ADD CONSTRAINT refresh_pair CHECK ((refresh_key_version IS NULL) = (refresh_ciphertext IS NULL)) NOT VALID,
    ADD CONSTRAINT refresh_ready CHECK (refresh_key_version IS NULL OR phase='ready') NOT VALID,
    ADD CONSTRAINT refresh_size CHECK (refresh_key_version <> '' AND octet_length(refresh_ciphertext) BETWEEN 29 AND 4124) NOT VALID;
ALTER TABLE public.oidc_returns VALIDATE CONSTRAINT refresh_pair,
    VALIDATE CONSTRAINT refresh_ready, VALIDATE CONSTRAINT refresh_size;

-- +goose StatementBegin
DO $$
BEGIN
    IF to_regnamespace('accounts_go_apple_tokens_rollback') IS NOT NULL THEN
        DROP TABLE public.apple_refresh_tokens;
        ALTER TABLE accounts_go_apple_tokens_rollback.apple_refresh_tokens SET SCHEMA public;
        UPDATE public.oidc_returns r SET refresh_key_version=b.refresh_key_version,
            refresh_ciphertext=b.refresh_ciphertext
        FROM accounts_go_apple_tokens_rollback.oidc_returns b WHERE r.id=b.id;
        DROP TABLE accounts_go_apple_tokens_rollback.oidc_returns;
        DROP SCHEMA accounts_go_apple_tokens_rollback;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
CREATE SCHEMA accounts_go_apple_tokens_rollback;
COMMENT ON SCHEMA accounts_go_apple_tokens_rollback IS 'accounts-go apple tokens rollback';
REVOKE ALL ON SCHEMA accounts_go_apple_tokens_rollback FROM PUBLIC;
ALTER TABLE public.apple_refresh_tokens SET SCHEMA accounts_go_apple_tokens_rollback;
CREATE TABLE accounts_go_apple_tokens_rollback.oidc_returns AS
    SELECT id, refresh_key_version, refresh_ciphertext FROM public.oidc_returns
    WHERE refresh_ciphertext IS NOT NULL;
ALTER TABLE public.oidc_returns DROP CONSTRAINT refresh_pair, DROP CONSTRAINT refresh_ready,
    DROP CONSTRAINT refresh_size, DROP COLUMN refresh_key_version, DROP COLUMN refresh_ciphertext;
