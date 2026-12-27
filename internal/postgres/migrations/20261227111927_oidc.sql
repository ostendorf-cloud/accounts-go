-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.oidc_identities') IS NOT NULL
       OR to_regclass('public.oidc_attempts') IS NOT NULL THEN
        RAISE EXCEPTION 'oidc tables already exist';
    END IF;
    IF to_regnamespace('accounts_go_oidc_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_oidc_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go oidc rollback' THEN
            RAISE EXCEPTION 'oidc rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_oidc_rollback.oidc_identities SET SCHEMA public;
        ALTER TABLE accounts_go_oidc_rollback.oidc_attempts SET SCHEMA public;
        DROP SCHEMA accounts_go_oidc_rollback;
    ELSIF to_regclass('public.oidc_account_idx') IS NOT NULL
       OR to_regclass('public.oidc_attempt_account_idx') IS NOT NULL
       OR to_regclass('public.oidc_session_idx') IS NOT NULL
       OR to_regclass('public.oidc_expiry_idx') IS NOT NULL THEN
        RAISE EXCEPTION 'oidc index name taken';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.oidc_identities (
    issuer text COLLATE "C" NOT NULL CHECK (btrim(issuer)<>''),
    subject text COLLATE "C" NOT NULL CHECK (btrim(subject)<>''),
    account_id uuid NOT NULL REFERENCES public.accounts(id),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (issuer,subject)
);
CREATE INDEX IF NOT EXISTS oidc_account_idx ON public.oidc_identities(account_id);

CREATE TABLE IF NOT EXISTS public.oidc_attempts (
    state_hash bytea PRIMARY KEY CHECK (octet_length(state_hash)=32),
    browser_hash bytea NOT NULL CHECK (octet_length(browser_hash)=32),
    nonce_hash bytea NOT NULL CHECK (octet_length(nonce_hash)=32),
    provider_id text NOT NULL CHECK (btrim(provider_id)<>''),
    issuer text NOT NULL CHECK (btrim(issuer)<>''),
    client_id text NOT NULL CHECK (btrim(client_id)<>''),
    redirect_uri text NOT NULL CHECK (btrim(redirect_uri)<>''),
    config_hash bytea NOT NULL CHECK (octet_length(config_hash)=32),
    kind text NOT NULL CHECK (kind IN ('login','link')),
    method text NOT NULL CHECK (method IN ('apple','S256')),
    verifier text,
    CHECK ((method='apple')=(issuer='https://appleid.apple.com')),
    CHECK ((method='apple' AND verifier IS NULL) OR
           (method='S256' AND verifier IS NOT NULL AND btrim(verifier)<>'')),
    account_id uuid REFERENCES public.accounts(id),
    session_id uuid REFERENCES public.sessions(id),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at>created_at AND expires_at<=created_at+interval '5 minutes'),
    CHECK ((kind='link')=(account_id IS NOT NULL) AND (kind='link')=(session_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS oidc_attempt_account_idx ON public.oidc_attempts(account_id);
CREATE INDEX IF NOT EXISTS oidc_session_idx ON public.oidc_attempts(session_id);
CREATE INDEX IF NOT EXISTS oidc_expiry_idx ON public.oidc_attempts(expires_at);

-- +goose Down
CREATE SCHEMA accounts_go_oidc_rollback;
COMMENT ON SCHEMA accounts_go_oidc_rollback IS 'accounts-go oidc rollback';
REVOKE ALL ON SCHEMA accounts_go_oidc_rollback FROM PUBLIC;
ALTER TABLE public.oidc_identities SET SCHEMA accounts_go_oidc_rollback;
ALTER TABLE public.oidc_attempts SET SCHEMA accounts_go_oidc_rollback;
