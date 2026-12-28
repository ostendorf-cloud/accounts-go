-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.oidc_returns') IS NOT NULL
       OR to_regclass('public.oidc_returns_account_idx') IS NOT NULL
       OR to_regclass('public.oidc_returns_session_idx') IS NOT NULL
       OR to_regclass('public.oidc_returns_expiry_idx') IS NOT NULL
       OR to_regclass('public.oidc_returns_pkey') IS NOT NULL
       OR to_regclass('public.oidc_returns_state_hash_key') IS NOT NULL THEN
        RAISE EXCEPTION 'OIDC returns table already exists';
    END IF;
    IF to_regnamespace('accounts_go_oidc_returns_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_oidc_returns_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go OIDC returns rollback' THEN
            RAISE EXCEPTION 'OIDC returns rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_oidc_returns_rollback.oidc_returns SET SCHEMA public;
        DROP SCHEMA accounts_go_oidc_returns_rollback;
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.oidc_returns (
    id uuid PRIMARY KEY,
    state_hash bytea NOT NULL UNIQUE CHECK (octet_length(state_hash)=32),
    browser_hash bytea NOT NULL CHECK (octet_length(browser_hash)=32),
    config_hash bytea NOT NULL CHECK (octet_length(config_hash)=32),
    session_hash bytea CHECK (octet_length(session_hash)=32),
    provider_id text NOT NULL CHECK (provider_id<>''),
    landing_path text NOT NULL CHECK (landing_path LIKE '/%'),
    kind text NOT NULL CHECK (kind IN ('login','link','credential','deletion')),
    phase text NOT NULL CHECK (phase IN ('pending','verifying','ready','refused','failed')),
    operation text CHECK (operation IN ('register_passkey','remove_passkey','link_oidc','unlink_oidc',
        'change_password','setup_totp','disable_totp','regenerate_codes','create_api_key')),
    account_id uuid REFERENCES public.accounts(id) ON DELETE CASCADE,
    session_id uuid REFERENCES public.sessions(id) ON DELETE CASCADE,
    issuer text CHECK (issuer<>''),
    subject text CHECK (subject<>''),
    email text CHECK (email<>''),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deadline timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK ((kind='credential')=(operation IS NOT NULL)),
    CHECK ((kind<>'login')=(account_id IS NOT NULL) AND (kind<>'login')=(session_id IS NOT NULL)),
    CHECK (kind='login' OR session_hash IS NOT NULL),
    CHECK ((phase='ready')=(issuer IS NOT NULL) AND (phase='ready')=(subject IS NOT NULL)),
    CHECK (phase='ready' OR email IS NULL),
    CHECK (created_at<=updated_at AND updated_at<expires_at AND expires_at<=deadline
        AND deadline<=created_at+interval '5 minutes'),
    CHECK (CASE WHEN phase IN ('pending','verifying') THEN expires_at=deadline
                ELSE expires_at<=updated_at+interval '1 minute' END)
);
CREATE INDEX IF NOT EXISTS oidc_returns_account_idx ON public.oidc_returns(account_id);
CREATE INDEX IF NOT EXISTS oidc_returns_session_idx ON public.oidc_returns(session_id);
CREATE INDEX IF NOT EXISTS oidc_returns_expiry_idx ON public.oidc_returns(expires_at);

-- +goose Down
CREATE SCHEMA accounts_go_oidc_returns_rollback;
COMMENT ON SCHEMA accounts_go_oidc_returns_rollback IS 'accounts-go OIDC returns rollback';
REVOKE ALL ON SCHEMA accounts_go_oidc_returns_rollback FROM PUBLIC;
ALTER TABLE public.oidc_returns SET SCHEMA accounts_go_oidc_returns_rollback;
