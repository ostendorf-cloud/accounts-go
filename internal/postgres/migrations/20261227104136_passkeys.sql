-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.passkey_credentials') IS NOT NULL
       OR to_regclass('public.passkey_ceremonies') IS NOT NULL THEN
        RAISE EXCEPTION 'passkey tables already exist';
    END IF;
    IF to_regnamespace('accounts_go_passkey_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_passkey_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go passkey rollback' THEN
            RAISE EXCEPTION 'passkey rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_passkey_rollback.passkey_credentials SET SCHEMA public;
        ALTER TABLE accounts_go_passkey_rollback.passkey_ceremonies SET SCHEMA public;
        DROP SCHEMA accounts_go_passkey_rollback;
    ELSIF to_regclass('public.passkey_account_idx') IS NOT NULL
       OR to_regclass('public.passkey_ceremony_account_idx') IS NOT NULL
       OR to_regclass('public.passkey_session_idx') IS NOT NULL
       OR to_regclass('public.passkey_expiry_idx') IS NOT NULL THEN
        RAISE EXCEPTION 'passkey index name taken';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.passkey_credentials (
    credential_id bytea PRIMARY KEY CHECK (octet_length(credential_id)>0),
    account_id uuid NOT NULL REFERENCES public.accounts(id),
    public_key bytea NOT NULL CHECK (octet_length(public_key)>0),
    sign_count bigint NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    transports text[] NOT NULL,
    aaguid bytea NOT NULL CHECK (octet_length(aaguid)=16),
    backup_eligible boolean NOT NULL,
    backup_state boolean NOT NULL,
    uv_initialized boolean NOT NULL,
    attestation_type text NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS passkey_account_idx ON public.passkey_credentials(account_id);

CREATE TABLE IF NOT EXISTS public.passkey_ceremonies (
    browser_hash bytea PRIMARY KEY CHECK (octet_length(browser_hash)=32),
    kind text NOT NULL CHECK (kind IN ('register','login')),
    rp_id text NOT NULL CHECK (btrim(rp_id)<>''),
    origin text NOT NULL CHECK (btrim(origin)<>''),
    account_id uuid REFERENCES public.accounts(id),
    session_id uuid REFERENCES public.sessions(id),
    session_data jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at>created_at AND expires_at<=created_at+interval '5 minutes'),
    CHECK ((kind='register')=(account_id IS NOT NULL) AND (kind='register')=(session_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS passkey_ceremony_account_idx ON public.passkey_ceremonies(account_id);
CREATE INDEX IF NOT EXISTS passkey_session_idx ON public.passkey_ceremonies(session_id);
CREATE INDEX IF NOT EXISTS passkey_expiry_idx ON public.passkey_ceremonies(expires_at);

-- +goose Down
CREATE SCHEMA accounts_go_passkey_rollback;
COMMENT ON SCHEMA accounts_go_passkey_rollback IS 'accounts-go passkey rollback';
REVOKE ALL ON SCHEMA accounts_go_passkey_rollback FROM PUBLIC;
ALTER TABLE public.passkey_credentials SET SCHEMA accounts_go_passkey_rollback;
ALTER TABLE public.passkey_ceremonies SET SCHEMA accounts_go_passkey_rollback;
