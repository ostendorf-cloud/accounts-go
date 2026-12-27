-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.credential_authorizations') IS NOT NULL THEN
        RAISE EXCEPTION 'credential_authorizations table already exists';
    END IF;
    IF to_regnamespace('accounts_go_credential_authorizations_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_credential_authorizations_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go credential_authorizations rollback' THEN
            RAISE EXCEPTION 'credential_authorizations rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_credential_authorizations_rollback.credential_authorizations SET SCHEMA public;
    ELSIF to_regclass('public.authorization_session_idx') IS NOT NULL
       OR to_regclass('public.authorization_account_idx') IS NOT NULL
       OR to_regclass('public.authorization_expiry_idx') IS NOT NULL
       OR to_regclass('public.authorization_setup_idx') IS NOT NULL
       OR to_regclass('public.authorization_login_idx') IS NOT NULL THEN
        RAISE EXCEPTION 'authorization index name taken';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.credential_authorizations (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES public.accounts(id),
    session_id uuid NOT NULL REFERENCES public.sessions(id),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    stage text NOT NULL CHECK (stage IN ('session','start','challenge','authorized','throttle')),
    operation text NOT NULL CHECK (operation IN ('session','register_passkey','remove_passkey','link_oidc',
        'unlink_oidc','change_password','setup_totp','disable_totp','regenerate_codes','create_api_key')),
    binding bytea UNIQUE CHECK (octet_length(binding)=32),
    credential_digest bytea CHECK (octet_length(credential_digest)=32),
    verified boolean,
    key_version text CHECK (btrim(key_version)<>''),
    secret_ciphertext bytea CHECK (octet_length(secret_ciphertext)=48),
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts>=0),
    locked_until timestamptz,
    CHECK ((stage='session')=(operation='session') AND (stage='session')=(binding IS NULL)),
    CHECK (stage<>'authorized' OR operation IN ('register_passkey','link_oidc','setup_totp')),
    CHECK ((credential_digest IS NULL)=(verified IS NULL)),
    CHECK (stage<>'challenge' OR credential_digest IS NOT NULL),
    CHECK (stage IN ('challenge','authorized') OR credential_digest IS NULL),
    CHECK ((stage='authorized' AND operation='setup_totp')=(key_version IS NOT NULL)
        AND (key_version IS NULL)=(secret_ciphertext IS NULL)),
    CHECK (stage<>'throttle' OR (operation='setup_totp' AND failed_attempts>0 AND credential_digest IS NULL)),
    CHECK (key_version IS NOT NULL OR stage='throttle' OR (failed_attempts=0 AND locked_until IS NULL))
);
CREATE INDEX IF NOT EXISTS authorization_session_idx ON public.credential_authorizations(session_id);
CREATE INDEX IF NOT EXISTS authorization_account_idx ON public.credential_authorizations(account_id);
CREATE INDEX IF NOT EXISTS authorization_expiry_idx ON public.credential_authorizations(expires_at);
CREATE UNIQUE INDEX IF NOT EXISTS authorization_setup_idx ON public.credential_authorizations(account_id) WHERE key_version IS NOT NULL OR stage='throttle';
CREATE UNIQUE INDEX IF NOT EXISTS authorization_login_idx ON public.credential_authorizations(session_id) WHERE stage='session';

ALTER TABLE public.passkey_ceremonies
    DROP CONSTRAINT passkey_ceremonies_kind_check,
    ADD CONSTRAINT passkey_ceremonies_kind_check CHECK (kind IN ('login','register','deletion','credential')) NOT VALID;
ALTER TABLE public.passkey_ceremonies VALIDATE CONSTRAINT passkey_ceremonies_kind_check;

ALTER TABLE public.oidc_attempts
    DROP CONSTRAINT oidc_attempts_kind_check,
    ADD CONSTRAINT oidc_attempts_kind_check CHECK (kind IN ('login','link','deletion','credential')) NOT VALID;
ALTER TABLE public.oidc_attempts VALIDATE CONSTRAINT oidc_attempts_kind_check;

-- +goose StatementBegin
DO $$
BEGIN
    IF to_regnamespace('accounts_go_credential_authorizations_rollback') IS NOT NULL THEN
        INSERT INTO public.passkey_ceremonies TABLE accounts_go_credential_authorizations_rollback.passkey_ceremonies;
        INSERT INTO public.oidc_attempts TABLE accounts_go_credential_authorizations_rollback.oidc_attempts;
        DROP TABLE accounts_go_credential_authorizations_rollback.passkey_ceremonies, accounts_go_credential_authorizations_rollback.oidc_attempts;
        DROP SCHEMA accounts_go_credential_authorizations_rollback;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
CREATE SCHEMA accounts_go_credential_authorizations_rollback;
COMMENT ON SCHEMA accounts_go_credential_authorizations_rollback IS 'accounts-go credential_authorizations rollback';
REVOKE ALL ON SCHEMA accounts_go_credential_authorizations_rollback FROM PUBLIC;
ALTER TABLE public.credential_authorizations SET SCHEMA accounts_go_credential_authorizations_rollback;


CREATE TABLE accounts_go_credential_authorizations_rollback.passkey_ceremonies AS
TABLE public.passkey_ceremonies WITH NO DATA;
WITH moved AS (DELETE FROM public.passkey_ceremonies WHERE kind='credential' RETURNING *)
INSERT INTO accounts_go_credential_authorizations_rollback.passkey_ceremonies TABLE moved;

ALTER TABLE public.passkey_ceremonies
    DROP CONSTRAINT passkey_ceremonies_kind_check,
    ADD CONSTRAINT passkey_ceremonies_kind_check CHECK (kind IN ('login','register','deletion')) NOT VALID;
ALTER TABLE public.passkey_ceremonies VALIDATE CONSTRAINT passkey_ceremonies_kind_check;

CREATE TABLE accounts_go_credential_authorizations_rollback.oidc_attempts AS
TABLE public.oidc_attempts WITH NO DATA;
WITH moved AS (DELETE FROM public.oidc_attempts WHERE kind='credential' RETURNING *)
INSERT INTO accounts_go_credential_authorizations_rollback.oidc_attempts TABLE moved;

ALTER TABLE public.oidc_attempts
    DROP CONSTRAINT oidc_attempts_kind_check,
    ADD CONSTRAINT oidc_attempts_kind_check CHECK (kind IN ('login','link','deletion')) NOT VALID;
ALTER TABLE public.oidc_attempts VALIDATE CONSTRAINT oidc_attempts_kind_check;
