-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.microsoft_identity_imports') IS NOT NULL
       OR to_regclass('public.microsoft_identity_imports_account_idx') IS NOT NULL
       OR to_regclass('public.microsoft_identity_imports_pkey') IS NOT NULL
       OR to_regclass('public.microsoft_identity_imports_client_id_subject_key') IS NOT NULL
       OR to_regclass('public.microsoft_identity_imports_challenge_id_key') IS NOT NULL THEN
        RAISE EXCEPTION 'Microsoft identity imports table already exists';
    END IF;
    IF to_regnamespace('accounts_go_microsoft_identity_imports_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_microsoft_identity_imports_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go Microsoft identity imports rollback' THEN
            RAISE EXCEPTION 'Microsoft identity imports rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_microsoft_identity_imports_rollback.microsoft_identity_imports SET SCHEMA public;
        DROP SCHEMA accounts_go_microsoft_identity_imports_rollback;
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.microsoft_identity_imports (
    id uuid PRIMARY KEY CHECK (substring(id::text,15,1)='7' AND substring(id::text,20,1) IN ('8','9','a','b')),
    account_id uuid NOT NULL REFERENCES public.accounts(id) ON DELETE CASCADE,
    client_id text COLLATE "C" NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    subject text COLLATE "C" NOT NULL CHECK (subject ~ '[^[:space:]]'),
    email text CHECK (email ~ '[^[:space:]]'),
    linked_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    issuer text CHECK (issuer ~ '^https://login[.]microsoftonline[.]com/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/v2[.]0$'
        AND issuer <> 'https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0'),
    challenge_id uuid UNIQUE REFERENCES public.totp_challenges(id),
    UNIQUE (client_id,subject),
    CHECK ((issuer IS NULL)=(challenge_id IS NULL))
);
CREATE INDEX IF NOT EXISTS microsoft_identity_imports_account_idx ON public.microsoft_identity_imports(account_id);

-- +goose Down
CREATE SCHEMA accounts_go_microsoft_identity_imports_rollback;
COMMENT ON SCHEMA accounts_go_microsoft_identity_imports_rollback IS 'accounts-go Microsoft identity imports rollback';
REVOKE ALL ON SCHEMA accounts_go_microsoft_identity_imports_rollback FROM PUBLIC;
ALTER TABLE public.microsoft_identity_imports SET SCHEMA accounts_go_microsoft_identity_imports_rollback;
