-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.invitations') IS NOT NULL
       OR to_regclass('public.invitation_acceptances') IS NOT NULL
       OR to_regclass('public.invitation_flows') IS NOT NULL
       OR to_regclass('public.invitations_pkey') IS NOT NULL
       OR to_regclass('public.invitations_token_hash_key') IS NOT NULL
       OR to_regclass('public.invitations_confirmation_hash_key') IS NOT NULL
       OR to_regclass('public.invitation_acceptances_pkey') IS NOT NULL
       OR to_regclass('public.invitation_acceptances_invitation_id_account_id_key') IS NOT NULL
       OR to_regclass('public.invitation_flows_pkey') IS NOT NULL
       OR to_regclass('public.invitation_flows_binding_hash_key') IS NOT NULL
       OR to_regclass('public.invitations_issuer_idx') IS NOT NULL
       OR to_regclass('public.invitation_acceptances_account_idx') IS NOT NULL
       OR to_regclass('public.invitation_flows_invitation_idx') IS NOT NULL
       OR to_regclass('public.invitation_flows_expiry_idx') IS NOT NULL THEN
        RAISE EXCEPTION 'Invitation relation already exists';
    END IF;
    IF to_regnamespace('accounts_go_invitations_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_invitations_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go invitations rollback' THEN
            RAISE EXCEPTION 'Invitation rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_invitations_rollback.invitations SET SCHEMA public;
        ALTER TABLE accounts_go_invitations_rollback.invitation_acceptances SET SCHEMA public;
        ALTER TABLE accounts_go_invitations_rollback.invitation_flows SET SCHEMA public;
        DROP SCHEMA accounts_go_invitations_rollback;
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.invitations (
    id uuid PRIMARY KEY CHECK (substring(id::text,15,1)='7' AND substring(id::text,20,1) IN ('8','9','a','b')),
    issuer_id uuid NOT NULL REFERENCES public.accounts(id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash)=32),
    delivery text NOT NULL CHECK (delivery IN ('link','mail')),
    email_key text CHECK (email_key ~ '[^[:space:]]' AND email_key=lower(btrim(email_key))),
    inviter text NOT NULL CHECK (inviter ~ '[^[:space:]]' AND length(inviter)<=100),
    purpose text NOT NULL CHECK (purpose ~ '[^[:space:]]' AND length(purpose)<=100),
    payload json NOT NULL CHECK (octet_length(payload::text)<=2048),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at>created_at),
    revoked_at timestamptz,
    max_uses integer NOT NULL CHECK (max_uses>0),
    uses integer NOT NULL DEFAULT 0 CHECK (uses BETWEEN 0 AND max_uses),
    confirmation_hash bytea UNIQUE CHECK (octet_length(confirmation_hash)=32),
    confirmation_expires_at timestamptz,
    CHECK (delivery='link' OR email_key IS NOT NULL),
    CHECK ((confirmation_hash IS NULL)=(confirmation_expires_at IS NULL)),
    CHECK (confirmation_hash IS NULL OR (delivery='link' AND email_key IS NOT NULL AND confirmation_expires_at<=expires_at))
);
CREATE INDEX IF NOT EXISTS invitations_issuer_idx ON public.invitations(issuer_id,id);

CREATE TABLE IF NOT EXISTS public.invitation_acceptances (
    id uuid PRIMARY KEY CHECK (substring(id::text,15,1)='7' AND substring(id::text,20,1) IN ('8','9','a','b')),
    invitation_id uuid NOT NULL REFERENCES public.invitations(id) ON DELETE CASCADE,
    account_id uuid REFERENCES public.accounts(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    UNIQUE (invitation_id,account_id)
);
CREATE INDEX IF NOT EXISTS invitation_acceptances_account_idx ON public.invitation_acceptances(account_id);

CREATE TABLE IF NOT EXISTS public.invitation_flows (
    id uuid PRIMARY KEY CHECK (substring(id::text,15,1)='7' AND substring(id::text,20,1) IN ('8','9','a','b')),
    invitation_id uuid NOT NULL REFERENCES public.invitations(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('oidc','email','session')),
    binding_hash bytea NOT NULL UNIQUE CHECK (octet_length(binding_hash)=32),
    proof_hash bytea CHECK (octet_length(proof_hash)=32),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at>created_at)
);
CREATE INDEX IF NOT EXISTS invitation_flows_invitation_idx ON public.invitation_flows(invitation_id);
CREATE INDEX IF NOT EXISTS invitation_flows_expiry_idx ON public.invitation_flows(expires_at);

-- +goose Down
CREATE SCHEMA accounts_go_invitations_rollback;
COMMENT ON SCHEMA accounts_go_invitations_rollback IS 'accounts-go invitations rollback';
REVOKE ALL ON SCHEMA accounts_go_invitations_rollback FROM PUBLIC;
ALTER TABLE public.invitation_flows SET SCHEMA accounts_go_invitations_rollback;
ALTER TABLE public.invitation_acceptances SET SCHEMA accounts_go_invitations_rollback;
ALTER TABLE public.invitations SET SCHEMA accounts_go_invitations_rollback;
