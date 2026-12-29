-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.invitations_scope_idx') IS NOT NULL THEN
        RAISE EXCEPTION 'Invitation scope index already exists';
    END IF;
    IF to_regnamespace('accounts_go_scoped_invitations_rollback') IS NOT NULL
       AND obj_description(to_regnamespace('accounts_go_scoped_invitations_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go scoped invitations rollback' THEN
        RAISE EXCEPTION 'Scoped invitation rollback schema already exists';
    END IF;
END $$;
-- +goose StatementEnd

ALTER TABLE public.invitations ADD COLUMN scope text;
ALTER TABLE public.invitations ADD CONSTRAINT invitations_scope_check
    CHECK (scope ~ '[^[:space:]]' AND length(scope)<=100) NOT VALID;
ALTER TABLE public.invitations VALIDATE CONSTRAINT invitations_scope_check;
ALTER TABLE public.invitations ALTER COLUMN issuer_id DROP NOT NULL;
ALTER TABLE public.invitations DROP CONSTRAINT invitations_issuer_id_fkey;
ALTER TABLE public.invitations ADD CONSTRAINT invitations_issuer_id_fkey
    FOREIGN KEY (issuer_id) REFERENCES public.accounts(id) ON DELETE SET NULL NOT VALID;
ALTER TABLE public.invitations VALIDATE CONSTRAINT invitations_issuer_id_fkey;
CREATE INDEX IF NOT EXISTS invitations_scope_idx ON public.invitations(scope,id) WHERE scope IS NOT NULL;

-- An account erased while rolled back leaves its invitation or acceptance without an owner.
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regnamespace('accounts_go_scoped_invitations_rollback') IS NOT NULL THEN
        INSERT INTO public.invitations(id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses,confirmation_hash,confirmation_expires_at,scope)
        SELECT b.id,(SELECT a.id FROM public.accounts a WHERE a.id=b.issuer_id),b.token_hash,b.delivery,b.email_key,b.inviter,b.purpose,b.payload,b.created_at,b.updated_at,b.expires_at,b.revoked_at,b.max_uses,b.uses,b.confirmation_hash,b.confirmation_expires_at,b.scope
        FROM accounts_go_scoped_invitations_rollback.invitations b;
        INSERT INTO public.invitation_acceptances(id,invitation_id,account_id,created_at,updated_at)
        SELECT b.id,b.invitation_id,(SELECT a.id FROM public.accounts a WHERE a.id=b.account_id),b.created_at,b.updated_at
        FROM accounts_go_scoped_invitations_rollback.invitation_acceptances b;
        INSERT INTO public.invitation_flows(id,invitation_id,kind,binding_hash,proof_hash,created_at,updated_at,expires_at)
        SELECT b.id,b.invitation_id,b.kind,b.binding_hash,b.proof_hash,b.created_at,b.updated_at,b.expires_at
        FROM accounts_go_scoped_invitations_rollback.invitation_flows b;
        DROP TABLE accounts_go_scoped_invitations_rollback.invitation_flows;
        DROP TABLE accounts_go_scoped_invitations_rollback.invitation_acceptances;
        DROP TABLE accounts_go_scoped_invitations_rollback.invitations;
        DROP SCHEMA accounts_go_scoped_invitations_rollback;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
CREATE SCHEMA accounts_go_scoped_invitations_rollback;
COMMENT ON SCHEMA accounts_go_scoped_invitations_rollback IS 'accounts-go scoped invitations rollback';
REVOKE ALL ON SCHEMA accounts_go_scoped_invitations_rollback FROM PUBLIC;
CREATE TABLE accounts_go_scoped_invitations_rollback.invitations AS TABLE public.invitations WITH NO DATA;
CREATE TABLE accounts_go_scoped_invitations_rollback.invitation_acceptances AS TABLE public.invitation_acceptances WITH NO DATA;
CREATE TABLE accounts_go_scoped_invitations_rollback.invitation_flows AS TABLE public.invitation_flows WITH NO DATA;
-- Copy the children first because deleting an invitation cascades to them.
INSERT INTO accounts_go_scoped_invitations_rollback.invitation_acceptances(id,invitation_id,account_id,created_at,updated_at)
SELECT id,invitation_id,account_id,created_at,updated_at FROM public.invitation_acceptances
WHERE invitation_id IN (SELECT id FROM public.invitations WHERE issuer_id IS NULL OR scope IS NOT NULL);
INSERT INTO accounts_go_scoped_invitations_rollback.invitation_flows(id,invitation_id,kind,binding_hash,proof_hash,created_at,updated_at,expires_at)
SELECT id,invitation_id,kind,binding_hash,proof_hash,created_at,updated_at,expires_at FROM public.invitation_flows
WHERE invitation_id IN (SELECT id FROM public.invitations WHERE issuer_id IS NULL OR scope IS NOT NULL);
WITH moved AS (
    DELETE FROM public.invitations WHERE issuer_id IS NULL OR scope IS NOT NULL
    RETURNING id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses,confirmation_hash,confirmation_expires_at,scope
)
INSERT INTO accounts_go_scoped_invitations_rollback.invitations(id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses,confirmation_hash,confirmation_expires_at,scope)
SELECT id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses,confirmation_hash,confirmation_expires_at,scope FROM moved;
DROP INDEX public.invitations_scope_idx;
ALTER TABLE public.invitations DROP CONSTRAINT invitations_scope_check, DROP COLUMN scope;
ALTER TABLE public.invitations ALTER COLUMN issuer_id SET NOT NULL;
ALTER TABLE public.invitations DROP CONSTRAINT invitations_issuer_id_fkey;
ALTER TABLE public.invitations ADD CONSTRAINT invitations_issuer_id_fkey
    FOREIGN KEY (issuer_id) REFERENCES public.accounts(id) ON DELETE CASCADE NOT VALID;
ALTER TABLE public.invitations VALIDATE CONSTRAINT invitations_issuer_id_fkey;
