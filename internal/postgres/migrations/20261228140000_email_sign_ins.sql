-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.email_sign_ins') IS NOT NULL THEN
        RAISE EXCEPTION 'email sign ins table already exists';
    END IF;
    IF to_regnamespace('accounts_go_email_sign_ins_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_email_sign_ins_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go email sign ins rollback' THEN
            RAISE EXCEPTION 'email sign ins rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_email_sign_ins_rollback.email_sign_ins SET SCHEMA public;
        DROP SCHEMA accounts_go_email_sign_ins_rollback;
    ELSIF to_regclass('public.email_sign_ins_account') IS NOT NULL
       OR to_regclass('public.email_sign_ins_expiry') IS NOT NULL THEN
        RAISE EXCEPTION 'email sign ins index name taken';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.email_sign_ins (
    id uuid PRIMARY KEY,
    email_key text NOT NULL UNIQUE CHECK (btrim(email_key) <> ''),
    email text NOT NULL CHECK (btrim(email) <> ''),
    account_id uuid REFERENCES public.accounts(id) ON DELETE CASCADE,
    proposed_id uuid,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    consumed_at timestamptz,
    CHECK ((account_id IS NULL) <> (proposed_id IS NULL))
);
CREATE INDEX IF NOT EXISTS email_sign_ins_account ON public.email_sign_ins(account_id);
CREATE INDEX IF NOT EXISTS email_sign_ins_expiry ON public.email_sign_ins(expires_at);

-- +goose StatementBegin
CREATE FUNCTION public.accounts_go_invalidate_email_sign_ins() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- Match LockEmailProposal even when there is no proof row to update.
    IF NEW.email_key IS NOT NULL THEN
        PERFORM pg_advisory_xact_lock(hashtextextended(NEW.email_key, 0));
    END IF;
    IF NEW.deleted_at IS NOT NULL THEN
        DELETE FROM public.email_sign_ins WHERE email_key = NEW.email_key AND proposed_id IS NOT NULL;
    END IF;
    UPDATE public.email_sign_ins SET consumed_at = now(), updated_at = now()
    WHERE consumed_at IS NULL AND (account_id = NEW.id
        OR (email_key = NEW.email_key AND proposed_id <> NEW.id));
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER invalidate_competing_signup AFTER INSERT ON public.accounts
FOR EACH ROW EXECUTE FUNCTION public.accounts_go_invalidate_email_sign_ins();
CREATE TRIGGER invalidate_email_sign_ins AFTER UPDATE ON public.accounts
FOR EACH ROW WHEN (OLD.email IS DISTINCT FROM NEW.email
    OR OLD.email_key IS DISTINCT FROM NEW.email_key
    OR OLD.email_verified_at IS DISTINCT FROM NEW.email_verified_at
    OR OLD.deleted_at IS DISTINCT FROM NEW.deleted_at)
EXECUTE FUNCTION public.accounts_go_invalidate_email_sign_ins();

-- +goose Down
DROP TRIGGER invalidate_competing_signup ON public.accounts;
DROP TRIGGER invalidate_email_sign_ins ON public.accounts;
DROP FUNCTION public.accounts_go_invalidate_email_sign_ins();
CREATE SCHEMA accounts_go_email_sign_ins_rollback;
COMMENT ON SCHEMA accounts_go_email_sign_ins_rollback IS 'accounts-go email sign ins rollback';
REVOKE ALL ON SCHEMA accounts_go_email_sign_ins_rollback FROM PUBLIC;
ALTER TABLE public.email_sign_ins SET SCHEMA accounts_go_email_sign_ins_rollback;
