-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regnamespace('accounts_go_deletion_links_rollback') IS NOT NULL
       AND obj_description(to_regnamespace('accounts_go_deletion_links_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go deletion links rollback' THEN
        RAISE EXCEPTION 'deletion links rollback schema already exists';
    END IF;
END $$;
-- +goose StatementEnd

ALTER TABLE public.account_mail_tokens
    DROP CONSTRAINT account_mail_tokens_purpose_check,
    ADD CONSTRAINT account_mail_tokens_purpose_check
        CHECK (purpose IN ('confirmation','password_reset','deletion')) NOT VALID;
ALTER TABLE public.account_mail_tokens VALIDATE CONSTRAINT account_mail_tokens_purpose_check;

-- +goose StatementBegin
DO $$
BEGIN
    IF to_regnamespace('accounts_go_deletion_links_rollback') IS NOT NULL THEN
        -- The previous release can erase an account while its link is set aside.
        INSERT INTO public.account_mail_tokens(account_id,purpose,email_key,token_hash,created_at,expires_at)
        SELECT b.account_id,b.purpose,b.email_key,b.token_hash,b.created_at,b.expires_at
        FROM accounts_go_deletion_links_rollback.account_mail_tokens b
        WHERE EXISTS (SELECT FROM public.accounts a WHERE a.id=b.account_id);
        DROP TABLE accounts_go_deletion_links_rollback.account_mail_tokens;
        DROP SCHEMA accounts_go_deletion_links_rollback;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
CREATE SCHEMA accounts_go_deletion_links_rollback;
COMMENT ON SCHEMA accounts_go_deletion_links_rollback IS 'accounts-go deletion links rollback';
REVOKE ALL ON SCHEMA accounts_go_deletion_links_rollback FROM PUBLIC;
CREATE TABLE accounts_go_deletion_links_rollback.account_mail_tokens
    (LIKE public.account_mail_tokens INCLUDING CONSTRAINTS INCLUDING INDEXES);
WITH moved AS (
    DELETE FROM public.account_mail_tokens WHERE purpose='deletion'
    RETURNING account_id,purpose,email_key,token_hash,created_at,expires_at
)
INSERT INTO accounts_go_deletion_links_rollback.account_mail_tokens(account_id,purpose,email_key,token_hash,created_at,expires_at)
SELECT account_id,purpose,email_key,token_hash,created_at,expires_at FROM moved;

ALTER TABLE public.account_mail_tokens
    DROP CONSTRAINT account_mail_tokens_purpose_check,
    ADD CONSTRAINT account_mail_tokens_purpose_check
        CHECK (purpose IN ('confirmation','password_reset')) NOT VALID;
ALTER TABLE public.account_mail_tokens VALIDATE CONSTRAINT account_mail_tokens_purpose_check;
