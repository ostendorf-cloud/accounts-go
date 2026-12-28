-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('public.account_profiles') IS NOT NULL THEN
        RAISE EXCEPTION 'account profiles table already exists';
    END IF;
    IF to_regnamespace('accounts_go_account_profiles_rollback') IS NOT NULL THEN
        IF obj_description(to_regnamespace('accounts_go_account_profiles_rollback'), 'pg_namespace')
           IS DISTINCT FROM 'accounts-go account profiles rollback' THEN
            RAISE EXCEPTION 'account profiles rollback schema already exists';
        END IF;
        ALTER TABLE accounts_go_account_profiles_rollback.account_profiles SET SCHEMA public;
        DROP SCHEMA accounts_go_account_profiles_rollback;
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS public.account_profiles (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL UNIQUE REFERENCES public.accounts(id) ON DELETE CASCADE,
    display_name text CHECK (
        char_length(display_name) BETWEEN 1 AND 100
        AND display_name !~ U&'[\0001-\001F\007F-\009F]'
        AND display_name ~ U&'[^ \00A0\1680\2000-\200A\2028\2029\202F\205F\3000]'
    ),
    picture bytea CHECK (octet_length(picture) BETWEEN 1 AND 262144),
    picture_version uuid,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK ((picture IS NULL) = (picture_version IS NULL))
);

-- +goose Down
CREATE SCHEMA accounts_go_account_profiles_rollback;
COMMENT ON SCHEMA accounts_go_account_profiles_rollback IS 'accounts-go account profiles rollback';
REVOKE ALL ON SCHEMA accounts_go_account_profiles_rollback FROM PUBLIC;
ALTER TABLE public.account_profiles SET SCHEMA accounts_go_account_profiles_rollback;
