-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regnamespace('accounts_go_profile_seed_rollback') IS NOT NULL AND
       obj_description(to_regnamespace('accounts_go_profile_seed_rollback'),'pg_namespace')
       IS DISTINCT FROM 'accounts-go profile seed rollback' THEN
        RAISE EXCEPTION 'profile seed rollback schema already exists';
    END IF;
END $$;
-- +goose StatementEnd

ALTER TABLE public.account_profiles
    ADD COLUMN first_name text,
    ADD COLUMN last_name text,
    ADD CONSTRAINT first_name_valid CHECK (
        char_length(first_name) BETWEEN 1 AND 100
        AND first_name !~ U&'[\0001-\001F\007F-\009F]'
        AND first_name = btrim(first_name, U&' \00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000')) NOT VALID,
    ADD CONSTRAINT last_name_valid CHECK (
        char_length(last_name) BETWEEN 1 AND 100
        AND last_name !~ U&'[\0001-\001F\007F-\009F]'
        AND last_name = btrim(last_name, U&' \00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000')) NOT VALID;
ALTER TABLE public.account_profiles
    VALIDATE CONSTRAINT first_name_valid,
    VALIDATE CONSTRAINT last_name_valid;

ALTER TABLE public.oidc_returns
    ADD COLUMN seed_given_name text,
    ADD COLUMN seed_family_name text,
    ADD COLUMN seed_name text,
    ADD COLUMN seed_picture_url text,
    ADD CONSTRAINT seed_given_name_valid CHECK (
        char_length(seed_given_name) BETWEEN 1 AND 100
        AND seed_given_name !~ U&'[\0001-\001F\007F-\009F]'
        AND seed_given_name = btrim(seed_given_name, U&' \00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000')) NOT VALID,
    ADD CONSTRAINT seed_family_name_valid CHECK (
        char_length(seed_family_name) BETWEEN 1 AND 100
        AND seed_family_name !~ U&'[\0001-\001F\007F-\009F]'
        AND seed_family_name = btrim(seed_family_name, U&' \00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000')) NOT VALID,
    ADD CONSTRAINT seed_name_valid CHECK (
        char_length(seed_name) BETWEEN 1 AND 100
        AND seed_name !~ U&'[\0001-\001F\007F-\009F]'
        AND seed_name = btrim(seed_name, U&' \00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000')) NOT VALID,
    ADD CONSTRAINT seed_picture_url_valid CHECK (
        octet_length(seed_picture_url) <= 2048
        AND seed_picture_url ~ '^https://([[:alnum:]._-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]+)?(/[^?#[:space:][:cntrl:]\\]*)?$') NOT VALID,
    ADD CONSTRAINT seed_ready CHECK (
        NOT (seed_given_name IS NOT NULL OR seed_family_name IS NOT NULL OR seed_name IS NOT NULL OR seed_picture_url IS NOT NULL)
        OR (kind='login' AND phase='ready' AND email IS NOT NULL AND email_verified)) NOT VALID;
ALTER TABLE public.oidc_returns
    VALIDATE CONSTRAINT seed_given_name_valid,
    VALIDATE CONSTRAINT seed_family_name_valid,
    VALIDATE CONSTRAINT seed_name_valid,
    VALIDATE CONSTRAINT seed_picture_url_valid,
    VALIDATE CONSTRAINT seed_ready;

-- +goose StatementBegin
DO $$
BEGIN
    IF to_regnamespace('accounts_go_profile_seed_rollback') IS NOT NULL THEN
        UPDATE public.account_profiles t SET first_name=b.first_name, last_name=b.last_name
        FROM accounts_go_profile_seed_rollback.account_profiles b WHERE t.id=b.id;
        DROP TABLE accounts_go_profile_seed_rollback.account_profiles;
        UPDATE public.oidc_returns t SET seed_given_name=b.seed_given_name, seed_family_name=b.seed_family_name, seed_name=b.seed_name, seed_picture_url=b.seed_picture_url
        FROM accounts_go_profile_seed_rollback.oidc_returns b WHERE t.id=b.id;
        DROP TABLE accounts_go_profile_seed_rollback.oidc_returns;
        DROP SCHEMA accounts_go_profile_seed_rollback;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
CREATE SCHEMA accounts_go_profile_seed_rollback;
COMMENT ON SCHEMA accounts_go_profile_seed_rollback IS 'accounts-go profile seed rollback';
REVOKE ALL ON SCHEMA accounts_go_profile_seed_rollback FROM PUBLIC;
CREATE TABLE accounts_go_profile_seed_rollback.account_profiles AS
    SELECT id, first_name, last_name FROM public.account_profiles
    WHERE first_name IS NOT NULL OR last_name IS NOT NULL;
ALTER TABLE accounts_go_profile_seed_rollback.account_profiles ADD PRIMARY KEY (id);
ALTER TABLE public.account_profiles
    DROP CONSTRAINT first_name_valid,
    DROP CONSTRAINT last_name_valid,
    DROP COLUMN first_name,
    DROP COLUMN last_name;
CREATE TABLE accounts_go_profile_seed_rollback.oidc_returns AS
    SELECT id, seed_given_name, seed_family_name, seed_name, seed_picture_url FROM public.oidc_returns
    WHERE seed_given_name IS NOT NULL OR seed_family_name IS NOT NULL OR seed_name IS NOT NULL OR seed_picture_url IS NOT NULL;
ALTER TABLE accounts_go_profile_seed_rollback.oidc_returns ADD PRIMARY KEY (id);
ALTER TABLE public.oidc_returns
    DROP CONSTRAINT seed_given_name_valid,
    DROP CONSTRAINT seed_family_name_valid,
    DROP CONSTRAINT seed_name_valid,
    DROP CONSTRAINT seed_picture_url_valid,
    DROP CONSTRAINT seed_ready,
    DROP COLUMN seed_given_name,
    DROP COLUMN seed_family_name,
    DROP COLUMN seed_name,
    DROP COLUMN seed_picture_url;
