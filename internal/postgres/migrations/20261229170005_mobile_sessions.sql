-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
CREATE TABLE public.mobile_authorizations (
    id uuid PRIMARY KEY,
    session_id uuid NOT NULL REFERENCES public.sessions(id) ON DELETE CASCADE,
    client_id text NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    redirect_uri text NOT NULL CHECK (redirect_uri ~ '[^[:space:]]'),
    code_hash bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    challenge bytea NOT NULL CHECK (octet_length(challenge) = 32),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL CHECK (updated_at >= created_at),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at)
);
CREATE INDEX mobile_authorizations_session_idx ON public.mobile_authorizations(session_id);
CREATE INDEX mobile_authorizations_expiry_idx ON public.mobile_authorizations(expires_at);

CREATE TABLE public.mobile_tokens (
    id uuid PRIMARY KEY,
    session_id uuid NOT NULL REFERENCES public.sessions(id) ON DELETE CASCADE,
    client_id text NOT NULL CHECK (client_id ~ '[^[:space:]]'),
    access_hash bytea NOT NULL UNIQUE CHECK (octet_length(access_hash) = 32),
    refresh_hash bytea NOT NULL UNIQUE CHECK (octet_length(refresh_hash) = 32),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL CHECK (updated_at >= created_at),
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    access_expires_at timestamptz NOT NULL CHECK (access_expires_at > created_at AND access_expires_at <= expires_at),
    rotated_at timestamptz CHECK (rotated_at >= created_at AND rotated_at < expires_at)
);
CREATE INDEX mobile_tokens_session_idx ON public.mobile_tokens(session_id);
CREATE INDEX mobile_tokens_expiry_idx ON public.mobile_tokens(expires_at);

-- +goose StatementBegin
DO $$
DECLARE
    expected regclass;
    saved regclass;
BEGIN
    IF to_regnamespace('accounts_go_mobile_rollback') IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT FROM pg_namespace WHERE nspname='accounts_go_mobile_rollback'
            AND nspowner=current_user::regrole
            AND obj_description(oid,'pg_namespace')='accounts-go mobile rollback'
        ) THEN
            RAISE EXCEPTION 'foreign mobile rollback schema';
        END IF;
        -- Use the new tables as the reference before replacing either one.
        FOR expected, saved IN VALUES
            ('public.mobile_authorizations'::regclass, 'accounts_go_mobile_rollback.mobile_authorizations'::regclass),
            ('public.mobile_tokens'::regclass, 'accounts_go_mobile_rollback.mobile_tokens'::regclass)
        LOOP
            IF NOT EXISTS (
                SELECT FROM pg_class WHERE oid=saved AND relowner=current_user::regrole AND relkind='r'
            ) OR EXISTS (
                SELECT attname, atttypid, atttypmod, attnotnull FROM pg_attribute
                WHERE attrelid=expected AND attnum>0
                EXCEPT
                SELECT attname, atttypid, atttypmod, attnotnull FROM pg_attribute
                WHERE attrelid=saved AND attnum>0 AND NOT attisdropped
            ) OR EXISTS (
                SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid=expected
                EXCEPT
                SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid=saved AND convalidated
            ) OR EXISTS (
                SELECT indisunique, split_part(pg_get_indexdef(indexrelid), ' USING ', 2)
                FROM pg_index WHERE indrelid=expected
                EXCEPT
                SELECT indisunique, split_part(pg_get_indexdef(indexrelid), ' USING ', 2)
                FROM pg_index WHERE indrelid=saved AND indisvalid
            ) THEN
                RAISE EXCEPTION 'incomplete mobile rollback';
            END IF;
        END LOOP;
        DROP TABLE public.mobile_authorizations, public.mobile_tokens;
        ALTER TABLE accounts_go_mobile_rollback.mobile_authorizations SET SCHEMA public;
        ALTER TABLE accounts_go_mobile_rollback.mobile_tokens SET SCHEMA public;
        DROP SCHEMA accounts_go_mobile_rollback;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
CREATE SCHEMA accounts_go_mobile_rollback;
COMMENT ON SCHEMA accounts_go_mobile_rollback IS 'accounts-go mobile rollback';
REVOKE ALL ON SCHEMA accounts_go_mobile_rollback FROM PUBLIC;
ALTER TABLE public.mobile_authorizations SET SCHEMA accounts_go_mobile_rollback;
ALTER TABLE public.mobile_tokens SET SCHEMA accounts_go_mobile_rollback;
