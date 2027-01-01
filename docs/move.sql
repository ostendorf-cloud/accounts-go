-- SPDX-License-Identifier: Apache-2.0
-- Run as the migration owner after backup and a full public upgrade.
-- Use a fresh connection with stop-on-error. On failure issue ROLLBACK.
BEGIN;
SET LOCAL search_path = pg_catalog;
CREATE SCHEMA accounts_go;
REVOKE ALL ON SCHEMA accounts_go FROM PUBLIC;

DO $move$
DECLARE
    item record;
    source oid;
    history_sequence oid;
    -- Columns in name order. An exclamation mark means NOT NULL.
    inventory constant jsonb := '{
        "account_deletions": "account_id uuid!,completed_at timestamptz,requested_at timestamptz!",
        "apple_refresh_tokens": "account_id uuid!,client_id text!,created_at timestamptz!,id uuid!,key_version text!,secret_ciphertext bytea!,subject text!,updated_at timestamptz!",
        "mobile_authorizations": "challenge bytea!,client_id text!,code_hash bytea!,created_at timestamptz!,expires_at timestamptz!,id uuid!,redirect_uri text!,session_id uuid!,updated_at timestamptz!",
        "mobile_tokens": "access_expires_at timestamptz!,access_hash bytea!,client_id text!,created_at timestamptz!,expires_at timestamptz!,id uuid!,refresh_hash bytea!,rotated_at timestamptz,session_id uuid!,updated_at timestamptz!",
        "account_mail_tokens": "account_id uuid!,created_at timestamptz!,email_key text!,expires_at timestamptz!,purpose text!,token_hash bytea!",
        "account_profiles": "account_id uuid!,created_at timestamptz!,display_name text,first_name text,id uuid!,last_name text,picture bytea,picture_version uuid,updated_at timestamptz!",
        "accounts": "created_at timestamptz!,deleted_at timestamptz,email text!,email_key text!,email_verified_at timestamptz,id uuid!,password_hash text,updated_at timestamptz!",
        "accounts_go_version": "id int4!,is_applied bool!,tstamp timestamp!,version_id int8!",
        "api_keys": "account_id uuid!,created_at timestamptz!,expires_at timestamptz,id uuid!,last_used_at timestamptz,name text!,revoked_at timestamptz,scope text!,token_hash bytea!,updated_at timestamptz!",
        "credential_authorizations": "account_id uuid!,binding bytea,created_at timestamptz!,credential_digest bytea,expires_at timestamptz!,failed_attempts int4!,id uuid!,key_version text,locked_until timestamptz,operation text!,secret_ciphertext bytea,session_id uuid!,stage text!,updated_at timestamptz!,verified bool",
        "deletion_challenges": "account_id uuid!,challenge_hash bytea!,credential_digest bytea!,expires_at timestamptz!,session_id uuid!,verified bool!",
        "email_passkey_policies": "account_id uuid!,created_at timestamptz!,id uuid!,updated_at timestamptz!",
        "email_passkey_selections": "account_id uuid!,created_at timestamptz!,credential_id bytea!,id uuid!,updated_at timestamptz!",
        "email_passkey_codes": "account_id uuid!,code_hash bytea!,consumed_at timestamptz,created_at timestamptz!,id uuid!,updated_at timestamptz!",
        "email_passkey_challenges": "account_id uuid!,browser_hash bytea,ceremony jsonb,challenge_hash bytea!,created_at timestamptz!,email_binding bytea,enrollment_id uuid,expires_at timestamptz!,id uuid!,invited bool!,session_id uuid,stage text!,target bytea,updated_at timestamptz!",
        "email_sign_ins": "account_id uuid,consumed_at timestamptz,created_at timestamptz!,email text!,email_key text!,expires_at timestamptz!,id uuid!,proposed_id uuid,token_hash bytea!,updated_at timestamptz!",
        "invitation_acceptances": "account_id uuid,created_at timestamptz!,id uuid!,invitation_id uuid!,updated_at timestamptz!",
        "invitation_flows": "binding_hash bytea!,created_at timestamptz!,expires_at timestamptz!,id uuid!,invitation_id uuid!,kind text!,proof_hash bytea,updated_at timestamptz!",
        "invitations": "confirmation_expires_at timestamptz,confirmation_hash bytea,created_at timestamptz!,delivery text!,email_key text,expires_at timestamptz!,id uuid!,inviter text!,issuer_id uuid,max_uses int4!,payload json!,purpose text!,revoked_at timestamptz,scope text,token_hash bytea!,updated_at timestamptz!,uses int4!",
        "microsoft_identity_imports": "account_id uuid!,challenge_id uuid,client_id text!,created_at timestamptz!,email text,id uuid!,issuer text,linked_at timestamptz!,subject text!,updated_at timestamptz!",
        "oidc_attempts": "account_id uuid,browser_hash bytea!,client_id text!,config_hash bytea!,created_at timestamptz!,expires_at timestamptz!,issuer text!,kind text!,method text!,nonce_hash bytea!,provider_id text!,redirect_uri text!,session_id uuid,state_hash bytea!,verifier text",
        "oidc_identities": "account_id uuid!,created_at timestamptz!,issuer text!,subject text!",
        "oidc_identity_emails": "created_at timestamptz!,email text!,id uuid!,issuer text!,subject text!,updated_at timestamptz!",
        "oidc_returns": "account_id uuid,browser_hash bytea!,config_hash bytea!,created_at timestamptz!,deadline timestamptz!,email text,email_verified bool!,expires_at timestamptz!,id uuid!,issuer text,kind text!,landing_path text!,operation text,phase text!,provider_id text!,refresh_ciphertext bytea,refresh_key_version text,seed_family_name text,seed_given_name text,seed_name text,seed_picture_url text,session_hash bytea,session_id uuid,state_hash bytea!,subject text,updated_at timestamptz!",
        "passkey_ceremonies": "account_id uuid,browser_hash bytea!,created_at timestamptz!,expires_at timestamptz!,kind text!,origin text!,rp_id text!,session_data jsonb!,session_id uuid",
        "passkey_credentials": "aaguid bytea!,account_id uuid!,attestation_type text!,backup_eligible bool!,backup_state bool!,created_at timestamptz!,credential_id bytea!,public_key bytea!,sign_count int8!,transports _text!,updated_at timestamptz!,uv_initialized bool!",
        "sessions": "account_id uuid!,created_at timestamptz!,csrf_hash bytea!,expires_at timestamptz!,id uuid!,last_used_at timestamptz,revoked_at timestamptz,token_hash bytea!,updated_at timestamptz!",
        "totp_challenges": "challenge_hash bytea!,consumed_at timestamptz,created_at timestamptz!,enrollment_id uuid!,expires_at timestamptz!,id uuid!,password_digest bytea!,updated_at timestamptz!",
        "totp_enrollments": "account_id uuid!,confirmed_at timestamptz,created_at timestamptz!,failed_attempts int4!,id uuid!,key_version text!,last_used_step int8!,locked_until timestamptz,pending_expires_at timestamptz!,retired_at timestamptz,secret_ciphertext bytea!,session_id uuid,updated_at timestamptz!",
        "totp_recovery_codes": "code_hash bytea!,created_at timestamptz!,enrollment_id uuid!,id uuid!,updated_at timestamptz!,used_at timestamptz"
    }';
BEGIN
    FOR item IN SELECT key, value FROM jsonb_each_text(inventory) ORDER BY key LOOP
        EXECUTE format('LOCK TABLE ONLY public.%I IN ACCESS EXCLUSIVE MODE', item.key);
        source := to_regclass(format('public.%I', item.key));
        IF NOT EXISTS (
            SELECT FROM pg_class c
            WHERE c.oid = source AND c.relkind = 'r' AND c.relpersistence = 'p'
              AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
              AND NOT c.relispartition
              AND NOT EXISTS (SELECT FROM pg_inherits WHERE source IN (inhparent, inhrelid))
        ) OR item.value IS DISTINCT FROM (
            SELECT string_agg(a.attname || ' ' || CASE WHEN t.typnamespace = 'pg_catalog'::regnamespace THEN t.typname ELSE '?' END ||
                CASE WHEN a.attnotnull THEN '!' ELSE '' END, ',' ORDER BY a.attname COLLATE "C")
            FROM pg_attribute a JOIN pg_type t ON a.atttypid = t.oid
            WHERE a.attrelid = source AND a.attnum > 0 AND NOT a.attisdropped
        ) THEN
            RAISE EXCEPTION 'Unexpected owner or definition of public.%', item.key;
        END IF;
    END LOOP;

    IF (SELECT array_agg(version_id ORDER BY version_id) FROM public.accounts_go_version)
       IS DISTINCT FROM ARRAY[0, 20261227083824, 20261227101552, 20261227104136, 20261227111927, 20261227114539, 20261227135804, 20261227173200, 20261227215002, 20261228002200, 20261228134532, 20261228135800, 20261228140000, 20261228154000, 20261228183904, 20261229000500, 20261229002500, 20261229011000, 20261229015000, 20261229170005, 20261229174612, 20261229211020, 20261231230200]::bigint[]
       OR EXISTS (SELECT FROM public.accounts_go_version WHERE NOT is_applied) THEN
        RAISE EXCEPTION 'Unexpected migration history';
    END IF;
    history_sequence := pg_get_serial_sequence('public.accounts_go_version', 'id')::regclass;
    IF history_sequence IS NULL THEN
        RAISE EXCEPTION 'Missing history sequence';
    END IF;

    FOR item IN SELECT key FROM jsonb_each_text(inventory) ORDER BY key LOOP
        source := to_regclass(format('public.%I', item.key));
        EXECUTE format('ALTER TABLE public.%I SET SCHEMA accounts_go', item.key);
        IF to_regclass(format('accounts_go.%I', item.key)) IS DISTINCT FROM source THEN
            RAISE EXCEPTION 'Table identity changed for %', item.key;
        END IF;
    END LOOP;
    ALTER FUNCTION public.accounts_go_invalidate_email_sign_ins() SET SCHEMA accounts_go;
    EXECUTE replace(pg_get_functiondef('accounts_go.accounts_go_invalidate_email_sign_ins()'::regprocedure),
                    'public.email_sign_ins', 'accounts_go.email_sign_ins');
    IF pg_get_serial_sequence('accounts_go.accounts_go_version', 'id')::regclass
       IS DISTINCT FROM history_sequence OR NOT EXISTS (
        SELECT FROM pg_class WHERE oid = history_sequence AND relnamespace = 'accounts_go'::regnamespace
    ) THEN
        RAISE EXCEPTION 'History sequence did not move';
    END IF;
END
$move$;
COMMIT;
