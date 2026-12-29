-- SPDX-License-Identifier: Apache-2.0
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF obj_description(to_regnamespace('accounts_go_profile_seed_rollback'), 'pg_namespace')
       = 'accounts-go profile seed rollback'
       AND to_regclass('accounts_go_profile_seed_rollback.account_profiles') IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT FROM pg_constraint
            WHERE conrelid = 'accounts_go_profile_seed_rollback.account_profiles'::regclass
              AND conname = 'profile_copy_source'
        ) THEN
            ALTER TABLE accounts_go_profile_seed_rollback.account_profiles
                ADD CONSTRAINT profile_copy_source FOREIGN KEY (id)
                REFERENCES public.account_profiles(id) ON DELETE CASCADE NOT VALID;
        END IF;
        ALTER TABLE accounts_go_profile_seed_rollback.account_profiles
            VALIDATE CONSTRAINT profile_copy_source;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
SELECT 1;
