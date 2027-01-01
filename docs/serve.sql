-- SPDX-License-Identifier: Apache-2.0
-- Run as the table owner. Substitute the deployment's schema and role.
GRANT USAGE ON SCHEMA accounts_go TO accounts_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    accounts_go.invitations, accounts_go.invitation_flows, accounts_go.invitation_acceptances,
    accounts_go.email_passkey_challenges, accounts_go.email_passkey_codes,
    accounts_go.email_sign_ins, accounts_go.accounts, accounts_go.sessions, accounts_go.totp_enrollments,
    accounts_go.totp_recovery_codes, accounts_go.totp_challenges,
    accounts_go.passkey_credentials, accounts_go.account_mail_tokens,
    accounts_go.api_keys, accounts_go.deletion_challenges,
    accounts_go.credential_authorizations, accounts_go.oidc_returns, accounts_go.apple_refresh_tokens
    TO accounts_app;
GRANT SELECT, INSERT, DELETE ON accounts_go.passkey_ceremonies,
    accounts_go.email_passkey_policies, accounts_go.email_passkey_selections,
    accounts_go.oidc_identities, accounts_go.oidc_attempts TO accounts_app;
GRANT SELECT, INSERT, UPDATE ON accounts_go.account_deletions,
    accounts_go.account_profiles TO accounts_app;
GRANT SELECT, INSERT ON accounts_go.oidc_identity_emails TO accounts_app;
GRANT SELECT, UPDATE, DELETE ON accounts_go.microsoft_identity_imports TO accounts_app;
GRANT SELECT, INSERT, DELETE ON accounts_go.mobile_authorizations TO accounts_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON accounts_go.mobile_tokens TO accounts_app;
