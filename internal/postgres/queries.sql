-- SPDX-License-Identifier: Apache-2.0

-- name: CreateAccount :execrows
INSERT INTO public.accounts (id,email,email_key,password_hash,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$5) ON CONFLICT (email_key) DO NOTHING;

-- name: CreateSession :exec
INSERT INTO public.sessions (id,account_id,token_hash,csrf_hash,expires_at,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$6);

-- name: Find :one
SELECT id,email,email_key,password_hash FROM public.accounts
WHERE email_key=$1 AND deleted_at IS NULL;

-- name: Active :one
SELECT a.id,a.email,a.email_key,a.password_hash,s.csrf_hash FROM public.sessions s
JOIN public.accounts a ON a.id=s.account_id
WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>$2 AND a.deleted_at IS NULL;

-- name: Revoke :exec
UPDATE public.sessions SET revoked_at=sqlc.arg(at_time)::timestamptz,updated_at=sqlc.arg(at_time)
WHERE token_hash=$1 AND revoked_at IS NULL;

-- name: Replace :exec
UPDATE public.accounts SET password_hash=$2,updated_at=$3 WHERE id=$1;

-- name: RevokeAll :exec
UPDATE public.sessions SET revoked_at=sqlc.arg(at_time)::timestamptz,updated_at=sqlc.arg(at_time)
WHERE account_id=$1 AND revoked_at IS NULL;

-- name: HasFactor :one
SELECT EXISTS(SELECT 1 FROM public.totp_enrollments WHERE account_id=$1 AND retired_at IS NULL AND confirmed_at IS NOT NULL);

-- name: LockAuthorizer :one
SELECT id,expires_at FROM public.sessions WHERE account_id=$1 AND token_hash=$2 AND revoked_at IS NULL FOR UPDATE;

-- name: LockFactor :one
SELECT id,session_id,key_version,secret_ciphertext,pending_expires_at,confirmed_at,last_used_step,failed_attempts,locked_until
FROM public.totp_enrollments WHERE account_id=$1 AND retired_at IS NULL FOR UPDATE;

-- name: RetireFactor :exec
UPDATE public.totp_enrollments SET retired_at=sqlc.arg(at_time)::timestamptz,updated_at=sqlc.arg(at_time) WHERE id=$1;

-- name: BeginFactor :exec
INSERT INTO public.totp_enrollments(id,account_id,session_id,key_version,secret_ciphertext,pending_expires_at,failed_attempts,locked_until,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9);

-- name: FailFactor :exec
UPDATE public.totp_enrollments SET failed_attempts=$2,locked_until=$3,updated_at=$4 WHERE id=$1;

-- name: AcceptFactor :exec
UPDATE public.totp_enrollments SET last_used_step=$2,failed_attempts=0,locked_until=NULL,
confirmed_at=coalesce(confirmed_at,$3::timestamptz),updated_at=$3 WHERE id=$1;

-- name: RevokeOthers :exec
UPDATE public.sessions SET revoked_at=sqlc.arg(at_time)::timestamptz,updated_at=sqlc.arg(at_time)
WHERE account_id=$1 AND id<>$2 AND revoked_at IS NULL;

-- name: SaveCodes :exec
INSERT INTO public.totp_recovery_codes(id,enrollment_id,code_hash,created_at,updated_at)
SELECT unnest(sqlc.arg(ids)::uuid[]),$1,unnest(sqlc.arg(hashes)::bytea[]),$2,$2;

-- name: UnusedCodes :many
SELECT id,code_hash FROM public.totp_recovery_codes WHERE enrollment_id=$1 AND used_at IS NULL ORDER BY id LIMIT 10 FOR UPDATE;

-- name: SpendCode :exec
UPDATE public.totp_recovery_codes SET used_at=sqlc.arg(at_time)::timestamptz,updated_at=sqlc.arg(at_time) WHERE id=$1;

-- name: StartChallenge :exec
INSERT INTO public.totp_challenges(id,enrollment_id,challenge_hash,password_digest,expires_at,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$6);

-- name: ChallengeAccount :one
SELECT a.id,a.email,a.email_key,a.password_hash FROM public.totp_challenges c
JOIN public.totp_enrollments e ON c.enrollment_id=e.id JOIN public.accounts a ON a.id=e.account_id
WHERE c.challenge_hash=$1 AND c.consumed_at IS NULL AND e.retired_at IS NULL AND a.deleted_at IS NULL;

-- name: LockChallenge :one
SELECT id,password_digest,expires_at FROM public.totp_challenges
WHERE enrollment_id=$1 AND challenge_hash=$2 AND consumed_at IS NULL FOR UPDATE;

-- name: ConsumeChallenge :exec
UPDATE public.totp_challenges SET consumed_at=sqlc.arg(at_time)::timestamptz,updated_at=sqlc.arg(at_time) WHERE id=$1;

-- name: LockAccount :one
SELECT id FROM public.accounts WHERE id=$1 AND deleted_at IS NULL
AND password_hash IS NOT DISTINCT FROM sqlc.narg(password_hash)::text AND email_key=$2 AND email=$3 FOR UPDATE;

-- name: SaveCeremony :exec
INSERT INTO public.passkey_ceremonies(browser_hash,kind,rp_id,origin,account_id,session_id,session_data,created_at,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9);

-- name: PruneCeremonies :exec
DELETE FROM public.passkey_ceremonies WHERE expires_at<=$1;

-- name: TakeCeremony :one
DELETE FROM public.passkey_ceremonies WHERE browser_hash=$1
RETURNING kind,rp_id,origin,account_id,session_id,session_data,expires_at;

-- name: PasskeyOwner :one
SELECT a.id,a.email,a.email_key,a.password_hash FROM public.accounts a
JOIN public.passkey_credentials k ON k.account_id=a.id WHERE k.credential_id=$1 AND a.deleted_at IS NULL;

-- name: KeyMetadata :many
SELECT credential_id,created_at FROM public.passkey_credentials
WHERE account_id=$1 AND credential_id > $2 ORDER BY credential_id LIMIT $3;

-- name: KeyMaterial :many
SELECT credential_id,public_key FROM public.passkey_credentials
WHERE account_id=$1 AND credential_id > $2 ORDER BY credential_id LIMIT $3;

-- name: KeyBindings :many
SELECT credential_id,public_key,created_at FROM public.passkey_credentials
WHERE account_id=$1 AND credential_id > $2 ORDER BY credential_id LIMIT $3;

-- name: SaveKey :execrows
INSERT INTO public.passkey_credentials(credential_id,account_id,public_key,sign_count,transports,aaguid,backup_eligible,backup_state,uv_initialized,attestation_type,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11) ON CONFLICT DO NOTHING;

-- name: UpdateKey :exec
UPDATE public.passkey_credentials SET sign_count=$2,backup_state=$3,updated_at=$4 WHERE credential_id=$1 AND account_id=$5;

-- name: DeleteKey :one
DELETE FROM public.passkey_credentials WHERE credential_id=$1 AND account_id=$2 RETURNING public_key,created_at;

-- name: LockKey :one
SELECT credential_id,account_id,public_key,sign_count,transports,aaguid,backup_eligible,backup_state,uv_initialized,attestation_type,created_at,updated_at
FROM public.passkey_credentials WHERE account_id=$1 AND credential_id=$2 FOR UPDATE;

-- name: SaveOIDC :exec
INSERT INTO public.oidc_attempts(state_hash,browser_hash,nonce_hash,provider_id,issuer,client_id,redirect_uri,config_hash,kind,method,verifier,account_id,session_id,created_at,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15);

-- name: PruneOIDC :exec
DELETE FROM public.oidc_attempts WHERE expires_at<=$1;

-- name: ConsumeOIDC :one
DELETE FROM public.oidc_attempts WHERE oidc_attempts.state_hash=$1 AND oidc_attempts.browser_hash=$2 AND oidc_attempts.provider_id=$3 AND oidc_attempts.expires_at>$4
AND EXISTS (SELECT 1 FROM public.oidc_returns r WHERE r.state_hash=oidc_attempts.state_hash)=sqlc.arg(is_return)::boolean
RETURNING created_at,expires_at,nonce_hash,issuer,client_id,redirect_uri,config_hash,kind,method,verifier,account_id,session_id;

-- name: AttachIdentity :execrows
INSERT INTO public.oidc_identities(issuer,subject,account_id,created_at)
VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING;

-- name: IdentityOwner :one
SELECT a.id,a.email,a.email_key,a.password_hash,i.created_at FROM public.accounts a
JOIN public.oidc_identities i ON i.account_id=a.id WHERE i.issuer=$1 AND i.subject=$2 AND a.deleted_at IS NULL;

-- name: LinkTarget :one
SELECT id,email,email_key,password_hash FROM public.accounts WHERE id=$1 AND deleted_at IS NULL;

-- name: LockActiveAccount :one
SELECT id FROM public.accounts WHERE id=$1 AND deleted_at IS NULL FOR UPDATE;

-- name: IdentityAccount :one
SELECT account_id FROM public.oidc_identities WHERE issuer=$1 AND subject=$2;

-- name: LockLinkSession :one
SELECT expires_at FROM public.sessions WHERE account_id=$1 AND id=$2 AND revoked_at IS NULL FOR UPDATE;

-- name: IdentityBindings :many
SELECT issuer,subject,created_at FROM public.oidc_identities WHERE account_id=$1
ORDER BY issuer,subject LIMIT $2 OFFSET $3;

-- name: IdentityCounts :many
SELECT issuer,count(*) AS total FROM public.oidc_identities WHERE account_id=$1 GROUP BY issuer;

-- name: MailAddress :one
SELECT email,(email_verified_at IS NOT NULL)::boolean AS verified
FROM public.accounts WHERE id=$1 AND deleted_at IS NULL;

-- name: SaveMail :exec
INSERT INTO public.account_mail_tokens(account_id,purpose,email_key,token_hash,created_at,expires_at)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (account_id,purpose) DO UPDATE SET
email_key=excluded.email_key,token_hash=excluded.token_hash,
created_at=excluded.created_at,expires_at=excluded.expires_at;

-- name: MailCandidate :one
SELECT a.id,a.email,a.email_key,a.password_hash
FROM public.account_mail_tokens m JOIN public.accounts a ON a.id=m.account_id
WHERE m.token_hash=$1 AND m.purpose=$2 AND m.expires_at>$3
AND m.email_key=a.email_key AND a.deleted_at IS NULL
AND ((m.purpose='confirmation' AND a.email_verified_at IS NULL)
 OR (m.purpose='password_reset' AND a.email_verified_at IS NOT NULL AND a.password_hash IS NOT NULL));

-- name: LockMail :one
SELECT expires_at FROM public.account_mail_tokens
WHERE account_id=$1 AND purpose=$2 AND email_key=$3 AND token_hash=$4 FOR UPDATE;

-- name: ForgetMail :exec
DELETE FROM public.account_mail_tokens WHERE token_hash=$1;

-- name: ForgetReset :exec
DELETE FROM public.account_mail_tokens WHERE account_id=$1 AND purpose='password_reset';

-- name: ForgetDeletion :exec
DELETE FROM public.account_mail_tokens WHERE account_id=$1 AND purpose='deletion';

-- name: DeletionStatus :one
SELECT (a.email_verified_at IS NOT NULL)::boolean AS verified,
(a.email_verified_at IS NOT NULL AND EXISTS(
    SELECT 1 FROM public.account_mail_tokens m WHERE m.account_id=a.id AND m.purpose='deletion'
    AND m.email_key=a.email_key AND m.expires_at>sqlc.arg(at_time)::timestamptz))::boolean AS pending
FROM public.accounts a WHERE a.id=$1 AND a.deleted_at IS NULL;

-- name: DeletionCandidate :one
SELECT a.id,a.email,a.email_key,a.password_hash,m.expires_at
FROM public.account_mail_tokens m JOIN public.accounts a ON a.id=m.account_id
WHERE m.token_hash=$1 AND m.purpose='deletion' AND m.expires_at>sqlc.arg(at_time)::timestamptz
AND m.email_key=a.email_key AND a.email_verified_at IS NOT NULL AND a.deleted_at IS NULL;

-- name: VerifyAddress :exec
UPDATE public.accounts SET email_verified_at=$2::timestamptz,updated_at=$2 WHERE id=$1;

-- name: CountAPIKeys :one
SELECT count(*) FROM public.api_keys WHERE account_id=$1 AND revoked_at IS NULL;

-- name: InsertAPIKey :exec
-- Write a new account row version so stale snapshots fail at the account lock.
WITH owner_update AS (
    UPDATE public.accounts SET updated_at=GREATEST(updated_at, $6::timestamptz)
    WHERE id=$2
)
INSERT INTO public.api_keys (id,account_id,name,scope,token_hash,created_at,updated_at,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$6,$7);

-- name: ListAPIKeys :many
SELECT id,name,scope,created_at,updated_at,last_used_at,expires_at FROM public.api_keys
WHERE account_id=$1 AND revoked_at IS NULL AND (sqlc.arg(first_page)::boolean OR id>sqlc.arg(cursor_id)::uuid)
ORDER BY id LIMIT sqlc.arg(page_size);

-- name: RevokeAPIKey :exec
UPDATE public.api_keys SET revoked_at=$3,updated_at=$3
WHERE account_id=$1 AND id=$2 AND revoked_at IS NULL;

-- name: RevokeAccountKeys :exec
UPDATE public.api_keys SET revoked_at=$2,updated_at=$2
WHERE account_id=$1 AND revoked_at IS NULL;

-- name: LockKeyOwner :one
SELECT id FROM public.accounts WHERE id=$1 FOR UPDATE;

-- name: APIKeyCandidate :one
SELECT k.id,k.account_id,a.email,k.name,k.scope,k.created_at,k.updated_at,k.last_used_at,k.expires_at
FROM public.api_keys k JOIN public.accounts a ON a.id=k.account_id
WHERE k.token_hash=$1 AND k.revoked_at IS NULL AND a.deleted_at IS NULL;

-- name: TouchAPIKey :execrows
UPDATE public.api_keys k SET last_used_at=greatest(k.last_used_at,sqlc.arg(used)::timestamptz),
updated_at=greatest(k.updated_at,sqlc.arg(used)::timestamptz)
FROM public.accounts a WHERE k.account_id=a.id AND a.deleted_at IS NULL AND a.email=$1
AND k.id=$2 AND k.account_id=$3 AND k.token_hash=$4 AND k.scope=$5 AND k.revoked_at IS NULL
AND (k.expires_at IS NULL OR k.expires_at>sqlc.arg(used)::timestamptz);

-- name: SaveDeletionChallenge :exec
INSERT INTO public.deletion_challenges(challenge_hash,account_id,session_id,credential_digest,verified,expires_at)
VALUES ($1,$2,$3,$4,$5,$6);

-- name: PruneDeletionChallenges :exec
DELETE FROM public.deletion_challenges WHERE expires_at<=$1;

-- name: LockDeletionChallenge :one
SELECT credential_digest,verified,expires_at FROM public.deletion_challenges
WHERE challenge_hash=$1 AND account_id=$2 AND session_id=$3 FOR UPDATE;

-- name: ConsumeDeletionChallenge :exec
DELETE FROM public.deletion_challenges WHERE challenge_hash=$1;

-- name: DisableAccount :exec
UPDATE public.accounts SET deleted_at=$2::timestamptz,updated_at=$2 WHERE id=$1;

-- name: RequestDeletion :exec
INSERT INTO public.account_deletions(account_id,requested_at) VALUES ($1,$2);

-- name: PendingDeletions :many
SELECT account_id,requested_at FROM public.account_deletions WHERE completed_at IS NULL
AND (sqlc.arg(first_page)::boolean OR (requested_at,account_id)>(sqlc.arg(after_time)::timestamptz,sqlc.arg(after_id)::uuid))
ORDER BY requested_at,account_id LIMIT sqlc.arg(page_size);

-- name: LockDeletion :one
SELECT requested_at,completed_at FROM public.account_deletions WHERE account_id=$1 FOR UPDATE;

-- name: LockDeletedAccount :one
SELECT email,(email_verified_at IS NOT NULL)::boolean AS verified
FROM public.accounts WHERE id=$1 AND deleted_at=sqlc.arg(requested_at)::timestamptz FOR UPDATE;

-- name: EraseAccount :execrows
DELETE FROM public.accounts WHERE id=$1 AND deleted_at IS NOT NULL;

-- name: MarkCompleted :execrows
UPDATE public.account_deletions SET completed_at=sqlc.arg(completed_at)::timestamptz WHERE account_id=$1 AND completed_at IS NULL;

-- name: EraseAccountMailTokens :exec
DELETE FROM public.account_mail_tokens WHERE account_id=$1;

-- name: ErasePasskeyCeremonies :exec
DELETE FROM public.passkey_ceremonies WHERE account_id=$1;

-- name: EraseOidcAttempts :exec
DELETE FROM public.oidc_attempts WHERE account_id=$1;

-- name: EraseDeletionChallenges :exec
DELETE FROM public.deletion_challenges WHERE account_id=$1;

-- name: EraseTotpChallenges :exec
DELETE FROM public.totp_challenges WHERE enrollment_id IN (SELECT id FROM public.totp_enrollments WHERE account_id=$1);

-- name: EraseTotpRecoveryCodes :exec
DELETE FROM public.totp_recovery_codes WHERE enrollment_id IN (SELECT id FROM public.totp_enrollments WHERE account_id=$1);

-- name: EraseTotpEnrollments :exec
DELETE FROM public.totp_enrollments WHERE account_id=$1;

-- name: ErasePasskeyCredentials :exec
DELETE FROM public.passkey_credentials WHERE account_id=$1;

-- name: EraseOidcIdentities :exec
DELETE FROM public.oidc_identities WHERE account_id=$1;

-- name: EraseApiKeys :exec
DELETE FROM public.api_keys WHERE account_id=$1;

-- name: EraseSessions :exec
DELETE FROM public.sessions WHERE account_id=$1;

-- name: SaveAuthorization :exec
INSERT INTO public.credential_authorizations
(id,account_id,session_id,created_at,updated_at,expires_at,stage,operation,binding,credential_digest,verified,key_version,secret_ciphertext,failed_attempts,locked_until)
VALUES ($1,$2,$3,$4,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14);

-- name: RecentSignIn :one
SELECT created_at,expires_at FROM public.credential_authorizations
WHERE session_id=$1 AND account_id=$2 AND stage='session';

-- name: Authorization :one
SELECT id,operation,expires_at,credential_digest,verified FROM public.credential_authorizations
WHERE session_id=$1 AND account_id=$2 AND stage=$3 AND binding=$4 FOR UPDATE;

-- name: Setup :one
SELECT id,session_id,created_at,expires_at,key_version,secret_ciphertext,failed_attempts,locked_until,credential_digest
FROM public.credential_authorizations WHERE account_id=$1 AND (key_version IS NOT NULL OR stage='throttle') FOR UPDATE;

-- name: FailSetup :exec
UPDATE public.credential_authorizations SET failed_attempts=$2,locked_until=$3,updated_at=$4 WHERE id=$1;

-- name: ConsumeAuthorization :exec
DELETE FROM public.credential_authorizations WHERE id=$1;

-- name: ClearAuthorizations :exec
DELETE FROM public.credential_authorizations WHERE account_id=$1;

-- name: InvalidatePending :exec
WITH retained AS (
    UPDATE public.credential_authorizations
    SET stage='throttle',key_version=NULL,secret_ciphertext=NULL,credential_digest=NULL,verified=NULL,updated_at=$2
    WHERE account_id=$1 AND key_version IS NOT NULL AND failed_attempts>0
)
DELETE FROM public.credential_authorizations AS pending
WHERE pending.account_id=$1 AND (sqlc.arg(include_sessions)::boolean OR stage<>'session') AND failed_attempts=0;

-- name: PruneAuthorizations :exec
WITH retained AS (
    UPDATE public.credential_authorizations
    SET stage='throttle',key_version=NULL,secret_ciphertext=NULL,credential_digest=NULL,verified=NULL,updated_at=$1
    WHERE expires_at<=$1 AND key_version IS NOT NULL AND failed_attempts>0
    AND (locked_until IS NULL OR locked_until>$1)
)
DELETE FROM public.credential_authorizations AS expired WHERE expired.expires_at<=$1
AND (failed_attempts=0 OR locked_until<=$1);

-- name: UnlinkIdentity :one
DELETE FROM public.oidc_identities WHERE account_id=$1 AND issuer=$2 AND subject=$3 RETURNING created_at;

-- name: ForgetCredentialLogin :exec
DELETE FROM public.totp_challenges WHERE password_digest=$1
AND enrollment_id IN (SELECT id FROM public.totp_enrollments WHERE account_id=$2);

-- name: ForgetCredentialDeletion :exec
DELETE FROM public.deletion_challenges WHERE account_id=$1 AND credential_digest=$2;

-- name: SaveIdentityEmail :exec
INSERT INTO public.oidc_identity_emails (id,issuer,subject,email,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$5);

-- name: RemainingCodes :one
SELECT count(*) FROM public.totp_recovery_codes r
JOIN public.totp_enrollments e ON e.id=r.enrollment_id
WHERE e.account_id=$1 AND e.confirmed_at IS NOT NULL AND e.retired_at IS NULL AND r.used_at IS NULL;

-- name: IdentityCursor :one
SELECT created_at,issuer,subject FROM public.oidc_identities
WHERE account_id=sqlc.arg(account_id) AND sha256(record_send(ROW(account_id,created_at,issuer,subject)))=sqlc.arg(cursor_hash)::bytea;

-- name: IdentityPage :many
SELECT i.created_at,i.issuer,i.subject,e.email,
       sha256(record_send(ROW(i.account_id,i.created_at,i.issuer,i.subject)))::bytea AS position_hash
FROM public.oidc_identities i LEFT JOIN public.oidc_identity_emails e
ON e.issuer=i.issuer AND e.subject=i.subject
WHERE i.account_id=sqlc.arg(account_id) AND (sqlc.arg(first_page)::boolean OR (i.created_at,i.issuer,i.subject)>(sqlc.arg(after_time)::timestamptz,sqlc.arg(after_issuer)::text,sqlc.arg(after_subject)::text))
ORDER BY i.created_at,i.issuer,i.subject LIMIT sqlc.arg(page_size);

-- name: ReadProfile :one
SELECT a.id,a.email,p.display_name,p.first_name,p.last_name,p.picture_version
FROM public.accounts a LEFT JOIN public.account_profiles p ON a.id=p.account_id
WHERE a.id=$1 AND a.deleted_at IS NULL;

-- name: ExportProfile :one
SELECT p.display_name,p.first_name,p.last_name,p.picture
FROM public.accounts a LEFT JOIN public.account_profiles p ON a.id=p.account_id
WHERE a.id=$1 AND a.deleted_at IS NULL;

-- name: ReadPicture :one
SELECT p.picture FROM public.account_profiles p JOIN public.accounts a ON a.id=p.account_id
WHERE a.id=$1 AND p.picture_version=$2 AND a.deleted_at IS NULL;

-- name: SavePicture :exec
INSERT INTO public.account_profiles (id,account_id,picture,picture_version,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$5)
ON CONFLICT (account_id) DO UPDATE SET picture=EXCLUDED.picture,picture_version=EXCLUDED.picture_version,updated_at=EXCLUDED.updated_at;

-- name: SaveReturn :exec
INSERT INTO public.oidc_returns(id,state_hash,browser_hash,config_hash,session_hash,provider_id,landing_path,kind,phase,operation,account_id,session_id,created_at,updated_at,deadline,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9,$10,$11,$12,$12,$13,$13);

-- name: ClaimReturn :one
UPDATE public.oidc_returns SET phase='verifying',updated_at=$1
WHERE state_hash=$2 AND phase='pending' AND expires_at>$1
RETURNING id,landing_path;

-- name: FinishReturn :execrows
UPDATE public.oidc_returns SET phase=$2,issuer=$3,subject=$4,email=$5,updated_at=$6,refresh_key_version=$7,refresh_ciphertext=$8,email_verified=sqlc.arg(email_verified),
seed_given_name=sqlc.arg(seed_given_name),seed_family_name=sqlc.arg(seed_family_name),
seed_name=sqlc.arg(seed_name),seed_picture_url=sqlc.arg(seed_picture_url),
expires_at=least(deadline,sqlc.arg(retrieve_until)::timestamptz)
WHERE id=$1 AND phase='verifying' AND expires_at>$6;

-- name: FindReturn :one
SELECT state_hash, config_hash, session_hash, provider_id, landing_path, kind, phase,
       operation, account_id, session_id, issuer, subject, email, email_verified, created_at, deadline, refresh_key_version, refresh_ciphertext,
       seed_given_name,seed_family_name,seed_name,seed_picture_url
FROM public.oidc_returns
WHERE id=$1 AND browser_hash=$2 AND expires_at>$3 AND phase IN ('ready','refused','failed');

-- name: TakeReturn :one
DELETE FROM public.oidc_returns
WHERE oidc_returns.id=$1 AND oidc_returns.browser_hash=$2 AND oidc_returns.config_hash=$3
AND oidc_returns.state_hash=$4 AND oidc_returns.expires_at>$5
AND phase IN ('ready','refused','failed')
AND (kind='login' OR EXISTS (
    SELECT 1 FROM public.sessions s WHERE s.id=oidc_returns.session_id
    AND s.account_id=oidc_returns.account_id AND s.token_hash=oidc_returns.session_hash
    AND s.revoked_at IS NULL AND s.expires_at>$5))
AND (kind NOT IN ('credential','link') OR EXISTS (
    SELECT 1 FROM public.credential_authorizations c WHERE c.binding=oidc_returns.state_hash
    AND c.session_id=oidc_returns.session_id AND c.account_id=oidc_returns.account_id
    AND c.expires_at>$5
    AND ((oidc_returns.kind='credential' AND c.stage='start' AND c.operation=oidc_returns.operation)
      OR (oidc_returns.kind='link' AND c.stage='authorized' AND c.operation='link_oidc'))))
RETURNING oidc_returns.id;

-- name: PruneReturns :exec
DELETE FROM public.oidc_returns WHERE expires_at<=$1;

-- name: EraseReturns :exec
DELETE FROM public.oidc_returns WHERE account_id=$1;

-- name: MicrosoftImport :one
SELECT id,account_id FROM public.microsoft_identity_imports WHERE (client_id=$1 OR $1='') AND subject=$2 ORDER BY id LIMIT 1;

-- name: LockMicrosoftImport :one
SELECT * FROM public.microsoft_identity_imports WHERE id=$1 AND account_id=$2 FOR UPDATE;

-- name: PendingMicrosoftImport :one
SELECT * FROM public.microsoft_identity_imports WHERE challenge_id=$1 AND account_id=$2 FOR UPDATE;

-- name: ReserveMicrosoftImport :exec
UPDATE public.microsoft_identity_imports SET issuer=$2,challenge_id=$3,updated_at=$4 WHERE id=$1;

-- name: ClearMicrosoftChallenges :exec
UPDATE public.microsoft_identity_imports SET issuer=NULL,challenge_id=NULL,updated_at=now()
WHERE account_id=$1 AND challenge_id IS NOT NULL;

-- name: ConsumeMicrosoftImport :exec
DELETE FROM public.microsoft_identity_imports WHERE id=$1;

-- name: IdentityExists :one
SELECT EXISTS(SELECT 1 FROM public.oidc_identities WHERE issuer=$1 AND subject=$2);

-- name: LockEmailProposal :exec
SELECT pg_advisory_xact_lock(hashtextextended(sqlc.arg(email_key)::text, 0));

-- name: EmailOwner :one
SELECT id,email,email_verified_at,deleted_at FROM public.accounts WHERE email_key=$1;

-- name: LockEmailOwner :one
SELECT id,email,email_verified_at,deleted_at FROM public.accounts WHERE email_key=$1 FOR UPDATE;

-- name: PruneEmailSignIns :exec
DELETE FROM public.email_sign_ins WHERE expires_at <= $1;

-- name: PreviousEmailProof :one
SELECT token_hash FROM public.email_sign_ins WHERE email_key=$1;

-- name: SaveEmailSignIn :execrows
INSERT INTO public.email_sign_ins AS old
(id,email_key,email,account_id,proposed_id,token_hash,created_at,updated_at,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$8)
ON CONFLICT (email_key) DO UPDATE SET
id=excluded.id,email=excluded.email,account_id=excluded.account_id,proposed_id=excluded.proposed_id,
token_hash=excluded.token_hash,created_at=excluded.created_at,updated_at=excluded.updated_at,
expires_at=excluded.expires_at,consumed_at=NULL
WHERE (old.created_at,old.id) < (excluded.created_at,excluded.id);

-- name: EmailSignInCandidate :one
SELECT email,email_key,account_id,proposed_id FROM public.email_sign_ins
WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>$2;

-- name: CancelEmailSignIn :exec
UPDATE public.email_sign_ins SET consumed_at=now(),updated_at=now()
WHERE token_hash=$1 AND consumed_at IS NULL;

-- name: SpendEmailSignIn :one
UPDATE public.email_sign_ins SET consumed_at=$2::timestamptz,updated_at=$2,
account_id=coalesce(account_id,proposed_id),proposed_id=NULL
WHERE token_hash=$1 AND consumed_at IS NULL AND email_key=$3 AND email=$4
AND coalesce(account_id,proposed_id)=sqlc.arg(owner)::uuid
AND (account_id IS NULL)=sqlc.arg(signup)::boolean
RETURNING expires_at;

-- name: CreateEmailAccount :execrows
INSERT INTO public.accounts (id,email,email_key,email_verified_at,created_at,updated_at)
VALUES ($1,$2,$3,$4::timestamptz,$4,$4) ON CONFLICT DO NOTHING;

-- name: AddInvitation :exec
INSERT INTO public.invitations(id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,max_uses,scope)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$10,$11,$12);

-- name: ImportInvitation :execrows
INSERT INTO public.invitations(id,issuer_id,scope,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ON CONFLICT DO NOTHING;

-- name: InvitationPage :many
SELECT id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses,confirmation_hash,confirmation_expires_at,scope
FROM public.invitations WHERE issuer_id=$1 AND scope IS NULL AND id>$2 AND
(CASE WHEN sqlc.arg(used)::boolean THEN uses>0 ELSE uses<max_uses AND revoked_at IS NULL AND expires_at>sqlc.arg(at_time)::timestamptz END)
ORDER BY id LIMIT sqlc.arg(page_size);

-- name: ScopedInvitationPage :many
SELECT id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses,confirmation_hash,confirmation_expires_at,scope
FROM public.invitations WHERE scope=sqlc.arg(scope)::text AND id>sqlc.arg(id) AND
(CASE WHEN sqlc.arg(used)::boolean THEN uses>0 ELSE uses<max_uses AND revoked_at IS NULL AND expires_at>sqlc.arg(at_time)::timestamptz END)
ORDER BY id LIMIT sqlc.arg(page_size);

-- name: UnscopedServerInvitationPage :many
SELECT id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses,confirmation_hash,confirmation_expires_at,scope
FROM public.invitations WHERE scope IS NULL AND id>sqlc.arg(id) AND
(CASE WHEN sqlc.arg(used)::boolean THEN uses>0 ELSE uses<max_uses AND revoked_at IS NULL AND expires_at>sqlc.arg(at_time)::timestamptz END)
ORDER BY id LIMIT sqlc.arg(page_size);

-- name: ReadInvitation :one
SELECT id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses,confirmation_hash,confirmation_expires_at,scope FROM public.invitations WHERE token_hash=$1;

-- name: LockInvitation :one
SELECT id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses,confirmation_hash,confirmation_expires_at,scope FROM public.invitations WHERE id=$1 FOR UPDATE;

-- name: InvitationAccepted :one
SELECT EXISTS(SELECT FROM public.invitation_acceptances WHERE invitation_id=$1 AND account_id=sqlc.arg(owner)::uuid);

-- name: SaveAcceptance :exec
INSERT INTO public.invitation_acceptances(id,invitation_id,account_id,created_at,updated_at)
VALUES ($1,$2,sqlc.arg(owner)::uuid,$3,$3);

-- name: SpendInvitation :exec
UPDATE public.invitations SET uses=uses+1,confirmation_hash=NULL,confirmation_expires_at=NULL,updated_at=$2 WHERE id=$1;

-- name: WithdrawInvitation :exec
UPDATE public.invitations SET revoked_at=sqlc.arg(at_time)::timestamptz,updated_at=sqlc.arg(at_time),confirmation_hash=NULL,confirmation_expires_at=NULL
WHERE id=$1 AND revoked_at IS NULL;

-- name: WithdrawIssued :exec
WITH issued AS (SELECT i.id FROM public.invitations i WHERE i.issuer_id=$1 AND scope IS NULL AND revoked_at IS NULL ORDER BY id FOR UPDATE)
UPDATE public.invitations SET revoked_at=sqlc.arg(at_time)::timestamptz,updated_at=sqlc.arg(at_time),confirmation_hash=NULL,confirmation_expires_at=NULL
WHERE id IN (SELECT id FROM issued);

-- name: EraseIssuedUnscoped :exec
DELETE FROM public.invitations WHERE issuer_id=$1 AND scope IS NULL;

-- name: EraseAddressed :exec
DELETE FROM public.invitations WHERE email_key=(
    SELECT a.email_key FROM public.accounts a WHERE a.id=$1 AND (a.email_verified_at IS NOT NULL OR EXISTS (SELECT FROM public.invitation_acceptances ia WHERE ia.account_id=a.id AND ia.invitation_id=invitations.id))
);

-- name: SaveInvitationConfirmation :exec
UPDATE public.invitations SET confirmation_hash=$2,confirmation_expires_at=$3,updated_at=$4 WHERE id=$1;

-- name: ForgetInvitationConfirmation :exec
UPDATE public.invitations SET confirmation_hash=NULL,confirmation_expires_at=NULL,updated_at=$2 WHERE confirmation_hash=$1;

-- name: BindInvitation :exec
INSERT INTO public.invitation_flows(id,invitation_id,kind,binding_hash,proof_hash,created_at,updated_at,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$6,$7);

-- name: InvitationBinding :one
SELECT id,invitation_id,kind,binding_hash,proof_hash,created_at,updated_at,expires_at FROM public.invitation_flows
WHERE kind=$1 AND binding_hash=$2;

-- name: ForgetBinding :exec
DELETE FROM public.invitation_flows WHERE binding_hash=$1;

-- name: PruneBindings :exec
DELETE FROM public.invitation_flows WHERE invitation_flows.expires_at<=$1 OR
(kind='email' AND NOT EXISTS (SELECT FROM public.email_sign_ins e WHERE e.token_hash=binding_hash AND e.consumed_at IS NULL));

-- name: EraseAccountBindings :exec
DELETE FROM public.invitation_flows WHERE binding_hash IN (
 SELECT token_hash FROM public.sessions s WHERE s.account_id=$1
 UNION ALL SELECT challenge_hash FROM public.email_passkey_challenges WHERE account_id=$1
 UNION ALL SELECT challenge_hash FROM public.totp_challenges c JOIN public.totp_enrollments e ON c.enrollment_id=e.id WHERE e.account_id=$1
 UNION ALL SELECT token_hash FROM public.email_sign_ins m WHERE m.account_id=$1)
 OR invitation_id IN (SELECT id FROM public.invitations WHERE issuer_id=$1 AND scope IS NULL);

-- name: InvitationByID :one
SELECT id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses,confirmation_hash,confirmation_expires_at,scope
FROM public.invitations WHERE id=$1;

-- name: MoveInvitationBinding :exec
UPDATE public.invitation_flows SET binding_hash=sqlc.arg(replacement),updated_at=sqlc.arg(at_time)
WHERE binding_hash=sqlc.arg(previous) AND kind='session' AND expires_at>sqlc.arg(at_time);

-- name: AcceptedContinuation :one
SELECT EXISTS(SELECT FROM public.invitation_acceptances WHERE id=$1 AND account_id=sqlc.arg(owner)::uuid);

-- name: ActiveSession :one
SELECT a.id,a.email,a.email_key,a.password_hash,s.csrf_hash,
       coalesce(s.last_used_at,s.created_at)::timestamptz AS last_use
FROM public.sessions s JOIN public.accounts a ON a.id=s.account_id
WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>$2 AND a.deleted_at IS NULL
AND coalesce(s.last_used_at,s.created_at)>sqlc.arg(idle_after)::timestamptz;

-- name: TouchSession :execrows
UPDATE public.sessions SET last_used_at=greatest(coalesce(last_used_at,created_at),sqlc.arg(at_time)::timestamptz),
updated_at=greatest(updated_at,sqlc.arg(at_time))
WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at>sqlc.arg(at_time)
AND coalesce(last_used_at,created_at)>sqlc.arg(idle_after)::timestamptz;

-- name: DeletionRequested :one
SELECT EXISTS(SELECT FROM public.account_deletions WHERE account_id=$1);

-- name: LockAddressedInvitations :many
SELECT id,issuer_id,token_hash,delivery,email_key,inviter,purpose,payload,created_at,updated_at,expires_at,revoked_at,max_uses,uses,confirmation_hash,confirmation_expires_at,scope
FROM public.invitations WHERE id=sqlc.arg(first_id)::uuid OR id IN (
    SELECT i.id FROM public.invitations i WHERE i.email_key=sqlc.arg(address)::text
    AND i.id<>sqlc.arg(first_id) AND i.revoked_at IS NULL AND i.expires_at>sqlc.arg(at_time)::timestamptz AND i.uses<i.max_uses
    ORDER BY i.id LIMIT sqlc.arg(remaining)::int
) ORDER BY id LIMIT 100 FOR UPDATE;

-- name: SaveAppleToken :execrows
INSERT INTO public.apple_refresh_tokens(id,account_id,client_id,subject,key_version,secret_ciphertext,created_at,updated_at)
SELECT $1,a.id,$3,$4,$5,$6,$7,$7 FROM public.accounts a
JOIN public.oidc_identities i ON i.account_id=a.id
WHERE a.id=$2 AND a.deleted_at IS NULL AND i.issuer='https://appleid.apple.com' AND i.subject=$4
ON CONFLICT (client_id,subject) DO UPDATE SET account_id=excluded.account_id,
key_version=excluded.key_version,secret_ciphertext=excluded.secret_ciphertext,updated_at=excluded.updated_at;

-- name: DeletionAppleTokens :many
SELECT t.id,t.client_id,t.subject,t.key_version,t.secret_ciphertext
FROM public.apple_refresh_tokens t JOIN public.accounts a ON a.id=t.account_id
JOIN public.account_deletions d ON d.account_id=a.id
WHERE t.account_id=$1 AND a.deleted_at IS NOT NULL AND d.completed_at IS NULL
ORDER BY t.id LIMIT 100;

-- name: EraseAppleToken :exec
DELETE FROM public.apple_refresh_tokens WHERE account_id=$1 AND id=$2 AND secret_ciphertext=$3;

-- name: EraseAppleTokens :execrows
DELETE FROM public.apple_refresh_tokens WHERE account_id=$1;

-- name: HasAppleTokens :one
SELECT EXISTS(SELECT FROM public.apple_refresh_tokens WHERE account_id=$1);

-- name: MobileOwner :one
SELECT a.id,a.email,a.email_key,a.password_hash,s.id AS session_id,
    EXISTS (SELECT FROM public.mobile_tokens WHERE refresh_hash=sqlc.arg(refresh)::bytea AND rotated_at IS NOT NULL) AS rotated
FROM public.accounts a JOIN public.sessions s ON s.account_id=a.id
WHERE s.id=(
    SELECT id FROM public.sessions WHERE token_hash=sqlc.arg(browser)::bytea
    UNION ALL SELECT session_id FROM public.mobile_authorizations WHERE code_hash=sqlc.arg(code)::bytea
    UNION ALL SELECT session_id FROM public.mobile_tokens WHERE refresh_hash=sqlc.arg(refresh)::bytea
    UNION ALL SELECT session_id FROM public.mobile_tokens WHERE access_hash=sqlc.arg(access)::bytea
) AND a.deleted_at IS NULL;

-- name: LockMobileSession :one
SELECT token_hash,csrf_hash,expires_at,coalesce(last_used_at,created_at)::timestamptz AS last_use
FROM public.sessions WHERE id=$1 AND account_id=$2 AND revoked_at IS NULL FOR UPDATE;

-- name: PruneMobileCodes :exec
DELETE FROM public.mobile_authorizations WHERE expires_at <= $1;

-- name: SaveMobileCode :exec
INSERT INTO public.mobile_authorizations(id,session_id,client_id,redirect_uri,code_hash,challenge,created_at,updated_at,expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$8);

-- name: TakeMobileCode :one
DELETE FROM public.mobile_authorizations WHERE code_hash=$1 AND session_id=$2
AND client_id=$3 AND redirect_uri=$4 RETURNING challenge,expires_at;

-- name: PruneMobilePairs :exec
DELETE FROM public.mobile_tokens WHERE expires_at <= $1;

-- name: SaveMobilePair :exec
INSERT INTO public.mobile_tokens(id,session_id,client_id,access_hash,refresh_hash,created_at,updated_at,expires_at,access_expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8);

-- name: LockMobileToken :one
SELECT id,client_id,access_expires_at,expires_at,rotated_at FROM public.mobile_tokens
WHERE session_id=$1 AND (refresh_hash=sqlc.arg(refresh)::bytea OR access_hash=sqlc.arg(access)::bytea)
FOR UPDATE;

-- name: RotateMobileToken :exec
UPDATE public.mobile_tokens SET rotated_at=sqlc.arg(at_time)::timestamptz,updated_at=sqlc.arg(at_time)
WHERE id=$1;
-- name: SaveProfile :exec
INSERT INTO public.account_profiles AS p (id,account_id,display_name,first_name,last_name,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$6)
ON CONFLICT (account_id) DO UPDATE SET
display_name=CASE WHEN sqlc.arg(set_display)::boolean THEN EXCLUDED.display_name ELSE p.display_name END,
first_name=CASE WHEN sqlc.arg(set_first)::boolean THEN EXCLUDED.first_name ELSE p.first_name END,
last_name=CASE WHEN sqlc.arg(set_last)::boolean THEN EXCLUDED.last_name ELSE p.last_name END,
updated_at=EXCLUDED.updated_at;

-- name: SessionCursor :one
SELECT created_at,id FROM public.sessions
WHERE account_id=$1 AND sha256(uuid_send(account_id)||uuid_send(id))=sqlc.arg(continuation)::bytea;

-- name: SessionPage :many
SELECT created_at,coalesce(last_used_at,created_at)::timestamptz AS last_use,expires_at,
       (token_hash=sqlc.arg(caller)::bytea)::boolean AS is_current,
       sha256(uuid_send(account_id)||uuid_send(id))::bytea AS continuation
FROM public.sessions
WHERE account_id=$1 AND revoked_at IS NULL AND expires_at>$2
AND coalesce(last_used_at,created_at)>sqlc.arg(idle_after)::timestamptz
AND (sqlc.arg(first_page)::boolean OR (created_at,id)<(sqlc.arg(before_time)::timestamptz,sqlc.arg(before_id)::uuid))
ORDER BY created_at DESC,id DESC LIMIT sqlc.arg(page_size);

-- name: InsertProfile :exec
INSERT INTO public.account_profiles (id,account_id,display_name,first_name,last_name,picture,picture_version,created_at,updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8);

-- name: EmailPolicy :one
SELECT EXISTS(SELECT FROM public.email_passkey_policies WHERE account_id=$1);

-- name: EmailSelections :many
SELECT s.credential_id FROM public.email_passkey_selections s JOIN public.passkey_credentials k
ON k.credential_id=s.credential_id AND k.account_id=s.account_id
WHERE s.account_id=$1 ORDER BY s.credential_id LIMIT $2 OFFSET $3;

-- name: ActivateEmailPolicy :exec
INSERT INTO public.email_passkey_policies(id,account_id,created_at,updated_at) VALUES ($1,$2,$3,$3);

-- name: DisableEmailPolicy :exec
DELETE FROM public.email_passkey_policies WHERE account_id=$1;

-- name: SelectEmailKey :execrows
INSERT INTO public.email_passkey_selections(id,account_id,credential_id,created_at,updated_at)
SELECT sqlc.arg(id)::uuid,k.account_id,k.credential_id,sqlc.arg(at_time)::timestamptz,sqlc.arg(at_time)
FROM public.passkey_credentials k WHERE k.account_id=$1 AND k.credential_id=$2 ON CONFLICT DO NOTHING;

-- name: DeselectEmailKey :execrows
DELETE FROM public.email_passkey_selections WHERE account_id=$1 AND credential_id=$2;

-- name: SaveEmailCodes :exec
INSERT INTO public.email_passkey_codes(id,account_id,code_hash,created_at,updated_at)
SELECT unnest(sqlc.arg(ids)::uuid[]),$1,unnest(sqlc.arg(hashes)::bytea[]),$2,$2;

-- name: SpendEmailCode :execrows
UPDATE public.email_passkey_codes SET consumed_at=$3::timestamptz,updated_at=$3
WHERE account_id=$1 AND code_hash=$2 AND consumed_at IS NULL;

-- name: StartEmailChallenge :exec
INSERT INTO public.email_passkey_challenges(id,account_id,challenge_hash,stage,session_id,email_binding,enrollment_id,target,browser_hash,ceremony,created_at,updated_at,expires_at,invited)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11,$12,$13);

-- name: EmailChallengeOwner :one
SELECT a.id,a.email,a.email_key,a.password_hash FROM public.email_passkey_challenges c JOIN public.accounts a ON a.id=c.account_id
WHERE c.challenge_hash=$1 AND a.deleted_at IS NULL;

-- name: LockEmailChallenge :one
SELECT id,account_id,challenge_hash,stage,session_id,email_binding,enrollment_id,target,browser_hash,ceremony,created_at,updated_at,expires_at,invited
FROM public.email_passkey_challenges WHERE account_id=$1 AND challenge_hash=$2 FOR UPDATE;

-- name: ChangeEmailChallenge :exec
UPDATE public.email_passkey_challenges SET stage=$2,target=$3,browser_hash=$4,ceremony=$5,updated_at=$6 WHERE id=$1;

-- name: DiscardEmailCeremony :exec
UPDATE public.email_passkey_challenges SET browser_hash=NULL,updated_at=$2 WHERE browser_hash=$1;

-- name: DeleteEmailChallenge :exec
DELETE FROM public.email_passkey_challenges WHERE id=$1;

-- name: ClearEmailChallenges :exec
DELETE FROM public.email_passkey_challenges WHERE account_id=$1;

-- name: PruneEmailChallenges :exec
DELETE FROM public.email_passkey_challenges WHERE expires_at<=$1;

-- name: InvalidateEmailProofs :exec
UPDATE public.email_sign_ins SET consumed_at=$2::timestamptz,updated_at=$2 WHERE account_id=$1 AND consumed_at IS NULL;

-- name: InvalidateEmailTOTP :exec
UPDATE public.totp_challenges SET consumed_at=$3::timestamptz,updated_at=$3
WHERE enrollment_id IN (SELECT id FROM public.totp_enrollments WHERE account_id=$1)
AND password_digest=$2 AND consumed_at IS NULL;


-- name: TransferEmailInvitation :execrows
UPDATE public.invitation_flows SET binding_hash=sqlc.arg(replacement),updated_at=sqlc.arg(at_time)
WHERE binding_hash=sqlc.arg(previous) AND kind='session' AND expires_at>sqlc.arg(at_time)
AND invitation_id=sqlc.arg(invitation_id);

-- name: ClearEmailSelection :exec
DELETE FROM public.email_passkey_challenges WHERE account_id=$1 AND stage='selection' AND target=$2;
