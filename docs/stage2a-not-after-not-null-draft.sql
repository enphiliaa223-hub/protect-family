-- DRAFT ONLY — DO NOT APPLY WITHOUT EXPLICIT APPROVAL
-- Stage 2A: make device_credentials.not_after NOT NULL
--
-- Preconditions (must verify manually before any apply):
--   1) SELECT COUNT(*) FROM device_credentials WHERE not_after IS NULL;
--   2) Review every NULL row: device_id, status, issued_at, trust context.
--   3) Take backup / run in transaction on staging first.
--
-- Why: schema 0006 left not_after nullable for legacy rows; code now fails
-- closed when not_after is NULL. Existing legacy rows (if any) would be
-- rejected by validity checks until backfilled.

BEGIN;

-- Option A (conservative, recommended for legacy ACTIVE rows with known issued_at):
-- Backfill missing not_after using the current policy (90 days from issued_at).
-- Review rows first; do NOT guess for rows with NULL issued_at.
-- UPDATE device_credentials
--    SET not_after = issued_at + interval '90 days'
--  WHERE not_after IS NULL AND issued_at IS NOT NULL;

-- Option B (strict, safest for unknown/compromised legacy rows):
-- Mark NULL-expiry ACTIVE credentials as EXPIRED/REVOKED by policy decision,
-- then force rotation/re-enrollment. Requires product/security approval.
-- UPDATE device_credentials
--    SET status = 'EXPIRED'
--  WHERE not_after IS NULL AND status = 'ACTIVE';

-- Option C (mixed):
-- Apply Option A for rows still within 90-day window; Option B for rows past
-- window or missing issued_at. Requires explicit row-by-row review.

-- After backfill verifies zero NULLs:
-- ALTER TABLE device_credentials ALTER COLUMN not_after SET NOT NULL;

-- Verification:
-- SELECT COUNT(*) FROM device_credentials WHERE not_after IS NULL;
-- SELECT status, COUNT(*) FROM device_credentials GROUP BY status;

ROLLBACK; -- draft safety: default is rollback. Change to COMMIT only with approval.
