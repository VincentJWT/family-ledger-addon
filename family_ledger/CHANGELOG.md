## 0.4.9

- Rate-limit pairing-code and admin-login attempts (per-IP lockout with
  exponential backoff; generating a fresh pairing code clears it).
- Sync: an edit older than the server copy is rejected as stale instead of
  overwriting the newer version; receipt-photo/OCR-only changes now count
  as updates, and pull responses carry receipt image hashes so phones
  re-download replaced photos.
- Restore now removes receipt images that are not in the backup, refuses
  sync writes with a retryable 503 while restoring, and rolls back on
  failure.
- Includes the 0.4.8 fixes; source of truth is the private FamilyLedger
  repo again (this release was exported from it).
- Keep a local backup before updating. No database migration is required.
  Update the add-on before installing App 0.4.5.

## 0.4.8

- Read the existing server identity without acquiring a database write lock during health checks.
- Support Unicode admin passwords. Existing passwords, device pairings and data formats are unchanged.
- Generate pairing codes only from the signed-in web admin page. Codes are shown once and expire after 30 minutes.
- Disable HTTP access logs and browser caching of ledger responses. Omit exception details from request and backup error logs.
- Keep a local backup before updating. No database migration is required.
