## 0.4.8

- Read the existing server identity without acquiring a database write lock during health checks.
- Support Unicode admin passwords. Existing passwords, device pairings and data formats are unchanged.
- Generate pairing codes only from the signed-in web admin page. Codes are shown once and expire after 30 minutes.
- Disable HTTP access logs and browser caching of ledger responses. Omit exception details from request and backup error logs.
- Keep a local backup before updating. No database migration is required.
