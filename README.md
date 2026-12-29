<!--
  Description: Explains application setup, workbook routing, migrations and verification.
  Created By: Aswanth Kumar S
  Created Date: 2026-12-28
-->
# SA Groups (V2.0) — Automated Operations & Finance System

A role-based Google Apps Script Web Application and Google Sheets backend for managing **Chit Funds & Interest Ledgers**, **Gold Holdings**, **Ceremony/Event Contributions**, **Plan My Day Tasks**, and **Automated Email & Billing Workflows**.

---

## Repository Structure

| File | Purpose |
| --- | --- |
| `WebPageAndTriggerHandler.gs` | Core backend RPCs, authentication/session security, encryption helpers, Finance/Non-Auction, Gold, Events, Plan My Day, and Manager Portal handlers |
| `DataEncryption.gs` | Permanent AES-GCM library and encrypted cell helpers |
| `TriggersAndSchedules.gs` | Time-driven scheduled jobs, Manager Portal manual trigger handlers, async queue worker, public config, maintenance checks, and year-end `resetSheets` rollover |
| `AutomatedSelfTest.gs` | 7 modular Apps Script QA self-test suites (`runQaSuite1`–`runQaSuite7` and `runAllAutomatedSelfTests`) using an isolated dummy workbook with in-memory mail capture |
| `WebPage.html` | Unified single-page frontend (Login, Sign Up, Forgot PIN, Home Dashboard, Finance, Gold, Events, Plan My Day, and Manager Portal: Users, App Details, Triggers) |
| `EstimatedChitAmountMail.html` | HTML email template for monthly estimated chit payable notifications |
| `OwnerMonthlyReportMail.html` | HTML email template for owner monthly finance & interest reports |
| `UserDataPurgeArchiveMail.html` | HTML email template for user data purge/archive summaries |
| `regression-tests.cjs` | Local Node.js regression suite (128 automated tests covering syntax, auth, RBAC, finance, triggers, emails, and edge cases) |
| `SA Groups Architecture v2.0.docx` | End-to-end V2.0 Architecture Document |
| `SA Groups QA Testing Report v2.0.docx` | End-to-end V2.0 QA Testing & Validation Report |

---

## Key Features

- **Unified Auth & Security:** Email + PIN authentication, 6-digit email OTP verification (10-minute expiry), disposable email blocking, 3-attempt PIN lockout, PIN history reuse prevention, single active session per user, and Emergency/Scheduled Maintenance lockouts.
- **Manager & User Portals:** Managers can switch between User View and Manager View (`Users`, `App Details`, `Triggers`) with strict team-level data isolation.
- **Encrypted Finance & Non-Auction Chits:** Encrypted `Parties`, `MonthlyLedger`, `ChitOverview`, and `NonAuctionChits` tables with automatic previous-month balance propagation, `Prev Bal Manual Override`, and Non-Auction schedule validation.
- **Gold, Events & Plan My Day:** Live Gold/Silver rate tracking, multi-karat holdings, per-user ceremony contribution tracking, and assignable Plan My Day tasks with Google Calendar integration.
- **Automated Triggers & QA Popup:** Scheduled daily/monthly/year-end triggers plus a Manager Portal **Triggers** tab, including **Run Automated QA Self-Tests** with an interactive pass/fail results popup.

---

## Setup & Deployment (Google Apps Script)

1. Open your Google Apps Script project and add/update:
   - `DataEncryption.gs` (permanent)
   - `WebPageAndTriggerHandler.gs`
   - `TriggersAndSchedules.gs`
   - `AutomatedSelfTest.gs`
   - `WebPage.html`
   - `EstimatedChitAmountMail.html`
   - `OwnerMonthlyReportMail.html`
   - `UserDataPurgeArchiveMail.html`
2. Before deploying, copy the populated **App Details** tab into the Finance workbook. Preserve encrypted values, headers and formulas. Use the same Apps Script project and encryption properties. Verify the source links before retiring the old tab.
3. Deploy as a **Web App** (`Execute as: Me`).

---

## Workbook routing

| Data | Source |
| --- | --- |
| Finance and App Details | The active Finance workbook resolved by the existing Finance helper |
| Users, OTP History, `Gold` (transactions), Events, Plan My Day and operational feedback lookups | `coreVaultSpreadsheetUrl` in Finance → App Details |
| Live Gold, Silver and GMP | `liveGoldSilverGMPSpreadsheetUrl` in Finance → App Details |

Keep one entry for each routing key. Missing or duplicate routes block access to the affected workbook. Verify the Finance and Core Vault workbooks before deployment. Previous App Details URL properties, old operational workbook names and cached tab locations are ignored. Finance backups now include App Details. Restrict access accordingly.

Finish any ongoing migration before moving tabs. The temporary migration verifies workbook and sheet IDs. Moving a tab changes its identity. If you already completed the migration, keep your keys and copy the encrypted cells unchanged. Moving App Details alone does not require re-encryption.

## Running Tests

### Local Node Regression Suite
```bash
node regression-tests.cjs
node regression-tests.cjs --session-only
node regression-tests.cjs --browser
```

### Apps Script Automated QA Self-Tests
- **From the Web App:** Log in as a Manager, open **Manager Portal → Triggers**, and click **Run Automated QA Self-Tests**.
- **From the Apps Script Editor:** Run `runAllAutomatedSelfTests()` or any individual `runQaSuite1_*`–`runQaSuite7_*` function.

### Apps Script clock triggers

New registrations queue a maxSafeUsers check after insertion. The worker counts users when it runs. If scheduling fails, the registration handler runs the check directly. Managers receive a capacity alert only above the limit. Reopening an account does not add a user. The daily timer also checks the count.

Saving, changing or cancelling a maintenance window queues a member email immediately. The background worker skips superseded updates. Notices use the Scheduled Maintenance Gmail thread when the recipients match and Gmail threading is available. Delivery time depends on the queue. The minutes timer handles later reminders, start and completion.

Use Asia/Kolkata for the project and timers. Install one trigger per handler. Replace overlapping schedules. Each daily trigger checks its own date before doing the work.

| Handler | Timer | Automatic action |
| --- | --- | --- |
| sendScheduledMaintenanceAlerts | Minutes timer, every 15 or 30 minutes | Checks upcoming, active and completed maintenance |
| checkMaxSafeUsersScheduled | Day timer, daily | Alerts managers above maxSafeUsers |
| notifyChitsEndingInTwoMonths | Day timer, daily | First day of the month |
| estimatedChitAmount | Month timer, 25th | Runs on every invocation |
| enforceMonthlyBillPayments | Day timer, daily | Configured day, capped at month-end |
| reminderForAssigningZero | Month timer, 27th | Queue one email per new consolidated Plan My Day task for the owner or assigned manager |
| assignZeros | Month timer, 28th | Fill missing entries and carry balances forward |
| prepareOwnerMonthlyReport, sendMonthlyBills, sendChitProfitMail | Separate daily timers | Last calendar day, after zero assignment and daily accrual |
| resetSheets | Day timer, daily | December 31 only, after all monthly jobs and before midnight IST |

For January through November, assignZeros recalculates changed parties and saves the closing balance as the next existing month's opening balance when automatic carry-forward applies. Manual balances are preserved. On December 28 it fills missing entries only. On December 31 resetSheets carries December's balance into January.

Allow separate time windows for dependent jobs. The Manager Portal can run either alert check on demand. Annual reset is scheduled only.

## Annual reset and retry recovery

Keep one daily resetSheets trigger after the month-end work in India time. On December 31 the script locks the reset, checks the backup against Parties and MonthlyLedger, prepares a nonempty PDF and verifies the next ledger before mailing managers. Current active rows roll into January. Closed parties and other years are retained. A completed run skips repeats. Leave annual_rollover_<workbook ID> in Script Properties. It holds one rolling checkpoint per Finance workbook.

If a run stops, pause edits and inspect Executions, Drive, the checkpoint and Sent mail. Check the backup ID and the December rows before any recovery. A repeat December 31 run can resume a verified backup or ledger write. An interrupted copy, conflicting data, an unfinished previous year or uncertain delivery needs manual reconciliation. Never clear the checkpoint to force another run. After December 31 the daily trigger does not catch up automatically.

Within a queued job each message is reserved before sending. Confirmed messages are skipped on retry. For uncertain results the worker logs the job ID, keeps its _mail receipt and stops the job. Review all recipients and any remaining work before sending anything manually. Separate jobs and provider retries cannot guarantee exactly-once delivery. Profit reports also use hashed party IDs in ChitOverview sheet metadata. Keep IDs unique and stable. A restored row does not start a new reporting cycle.

Use Task IDs for replay protection. Recurring tasks have one successor per parent and respect the inclusive end date. Verify previously sent reports before enabling the profit trigger. No new columns are required after the three state headers have been verified.

## Move PIN settings, milestones and non-auction metadata

For an installation that has already completed the AES and Core Vault migrations, use this section only.

1. Back up Finance, Core Vault and Script Properties privately. Pause scheduled writers, queued jobs and user edits. Keep old deployments offline during the change. Save the current WebPageAndTriggerHandler.gs, TriggersAndSchedules.gs, WebPage.html and AutomatedSelfTest.gs in the existing bound project. Keep DataEncryption.gs. Add MigrateAppProperties.gs temporarily. No new trigger is needed.
2. Run setupAppColumns once. It checks Users, NonAuctionChits and ChitOverview, appending only missing state headers. Existing delivery states, milestones, account PINs and metadata are preserved. Run previewAppProperties. This reads the original settings without writing. Check conflicts and unmatched counts. Stop on REVIEW and compare IDs, accounts and backups. Unmatched entries remain in Script Properties. A non-auction map with unmatched entries is retained as a whole. No partial deletion of the map is attempted.
3. Check Gmail Sent for previously delivered Chit Earnings Reports. The preview lists completed, unmarked ChitOverview row numbers and codes. If a report was already delivered, put only its code in the alreadySent list inside reviewPreviousProfitMail, e.g. ["code1","code2"]. Run reviewPreviousProfitMail and reset the list to []. Skip this step if none were sent. This operation records past delivery without sending mail. A changed row requires a new preview.
4. If changes are pending, run migrateAppProperties. This copies the same PIN pepper and check to PIN_PEPPER and PIN_KEY_CHECK and writes encrypted Milestone Levels in Users and Chit Metadata in NonAuctionChits. No PIN reset is needed. Keep the new finance state columns last. Run previewAppProperties again. Expect OK and zero changes. Run verifyDataEncryption and require PASS. The protected count can increase.
5. Redeploy the permanent changes with user traffic still paused. Verify existing PIN login, balances, milestone state, non-auction terms, contact and commission. Do not restore older code over the additional columns. Retire incompatible deployments. If verification fails, keep the original properties and compare the private backup.
6. If old properties remain, run cleanupAppProperties only after successful validation. It checks the copied values again before removing verified PIN aliases, transferred milestone keys, the completely matched non-auction property, the two retired discovery settings and old maintenance dismissal flags. Keep active signing, encryption, session and queue properties. Remove MigrateAppProperties.gs from Apps Script, deploy the permanent files without the helper and resume normal work. Keep its repository copy for regression tests.

The permanent app uses only the current PIN keys and sheet-based state. Do not deploy until the preview reports OK and zero changes. Each active_session_ property identifies the current login of one account. Removing it forces sign-in at the next session check and a new login recreates it. Leave these properties to the app.

### Repeated operations and delivery

ChitOverview stores encrypted Profit Mail State per retained party ID. Manual and scheduled runs share one lock and recipient grouping. A pending reservation is flushed before sending. Sent rows are skipped. For pending or review rows, check Sent mail before retrying. Leave the cell intact if delivery is uncertain. Only after verifying no delivery, back up the workbook and clear that one state cell to allow a retry. Removing and recreating a row can remove its delivery history.

A new or cloned task form generates one request ID. Resubmitting that request reuses its task on sheets with a Task ID column. Intentional new forms remain distinct. Repeating a closing action does not create a second recurring task. Duplicate open system tasks and identical pending email payloads are suppressed. Separate events, provider retries and interrupted external calls do not carry a universal exactly-once guarantee.

Maintenance notices follow the configured window. The app removes retired maintenance keys on load and no longer writes email-based dismissal keys. Feedback timestamps and theme remain local preferences.

## Earlier AES and Core Vault migration only

1. Back up Finance, Core Vault and Script Properties privately. Pause edits and scheduled writers. For incomplete migrations use the compatible project at commit d15be37. Never regenerate the existing keys.
2. Replace only DataEncryption.gs on the migrated backend. Run verifyDataEncryption from the editor. Stop on errors or REVIEW. Compare the sheet list and counts with the originals. PASS checks marked ciphertext and migration state across Finance, Core Vault and Script Properties. It cannot establish completeness of plaintext, external backups or previous revisions.
3. Install the updated permanent files above and temporarily add RenameCoreVaultKey.gs. Run renameCoreVaultKey once. It renames appDataAndOtherContributionsSpreadsheetUrl to coreVaultSpreadsheetUrl in Finance App Details. The existing URL and description stay intact. Use unique Key and Value headers. Run verifyDataEncryption again.
4. Redeploy, retire incompatible deployments and test login, balances, tasks, settings, saving and reloading. With writers still paused run cleanupMigrationProperties only after confirming recovery backups. It repeats verification and deletes only encryptKey, DATA_MIGRATION_PLAN, DATA_PREVIOUS_PLAN and DATA_SOURCE_PREVIEW. Remove the temporary file and old migration helpers. Resume scheduled work.
5. Retain DATA_ENCRYPTION_KEY, DATA_KEY_CHECK, PIN_PEPPER, PIN_KEY_CHECK and active signing secrets. Keep the original keys securely offline for older backups. The bundled MIT-licensed cipher runs within Apps Script.

## Remember Me

Sign in once with Remember Me selected. The browser stores encrypted email and a non-exportable key in IndexedDB for autofill for up to 30 days. Anyone using the same browser profile can see the filled address. Uncheck Remember Me to forget it. Blocking browser storage may prevent autofill.

## Migration review and optional hidden tab cleanup

If verification reports REVIEW, keep all original properties. Check unfinishedGroups, pendingKey, legacy and invalid, plus the per-sheet counts. A cursor marks a batch to resume on the matching migration version. Stop on invalid ciphertext. Never clear a cursor manually to force a pass.

After migration, with the bound Finance spreadsheet open and writers paused, run deleteHiddenFinanceSheets from RenameCoreVaultKey.gs before removing the temporary file. Leave confirmation empty on the first run. Review every tab in the execution log and check formula dependencies. Only if all listed tabs should be removed, replace the empty confirmation line in the function with the complete line printed in the log, save and rerun. Clear the confirmation afterwards. A changed list requires a new preview. The function preserves visible and required Finance tabs, requires PASS and creates a recovery copy before deletion. Restrict access to the backup. This is optional and never runs on a timer.
