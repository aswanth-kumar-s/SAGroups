<!--
  Description: Explains application setup, workbook routing, migrations and verification.
  Created By: Aswanth Kumar S
  Created Date: 2026-12-28
  Modified Version: V2.0

  Version     Date          Modified By        Reason
  V2.0        2026-12-29    Aswanth Kumar S    Document the Finance and contributions workbook split.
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
| `regression-tests.cjs` | Local Node.js regression suite (119 automated tests covering syntax, auth, RBAC, finance, triggers, emails, and edge cases) |
| `browser-regression-tests.cjs` | Browser end-to-end verification script |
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
| Users, OTP History, `Gold` (transactions), Events, Plan My Day and operational feedback lookups | `appDataAndOtherContributionsSpreadsheetUrl` in Finance → App Details |
| Live Gold, Silver and GMP | `liveGoldSilverGMPSpreadsheetUrl` in Finance → App Details |

Keep one entry for each routing key. Missing or duplicate routes block access to the affected workbook. Run `inspectDataSources_` from the editor and compare the logged links and counts to the intended sheets. Previous App Details URL properties, old operational workbook names and cached tab locations are ignored. Finance backups now include App Details. Restrict access accordingly.

Finish any ongoing migration before moving tabs. The temporary migration verifies workbook and sheet IDs. Moving a tab changes its identity. If you already completed the migration, keep your keys and copy the encrypted cells unchanged. Moving App Details alone does not require re-encryption.

## Running Tests

### Local Node Regression Suite
```bash
node regression-tests.cjs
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

## PIN upgrade and session cache

1. Restrict project and workbook access. Back up Users in a private location and verify that it can be restored. Pause user edits and sign-ins during migration.
2. Deploy WebPageAndTriggerHandler.gs and WebPage.html together. Retire older deployments that still write legacy hashes. Confirm sign-in before proceeding.
3. Add TempPinMigration.gs in the editor. Run `previewPinMigration_`. Check the counts against Users. Resolve any flagged row numbers first. Unknown formats, malformed history and formula-backed credentials require review. Never post PINs or hashes in logs.
4. Run `applyPinMigration_` once. If upgrading from the earlier property names, back them up first. Apply verifies the same secret under the new names before removing the old names. This activates PIN2 for new credentials and wraps existing SHA-256 verifiers and history with HMAC-SHA-256. Store PIN_PEPPER and PIN_KEY_CHECK securely outside the project and away from the sheet backup. Never regenerate them for protected records.
5. Preview again. Expect zero pending current and history cells. Test sign-in and PIN changes with a test account. Remove TempPinMigration.gs from the editor. If execution stopped partway through, retain both properties, repeat preview and resume apply. Writes are per cell. Do not revert to a server that cannot read PIN2. For recovery, restore the matching keys and only affected cells after checking for newer changes.

A valid login refreshes App Details, with cached settings available if the sheet read fails. Other requests use a five-minute cache. Logout clears client account data and invalidates server App Details and summary caches when the active token is revoked. Old summary entries expire naturally. Remember Me and theme preferences remain. Timing tests use local mocks, so measure real execution times in Apps Script before setting latency targets.

## Data encryption rollout

This is separate from the PIN migration. No live data is changed by copying these files. New writes through `encryptValue` switch to AES-256-GCM only after activation. The bundled MIT-licensed @noble/ciphers 1.3.0 runs locally in Apps Script. Each encrypted value uses a fresh nonce, UTF-8 and an authentication tag. Plaintext fields, formulas, headers, PIN verifiers, existing caches, external backups and older spreadsheet revisions are outside the conversion. Existing legacy cells cannot prove their original integrity. Verify known values before conversion.

1. Test in a private copy with isolated Script Properties and verified test-only workbook links. Back up all target workbooks and Script Properties separately. Confirm recovery. Limit editor access. Pause sign-ins, edits and scheduled writers during conversion.
2. Deploy `DataEncryption.gs`, `WebPageAndTriggerHandler.gs` and `WebPage.html` together. Retire incompatible deployments. Keep the current TriggersAndSchedules.gs. Add `TempDataMigration.gs` to the editor temporarily. Never install triggers for the migration.
3. Run `prepareDataEncryption_` with no pending key. It records a source fingerprint and logs sheet links. Review every link privately. If a wanted sheet is absent or points elsewhere, stop and fix configuration, then repeat preview. `inspectDataSources_` also reports App Details and Plan My Day locations and row counts. Confirm the original `encryptKey` is intact.
4. Open `GenerateDataKey.html` locally using a trusted browser. Do not deploy it. Generate one key, save it privately in a password manager and set the Apps Script **Script Property** `PENDING_DATA_KEY` to the same 64 lower-case hex characters. Clear the clipboard and close the page. Run `prepareDataEncryption_` again. It verifies the source fingerprint, installs the key, tests it and removes the pending property. Back up `DATA_ENCRYPTION_KEY`, `DATA_KEY_CHECK`, `DATA_MIGRATION_PLAN` and the original `encryptKey`. Never replace or remove these properties.
5. Run each function separately. Repeat the same one on MORE. DONE ends that group. Investigate NO SHEETS. Each run aims for 60 seconds and up to 12 blocks. A slow service call can exceed this target.

| Function | Scope |
| --- | --- |
| `migrateFinance_` | Parties, MonthlyLedger, ChitOverview, NonAuctionChits |
| `migrateGoldAndEvents_` | `Gold` and the selected Event sheet |
| `migrateTasks_` | Selected Plan My Day sheet |
| `migrateOtherSheets_` | Users including encrypted history and shared identities, OTP History, App Details |

The tool converts marked legacy ENC_ cells, checks authenticated cells and skips unmarked values. It verifies each block before advancing the cursor. On interruption, keep the same keys and workbook, prevent edits and rerun the same function. A partial block is safe to reread. Stop on key, source or data errors. Compare affected cells to backups before any restoration. Do not restore an old server over converted data. Verify sign-in, balances, task counts, settings, a new write and a reload before removing only TempDataMigration.gs and resuming writers. Repeating a finished group scans it again for verification.

### Recovering a missing preview or a moved tab

Keep the existing keys and progress properties. Run `prepareDataEncryption_` and check its final message. Row counts can change without invalidating a preview. A workbook ID, tab ID or tab name change affects the preview.

- **PREVIEW only** means encryption has not been activated. Verify every link against the backups. If a pending key already exists, reuse it. Run preparation again to activate.
- **MOVE PREVIEW only** means encryption is already active and one or more source groups changed. If the move was intentional and all links are correct, run `confirmMovedSheets_` and recheck the listed groups. This retains the old plan in `DATA_PREVIOUS_PLAN` and leaves keys and cursors unchanged.
- **Encryption active** means the batch functions can run. Stop on an unmatched key, an unexpected source or a changed group with unfinished work. Preserve backups and restore the original location or key before resuming.

## Freshness and browser privacy

App Details checks persisted values after saving. App Details follows the Finance workbook. No App Details URL property is required. The task screen and home summary fetch fresh rows on opening. Previously saved user identifiers and name-based birthday keys are cleared on load. Remember Me stores an opaque signed identifier for 30 days. A PIN is still required. Type an email to switch accounts or to use Forgot PIN. Uncheck Remember Me to remove the saved identifier.
