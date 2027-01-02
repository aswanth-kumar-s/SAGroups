<!--
  Description: Explains application setup, workbook routing, recovery and verification.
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
| `regression-tests.cjs` | Local Node.js regression suite (146 simulated checks and 304 Chrome checks covering syntax, auth, RBAC, finance, triggers, emails, and edge cases) |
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

Use the current verified workbook layout. Keep the same encryption and signing keys. Never share backups or Script Properties in a public repository.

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
| enforceMonthlyBillPayments | Day timer, daily | Configured day, capped at month-end. Internal employees are exempt. |
| reminderForAssigningZero | Month timer, 27th | Queue one email per new consolidated Plan My Day task for the owner or assigned manager |
| assignZeros | Month timer, 28th | Fill missing entries and carry balances forward |
| prepareOwnerMonthlyReport, sendMonthlyBills, sendChitProfitMail | Separate daily timers | Last calendar day, after zero assignment and daily accrual |
| resetSheets | Day timer, daily | December 31 only, after all monthly jobs and before midnight IST |

For January through November, assignZeros recalculates changed parties and saves the closing balance as the next existing month's opening balance when automatic carry-forward applies. Manual balances are preserved. On December 28 it fills missing entries only. On December 31 resetSheets carries December's balance into January.

Allow separate time windows for dependent jobs. The Manager Portal can run either alert check on demand. Annual reset is scheduled only.

## Annual reset and retry recovery

Internal employees accrue no daily charges, receive no monthly bill or overdue notices (including copies), and retain their account status during billing enforcement. Existing balances are preserved. Scheduled and manual billing use the same exemption. Queued bills recheck the employee flag before delivery.

The only roles are Manager and User. A manager uses the same sign-in and can switch between User View and Manager Portal. The server checks team assignments for record access, PIN resets and exports. Unsupported role values receive User rights. Publish WebPage.html and WebPageAndTriggerHandler.gs together for the managerSendResetPasswordEmail endpoint.

Selecting Annual Finance Reset in Triggers displays the schedule without starting a reset. Keep one daily resetSheets trigger after the month-end work in India time. On December 31 the script locks the reset, checks the backup against Parties and MonthlyLedger, validates the backup URL and verifies the next ledger before mailing managers only the backup link. Drive permissions are unchanged. Current active rows roll into January. Closed parties and other years are retained. After sending the annual report, the tasks checkpoint creates one open High priority Plan My Day task per active manager, due January 7. System assigns "Review the yearly refresh data and update any, if needed." Each assignee receives the standard queued task message. A December 31 retry at this checkpoint skips ledger writes, the annual report and notices already queued. A completed run skips repeats. Leave annual_rollover_<workbook ID> in Script Properties. It holds one rolling checkpoint per Finance workbook and the IDs and names of previous completed backups.

Only managers can use Triggers -> Review Annual Backups. Trigger labels sort alphabetically. The live workbook and past backups open in separate tabs. Backups are listed oldest first. Review the live workbook and the exact file names before choosing Move to trash. This is manual only. It verifies recorded IDs, spreadsheet type, exact backup names, and past calendar years in India, and stops during unfinished rollovers. Files absent from the checkpoint history, including older backups made before tracking began, are excluded. Restoring a trashed backup requires Drive. Past annual email links may stop working. No permanent deletion or automatic purge is performed by the app.

If a run stops, pause edits and inspect Executions, Drive, the checkpoint and Sent mail. Check the backup ID and the December rows before any recovery. A repeat December 31 run can resume a verified backup or ledger write. An interrupted copy, conflicting data, an unfinished previous year or uncertain delivery needs manual reconciliation. Never clear the checkpoint to force another run. After December 31 the daily trigger does not catch up automatically.

Within a queued job each message is reserved before sending. Confirmed messages are skipped on retry. For uncertain results the worker logs the job ID, keeps its _mail receipt and stops the job. Review all recipients and any remaining work before sending anything manually. Separate jobs and provider retries cannot guarantee exactly-once delivery. Profit reports also use hashed party IDs in ChitOverview sheet metadata. Keep IDs unique and stable. A restored row does not start a new reporting cycle.

Use Task IDs for replay protection. Recurring tasks have one successor per parent and respect the inclusive end date. Verify previously sent reports before enabling the profit trigger. No new columns are required after the three state headers have been verified.

## Current deployment

Copy the four permanent Apps Script files and four HTML files listed above into the bound project. The retired migration and hidden-sheet deletion scripts are no longer part of this release. Do not rerun setup. Existing workbooks need Milestone Levels in Users, Chit Metadata in NonAuctionChits and Profit Mail State in ChitOverview, each as the last column.

Keep DATA_ENCRYPTION_KEY, DATA_KEY_CHECK, PIN_PEPPER, PIN_KEY_CHECK, APP_HMAC_SECRET, active sessions, rollover checkpoints and queue state. Run verifyDataEncryption from the editor for a read-only audit. Stop on REVIEW and preserve the original keys and backups. Verification covers marked data and cannot prove that every expected record exists.

Review project editors, workbook access, deployment audience, backup sharing and email recipients before release. Decrypted summaries can be cached on the server. Cache-backed request counters permit requests on cache errors. Avoid shared browser profiles for financial operations.

### Repeated operations and delivery

ChitOverview stores encrypted Profit Mail State per retained party ID. Manual and scheduled runs share one lock and recipient grouping. A pending reservation is flushed before sending. Sent rows are skipped. For pending or review rows, check Sent mail before retrying. Keep state cells and sheet metadata intact. A restored row may still have a delivery receipt. Reconcile delivery before any manual action.

A new or cloned task form generates one request ID. Resubmitting that request reuses its task on sheets with a Task ID column. Intentional new forms remain distinct. Repeating a closing action does not create a second recurring task. Duplicate open system tasks and identical pending email payloads are suppressed. Separate events, provider retries and interrupted external calls do not carry a universal exactly-once guarantee.

Maintenance notices follow the configured window. The app removes retired maintenance keys on load and no longer writes email-based dismissal keys. Feedback timestamps and theme remain local preferences.

## Remember Me

Sign in once with Remember Me selected. The browser stores encrypted email and a non-exportable key in IndexedDB for autofill for up to 30 days. Anyone using the same browser profile can see the filled address. Uncheck Remember Me to forget it. Blocking browser storage may prevent autofill.

## Performance checks

Run `node regression-tests.cjs` and `node regression-tests.cjs --browser`. Local tests use simulated services and cover 312 ledger rows, 250 tasks and grouped Home requests. Deploy WebPage.html and WebPageAndTriggerHandler.gs together. Update AutomatedSelfTest.gs for QA timing reports.

Measure cold and warm loads through visible results on a test deployment. Check browser console warnings for slow views and tile requests and inspect the Apps Script QA summary's `slowTests` list. Five seconds is a target. Service delays, locks and network time vary.

## Email layout and delivery

Publish the three Mail HTML templates together with TriggersAndSchedules.gs and WebPageAndTriggerHandler.gs. For one To address, the greeting uses the matching Users name. Unknown or multiple recipients receive a generic greeting. CC and BCC do not determine the greeting. Leave one blank line after the greeting. Direct reports omit the repeated owner heading. Manager summaries retain owner labels. VIP greetings prefer vipBirthdayName. Body text follows the yearly email (14px desktop, 13px mobile), with compact mobile tables. A bold italic closing and Team SA Groups precede the gray mailbox note. Login and email-change details remain restricted to their intended recipients.

Monthly reports retain all 11 columns in one table per owner with shorter headings on narrow screens. Chrome automation renders the monthly report, estimated chit amounts, archive, annual report, chit profit scenarios, shared summary tables and notification wrapper at 320, 360, 390, 768 and 1024 pixels. The checks cover centered totals, use of the available message width and horizontal overflow. At the three phone widths, a second pass removes embedded and linked stylesheets and checks that borders, header colors, text and width survive. Confirm the result with a newly delivered message in the target email client after deployment.

All notifications use the SA Groups display name with the existing sending mailbox. The display name is independent of the thread key. Email buttons use HTTPS links. Keep appProdUrl set to the intended HTTPS deployment in App Details. Verify the sending account and authentication on a newly received message if Gmail displays a warning.

Enable the Advanced Gmail service for threading. Each live Gmail send searches Sent again and uses the newest matching outgoing message across result pages. If that search finds no match, the sender checks Gmail header metadata. It ignores old message IDs and caller-provided candidates. Queue receipts remain in place to prevent a retry after confirmed or uncertain delivery. The Daily Plan My Day Briefing uses only the shared header. Thread reuse requires a matching sender, subject, audience and conversation key. Changed recipients and missing matches start separate conversations. The MailApp fallback cannot set thread headers. QA uses simulated delivery.

## Manager changes and reports

Estimated chit reports route by account email, even for managers and owners with identical names. Each chit deducts only its own actual interest. Yearly interest sums the ledger year only in the anniversary month. Other Interest Total includes interest-only sheets for the same organiser, matched by owner first. When just one owner holds the chits, their report includes other owners' interest-only amounts within the run scope. If multiple owners hold chits and none owns an interest-only entry, the script logs a warning and leaves that entry unallocated. Net Payable subtracts both kinds of interest once. Owner and grand totals sum these net amounts.

Scheduled monthly Finance and estimated chit reports group inactive owners by the exact set of active assigned managers. Each set gets one shared message per report run. Groups with different audiences remain separate. Manual runs retain the existing team filter.

When a manager becomes inactive through User Management, the inactivity scan or account closure, team members assigned to that manager transfer to all remaining active Managers. This grants those Managers the usual team access. Existing unrelated teams stay unchanged. With no replacement available, review the Users directory and assign an active Manager before relying on team access.

Each changed assignment queues a User Account Update. The worker checks the current assignment before sending. Active members receive the message with their assigned managers copied. For inactive members the managers receive it directly. Gmail Reply-To includes the assigned active managers. The MailApp fallback supports one reply address. No historical reassignment runs on deployment.

## VIP birthday delivery

Keep one daily time-driven trigger for `sendDailyBirthdayGreetings` on the deployment containing the fix. The scheduled VIP greeting uses `vipBirthdayEmail` and `vipBirthdayDate` (MM-DD text, India time), plus `vipBirthdaySubject` and `vipBirthdayMessage`. The VIP mailbox can be inactive or absent from Users. The usual manager CC and Reply-To rules apply, including the fallback to all active managers. Ordinary birthday greetings still require an active user. Manual manager runs retain team restrictions.

Review the birthday result in Executions. The VIP status and total accepted send count are logged without addresses. A failed send raises an error. Check Sent before retrying because separate executions can send again. A run on a later date does not backfill earlier birthdays. QA suite 7 exercises an inactive VIP using the captured outbox.
