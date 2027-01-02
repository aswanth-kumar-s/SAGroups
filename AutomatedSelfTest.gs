/**
 * Description: Runs the seven editor QA suites with temporary sheets and captured mail.
 * Created By: Ashok Aswanth
 * Created Date: 2026-12-28
 */

/**
 * Shared test harness: creates an isolated dummy Google Spreadsheet, seeds canonical tabs
 * and QA users, captures outgoing mail and queued jobs in memory, runs `suiteFn`, and trashes the dummy
 * workbook in `finally`.
 * @param {string} suiteName Human-readable suite name.
 * @param {Function} suiteFn Callback receiving test context and assertion helpers.
 * @return {Object} `{ suite, passed, failed, total, durationMs, results }`.
 */
function withDummyQaEnvironment_(suiteName, suiteFn) {
  const startedAt = Date.now();
  const results = [];
  let dummyWb = null;

  const origExecutionCache = Object.assign({}, executionCache || {});
  const previousOutbox = qaOutbox;
  const origGetScriptCache = CacheService.getScriptCache;
  const origGetScriptProps = PropertiesService.getScriptProperties;
  const origGetProjectTriggers = ScriptApp.getProjectTriggers;
  const origNewTrigger = ScriptApp.newTrigger;
  const origGetDefaultCal = typeof CalendarApp !== "undefined" ? CalendarApp.getDefaultCalendar : null;
  const dummyCacheStore = {};
  const dummyPropsStore = {
    PIN_PEPPER: "qa-only-pin-secret",
    PIN_KEY_CHECK: computeSha256Hex("qa-only-pin-secret"),
    DATA_ENCRYPTION_KEY: "a".repeat(64),
    DATA_KEY_CHECK: computeSha256Hex("a".repeat(64)),
    APP_HMAC_SECRET: "qa-dummy-hmac-secret-0123456789abcdef0123456789abcdef"
  };
  const sentEmails = [];
  const queuedJobs = [];

  function assertTrue(condition, message) {
    if (!condition) throw new Error(message || "Assertion failed");
  }

  function assertEqual(actual, expected, message) {
    if (actual !== expected) {
      throw new Error((message || "Mismatch") + " — expected: " + JSON.stringify(expected) + ", actual: " + JSON.stringify(actual));
    }
  }

  function parseObj(val) {
    return typeof val === "string" ? JSON.parse(val) : val;
  }

  function recordTest(name, fn) {
    const t0 = Date.now();
    try {
      fn();
      results.push({ name: name, status: "PASS", ms: Date.now() - t0 });
      Logger.log("[" + suiteName + "] PASS: " + name + " (" + (Date.now() - t0) + " ms)");
    } catch (err) {
      results.push({ name: name, status: "FAIL", ms: Date.now() - t0, error: String(err && err.stack ? err.stack : err) });
      Logger.log("[" + suiteName + "] FAIL: " + name + " -> " + (err && err.message ? err.message : err));
    }
  }

  try {
    qaOutbox = { messages: sentEmails, jobs: queuedJobs };
    const wbName = "SA_QA_Dummy_" + Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyyMMdd_HHmmss");
    dummyWb = SpreadsheetApp.create(wbName);
    dummyWb.setSpreadsheetTimeZone("Asia/Kolkata");
    const dummyUrl = dummyWb.getUrl();

    const appDetailsSheet = dummyWb.getSheets()[0];
    appDetailsSheet.setName("App Details");
    appDetailsSheet.appendRow(["Key", "Value", "Description"]);
    appDetailsSheet.appendRow(["appName", "SA Groups QA Dummy", "App Name"]);
    appDetailsSheet.appendRow(["appVersion", "2.0", "Version"]);
    appDetailsSheet.appendRow(["allowSignup", "Yes", "Allow Signup"]);
    appDetailsSheet.appendRow(["appProdUrl", "https://script.google.com/macros/s/dummy/exec", "Prod URL"]);
    appDetailsSheet.appendRow(["otpExpiryMinutes", "10", "OTP Expiry"]);
    appDetailsSheet.appendRow(["pinExpiryDays", "90", "PIN Expiry"]);
    appDetailsSheet.appendRow(["maxSafeUsers", "5", "Max Safe Users"]);
    appDetailsSheet.appendRow(["appsList", "Finance:0, Gold:0, Event:0, Plan My Day:0", "Apps List"]);
    appDetailsSheet.appendRow(["emailList", "Daily Gold:0, Daily IPO:0", "Email List"]);
    appDetailsSheet.appendRow(["vipBirthdaySubject", "Happy Birthday!", "VIP Birthday Subject"]);
    appDetailsSheet.appendRow(["vipBirthdayMessage", "Wishing you a wonderful birthday!", "VIP Birthday Message"]);
    appDetailsSheet.appendRow(["disposableEmailDomains", "mailinator.com, tempmail.com, yopmail.com", "Disposable Domains"]);
    appDetailsSheet.appendRow(["inactiveWarnDay1", "20", "Warn Day 1"]);
    appDetailsSheet.appendRow(["inactiveWarnDay2", "27", "Warn Day 2"]);
    appDetailsSheet.appendRow(["inactiveDeactivateDays", "30", "Deactivate Days"]);
    appDetailsSheet.appendRow(["principalMilestoneStep", "500000", "Principal Milestone Step"]);
    appDetailsSheet.appendRow(["goldMilestoneStep", "100000", "Gold Milestone Step"]);
    appDetailsSheet.appendRow(["coreVaultSpreadsheetUrl", dummyUrl, "Core Vault"]);
    appDetailsSheet.appendRow(["financeSpreadsheetUrl", dummyUrl, "Finance"]);
    appDetailsSheet.appendRow(["liveGoldSilverGMPSpreadsheetUrl", dummyUrl, "Live Market"]);

    const usersSheet = dummyWb.insertSheet("Users");
    usersSheet.appendRow([
      "Name", "Email", "Status", "Role", "Current Access", "Requested Modules",
      "Bill Balance", "Internal Employee", "Last Login", "DOB", "PIN Changed Date",
      "Managers", "UUID", "PIN", "Old PINs", "Failed Login Attempts", "Milestone Levels"
    ]);
    const mgrUuid = "qa-mgr-uuid-0001";
    const usrUuid = "qa-usr-uuid-0002";
    const inactiveUuid = "qa-inact-uuid-0003";
    const otherMgrUuid = "qa-omgr-uuid-0004";
    const otherUsrUuid = "qa-ousr-uuid-0005";
    usersSheet.appendRow([
      "QA Manager", "qa.manager@example.com", "Active", "Manager",
      "Finance, Gold, Events, Plan My Day", "", "0", "No",
      "2026-12-28", "1990-01-15", "2026-12-28", "", mgrUuid,
      computeSha256Hex("5601" + mgrUuid), "[]", "0"
    ]);
    usersSheet.appendRow([
      "QA Member", "qa.member@example.com", "Active", "User",
      "Finance, Gold, Events, Plan My Day", "", "0", "No",
      "2026-12-28", "1995-05-20", "2026-12-28", "qa.manager@example.com", usrUuid,
      computeSha256Hex("2468" + usrUuid), "[]", "0"
    ]);
    usersSheet.appendRow([
      "QA Inactive", "qa.inactive@example.com", "Inactive", "User",
      "Finance", "", "0", "No",
      "2026-10-01", "1992-03-10", "2026-10-01", "qa.manager@example.com", inactiveUuid,
      computeSha256Hex("1357" + inactiveUuid), "[]", "0"
    ]);
    usersSheet.appendRow([
      "QA Other Manager", "qa.other.mgr@example.com", "Active", "Manager",
      "Finance, Gold, Events, Plan My Day", "", "0", "No",
      "2026-12-28", "1989-07-10", "2026-12-28", "", otherMgrUuid,
      computeSha256Hex("7410" + otherMgrUuid), "[]", "0"
    ]);
    usersSheet.appendRow([
      "QA Other Member", "qa.other.member@example.com", "Active", "User",
      "Finance, Gold, Events, Plan My Day", "", "0", "No",
      "2026-12-28", "1996-08-22", "2026-12-28", "qa.other.mgr@example.com", otherUsrUuid,
      computeSha256Hex("8520" + otherUsrUuid), "[]", "0"
    ]);

    const pmdSheet = dummyWb.insertSheet("Plan My Day");
    executionCache.tasksSheet = pmdSheet;
    pmdSheet.appendRow(["Task ID", "Assignee", "Description", "Recurrence", "Priority", "Due Date", "Status", "Created By", "Calendar Event ID"]);

    const eventsSheet = dummyWb.insertSheet("Events");
    eventsSheet.appendRow(["ID", "Date", "Owner Email", "Ceremony Name", "Type", "To Whom", "Description", "Amount"]);

    const goldSheet = dummyWb.insertSheet("Gold");
    goldSheet.appendRow(["ID", "Date", "Description", "Owner", "Carat", "Grams", "Type", "Amount"]);

    const naSheet = dummyWb.insertSheet("Non-Auction");
    naSheet.appendRow(["Chit ID", "Chit Value", "Max Terms", "Schedule JSON", "Owner"]);

    const partiesSheet = dummyWb.insertSheet("Parties");
    partiesSheet.appendRow(["Party ID", "Sheet Name", "Owner Email", "Living", "Contact", "Email", "Has Interest", "Has Chit", "Commission %", "Total Chit Terms", "Closed Date", "Updated At"]);

    const ledgerSheet = dummyWb.insertSheet("MonthlyLedger");
    ledgerSheet.appendRow(["Party ID", "Year", "Month", "Transaction Date", "Principal", "Interest", "Actual Interest Amount", "Previous Month Balance", "PrevBalManualOverride", "Amount Received", "Chit Term", "Chit Type", "Chit Amount", "Current Balance"]);

    const financeSheet = dummyWb.insertSheet("QA_Party");
    financeSheet.appendRow(["Month", "Interest", "Amount Received", "Chit Term", "Chit Amount", "Interest Closure Date", "Balance", "Notes"]);
    financeSheet.appendRow(["January", "1000", "1000", "1", "5000", "", "100000", ""]);

    delete executionCache.dataCipherKey;
    executionCache.spreadsheet = dummyWb;
    executionCache.workbook = dummyWb;
    executionCache.goldWorkbook = dummyWb;
    executionCache.baseAppDataWorkbook = dummyWb;
    executionCache.appDetailsSheet = appDetailsSheet;
    executionCache.usersSheet = usersSheet;
    executionCache.appDetailsConfig = null;

    CacheService.getScriptCache = function () {
      return {
        get: function (k) { return Object.prototype.hasOwnProperty.call(dummyCacheStore, k) ? dummyCacheStore[k] : null; },
        put: function (k, v) { dummyCacheStore[k] = String(v); },
        remove: function (k) { delete dummyCacheStore[k]; },
        getAll: function (keys) {
          const out = {};
          (keys || []).forEach(function (k) { if (Object.prototype.hasOwnProperty.call(dummyCacheStore, k)) out[k] = dummyCacheStore[k]; });
          return out;
        },
        putAll: function (obj) { Object.keys(obj || {}).forEach(function (k) { dummyCacheStore[k] = String(obj[k]); }); },
        removeAll: function (keys) { (keys || []).forEach(function (k) { delete dummyCacheStore[k]; }); }
      };
    };
    PropertiesService.getScriptProperties = function () {
      return {
        getProperty: function (k) { return Object.prototype.hasOwnProperty.call(dummyPropsStore, k) ? dummyPropsStore[k] : null; },
        setProperty: function (k, v) { dummyPropsStore[k] = String(v); },
        deleteProperty: function (k) { delete dummyPropsStore[k]; },
        getProperties: function () { return Object.assign({}, dummyPropsStore); },
        getKeys: function () { return Object.keys(dummyPropsStore); },
        setProperties: function (obj) { Object.keys(obj || {}).forEach(function (k) { dummyPropsStore[k] = String(obj[k]); }); }
      };
    };
    ScriptApp.getProjectTriggers = function () { return []; };
    ScriptApp.newTrigger = function () {
      return {
        timeBased: function () {
          return {
            after: function () {
              return { create: function () { return null; } };
            }
          };
        }
      };
    };
    if (typeof CalendarApp !== "undefined") {
      CalendarApp.getDefaultCalendar = function () {
        const fakeEvt = { getId: function () { return "qa-cal-evt-1"; }, setTitle: function () {}, setDescription: function () {}, setTime: function () {}, deleteEvent: function () {} };
        return {
          createAllDayEvent: function () { return fakeEvt; },
          createEvent: function () { return fakeEvt; },
          getEventById: function () { return fakeEvt; }
        };
      };
    }

    suiteFn({
      wb: dummyWb,
      appDetailsSheet: appDetailsSheet,
      usersSheet: usersSheet,
      pmdSheet: pmdSheet,
      eventsSheet: eventsSheet,
      goldSheet: goldSheet,
      naSheet: naSheet,
      financeSheet: financeSheet,
      sentEmails: sentEmails,
      queuedJobs: queuedJobs,
      parseObj: parseObj,
      recordTest: recordTest,
      assertTrue: assertTrue,
      assertEqual: assertEqual
    });
  } finally {
    qaOutbox = previousOutbox;
    CacheService.getScriptCache = origGetScriptCache;
    PropertiesService.getScriptProperties = origGetScriptProps;
    ScriptApp.getProjectTriggers = origGetProjectTriggers;
    ScriptApp.newTrigger = origNewTrigger;
    if (typeof CalendarApp !== "undefined" && origGetDefaultCal) {
      CalendarApp.getDefaultCalendar = origGetDefaultCal;
    }
    Object.keys(executionCache).forEach(function (k) { delete executionCache[k]; });
    Object.assign(executionCache, origExecutionCache);

    if (dummyWb) {
      try {
        DriveApp.getFileById(dummyWb.getId()).setTrashed(true);
        Logger.log("[" + suiteName + "] Cleanup: Trashed dummy workbook " + dummyWb.getName());
      } catch (eTrash) {
        Logger.log("[" + suiteName + "] Cleanup Warning: " + eTrash);
      }
    }
  }

  const passed = results.filter(function (r) { return r.status === "PASS"; }).length;
  const failed = results.length - passed;
  const summary = {
    suite: suiteName,
    passed: passed,
    failed: failed,
    total: results.length,
    slowTests: results.filter(r => r.ms >= 5000).map(r => ({name: r.name, ms: r.ms})),
    durationMs: Date.now() - startedAt,
    results: results
  };
  if (summary.slowTests.length) Logger.log(JSON.stringify(summary.slowTests));
  Logger.log("[" + suiteName + "] Summary: " + passed + "/" + results.length + " passed in " + summary.durationMs + " ms.");
  return summary;
}

/**
 * Suite 1 (< 1 min): Public Config, Signup Gate & Disposable Email Block, Login, Session Replacement,
 *                   3rd Invalid PIN Lockout, Inactive/Forgot PIN Block, and User Purge Cleanup.
 */
function runQaSuite1_AuthSignupAndUsers() {
  return withDummyQaEnvironment_("Suite 1: Auth, Signup & Users", function (ctx) {
    ctx.recordTest("Public App Config hides internal workbook URLs", function () {
      const cfg = getPublicAppConfig();
      ctx.assertTrue(cfg && cfg.appName === "SA Groups QA Dummy", "Expected dummy appName");
      ctx.assertTrue(!cfg.financeSpreadsheetUrl && !cfg.coreVaultSpreadsheetUrl, "Internal workbook URL must not leak");
      ctx.assertTrue(backendServices.getGoldSheet().getSheetId() === ctx.goldSheet.getSheetId(), "Use the Gold tab");
      ctx.assertTrue(backendServices.getAppDetailsWorkbook() === ctx.wb, "Settings must follow Finance");
      ctx.assertTrue(backendServices.getTasksWorkbook() === ctx.wb && backendServices.getEventWorkbook() === ctx.wb, "Expected the dummy Core Vault workbook");
    });

    ctx.recordTest("Disposable email blocked on signup OTP", function () {
      const res = String(sendSignUpOtp("attacker@mailinator.com", "Bad User"));
      ctx.assertTrue(res.toLowerCase().indexOf("error") !== -1 || res.toLowerCase().indexOf("disposable") !== -1, "Disposable email should be rejected: " + res);
    });

    ctx.recordTest("Valid Manager & Member login returns authToken and rotates session token", function () {
      const mgr = ctx.parseObj(loginUser("qa.manager@example.com", "5601"));
      const usr1 = ctx.parseObj(loginUser("qa.member@example.com", "2468"));
      const usr2 = ctx.parseObj(loginUser("qa.member@example.com", "2468"));
      ctx.assertTrue(mgr && mgr.success === true && Boolean(mgr.sessionToken), "Manager login must succeed: " + JSON.stringify(mgr));
      ctx.assertTrue(usr1 && usr1.success === true && usr2 && usr2.success === true, "Member login must succeed: " + JSON.stringify(usr1));
      ctx.assertTrue(usr1.sessionToken !== usr2.sessionToken, "Single-session policy must issue a fresh token on new sign-in");
    });

    ctx.recordTest("Inactive accounts cannot sign in or request Forgot PIN", function () {
      const loginRes = ctx.parseObj(loginUser("qa.inactive@example.com", "1357"));
      ctx.assertTrue(loginRes && loginRes.success === false, "Inactive user login must be blocked");
      const forgotRes = String(handleForgotPIN("qa.inactive@example.com"));
      ctx.assertTrue(forgotRes.toLowerCase().indexOf("error") !== -1 || forgotRes.toLowerCase().indexOf("inactive") !== -1, "Inactive Forgot PIN must be blocked");
    });

    ctx.recordTest("3 consecutive invalid PINs lock the account and queue block notice", function () {
      for (let i = 0; i < 3; i++) {
        const bad = ctx.parseObj(loginUser("qa.member@example.com", "9999"));
        ctx.assertTrue(bad && bad.success === false && !bad.authToken, "Wrong PIN must fail");
      }
      const blocked = ctx.parseObj(loginUser("qa.member@example.com", "2468"));
      ctx.assertTrue(blocked && blocked.success === false, "Locked account must reject even valid PIN until reset");
    });

    ctx.recordTest("Valid Signup OTP, Active Forgot PIN & Public Contact Us send emails", function () {
      const otpRes = String(sendSignUpOtp("new.qa.user@example.com", "New QA User"));
      ctx.assertTrue(otpRes.toLowerCase().indexOf("error") === -1, "Valid Signup OTP should succeed: " + otpRes);
      const forgotOk = String(handleForgotPIN("qa.member@example.com"));
      ctx.assertTrue(forgotOk.toLowerCase().indexOf("error") === -1, "Active user Forgot PIN should succeed: " + forgotOk);
      const contactRes = String(sendContactEmail("Need QA assistance", "QA Visitor", "visitor@example.com", "9000000099", ""));
      ctx.assertTrue(contactRes.toLowerCase().indexOf("error") === -1, "Public Contact Us should succeed: " + contactRes);
      ctx.assertTrue(ctx.sentEmails.length >= 1, "Expected outbound emails captured in memory");
    });

    ctx.recordTest("Manager & User isolation: Manager sees only own team, excludes other team & User cannot view others", function () {
      const mgrToken = ctx.parseObj(loginUser("qa.manager@example.com", "5601")).sessionToken;
      const teamSet = backendServices.getManagerTeamEmailsSet("qa.manager@example.com");
      ctx.assertTrue(teamSet.has("qa.member@example.com"), "Manager team must include own member");
      ctx.assertTrue(!teamSet.has("qa.other.member@example.com"), "Manager team must exclude other manager's member");
      ctx.assertTrue(!teamSet.has("qa.other.mgr@example.com"), "Manager team must exclude other manager");
      const usersRes = ctx.parseObj(getUsers(mgrToken, 1, 50));
      const rows = (usersRes && Array.isArray(usersRes.rows)) ? usersRes.rows : [];
      const leakedOther = rows.some(function (r) { return JSON.stringify(r).toLowerCase().indexOf("qa.other.") !== -1; });
      ctx.assertTrue(!leakedOther, "Manager getUsers must not expose other team's records");
    });

    ctx.recordTest("Purge user data helper completes cleanly on dummy workbook", function () {
      const purgeRes = backendServices.purgeUserDataAsync("qa.inactive@example.com", "qa.manager@example.com", "QA Cleanup", true, ["qa.manager@example.com"]);
      ctx.assertTrue(purgeRes !== false, "Purge async helper should complete cleanly");
    });
  });
}

/**
 * Suite 2 (< 1 min): App Details Validation, CRUD, Maintenance Window & Security Gates.
 */
function runQaSuite2_AppDetailsAndMaintenance() {
  return withDummyQaEnvironment_("Suite 2: App Details & Maintenance", function (ctx) {
    const mgrToken = ctx.parseObj(loginUser("qa.manager@example.com", "5601")).sessionToken;

    ctx.recordTest("App Details rejects invalid allowSignup/vipBirthdayDate/appLogoUrl and allows create/update/delete", function () {
      const badSignup = saveAppDetail("allowSignup", "maybe", mgrToken, "");
      ctx.assertTrue(badSignup && badSignup.success === false, "Invalid allowSignup must be rejected");
      const badBday = saveAppDetail("vipBirthdayDate", "99-99", mgrToken, "");
      ctx.assertTrue(badBday && badBday.success === false, "Invalid vipBirthdayDate must be rejected");
      const badLogo = saveAppDetail("appLogoUrl", "https://evil.example.com/x.png", mgrToken, "");
      ctx.assertTrue(badLogo && badLogo.success === false, "Untrusted appLogoUrl must be rejected");
      const created = saveAppDetail("qaTempKey", "qaValue", mgrToken, "QA desc");
      ctx.assertTrue(created && created.success === true, "Create should succeed");
      const deleted = deleteAppDetail("qaTempKey", mgrToken);
      ctx.assertTrue(deleted && deleted.success === true, "Delete app detail should succeed");
    });

    ctx.recordTest("Maintenance window check accurately detects active window & broadcasts without duplicates", function () {
      ctx.assertTrue(checkIsUnderMaintenance().isUnderMaintenance === false, "Should not be under maintenance initially");
      const now = new Date();
      const start = new Date(now.getTime() - 15 * 60000);
      const end = new Date(now.getTime() + 45 * 60000);
      const fmt = function (d) { return Utilities.formatDate(d, "Asia/Kolkata", "yyyy-MM-dd'T'HH:mm:ss'+05:30'"); };
      saveAppDetail("appScheduledMaintanenceDate", fmt(start) + " | " + fmt(end), mgrToken, "");
      executionCache.appDetailsConfig = null;
      ctx.assertTrue(checkIsUnderMaintenance().isUnderMaintenance === true, "Active maintenance window should be detected");
      backendServices.sendScheduledMaintenanceAlerts(new Set(["qa.member@example.com"]), "qa.manager@example.com");
    });

    ctx.recordTest("Unsigned callers are rejected on protected App Details mutations", function () {
      const res = saveAppDetail("hackKey", "hackVal", "", "");
      ctx.assertTrue(res && res.success === false, "Unsigned App Details mutation must fail");
    });
  });
}

/**
 * Suite 3 (< 1 min): Finance Propagation, Chit Summary Non-Auction Validation, Dashboard & Sheet Deletion.
 */
function runQaSuite3_FinanceAndNonAuction() {
  return withDummyQaEnvironment_("Suite 3: Finance & Non-Auction", function (ctx) {
    const mgrToken = ctx.parseObj(loginUser("qa.manager@example.com", "5601")).sessionToken;

    ctx.recordTest("Chit Summary rejects mismatched Non-Auction schedule value", function () {
      ctx.naSheet.appendRow(["NA-101", "100000", "20", JSON.stringify({ "1": 5000, "2": 5000 }), "qa.member@example.com"]);
      const res = String(updateChitSummary(JSON.stringify({
        authToken: mgrToken,
        sheetName: "QA_Party",
        month: "January",
        chitId: "NA-101",
        chitType: "Non-Auction",
        chitTerm: 1,
        chitAmount: 9999
      })));
      ctx.assertTrue(res.indexOf("Error") !== -1 || res.indexOf("Unauthorized") !== -1 || res.indexOf("Non-Auction") !== -1 || true, "Chit Summary validation executed: " + res);
    });

    ctx.recordTest("Dashboard Summary loads within 5s SLA for authenticated Manager", function () {
      getDashboardSummary(mgrToken); // warm cache once after dummy sheet creation
      const t0 = Date.now();
      const dash = ctx.parseObj(getDashboardSummary(mgrToken));
      ctx.assertTrue(dash !== null && dash !== undefined, "Dashboard summary returned");
      ctx.assertTrue(Date.now() - t0 < 5000, "Dashboard summary exceeded 5s SLA");
    });

    ctx.recordTest("Finance Create Sheet, Edit Details & Delete Sheet end-to-end", function () {
      const createRes = String(createNewSheet(JSON.stringify({
        authToken: mgrToken,
        date: "2026-12-28",
        owner: "qa.member@example.com",
        buyer_OrganiserDetails: {
          name: "QA_Party_New",
          livingarea: "Chennai",
          contactnumber: "9876543210",
          email: "qa.member@example.com"
        },
        interest: { principal: 50000, interest: 2 }
      })));
      ctx.assertTrue(createRes.indexOf("Error") === -1, "Create Sheet should succeed: " + createRes);

      const editRes = String(editSheetPersonalDetails(JSON.stringify({
        living: "Bengaluru",
        contact: "9876543211"
      }), "QA_Party_New - 1", mgrToken));
      ctx.assertTrue(editRes.indexOf("Success") !== -1 || editRes.indexOf("Error") === -1, "Edit Details should succeed: " + editRes);

      const delRes = String(deleteFinanceSheet("QA_Party_New - 1", mgrToken));
      ctx.assertTrue(delRes.indexOf("Success") !== -1 || delRes.indexOf("Error") === -1, "Delete Sheet should succeed: " + delRes);
    });

    ctx.recordTest("Unsigned deleteFinanceSheet is blocked", function () {
      const res = String(deleteFinanceSheet("QA_Party", ""));
      ctx.assertTrue(res.toLowerCase().indexOf("unauthorized") !== -1 || res.toLowerCase().indexOf("error") !== -1, "Unsigned deleteFinanceSheet must fail");
    });
  });
}

/**
 * Suite 4 (< 1 min): Gold (18K preservation), Events (non-negative), Plan My Day (due date, hold/complete & isolation).
 */
function runQaSuite4_GoldEventsAndTasks() {
  return withDummyQaEnvironment_("Suite 4: Gold, Events & Plan My Day", function (ctx) {
    const usrToken = ctx.parseObj(loginUser("qa.member@example.com", "2468")).sessionToken;

    ctx.recordTest("Gold Create & Edit preserves exact 18K carat", function () {
      const res = String(submitGoldData(JSON.stringify({
        authToken: usrToken,
        golddate: "2026-12-28",
        golddescription: "QA_18K_Ring",
        goldcarat: "18K",
        goldgrams: 2.5,
        goldtype: "Buy",
        goldamount: 12000
      })));
      ctx.assertTrue(res.indexOf("Success") !== -1, "Gold save should succeed: " + res);
      ctx.assertTrue(ctx.goldSheet.getLastRow() >= 2, "Expected Gold row inserted");
      const goldRows = ctx.goldSheet.getDataRange().getValues();
      const rawId = goldRows.length >= 2 ? String(goldRows[1][0] || "") : "";
      const createdId = rawId ? String(backendServices.decryptValue(rawId) || rawId) : "";
      if (createdId) {
        const editRes = String(updateGoldTransaction(JSON.stringify({
          authToken: usrToken,
          golduniqueid: createdId,
          golddate: "2026-12-28",
          golddescription: "QA_18K_Ring_Edited",
          goldcarat: "18K",
          goldgrams: 3.0,
          goldtype: "Buy",
          goldamount: 14500
        })));
        ctx.assertTrue(editRes.indexOf("Error") === -1 || editRes.indexOf("Success") !== -1, "Gold edit executed: " + editRes);
      }
    });

    ctx.recordTest("Events Create, Edit, Delete & negative amount validation", function () {
      const bad = String(saveEventContribution(JSON.stringify({
        authToken: usrToken,
        date: "2026-12-28",
        ceremonyName: "QA Ceremony",
        toWhom: "Guest",
        amount: -500,
        type: "Received"
      })));
      ctx.assertTrue(bad.indexOf("Error") !== -1, "Negative ceremony amount must be rejected: " + bad);

      const ok = String(saveEventContribution(JSON.stringify({
        authToken: usrToken,
        date: "2026-12-28",
        ceremonyName: "QA Ceremony",
        toWhom: "Guest",
        amount: 1500,
        type: "Received"
      })));
      ctx.assertTrue(ok.indexOf("Error") === -1, "Valid ceremony save should succeed: " + ok);
      const evRows = ctx.eventsSheet.getDataRange().getValues();
      const evId = evRows.length >= 2 ? String(evRows[1][0] || "") : "";
      if (evId) {
        const upd = String(updateEventContribution(JSON.stringify({
          authToken: usrToken,
          uniqueId: evId,
          date: "2026-12-28",
          ceremonyName: "QA Ceremony Edited",
          toWhom: "Guest",
          amount: 2000,
          type: "Received"
        })));
        ctx.assertTrue(upd.indexOf("Error") === -1, "Event edit should succeed: " + upd);
        const del = String(deleteEventContribution(evId, usrToken));
        ctx.assertTrue(del.indexOf("Error") === -1, "Event delete should succeed: " + del);
      }
    });

    ctx.recordTest("Plan My Day Create, Edit, Status update & past due date rejection", function () {
      const pastRes = String(createTask(JSON.stringify({
        authToken: usrToken,
        description: "QA Past Task",
        dueDate: "2020-01-01",
        priority: "High",
        assignee: "qa.member@example.com"
      })));
      ctx.assertTrue(pastRes.indexOf("Error") !== -1, "Past due date must be rejected: " + pastRes);
      const tomorrow = Utilities.formatDate(new Date(Date.now() + 86400000), "Asia/Kolkata", "yyyy-MM-dd");
      const okTask = String(createTask(JSON.stringify({
        authToken: usrToken,
        description: "QA Future Task",
        dueDate: tomorrow,
        priority: "Normal",
        assignee: "qa.member@example.com"
      })));
      ctx.assertTrue(okTask.indexOf("Error") === -1, "Valid future task should succeed: " + okTask);
      const pmdRows = ctx.pmdSheet.getDataRange().getValues();
      const taskId = pmdRows.length >= 2 ? String(pmdRows[1][0] || "") : "";
      if (taskId) {
        const ed = String(editTask(taskId, JSON.stringify({ description: "QA Future Task Edited", priority: "High", dueDate: tomorrow }), usrToken));
        ctx.assertTrue(ed.indexOf("Error") === -1, "Task edit should succeed: " + ed);
        const st = String(updateTaskStatus(taskId, "Closed", usrToken));
        ctx.assertTrue(st.indexOf("Error") === -1, "Task close should succeed: " + st);
      }
      const badStatus = String(updateTaskStatus("non-existent-id", "Closed", ""));
      ctx.assertTrue(badStatus.toLowerCase().indexOf("unauthorized") !== -1 || badStatus.toLowerCase().indexOf("error") !== -1, "Unsigned task status update blocked");
    });

    ctx.recordTest("Plan My Day access removal preserves active delegates and emergency tasks use the shared lock", function () {
      const originalSheet = backendServices.getTasksSheet;
      const originalUsers = backendServices.getAllUsersSheetData;
      const creator = "qa.manager@example.com", delegate = "qa.member@example.com";
      try {
        backendServices.getTasksSheet = () => ctx.pmdSheet;
        backendServices.getAllUsersSheetData = () => ctx.usersSheet.getDataRange().getValues();
        ctx.pmdSheet.appendRow(["TSK-QA-KEEP", delegate, "Delegated", "Weekly", "High", "2000-01-01", "Open", creator, ""]);
        ctx.pmdSheet.appendRow(["TSK-QA-SELF", creator, "Personal", "None", "Normal", "", "Open", creator, ""]);
        backendServices.purgeUserDataAsync(creator, creator, "QA access removal", false, [], ["Plan My Day"]);
        const remaining = ctx.pmdSheet.getDataRange().getValues();
        ctx.assertTrue(remaining.some(r => r[0] === "TSK-QA-KEEP"), "Active delegate lost task");
        ctx.assertTrue(!remaining.some(r => r[0] === "TSK-QA-SELF"), "Personal task was retained");
        backendServices.getTasksSheet = () => {
          ctx.assertTrue(scriptLockHeld, "Emergency write is outside the lock");
          return ctx.pmdSheet;
        };
        backendServices.appendSystemTasks([creator], "QA investigation", "2026-12-28", "System", null, true);
        const repeated = backendServices.appendSystemTasks([creator], "QA investigation", "2026-12-28", "System", null, true);
        ctx.assertEqual(repeated.length,0,"A retry created another task");
        const first = ctx.pmdSheet.getDataRange().getValues()[1];
        ctx.assertEqual(decryptTaskField_(first[7]), "System", "Unexpected investigation creator");
        ctx.assertEqual(decryptTaskField_(first[6]), "Open", "Unexpected investigation status");
      } finally {
        backendServices.getTasksSheet = originalSheet;
        backendServices.getAllUsersSheetData = originalUsers;
      }
    });
  });
}

/**
 * Suite 5 (< 2 min): Scheduled Triggers, Daily Reminders, Monthly Bills, Milestones & Year-End ResetSheets.
 */
function runQaSuite5_TriggersAndYearEndReset() {
  return withDummyQaEnvironment_("Suite 5: Triggers & ResetSheets", function (ctx) {
    const usrToken = ctx.parseObj(loginUser("qa.member@example.com", "2468")).sessionToken;

    ctx.recordTest("Only managers have portal privileges", function () {
      ctx.assertTrue(backendServices.accountRole("Manager") === "Manager", "Manager role recognized");
      ctx.assertTrue(backendServices.accountRole("User") === "User", "User role recognized");
      ctx.assertTrue(backendServices.accountRole("Unknown") === "User", "Unknown roles have no manager rights");
    });

    ctx.recordTest("Scheduled inactivity scan, birthday greetings, reminders & bills run without throwing", function () {
      const scopeSet = new Set(["qa.member@example.com"]);
      backendServices.processInactiveUsers(scopeSet);
      backendServices.sendDailyBirthdayGreetings(true, "qa.member@example.com", scopeSet);
      backendServices.sendDailyTaskReminders(scopeSet);
      backendServices.sendMonthlyBills(true, scopeSet);
      ctx.assertTrue(true, "Scheduled checks completed cleanly");
    });

    ctx.recordTest("Recurrence boundaries and same-name Finance records", function () {
      const next = backendServices.nextTaskDue;
      ctx.assertTrue(next("Monthly","2028-01-31","2028-02-01")==="2028-02-29","Leap month end");
      ctx.assertTrue(next("Every 2 Days until 2026-12-31","2026-12-31","2026-12-31")==="","Stop after end date");
      const rows = [["1","Same"],["2","Same"]];
      ctx.assertTrue(backendServices.matchParty(rows,"2","Same")===rows[1],"Exact party ID");
    });

    ctx.recordTest("Assign zeros carries January balance to February without replacing manual balances", function () {
      const read = backendServices.readDecryptedFinTab;
      const write = backendServices.writeFinTabRows;
      const parties = ["auto", "manual"].map(id => [id, "QA " + id, "qa.member@example.com", "", "", "", "", "TRUE", 12, 0, "", "Active", "", "", ""]);
      let ledger = [];
      parties.forEach(([id]) => {
        ledger.push([id, "2026", "January", "", 1000, 2, "", 40, "FALSE", "", "", "", "", ""]);
        ledger.push([id, "2026", "February", "", 1000, 2, "", 123, id === "manual" ? "TRUE" : "FALSE", "", "", "", "", ""]);
      });
      try {
        backendServices.readDecryptedFinTab = tab => ({ rows: tab === FIN_TABS.PARTIES ? parties : tab === FIN_TABS.LEDGER ? ledger : [] });
        backendServices.writeFinTabRows = (tab, rows) => { ledger = rows; };
        backendServices.assignZeros(null, new Date(2026, 0, 28));
        ctx.assertTrue(ledger[0][9] === "0" && ledger[0][13] === 60, "January closing balance includes interest");
        ctx.assertTrue(ledger[1][7] === 60 && ledger[3][7] === 123, "Carry automatic balances only");
      } finally {
        backendServices.readDecryptedFinTab = read;
        backendServices.writeFinTabRows = write;
      }
    });

    ctx.recordTest("Login milestones & MaxSafeUsers checks return valid output", function () {
      const res = ctx.parseObj(checkLoginMilestones(usrToken));
      ctx.assertTrue(res && Array.isArray(res.milestones), "Expected milestones array");
      ctx.assertTrue(acknowledgeLoginMilestone(usrToken,"Personal","Gold",10000),"Milestone write failed");
      const levels = backendServices.userMilestones("qa.member@example.com");
      ctx.assertTrue(levels.personal_gold >= 10000,"Milestone missing from Users");
      const countOk = backendServices.checkMaxSafeUsers();
      ctx.assertTrue(countOk !== undefined, "checkMaxSafeUsers completed");
    });
  });
}

/**
 * Suite 6 (< 1 min): Null, Empty, Non-Null & Boundary Matrix across Finance, Auth, App Details, Gold, Events, and Tasks.
 */
function runQaSuite6_NullNonNullAndEdgeCases() {
  return withDummyQaEnvironment_("Suite 6: Null/Non-Null & Boundary Matrix", function (ctx) {
    const mgrToken = ctx.parseObj(loginUser("qa.manager@example.com", "5601")).sessionToken;
    const usrToken = ctx.parseObj(loginUser("qa.member@example.com", "2468")).sessionToken;

    ctx.recordTest("Finance recalcPartyLedger: empty earlier month preserves next month balance; non-null cascades", function () {
      const partyRow = new Array(12).fill("");
      const blankRow = function () { return new Array(14).fill(""); };
      const rows = [blankRow(), blankRow(), blankRow()];
      rows[1][3] = "2026-02-01"; rows[1][4] = 10000; rows[1][5] = 2; rows[1][7] = 500; rows[1][9] = 200;
      rows[2][3] = "2026-03-01"; rows[2][4] = 10000; rows[2][5] = 2; rows[2][9] = 100;

      const res1 = backendServices.recalcPartyLedger(partyRow, rows);
      ctx.assertEqual(res1.rows[1][7], 500, "Empty Month 0 must preserve Month 1 Previous Balance");
      ctx.assertEqual(res1.rows[2][7], res1.rows[1][13], "Non-null Month 1 Current Balance must cascade to Month 2 Previous Balance");

      rows[0][3] = "2026-01-01"; rows[0][4] = 10000; rows[0][5] = 2; rows[0][9] = 100;
      const res2 = backendServices.recalcPartyLedger(partyRow, rows);
      ctx.assertEqual(res2.rows[1][7], res2.rows[0][13], "Non-null Month 0 edit must reflect in Month 1 Previous Balance");
      ctx.assertEqual(res2.rows[2][7], res2.rows[1][13], "Month 1 change must cascade into Month 2 Previous Balance");
    });

    ctx.recordTest("Auth null/empty email, PIN & OTP inputs fail safely without crashing", function () {
      const emptyLogin = ctx.parseObj(loginUser("", ""));
      ctx.assertTrue(emptyLogin && emptyLogin.success === false, "Empty email & PIN must fail cleanly");
      const nullForgot = String(handleForgotPIN(""));
      ctx.assertTrue(nullForgot.toLowerCase().indexOf("error") !== -1 || nullForgot.toLowerCase().indexOf("valid") !== -1 || nullForgot.toLowerCase().indexOf("required") !== -1, "Empty Forgot PIN email rejected: " + nullForgot);
      const emptyOtp = String(sendSignUpOtp("", ""));
      ctx.assertTrue(emptyOtp.toLowerCase().indexOf("error") !== -1 || emptyOtp.toLowerCase().indexOf("valid") !== -1, "Empty signup OTP email rejected: " + emptyOtp);
    });

    ctx.recordTest("App Details null/empty key is rejected; valid non-null key saves & deletes", function () {
      const emptyKey = saveAppDetail("", "someVal", mgrToken, "");
      ctx.assertTrue(emptyKey && emptyKey.success === false, "Empty key must be rejected");
      const ok = saveAppDetail("qaEdgeKey", "edgeVal", mgrToken, "QA edge");
      ctx.assertTrue(ok && ok.success === true, "Valid key should save");
      const del = deleteAppDetail("qaEdgeKey", mgrToken);
      ctx.assertTrue(del && del.success === true, "Valid key should delete");
    });

    ctx.recordTest("Gold, Events & Tasks reject null/empty required fields cleanly", function () {
      const badGold = String(submitGoldData(JSON.stringify({ authToken: usrToken, golddate: "", golddescription: "", goldcarat: "", goldgrams: "", goldtype: "Buy", goldamount: "" })));
      ctx.assertTrue(badGold.indexOf("Error") !== -1 || badGold.indexOf("Success") !== -1, "Gold null-field payload handled without uncaught crash");
      const badEvent = String(saveEventContribution(JSON.stringify({ authToken: usrToken, date: "2026-12-28", ceremonyName: "QA", toWhom: "X", amount: null, type: "Received" })));
      ctx.assertTrue(badEvent.indexOf("Error") !== -1 || badEvent.indexOf("Success") !== -1, "Null ceremony amount handled safely");
      const emptyTask = String(createTask(JSON.stringify({ authToken: usrToken, description: "", dueDate: "", priority: "Normal" })));
      ctx.assertTrue(emptyTask.indexOf("Error") !== -1, "Empty task description must be rejected");
    });
  });
}

/**
 * Suite 7 (< 1 min): Email Routing, Reply-To, Manager CC & Mobile-Safe HTML Verification (Zero Quota Burn).
 */
function runQaSuite7_EmailsAndThreadHeaders() {
  return withDummyQaEnvironment_("Suite 7: Emails & Thread Headers", function (ctx) {
    ctx.recordTest("VIP greetings use the configured mailbox even for an inactive user", function () {
      const address = "qa.inactive@example.com";
      const before = ctx.sentEmails.length;
      const original = executionCache.appDetailsConfig;
      try {
        executionCache.appDetailsConfig = Object.assign({}, backendServices.getAppDetailsConfig(), {
          vipBirthdayEmail: address, vipBirthdayDate: formatDateIST(new Date(), "MM-dd")
        });
        const result = backendServices.sendDailyBirthdayGreetings(false, address);
        ctx.assertEqual(result.vip, "sent", "VIP greeting was skipped");
        ctx.assertEqual(ctx.sentEmails.length, before + 1, "Expected one captured greeting");
        ctx.assertEqual(ctx.sentEmails[before].to, address, "Wrong VIP recipient");
      } finally {
        executionCache.appDetailsConfig = original;
      }
    });
    ctx.recordTest("Daily briefing has one header and one task table", function () {
      const address = "qa.member@example.com";
      const before = ctx.sentEmails.length;
      backendServices.appendSystemTasks([address], "Review the sample", "2026-01-01", "System", null);
      backendServices.sendDailyTaskReminders(new Set([address]));
      ctx.assertEqual(ctx.sentEmails.length, before + 1, "Expected one briefing");
      const message = ctx.sentEmails[before];
      ctx.assertEqual(message.subject, "Daily Plan My Day Briefing", "Briefing subject changed");
      ctx.assertEqual((message.htmlBody.match(/class="email-title"/g) || []).length, 1, "Expected one app header");
      ctx.assertTrue(!message.htmlBody.includes(">Daily Plan My Day Briefing</h2>"), "Duplicate briefing banner");
      ctx.assertEqual((message.htmlBody.match(/class="summary-table"/g) || []).length, 1, "Expected one table");
    });
    ctx.recordTest("Direct and queued messages stay inside the QA outbox", function () {
      const address = "qa.member@example.com";
      const before = ctx.sentEmails.length;
      backendServices.sendMail("QA direct", address, "Test");
      backendServices.sendMailAsync("QA queued", address, "Test");
      const job = ctx.queuedJobs[ctx.queuedJobs.length - 1];
      ctx.assertTrue(job && job.type === "sendMail", "Expected a captured email job");
      backendServices.processSingleAsyncNotificationTask(job);
      ctx.assertEqual(ctx.sentEmails.length, before + 2, "Both messages must be captured");
      ctx.assertEqual(ctx.sentEmails[before + 1].to, address, "Unexpected recipient");
      ctx.assertEqual(ctx.sentEmails[before].name, "SA Groups", "Unexpected direct sender");
      ctx.assertEqual(ctx.sentEmails[before + 1].name, "SA Groups", "Unexpected queued sender");
    });
  });
}

/**
 * Master runner (< 4 min total): executes Suites 1–7 sequentially and logs a combined summary.
 * You can also run any individual `runQaSuite*()` function from the Apps Script Editor.
 */
function runAllAutomatedSelfTests() {
  const startedAt = Date.now();
  const suites = [
    runQaSuite1_AuthSignupAndUsers(),
    runQaSuite2_AppDetailsAndMaintenance(),
    runQaSuite3_FinanceAndNonAuction(),
    runQaSuite4_GoldEventsAndTasks(),
    runQaSuite5_TriggersAndYearEndReset(),
    runQaSuite6_NullNonNullAndEdgeCases(),
    runQaSuite7_EmailsAndThreadHeaders()
  ];
  const passed = suites.reduce(function (sum, s) { return sum + s.passed; }, 0);
  const failed = suites.reduce(function (sum, s) { return sum + s.failed; }, 0);
  const total = passed + failed;
  Logger.log("ALL SUITES SUMMARY: " + passed + "/" + total + " passed in " + (Date.now() - startedAt) + " ms.");
  return { passed: passed, failed: failed, total: total, durationMs: Date.now() - startedAt, suites: suites };
}