/**
 * Description: Runs scheduled jobs, manual triggers, maintenance notices and queued notifications.
 * Created By: Ashok Aswanth
 * Created Date: 2026-12-28
 */
backendServices.getManualTriggerScopeSet = function getManualTriggerScopeSet(session) {
  return session?.email ? backendServices.getManagerTeamEmailsSet(session.email) : new Set();
};

/**
* Executes a privileged manual trigger job after verifying an Admin or Manager session.
*/
backendServices.executeManualTriggerAction = function executeManualTriggerAction(actionFn, fallbackMessage, authToken, triggerName = "ManualTrigger") {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) {
    return { success: false, message: "Unauthorized: Manager session required." };
  }
  const previousAudience = manualTriggerAudience;
  manualTriggerAudience = backendServices.getManualTriggerScopeSet(session);
  try {
    const res = actionFn(session);
    try { invalidateSummaryCache_(); } catch (invErr) {}
    return res || fallbackMessage;
  } catch (e) {
    return { success: false, message: "Error executing action: " + (e.message || e) };
  } finally {
    manualTriggerAudience = previousAudience;
  }
};

/**
* Manually triggers chit profit email dispatch for privileged users.
*/
function executeManualChitProfitEmail(authToken) {
  return backendServices.executeManualTriggerAction((s) => backendServices.sendChitProfitMail(true, backendServices.getManualTriggerScopeSet(s)), "Success - Chit profit email triggered successfully", authToken, "executeManualChitProfitEmail");
}

/**
* Manually refreshes chit overview amounts for privileged users.
*/
function executeManualChitOverviewAmount(authToken) {
  return backendServices.executeManualTriggerAction(session => {
    backendServices.refreshChitOverview(backendServices.getManualTriggerScopeSet(session));
    return "Success - Team chit overview updated.";
  }, "Success - Chit overview amounts updated successfully", authToken, "executeManualChitOverviewAmount");
}

/**
* Runs the automated QA self-test suite(s) on an isolated dummy workbook for privileged users and returns structured results for popup display.
*/
function executeManualAutomatedSelfTests(suiteKey, authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) {
    return { success: false, message: "Unauthorized: Manager session required." };
  }
  const key = String(suiteKey || "all").trim().toLowerCase();
  const suiteRunners = {
    suite1: () => runQaSuite1_AuthSignupAndUsers(),
    suite2: () => runQaSuite2_AppDetailsAndMaintenance(),
    suite3: () => runQaSuite3_FinanceAndNonAuction(),
    suite4: () => runQaSuite4_GoldEventsAndTasks(),
    suite5: () => runQaSuite5_TriggersAndYearEndReset(),
    suite6: () => runQaSuite6_NullNonNullAndEdgeCases(),
    suite7: () => runQaSuite7_EmailsAndThreadHeaders(),
  };
  try {
    if (key !== "all") {
      const runner = suiteRunners[key];
      if (!runner) return { success: false, message: "Invalid test suite selected." };
      const s = runner();
      return {
        success: true,
        mode: key,
        passed: s.passed || 0,
        failed: s.failed || 0,
        total: s.total || 0,
        durationMs: s.durationMs || 0,
        suites: [s],
      };
    }
    const allRes = runAllAutomatedSelfTests();
    return Object.assign({ success: true, mode: "all" }, allRes);
  } catch (e) {
    return { success: false, message: "Error running automated self-tests: " + (e && e.message ? e.message : e) };
  }
}

/**
* Manually triggers daily IPO subscription alert email dispatch for privileged users.
*/
function executeManualGmpAlertEmail(authToken) {
  return backendServices.executeManualTriggerAction(session => backendServices.sendDailyIpoGmpEmail(backendServices.getManualTriggerScopeSet(session)), "Success - IPO subscription email check triggered successfully", authToken, "executeManualGmpAlertEmail");
}

/**
* Manually triggers daily gold and silver price email dispatch for privileged users.
*/
function executeManualGoldPriceEmail(authToken) {
  return backendServices.executeManualTriggerAction(session => backendServices.sendDailyGoldPriceEmail(true, backendServices.getManualTriggerScopeSet(session)), "Success - Live Gold & Silver price email triggered successfully", authToken, "executeManualGoldPriceEmail");
}

/**
* Manually triggers daily task reminder email dispatch for privileged users.
*/
function executeManualTaskReminders(authToken) {
  return backendServices.executeManualTriggerAction((s) => backendServices.sendDailyTaskReminders(backendServices.getManualTriggerScopeSet(s)), "Success - Daily task reminders triggered successfully", authToken, "executeManualTaskReminders");
}

/**
* Manually dispatches monthly bill emails to all active users.
*/
function executeManualMonthlyBills(authToken) {
  return backendServices.executeManualTriggerAction((s) => backendServices.sendMonthlyBills(true, backendServices.getManualTriggerScopeSet(s)), "Success - Monthly bill emails processed", authToken, "executeManualMonthlyBills");
}

/**
* Manually enforces monthly bill payment on demand.
*/
function executeManualEnforceBillPayments(authToken) {
  return backendServices.executeManualTriggerAction((s) => backendServices.enforceMonthlyBillPayments(true, backendServices.getManualTriggerScopeSet(s)), "Success - Monthly bill payment enforcement completed", authToken, "executeManualEnforceBillPayments");
}

/**
* Manually cleans expired OTP entries from the OTP sheet for privileged users.
*/
function executeManualCleanExpiredOtp(authToken) {
  return backendServices.executeManualTriggerAction(session => "Success - Expired OTP cleanup completed (" + backendServices.cleanExpiredForgotPasswordHistory(backendServices.getManualTriggerScopeSet(session)) + " entries removed)", "Success - Expired OTP cleanup completed", authToken, "executeManualCleanExpiredOtp");
}

/**
* Manually cleans up closed tasks older than configured closedTasksRetentionDays (default 15 days).
*/
function executeManualCleanupClosedTasks(authToken) {
  const days = getDynamicIntConfig("closedTasksRetentionDays");
  return backendServices.executeManualTriggerAction(session => backendServices.cleanupOldClosedTasks(days, backendServices.getManualTriggerScopeSet(session)), "Success - Closed tasks older than " + days + " days cleaned successfully", authToken, "executeManualCleanupClosedTasks");
}

/**
* Manually triggers estimated chit amount email dispatch for the selected month ("current" or "last").
*/
function executeManualEstimatedChitEmail(monthMode, authToken) {
  return backendServices.executeManualTriggerAction((s) => {
    backendServices.estimatedChitAmount(monthMode || "current", backendServices.getManualTriggerScopeSet(s));
    return "Success - Estimated chit email triggered for " + (String(monthMode || "current").toLowerCase() === "last" ? "Last Month" : "This Month");
  }, "Success - Estimated chit email triggered successfully", authToken, "executeManualEstimatedChitEmail");
}

/**
* Manually triggers consolidated monthly financial report emails for the selected month ("current" or "last").
*/
function executeManualMonthlyReportEmail(monthMode, authToken) {
  return backendServices.executeManualTriggerAction((s) => {
    backendServices.prepareOwnerMonthlyReport(true, monthMode || "current", backendServices.getManualTriggerScopeSet(s));
    return "Success - Monthly report triggered for " + (String(monthMode || "current").toLowerCase() === "last" ? "Last Month" : "This Month");
  }, "Success - Monthly report triggered successfully", authToken, "executeManualMonthlyReportEmail");
}

/**
* Manually runs 32-day user inactivity check for privileged users.
*/
function executeManualInactiveUsersCheck(authToken) {
  return backendServices.executeManualTriggerAction((s) => backendServices.processInactiveUsers(backendServices.getManualTriggerScopeSet(s)), "Success - Inactive users check completed", authToken, "executeManualInactiveUsersCheck");
}

/**
* Manually runs zero-entry month-end check for privileged users.
*/
function executeManualZeroEntryReminder(authToken) {
  return backendServices.executeManualTriggerAction((s) => {
    backendServices.reminderForAssigningZero(backendServices.getManualTriggerScopeSet(s));
    return "Success - Zero-entry month-end check completed";
  }, "Success - Zero-entry month-end check completed", authToken, "executeManualZeroEntryReminder");
}

/**
* Manually triggers daily birthday greeting emails for privileged users.
*/
function executeManualBirthdayGreetings(authToken) {
  return backendServices.executeManualTriggerAction((s) => {
    backendServices.sendDailyBirthdayGreetings(true, "", backendServices.getManualTriggerScopeSet(s));
    return "Success - Birthday greetings check completed";
  }, "Success - Birthday greetings check completed", authToken, "executeManualBirthdayGreetings");
}

/**
* Manually runs scheduled maintenance alert notifications for privileged users.
*/
function executeManualMaintenanceAlerts(authToken) {
  return backendServices.executeManualTriggerAction(session => {
    backendServices.sendScheduledMaintenanceAlerts(backendServices.getManualTriggerScopeSet(session), session.email);
    return "Success - Scheduled maintenance alerts check completed";
  }, "Success - Scheduled maintenance alerts check completed", authToken, "executeManualMaintenanceAlerts");
}

/**
* Manually marks pending OTP codes older than configured otpExpiryMinutes as Expired for privileged users.
*/
function executeManualExpirePendingOtps(authToken) {
  return backendServices.executeManualTriggerAction(session => {
    backendServices.expirePendingOtps(backendServices.getManualTriggerScopeSet(session));
    return "Success - Pending OTPs expired check completed";
  }, "Success - Pending OTPs expired check completed", authToken, "executeManualExpirePendingOtps");
}

/**
* Manually fills unassigned monthly balance cells with zeros across active finance sheets.
*/
function executeManualAssignZeros(authToken) {
  return backendServices.executeManualTriggerAction((s) => {
    backendServices.assignZeros(backendServices.getManualTriggerScopeSet(s));
    return "Success - Unassigned cells filled with zeros";
  }, "Success - Unassigned cells filled with zeros", authToken, "executeManualAssignZeros");
}

/**
* Manually archives and resets finance sheets for a new calendar year.
*/
function executeManualResetSheets(authToken) {
  return backendServices.executeManualTriggerAction(() => "Error - The annual workbook reset is available through its scheduled trigger.", "Success - Annual finance sheets reset completed", authToken, "executeManualResetSheets");
}

/**
* Manually creates Plan My Day tasks for chits ending in the next 2 months within caller's team scope.
*/
function executeManualChitsEndingInTwoMonths(authToken) {
  return backendServices.executeManualTriggerAction((s) => backendServices.notifyChitsEndingInTwoMonths(true, backendServices.getManualTriggerScopeSet(s)), "Success - Chits ending in 2 months check completed", authToken, "executeManualChitsEndingInTwoMonths");
}

/**
* Manually clears all portal data (Finance, Gold, Events, Tasks) for selected Inactive users.
*/
function executeManualClearInactiveUsersData(userEmailsJson, authToken) {
  return backendServices.executeManualTriggerAction((session) => {
    let emails = [];
    try {
      const parsed = typeof userEmailsJson === "string" ? JSON.parse(userEmailsJson) : userEmailsJson;
      if (Array.isArray(parsed)) emails = parsed;
    } catch (e) {}
    const cleanEmails = [...new Set(emails.map((e) => extractCleanEmail(e) || String(e || "").trim().toLowerCase()).filter(Boolean))];
    if (cleanEmails.length === 0) return "Error - Please select at least one inactive user.";

    const allUsers = backendServices.getAllUsersSheetData();
    const cols = getUsersColumnIndices((allUsers && allUsers[0]) || []);
    const mgrScope = backendServices.getManualTriggerScopeSet(session);
    const inactiveSet = new Set();
    for (let i = 1; i < (allUsers ? allUsers.length : 0); i++) {
      const em = extractCleanEmail(allUsers[i][cols.emailCol]) || String(allUsers[i][cols.emailCol] || "").trim().toLowerCase();
      const st = String(allUsers[i][cols.statusCol] || "").trim().toLowerCase();
      const isInternal = cols.internalEmployeeCol >= 0 && isTruthyUserFlag(allUsers[i][cols.internalEmployeeCol]);
      if (em && st === "inactive" && !isInternal && (!mgrScope || mgrScope.has(em))) inactiveSet.add(em);
    }

    const validTargets = cleanEmails.filter((em) => inactiveSet.has(em));
    if (validTargets.length === 0) return "Error - Only non-internal Inactive users in your team can have their data cleared.";

    validTargets.forEach((em, idx) => {
      if (idx === 0) {
        backendServices.purgeUserDataAsync(em, session ? session.email : "Manager", "Cleared Manually via Manager Portal");
      } else {
        backendServices.enqueueAsyncAppDetailNotification({
          type: "purgeUserData",
          targetEmail: em,
          actorEmail: session ? session.email : "Manager",
          reason: "Cleared Manually via Manager Portal"
        });
      }
    });
    backendServices.invalidateFinCache();
    invalidateSummaryCache_();
    return "Success - Data cleared for " + validTargets.length + " inactive user(s).";
  }, "Success - Selected inactive user data cleared", authToken, "executeManualClearInactiveUsersData");
}

/**
* Manually runs daily bill accrual for active non-internal users.
*/
function executeManualAccrueDailyBills(authToken) {
  return backendServices.executeManualTriggerAction(() => backendServices.accrueDailyBills(), "Success - Daily bill accrual completed", authToken, "executeManualAccrueDailyBills");
}

/**
* Manually checks whether total user count exceeds maxSafeUsers in App Details.
*/
function executeManualCheckMaxSafeUsers(authToken) {
  return backendServices.executeManualTriggerAction(() => backendServices.checkMaxSafeUsers(), "Success - Max safe users check completed", authToken, "executeManualCheckMaxSafeUsers");
}

// --- 1.8 ADDITIONAL WEB APP HELPERS ---

/**
* Asynchronous client RPC returning sanitized public App Details configuration.
*/
function getPublicAppConfig() {
  return buildPublicAppConfig(backendServices.getAppDetailsConfig());
}

function getAppDetailsColumnIndexes_(vals) {
  const header = Array.isArray(vals) && vals.length
    ? vals[0].map((c) => String(backendServices.decryptValue(String(c || "")) || c || "").trim().toLowerCase())
    : [];
  const hasThreeCols = (Array.isArray(vals) && vals.some((r) => Array.isArray(r) && r.length >= 3 && String(r[2] ?? "").trim() !== ""));
  const hasDescCol = header[1] !== "value" && (header.some((h) => h.includes("desc")) || (header[2] && header[2].includes("val")) || hasThreeCols);
  if (hasDescCol) {
    const keyIdx = header.indexOf("key") !== -1 ? header.indexOf("key") : 0;
    const descIdx = header.indexOf("description") !== -1 ? header.indexOf("description") : 1;
    const valIdx = header.indexOf("value") !== -1 ? header.indexOf("value") : 2;
    return { keyIdx, descIdx, valIdx, colCount: 3 };
  }
  return { keyIdx: 0, descIdx: -1, valIdx: 1, colCount: 2 };
}

/**
* Builds the decrypted App Details key-value array directly from in-memory sheet rows.
*/
function buildAppDetailsRowsFromValues_(vals) {
  const result = [];
  if (!Array.isArray(vals) || vals.length <= 1) return result;
  const cols = getAppDetailsColumnIndexes_(vals);
  for (let i = 1; i < vals.length; i++) {
    const k = String(backendServices.decryptValue(String(vals[i][cols.keyIdx] || "")) || vals[i][cols.keyIdx] || "").trim();
    const rawD = cols.descIdx >= 0 && vals[i][cols.descIdx] !== undefined && vals[i][cols.descIdx] !== null ? vals[i][cols.descIdx] : "";
    const d = cols.descIdx >= 0 ? String(backendServices.decryptValue(String(rawD)) || rawD).trim() : "";
    const rawV = vals[i][cols.valIdx] !== undefined && vals[i][cols.valIdx] !== null ? vals[i][cols.valIdx] : "";
    const v = String(backendServices.decryptValue(String(rawV)) || rawV).trim();
    if (k) result.push({ key: k, description: d, value: v, rowIndex: i + 1 });
  }
  return result;
}

/**
* Parses a scheduled maintenance date range string and evaluates whether it is currently active.
*/
function parseMaintenanceWindow(val) {
  if (!val) return { isUnderMaintenance: false, startStr: "", endStr: "", startDate: null, endDate: null };
  const str = String(val).trim();
  if (!str) return { isUnderMaintenance: false, startStr: "", endStr: "", startDate: null, endDate: null };

  let startPart = "";
  let endPart = "";

  if (str.includes(" to ")) {
    const parts = str.split(" to ");
    startPart = parts[0].trim();
    endPart = parts[1].trim();
  } else if (str.includes(" - ")) {
    const parts = str.split(" - ");
    startPart = parts[0].trim();
    endPart = parts[1].trim();
  } else if (str.includes("|")) {
    const parts = str.split("|");
    startPart = parts[0].trim();
    endPart = parts[1].trim();
  } else if (str.startsWith("{") && str.endsWith("}")) {
    try {
      const obj = JSON.parse(str);
      startPart = obj.start || obj.startDate || obj.startDateTime || "";
      endPart = obj.end || obj.endDate || obj.endDateTime || "";
    } catch (e) {}
  }

  const startDate = startPart ? new Date(startPart) : null;
  const endDate = endPart ? new Date(endPart) : null;
  const now = new Date();

  let isUnderMaintenance = false;
  if (startDate && !isNaN(startDate.getTime()) && endDate && !isNaN(endDate.getTime())) {
    isUnderMaintenance = (now >= startDate && now <= endDate);
  } else if (startDate && !isNaN(startDate.getTime())) {
    isUnderMaintenance = (now >= startDate);
  }

  return {
    isUnderMaintenance: isUnderMaintenance,
    startStr: startPart,
    endStr: endPart,
    startDate: startDate && !isNaN(startDate.getTime()) ? startDate : null,
    endDate: endDate && !isNaN(endDate.getTime()) ? endDate : null
  };
}

/**
* Returns the active maintenance window status from configuration.
*/
function checkIsUnderMaintenance() {
  const config = backendServices.getAppDetailsConfig();
  return {
    isUnderMaintenance: Boolean(config.isUnderMaintenance),
    startStr: config.maintenanceStart || "",
    endStr: config.maintenanceEnd || "",
    startDate: config.maintStartTs ? new Date(config.maintStartTs) : null,
    endDate: config.maintEndTs ? new Date(config.maintEndTs) : null
  };
}

/**
* Cancels scheduled maintenance strictly for Admin users and notifies active members. Broadcasts maintenance cancellation/restoration email to active users.
*/
backendServices.sendMemberBroadcast = function sendMemberBroadcast(subject, body, actorEmail, activeEmails) {
  const active = backendServices.mailboxes(activeEmails.join(","));
  const actor = extractCleanEmail(actorEmail);
  const to = active.includes(actor) ? actor : (backendServices.getAllActiveManagerEmails().find(manager => active.includes(manager)) || active[0]);
  if (!to) return false;
  return backendServices.sendMail(subject, to, body, null, backendServices.getNotificationManagers(to).join(","), active.join(","), null, { replyToAccount: to });
};

backendServices.queueAlert = function queueAlert(task) {
  if (!backendServices.enqueueAsyncAppDetailNotification(task)) {
    try { backendServices.processSingleAsyncNotificationTask(task); }
    catch (err) { console.error("Alert delivery failed: " + task.type); }
  }
};

backendServices.onMaintenanceChange = function onMaintenanceChange(before, after, actor) {
  const window = parseMaintenanceWindow(after || before);
  const start = window.startDate?.getTime();
  const end = window.endDate?.getTime();
  if (!start || !end || end <= start) return;
  const props = PropertiesService.getScriptProperties();
  const prefix = "maint_alert_" + start + "_";
  const planner = (before && props.getProperty("maintenance_scheduled_by")) || actor;
  const revision = Utilities.getUuid();
  props.setProperty("maintenance_notice_revision", revision);
  if (!after) {
    props.setProperty(prefix + "cancelled", new Date().toISOString());
    backendServices.queueAlert({ type: "cancelMaintenance", revision, rawVal: before, actorEmail: planner });
    return;
  }
  props.setProperty("maintenance_scheduled_by", planner);
  for (const flag of ["cancelled", "finished", "scheduled", "1_week", "1_day", "in_progress"]) {
    props.deleteProperty(prefix + flag);
  }
  if (end > Date.now()) backendServices.queueAlert({ type: "scheduleMaintenance", revision, start, end, actorEmail: planner });
};

backendServices.sendMaintenanceCancelledBroadcast = function sendMaintenanceCancelledBroadcast(rawVal, actorEmail) {
  if (!rawVal) return;
  const maintWindow = parseMaintenanceWindow(rawVal);
  const tz = "Asia/Kolkata";
  const startFmt = maintWindow.startDate ? Utilities.formatDate(maintWindow.startDate, tz, "dd MMM yyyy, hh:mm a") : "";
  const endFmt = maintWindow.endDate ? Utilities.formatDate(maintWindow.endDate, tz, "dd MMM yyyy, hh:mm a") : "";

  const activeUserEmails = backendServices.getAllActiveUserEmails();

  const body = `
    <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; color:#1e293b; max-width:600px; margin:0 auto; padding:20px; line-height:1.6;">
      <h3 style="margin-top:0; color:#10b981; font-size:18px;">Scheduled Maintenance Cancelled - Services Restored</h3>
      <p style="font-size:14px; color:#475569;">The scheduled maintenance window for ${escapeHtml(getDynamicAppName())} has been cancelled. All services and normal access for members have been fully restored.</p>
      <div style="background:#f8fafc; border:1px solid #e2e8f0; border-radius:10px; padding:16px; margin:20px 0; font-size:13.5px;">
        ${startFmt ? `<div style="margin-bottom:8px;"><strong>Cancelled Window:</strong> ${startFmt} ${endFmt ? ' to ' + endFmt : ''}</div>` : ''}
        <div><strong>Status:</strong> <span style="display:inline-block; padding:3px 10px; border-radius:12px; background:#dcfce7; color:#15803d; font-weight:700; font-size:12px;">Cancelled / Normal Service</span></div>
      </div>
      <p style="font-size:13px; color:#64748b;">Thank you for your patience.</p>
      <br>
      <b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
    </div>
  `;

  return backendServices.sendMemberBroadcast("Scheduled Maintenance", body, actorEmail, activeUserEmails);
};

// ============================================================================

/**
* Fills unassigned monthly balance cells with zeros across active sheets.
*/
function assignZeros(event) {
  if (backendServices.isClockTriggerEvent(event) && Number(formatDateIST(new Date(), "d")) === 28) return backendServices.assignZeros();
}

backendServices.assignZeros = function assignZeros(allowedEmails = null, runDate = date) {
  const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.filter((p) => !backendServices.isClosedFinanceParty(p));
  const activePartiesMap = new Map();
  partiesRows
    .forEach((p) => {
      if (allowedEmails) {
        const pEm = extractCleanEmail(p[2]) || String(p[2] || "").trim().toLowerCase();
        if (!allowedEmails.has(pEm)) return;
      }
      activePartiesMap.set(String(p[0] || ""), p);
    });
  const nonAucRows = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION).rows;

  const month = runDate.getMonth();
  const year = String(runDate.getFullYear());
  const monthIndex = new Map(monthNames.map((name, i) => [name.toLowerCase(), i]));
  const ledgerRows = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER).rows.map((r) => r.slice());
  const byParty = new Map();
  const changedParties = new Set();
  ledgerRows.forEach((r) => {
    const pid = String(r[0] || "");
    const party = activePartiesMap.get(pid);
    if (!party || String(r[1]).trim() !== year) return;
    const index = monthIndex.get(String(r[2]).trim().toLowerCase());
    if (index === undefined) return;
    if (!byParty.has(pid)) byParty.set(pid, []);
    byParty.get(pid)[index] = r;
    if (index !== month) return;
    if (r[9] === "" || r[9] === null || r[9] === undefined) {
      r[9] = "0";
      changedParties.add(pid);
    }
    if (String(party[7] || "").toUpperCase() === "FALSE" && (r[12] === "" || r[12] === null || r[12] === undefined)) {
      const termNum = Number(r[10]);
      if (termNum >= 1) {
        const targetOrg = backendServices.normalizeOrganiserName(party[1]);
        const targetVal = Number(r[11]) || 0;
        const pcZero = backendServices.partyCols(party);
        const partyNaId = pcZero.nonAuctionId >= 0 ? String(party[pcZero.nonAuctionId] || "").trim() : "";
        const naRow = backendServices.linkedChit(nonAucRows,partyNaId,targetOrg,targetVal);
        if (naRow) {
          const nc = backendServices.nonAucCols(naRow);
          const amt = naRow[nc.termOffset + (termNum - 1)];
          if (amt !== "" && amt !== undefined && amt !== null) {
            r[12] = Number(amt);
            changedParties.add(pid);
          }
        }
      }
    }
  });
  if (month < 11) {
    for (const pid of changedParties) {
      const months = byParty.get(pid);
      const working = monthNames.map((_, i) => months[i] ? months[i].slice() : []);
      const result = backendServices.recalcPartyLedger(activePartiesMap.get(pid), working);
      months[month][13] = result.rows[month][13];
      const next = months[month + 1];
      if (next && result.prevBalIsFormula[month + 1]) {
        next[7] = result.rows[month + 1][7];
      }
    }
  }
  if (changedParties.size) backendServices.writeFinTabRows(FIN_TABS.LEDGER, ledgerRows);
  else invalidateSummaryCache_();
};

/**
* Deletes expired or used OTP records older than configured otpHistoryRetentionDays (default 30 days).
*/
function cleanExpiredForgotPasswordHistory(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.cleanExpiredForgotPasswordHistory();
}

backendServices.cleanExpiredForgotPasswordHistory = function cleanExpiredForgotPasswordHistory(allowedEmails = null) {
  const sheet = backendServices.getUsersWorkbook().getSheetByName("OTP History");
  if (!sheet || sheet.getLastRow() < 2) return 0;

  const vals = sheet.getDataRange().getValues();
  const now = new Date().getTime();
  const startMs = Date.now();
  const retentionDays = getDynamicIntConfig("otpHistoryRetentionDays");
  const retentionMs = retentionDays * 24 * 60 * 60 * 1000;
  let deletedCount = 0;
  let runStart = -1;
  let runCount = 0;
  const flushDeleteRun = () => {
    if (runStart !== -1 && runCount > 0) {
      sheet.deleteRows(runStart, runCount);
      deletedCount += runCount;
      runStart = -1;
      runCount = 0;
    }
  };

  for (let r = vals.length - 1; r >= 1; r--) {
    if (Date.now() - startMs > 240000) {
      flushDeleteRun();
      break;
    }
    if (allowedEmails && !allowedEmails.has(extractCleanEmail(backendServices.decryptValue(String(vals[r][0] || ""))))) {
      flushDeleteRun();
      continue;
    }
    const rawTs = vals[r][2];
    const timestamp = (rawTs instanceof Date) ? rawTs : backendServices.decryptValue(String(rawTs || "")).trim();
    const status = String(backendServices.decryptValue(String(vals[r][3] || "")) || vals[r][3] || "").trim().toLowerCase();
    let rowDate = null;
    if (timestamp instanceof Date) {
      rowDate = timestamp;
    } else if (timestamp) {
      rowDate = new Date(timestamp);
    }

    if (rowDate && !isNaN(rowDate.getTime())) {
      const ageMs = now - rowDate.getTime();
      if (ageMs > retentionMs && (status === "expired" || status === "used")) {
        const rowNum = r + 1;
        if (runStart === -1) {
          runStart = rowNum;
          runCount = 1;
        } else if (rowNum === runStart - 1) {
          runStart = rowNum;
          runCount++;
        } else {
          flushDeleteRun();
          runStart = rowNum;
          runCount = 1;
        }
        continue;
      }
    }
    flushDeleteRun();
  }
  flushDeleteRun();

  return deletedCount;
};

/**
* Deletes closed tasks older than configured closedTasksRetentionDays (default 15 days; supports manual override).
*/
function cleanupOldClosedTasks(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.cleanupOldClosedTasks();
}

backendServices.cleanupOldClosedTasks = function cleanupOldClosedTasks(daysOverride = null, allowedEmails = null) {
  try {
    const retentionDays = (daysOverride !== null && daysOverride !== undefined && !isNaN(Number(daysOverride)) && Number(daysOverride) >= 1)
    ? Math.floor(Number(daysOverride))
    : getDynamicIntConfig("closedTasksRetentionDays");
    return withScriptLock(() => {
      const sheet = backendServices.getTasksSheet(false);
      if (!sheet) return "No tasks to clean up.";
      const rows = sheet.getDataRange().getValues();
      if (rows.length <= 1) return "No tasks to clean up.";
      const cols = getTaskSheetColumnIndices(rows[0]);
      const statusCols = cols.headers.flatMap((name, i) => /^(task\s*)?status$/.test(name) ? [i] : []);
      if (statusCols.length !== 1 || cols.idxDueDate < 0 || cols.idxAssignee < 0) {
        return "Error - Cannot identify task status, due date or assignee. No tasks were removed.";
      }
      const cutoff = new Date();
      cutoff.setDate(cutoff.getDate() - retentionDays);
      const cutoffStr = Utilities.formatDate(cutoff, "Asia/Kolkata", "yyyy-MM-dd");
      const eligible = row => {
        const status = decryptTaskField_(row[statusCols[0]]).toLowerCase();
        if (status !== "closed" && status !== "completed") return false;
        const due = decryptTaskField_(row[cols.idxDueDate], "yyyy-MM-dd");
        if (!/^\d{4}-\d{2}-\d{2}$/.test(due) || due >= cutoffStr) return false;
        const parsed = new Date(due);
        if (isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== due) return false;
        return !allowedEmails || allowedEmails.has(extractCleanEmail(decryptTaskField_(row[cols.idxAssignee])));
      };
      let clearedCount = 0;
      try {
        for (let i = rows.length - 1; i >= 1;) {
          if (!eligible(rows[i])) { i--; continue; }
          const end = i;
          do { i--; } while (i >= 1 && eligible(rows[i]));
          sheet.deleteRows(i + 2, end - i);
          clearedCount += end - i;
        }
      } finally {
        if (clearedCount) invalidateSummaryCache_();
      }
      return "Success - Cleared " + clearedCount + " closed tasks older than " + retentionDays + " days.";
    });
  } catch (e) {
    return "Error - Failed to clean up tasks: " + (e.message || e);
  }
};

/**
* Runs on the 15th of each month: sets unpaid non-internal users to Pending Bill Payment, or unchecks Mark Bill Paid if already paid.
*/
backendServices.billCents = function billCents(value) {
  if (!/^\d+(?:\.\d{1,2})?$/.test(String(value ?? "").trim())) return null;
  const cents = Math.round(Number(value) * 100);
  return Number.isSafeInteger(cents) && cents >= 0 ? cents : null;
};

backendServices.readBillAmount = function readBillAmount(value) {
  if (typeof value === "string" && /^\s*\{/.test(value)) {
    try {
      const parsed = JSON.parse(value);
      if (Number.isSafeInteger(parsed.cents) && parsed.cents >= 0) return { cents: parsed.cents, day: parsed.day || "", invoiceMonth: parsed.invoiceMonth || "" };
    } catch (err) {}
  }
  return { cents: backendServices.billCents(value) ?? 0, day: "", invoiceMonth: "" };
};

backendServices.encodeBillAmount = function encodeBillAmount(state) {
  return backendServices.encryptValue(JSON.stringify(state));
};

backendServices.dailyRates = function dailyRates(cfg) {
  const appRates = new Map();
  if (!getAppConfigValue(cfg, ["appsList"])) throw new Error("Missing required App Details configuration key: appsList");
  if (!getAppConfigValue(cfg, ["emailList"])) throw new Error("Missing required App Details configuration key: emailList");
  for (const app of parseAppsListConfig(getAppConfigValue(cfg, ["appsList"]))) {
    const cents = app.free ? 0 : backendServices.billCents(app.price);
    if (cents === null) throw Error("App Details appsList prices must be non-negative currency amounts.");
    const modules = normalizePortalModules([app.name, app.tabId]);
    if (modules.length) appRates.set(modules[0], cents);
  }
  for (const option of backendServices.getConfiguredEmailAccess(cfg)) {
    appRates.set(option.key, Math.round(option.price * 100));
  }
  return appRates;
};

function accrueDailyBills(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.accrueDailyBills();
}

backendServices.accrueDailyBills = function accrueDailyBills(allowedEmails = null, now = new Date()) {
  const day = formatDateIST(now, "yyyy-MM-dd");
  const rates = backendServices.dailyRates(backendServices.getAppDetailsConfig());
  return withScriptLock(() => {
    const sheet = backendServices.getUsersSheet();
    const raw = sheet.getDataRange().getValues();
    if (raw.length < 2) return 0;
    const rows = backendServices.decryptUsersMatrix(raw);
    const cols = getUsersColumnIndices(rows[0]);
    if (!backendServices.isMonetaryBillHeader(rows[0][cols.billPaidCol])) return 0;
    let updated = 0;
    const amounts = rows.slice(1).map((row, index) => {
      const email = extractCleanEmail(row[cols.emailCol]);
      const bill = backendServices.readBillAmount(row[cols.billPaidCol]);
      if (!email || !backendServices.isActiveAccount(row[cols.statusCol]) || (allowedEmails && !allowedEmails.has(email)) || isTruthyUserFlag(row[cols.internalEmployeeCol]) || bill.day >= day) return [raw[index + 1][cols.billPaidCol]];
      const dailyCharge = backendServices.normalizeCurrentAccess(row[cols.moduleAccessCol]).reduce((total, item) => total + (rates.get(item) || 0), 0);
      if (dailyCharge === 0) return [raw[index + 1][cols.billPaidCol]];
      const cents = bill.cents + dailyCharge;
      if (!Number.isSafeInteger(cents)) throw Error("Daily bill exceeds the supported range.");
      updated++;
      return [backendServices.encodeBillAmount({ ...bill, cents, day })];
    });
    if (updated) {
      sheet.getRange(2, cols.billPaidCol + 1, amounts.length, 1).setValues(amounts);
      executionCache.allUsersSheetData = null;
      invalidateSummaryCache_();
    }
    return updated;
  });
};

function enforceMonthlyBillPayments(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.enforceMonthlyBillPayments();
}

backendServices.enforceMonthlyBillPayments = function enforceMonthlyBillPayments(bypassDateCheck = false, allowedEmails = null) {
  const today = new Date();
  if (!bypassDateCheck) {
    const day = Number(formatDateIST(today, "d"));
    const configured = Number(getDynamicIntConfig("billingEnforcementDay"));
    const shortMonth = configured > day && configured <= 31 && backendServices.isLastDayOfMonth(today);
    if (day !== configured && !shortMonth) return "Skipped - Today is outside the configured billing enforcement day.";
  }
  return withScriptLock(() => {
    const sheet = backendServices.getUsersSheet();
    const rows = backendServices.decryptUsersMatrix(sheet.getDataRange().getValues());
    const cols = getUsersColumnIndices(rows[0]);
    let blocked = 0;
    rows.slice(1).forEach((row, index) => {
      const email = extractCleanEmail(row[cols.emailCol]);
      const bill = backendServices.readBillAmount(row[cols.billPaidCol]);
      if (!email || !backendServices.isActiveAccount(row[cols.statusCol]) || !bill.cents || isTruthyUserFlag(row[cols.internalEmployeeCol]) || (allowedEmails && !allowedEmails.has(email))) return;
      sheet.getRange(index + 2, cols.statusCol + 1).setValue(backendServices.encryptValue("Pending Bill Payment"));
      const cc = backendServices.getNotificationManagers(email).join(",");
      const body = "<p align=\"center\" style=\"text-align:center;width:100%;\">Your outstanding balance is <strong>₹" + (bill.cents / 100).toFixed(2) + "</strong>. Your sign-in is paused until payment is recorded.</p>" + backendServices.portalMailButton(getDynamicPortalUrl(), "Open the app");
      backendServices.sendMailAsync("Payment Overdue", email, body, cc, false, null, { explicitRecipients: true, replyToAccount: email });
      blocked++;
    });
    if (blocked) { executionCache.allUsersSheetData = null; invalidateSummaryCache_(); }
    return "Success - Moved " + blocked + " accounts to Pending Bill Payment.";
  });
};

/**
* Calculates and emails estimated monthly chit payable amounts per owner and organiser.
*/
function estimatedChitAmount(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.estimatedChitAmount();
}

backendServices.estimatedChitAmount = function estimatedChitAmount(monthMode = "current", allowedEmails = null) {
  const overview = backendServices.buildChitOverviewMatrix();
  const data = overview.values;
  const organiserRow = data[0];
  const usersSheetValues = backendServices.getAllUserNameEmailPairs();
  const ownersRow = data[6].map((value) => {
    const cleanVal = extractCleanEmail(value);
    const matchingRow = usersSheetValues.find((row) => row[1] === value || (cleanVal && extractCleanEmail(row[1]) === cleanVal));
    return matchingRow ? matchingRow[0] : null;
  });

  const targetMonthIndex = (String(monthMode || "").toLowerCase() === "last")
  ? (date.getMonth() === 0 ? 11 : date.getMonth() - 1)
  : date.getMonth();
  const prevMonthIndex = (targetMonthIndex - 1 + 12) % 12;
  const currentMonth = monthNames[targetMonthIndex];
  const currentMonthLower = currentMonth.toLowerCase();

  const chitSheetData = new Map();
  const ownerInterestSheetsMap = {};

  const resolveOwnerNameFromEmail = (rawEmailVal) => {
    const cleanVal = extractCleanEmail(rawEmailVal);
    const matchingRow = usersSheetValues.find((row) => row[1] === rawEmailVal || (cleanVal && extractCleanEmail(row[1]) === cleanVal));
    return matchingRow ? matchingRow[0] : null;
  };

  backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows
  .filter((p) => !backendServices.isClosedFinanceParty(p))
  .forEach((p) => {
    if (allowedEmails) {
      const pEm = extractCleanEmail(p[2]) || String(p[2] || "").trim().toLowerCase();
      if (!allowedEmails.has(pEm)) return;
    }
    const sheetName = p[1];
    const { grid } = backendServices.buildVirtualPartyGrid(p);
    const rowIndex = grid.findIndex((r, i) => i >= 2 && i < 14 && String(r[0] || "").trim().toLowerCase() === currentMonthLower);
    if (rowIndex < 0) return;
    const row = grid[rowIndex];
    chitSheetData.set(overview.chitRows && p[0] ? p[0] : sheetName, { row, nonAuctionId:p[backendServices.partyCols(p).nonAuctionId], history: grid.slice(2, rowIndex).map(month => month[9]) });

    const ownerName = resolveOwnerNameFromEmail(p[2]);
    if (!ownerName) return;

    const cleanInterestType = String(p[6] || "").trim().toLowerCase();
    const interestAmt = Number(row[4]) || 0;
    if (interestAmt <= 0) return;

    let includeInterest = false;
    if (cleanInterestType === "monthly") {
      includeInterest = true;
    } else if (cleanInterestType === "yearly") {
      let txDateObj = null;
      if (row[1]) {
        const d = new Date(row[1]);
        if (!isNaN(d.getTime())) txDateObj = d;
      }
      if (!txDateObj) {
        for (let rIdx = 2; rIdx < 14; rIdx++) {
          if (grid[rIdx] && grid[rIdx][1]) {
            const d = new Date(grid[rIdx][1]);
            if (!isNaN(d.getTime())) {
              txDateObj = d;
              break;
            }
          }
        }
      }
      if (txDateObj && txDateObj.getMonth() === targetMonthIndex) {
        includeInterest = true;
      }
    }

    if (includeInterest) {
      if (!ownerInterestSheetsMap[ownerName]) ownerInterestSheetsMap[ownerName] = [];
      ownerInterestSheetsMap[ownerName].push({ sheetName, amount: interestAmt });
    }
  });

  let ownersData = { grandTotal: 0 };
  const appliedOwnerExtraInterest = new Set();

  for (let col = 1; col < organiserRow.length; col++) {
    const fullOrganiser = organiserRow[col];
    const owner = ownersRow[col];
    if (!owner || !fullOrganiser) continue;
    if (allowedEmails) {
      const colEm = extractCleanEmail(data[6][col]) || String(data[6][col] || "").trim().toLowerCase();
      if (!allowedEmails.has(colEm)) continue;
    }

    const organiser = fullOrganiser.toLowerCase().split("-")[0].trim();
    const sheet = chitSheetData.get(overview.chitRows?.[col-1]?.[0] || fullOrganiser);
    if (!sheet) continue;
    const currChitRow = sheet.row;

    const chitTerm = currChitRow[7];
    const { lastChitAmount, currChitAmount } = backendServices.estimateChitTerm(data, col, chitTerm, currChitRow[8], sheet.history, sheet.nonAuctionId);

    const ownChitInterest = Number(currChitRow[4]) || 0;
    let interestParts = ownChitInterest > 0 ? [{ sheetName: fullOrganiser, amount: ownChitInterest }] : [];

    if (!appliedOwnerExtraInterest.has(owner)) {
      appliedOwnerExtraInterest.add(owner);
      const ownerEligible = ownerInterestSheetsMap[owner] || [];
      ownerEligible.forEach((item) => {
        if (item.sheetName !== fullOrganiser) {
          interestParts.push(item);
        }
      });
    }

    const interestTotal = interestParts.reduce((sum, p) => sum + p.amount, 0);
    const interest = interestTotal > 0 ? interestTotal : "";
    let interestDisplay = "";
    if (interestParts.length > 1) {
      const fmtPart = (n) => Number(n).toLocaleString("en-IN", { style: "currency", currency: "INR", maximumFractionDigits: 2 });
      interestDisplay = interestParts.map((p) => fmtPart(p.amount)).join(" + ") + " = " + fmtPart(interestTotal);
    } else if (interestTotal > 0) {
      interestDisplay = interestTotal.toLocaleString("en-IN", { style: "currency", currency: "INR", maximumFractionDigits: 2 });
    }

    const payableAmount = Number(currChitAmount) - interestTotal;
    const chitEntry = {
      currChitTerm: chitTerm,
      lastChitAmount,
      currChitAmount,
      interestAmount: interest,
      interestDisplay,
      payableAmount,
    };

    const cleanOwner = extractCleanEmail(owner) || String(owner || "").trim().toLowerCase();
    if (!ownersData[owner]) ownersData[owner] = { total: 0, organisers: {}, ownerEmail: cleanOwner };
    if (!ownersData[owner].organisers[organiser]) {
      ownersData[owner].organisers[organiser] = {
        chitsData: [],
        lastChitAmountTotal: 0,
        currChitAmountTotal: 0,
        interestAmountTotal: 0,
        payableAmountTotal: 0,
      };
    }
    const org = ownersData[owner].organisers[organiser];
    org.chitsData.push(chitEntry);
    org.lastChitAmountTotal += Number(lastChitAmount);
    org.currChitAmountTotal += Number(currChitAmount);
    org.interestAmountTotal += Number(interest);
    org.payableAmountTotal += Number(payableAmount);
    ownersData[owner].total += Number(payableAmount);
    ownersData.grandTotal += Number(payableAmount);
  }

  const allMgrs = backendServices.getAllActiveManagerEmails();
  const inactiveByAudience = new Map();
  const dispatchEstChit = (subsetOwners, toAddr, ccAddr) => {
    const htmlPage = HtmlService.createTemplateFromFile("EstimatedChitAmountMail");
    htmlPage.appName = getDynamicAppName();
    htmlPage.lastMonth = monthNames[prevMonthIndex];
    htmlPage.currMonth = currentMonth.toLowerCase();
    htmlPage.ownersData = subsetOwners;
    htmlPage.dateAndTime = date.toLocaleString("en-US", { timeZone: "Asia/Kolkata" });
    const htmlContent = htmlPage.evaluate().getContent();
    backendServices.sendMail("Estimated Chit Amount", toAddr, htmlContent, null, ccAddr);
  };

  Object.keys(ownersData).forEach((ownerKey) => {
    if (ownerKey === "grandTotal") return;
    const entry = ownersData[ownerKey];
    const ownerEm = entry.ownerEmail || extractCleanEmail(ownerKey) || "";
    const found = ownerEm ? backendServices.findUserRowByIdentifier(ownerEm) : null;
    const isActive = found && found.row && String(found.row[found.cols.statusCol] || "").trim().toLowerCase() === "active";
    const mgrs = ownerEm ? backendServices.getUserManagers(ownerEm) : [];
    const effMgrs = mgrs.length > 0 ? mgrs : allMgrs;

    if (isActive && ownerEm) {
      const sub = { grandTotal: entry.total || 0 };
      sub[ownerKey] = entry;
      dispatchEstChit(sub, ownerEm, effMgrs.join(",") || null);
    } else {
      const audience = [...new Set(effMgrs)].sort().join(",");
      if (!audience) return;
      if (!inactiveByAudience.has(audience)) inactiveByAudience.set(audience, { grandTotal: 0 });
      const group = inactiveByAudience.get(audience);
      group[ownerKey] = entry;
      group.grandTotal += Number(entry.total) || 0;
    }
  });

  inactiveByAudience.forEach((group, audience) => dispatchEstChit(group, audience, null));
};

/**
* Marks pending OTP records older than configured otpExpiryMinutes (default 10 minutes) as Expired.
*/
function expirePendingOtps(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.expirePendingOtps();
}

backendServices.expirePendingOtps = function expirePendingOtps(allowedEmails = null) {
  const sheet = backendServices.getUsersWorkbook().getSheetByName("OTP History");
  if (!sheet) return 0;
  const lastRow = sheet.getLastRow();
  if (lastRow < 2) return 0;

  const vals = sheet.getRange(2, 1, lastRow - 1, 4).getValues();
  const now = new Date().getTime();
  const expiryMinutes = getDynamicIntConfig("otpExpiryMinutes");
  const expiryMs = expiryMinutes * 60 * 1000;
  let expiredCount = 0;
  const colDOut = vals.map(r => [r[3]]);

  for (let r = 0; r < vals.length; r++) {
    if (allowedEmails && !allowedEmails.has(extractCleanEmail(backendServices.decryptValue(String(vals[r][0] || ""))))) continue;
    const rawTs = vals[r][2];
    const rawStatus = vals[r][3];
    if (!rawTs && !rawStatus) continue;
    const status = String(backendServices.decryptValue(String(rawStatus || "")) || rawStatus || "").trim();
    if (status === "Requested") {
      const timestamp = (rawTs instanceof Date) ? rawTs : backendServices.decryptValue(String(rawTs || "")).trim();
      let rowDate = null;
      if (timestamp instanceof Date) {
        rowDate = timestamp;
      } else if (timestamp) {
        rowDate = new Date(timestamp);
      }
      if (rowDate && !isNaN(rowDate.getTime()) && (now - rowDate.getTime()) > expiryMs) {
        colDOut[r][0] = backendServices.encryptValue("Expired");
        expiredCount++;
      }
    }
  }

  if (expiredCount > 0) {
    sheet.getRange(2, 4, colDOut.length, 1).setValues(colDOut);
  }

  return expiredCount;
};

/**
* Trigger handler draining queued App Details email and audit log tasks in the background.
*/
backendServices.isClockTriggerEvent = function isClockTriggerEvent(event) {
  return Boolean(event?.triggerUid && event.authMode === ScriptApp.AuthMode.FULL);
};

function flushAsyncNotificationQueue(event) {
  if (!backendServices.isClockTriggerEvent(event)) return;
  const started = Date.now();
  const props = PropertiesService.getScriptProperties();
  let lease;
  try {
    lease = withScriptLock(() => {
      for (const trigger of ScriptApp.getProjectTriggers()) {
        if (trigger.getHandlerFunction() === ASYNC_QUEUE_HANDLER && trigger.getUniqueId() === String(event.triggerUid)) {
          ScriptApp.deleteTrigger(trigger);
        }
      }
      const expiration = Number(props.getProperty("async_worker_lease") || 0);
      if (expiration > Date.now()) {
        backendServices.scheduleAsyncNotificationQueue(60000);
        return 0;
      }
      const expiresAt = Date.now() + 7 * 60 * 1000;
      props.setProperty("async_worker_lease", String(expiresAt));
      return expiresAt;
    });
    if (!lease) return;
    notificationWorkerRunning = true;
    const saved = props.getProperties();
    const jobs = Object.keys(saved).filter(key => /^async_job_\d+_[0-9a-f-]+$/i.test(key)).sort();
    const setupElapsed = Date.now() - started;
    if (setupElapsed >= 1000) console.info("Background queue setup took " + setupElapsed + " ms");
    for (const key of jobs) {
      if (Date.now() - started >= 4000) break;
      const chunks = Array.from({ length: Number(saved[key]) }, (_, index) => key + "_" + index);
      const jobStarted = Date.now();
      let jobType = "unknown";
      let failed = false;
      const deliveryKey = key + "_mail";
      let needsReview = false;
      try {
        const task = JSON.parse(chunks.map(chunk => saved[chunk]).join(""));
        jobType = task.type || "unknown";
        const queuedAt = Number(key.split("_")[2]) || null;
        const destinations = jobType === "sendMail" ? backendServices.mailboxes([task.toEmail, task.ccEmail, task.bccEmail].filter(Boolean).join(",")) : [];
        if (queuedAt && destinations.some(address => Number(saved["email_moved_" + computeSha256Hex(address)]) >= queuedAt)) {
          props.deleteProperty(key);
          chunks.forEach(chunk => props.deleteProperty(chunk));
          props.deleteProperty(key + "_retry");
          props.deleteProperty(deliveryKey);
          continue;
        }
        queueDelivery = {key,states:JSON.parse(saved[deliveryKey] || "{}"),save() {
          props.setProperty(deliveryKey, JSON.stringify(this.states));
        }};
        if (Object.values(queueDelivery.states).includes("pending")) failed = true;
        else failed = backendServices.processSingleAsyncNotificationTask(task) === false;
      } catch (err) {
        failed = true;
        console.error("Background job failed: " + jobType);
      } finally {
        needsReview = !!queueDelivery && Object.values(queueDelivery.states).includes("pending");
        queueDelivery = null;
        const elapsed = Date.now() - jobStarted;
        if (elapsed >= 1000) console.info("Background job " + jobType + " took " + elapsed + " ms");
      }
      const retryKey = key + "_retry";
      const attempts = Number(saved[retryKey] || 0);
      if (needsReview) console.error("Automatic resend blocked. Verify Sent mail for " + jobType + " job " + key);
      if (failed && !needsReview && (jobType === "refreshChitOverview" || jobType === "scheduleMaintenance" || jobType === "cancelMaintenance" || jobType === "maxSafeUsersCheck" || jobType === "registrationWelcome" || jobType === "registrationReview" || jobType === "emailChangeRequested" || jobType === "purgeUserData" || jobType === "accountUpdated" || jobType === "pinTemporarilyBlocked" || jobType === "userDirectoryReport" || jobType === "sendMail")) {
        if (attempts < 2) {
          props.setProperty(retryKey, String(attempts + 1));
          continue;
        }
        console.error("Background job exhausted its retries: " + jobType);
      }
      props.deleteProperty(key);
      chunks.forEach(chunk => props.deleteProperty(chunk));
      if (attempts) props.deleteProperty(retryKey);
      if (!needsReview) props.deleteProperty(deliveryKey);
    }
  } finally {
    notificationWorkerRunning = false;
    try {
      withScriptLock(() => {
        if (lease && props.getProperty("async_worker_lease") === String(lease)) props.deleteProperty("async_worker_lease");
        if (props.getKeys().some(key => /^async_job_\d+_[0-9a-f-]+$/i.test(key))) {
          backendServices.scheduleAsyncNotificationQueue();
        }
      });
    } catch (err) {
      console.error("Could not reschedule background work");
      try { backendServices.scheduleAsyncNotificationQueue(60000); } catch (scheduleErr) {}
    }
  }
}

/**
* Generates and emails monthly consolidated financial reports per owner.
*/
function prepareOwnerMonthlyReport(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.prepareOwnerMonthlyReport();
}

backendServices.prepareOwnerMonthlyReport = function prepareOwnerMonthlyReport(bypassEndOfMonth = false, monthMode = "current", allowedEmails = null) {
  const isManualBypass = (bypassEndOfMonth === true);
  if (!isManualBypass && !backendServices.isLastDayOfMonth(date)) return;

  const targetMonthIndex = (String(monthMode || "").toLowerCase() === "last")
  ? (date.getMonth() === 0 ? 11 : date.getMonth() - 1)
  : date.getMonth();

  let totalPrinciple = 0,
  totalActualInterestAmount = 0,
  totalPreviousMonthBalance = 0;
  let totalInterestAmountReceived = 0,
  totalChitType = 0,
  totalChitAmount = 0;
  let totalChitAmountPaid = 0,
  totalInterestCurrentBalance = 0;

  const ownerDataArr = [];
  const usersData = backendServices.getAllUserNameEmailPairs();
  const emailToOwnerName = {};
  usersData.forEach((row) => {
    const uName = row[0] ? String(row[0]).trim() : "";
    const uEmail = row[1] ? String(row[1]).trim().toLowerCase() : "";
    if (uEmail && uName) emailToOwnerName[uEmail] = uName;
  });

  const currMonthName = monthNames[targetMonthIndex].toLowerCase();
  const reportByOwnerEmail = {};

  backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows
  .filter((p) => !backendServices.isClosedFinanceParty(p))
  .forEach((p) => {
    const b1Email = String(p[2] || "").trim().toLowerCase();
    if (!b1Email || !emailToOwnerName[b1Email]) return;
    if (allowedEmails && !allowedEmails.has(extractCleanEmail(b1Email) || b1Email)) return;

    const { grid: sheetVals } = backendServices.buildVirtualPartyGrid(p);
    const dataRange = sheetVals.slice(2, 15);
    const row = dataRange.find((r) => String((r && r[0]) || "").toLowerCase() === currMonthName);
    if (!row) return;

    if (!reportByOwnerEmail[b1Email]) {
      reportByOwnerEmail[b1Email] = {
        owner: emailToOwnerName[b1Email],
        ownerEmail: b1Email,
        interest: [],
        totalPrinciple: 0,
        totalActualInterestAmount: 0,
        totalPreviousMonthBalance: 0,
        totalInterestAmountReceived: 0,
        totalChitType: 0,
        totalChitAmount: 0,
        totalChitAmountPaidRaw: 0,
        totalInterestCurrentBalance: 0
      };
    }
    const bucket = reportByOwnerEmail[b1Email];
    bucket.interest.push({
      name: String(p[1] || "").split("-")[0].trim(),
      transactiondate: row[1]
      ? new Date(row[1]).toLocaleDateString("en-US", { month: "short", day: "2-digit", year: "numeric" })
      : "",
      principle: row[2],
      interest: row[3],
      actualinterestamount: row[4],
      previousmonthbalance: row[5],
      interestamountreceived: row[6],
      chitmonth: row[7],
      chittype: row[8],
      chitamount: row[9],
      currentbalance: Number(row[10])
    });
    bucket.totalPrinciple += Number(row[2]) || 0;
    bucket.totalActualInterestAmount += Number(row[4]) || 0;
    bucket.totalPreviousMonthBalance += Number(row[5]) || 0;
    bucket.totalInterestAmountReceived += Number(row[6]) || 0;
    bucket.totalChitType += Number(row[8]) || 0;
    bucket.totalChitAmount += Number(row[9]) || 0;
    if (row[9] != null && Number(row[6]) < 0) {
      bucket.totalChitAmountPaidRaw += Number(row[6]) || 0;
    }
    bucket.totalInterestCurrentBalance += Number(row[10]) || 0;
  });

  const allMgrs = backendServices.getAllActiveManagerEmails();
  const inactiveByAudience = new Map();

  const dispatchOwnerReport = (arr, toAddr, ccAddr) => {
    if (!arr || arr.length === 0) return;
    let tP = 0, tA = 0, tPB = 0, tIR = 0, tCT = 0, tCA = 0, tCP = 0, tCB = 0;
    arr.forEach((item) => {
      const m = item.monthData;
      tP += Number(m.totalPrinciple) || 0;
      tA += Number(m.totalActualInterestAmount) || 0;
      tPB += Number(m.totalPreviousMonthBalance) || 0;
      tIR += Number(m.totalInterestAmountReceived) || 0;
      tCT += Number(m.totalChitType) || 0;
      tCA += Number(m.totalChitAmount) || 0;
      tCP += Number(m.totalChitAmountPaid) || 0;
      tCB += Number(m.totalInterestCurrentBalance) || 0;
    });
    const htmlPage = HtmlService.createTemplateFromFile("OwnerMonthlyReportMail");
    htmlPage.appName = getDynamicAppName();
    htmlPage.dateAndTime = date.toLocaleString("en-US", { timeZone: "Asia/Kolkata" });
    htmlPage.totalPrinciple = tP;
    htmlPage.ownerDataArr = arr;
    htmlPage.totalActualInterestAmount = tA;
    htmlPage.totalPreviousMonthBalance = tPB;
    htmlPage.totalInterestAmountReceived = tIR;
    htmlPage.totalChitType = tCT;
    htmlPage.totalChitAmount = tCA;
    htmlPage.totalChitAmountPaid = tCP;
    htmlPage.totalInterestCurrentBalance = tCB;
    htmlPage.monthName = monthNames[targetMonthIndex];
    const htmlContent = htmlPage.evaluate().getContent();
    backendServices.sendMail("Monthly Finance Report", toAddr, htmlContent, null, ccAddr);
  };

  Object.keys(reportByOwnerEmail).forEach((ownerEmail) => {
    const b = reportByOwnerEmail[ownerEmail];
    const monthData = {
      interest: b.interest,
      totalPrinciple: b.totalPrinciple,
      totalActualInterestAmount: b.totalActualInterestAmount,
      totalPreviousMonthBalance: b.totalPreviousMonthBalance,
      totalInterestAmountReceived: b.totalInterestAmountReceived,
      totalChitAmountPaid: b.totalChitAmountPaidRaw.toString().replace(/^-+/, ""),
      totalChitType: b.totalChitType,
      totalChitAmount: b.totalChitAmount,
      totalInterestCurrentBalance: b.totalInterestCurrentBalance
    };
    const rowObj = { owner: b.owner, monthData };
    const cleanEm = extractCleanEmail(ownerEmail) || String(ownerEmail || "").trim().toLowerCase();
    const found = cleanEm ? backendServices.findUserRowByIdentifier(cleanEm) : null;
    const isActive = found && found.row && String(found.row[found.cols.statusCol] || "").trim().toLowerCase() === "active";
    const mgrs = cleanEm ? backendServices.getUserManagers(cleanEm) : [];
    const effMgrs = mgrs.length > 0 ? mgrs : allMgrs;

    if (isActive && cleanEm) {
      dispatchOwnerReport([rowObj], cleanEm, effMgrs.join(",") || null);
    } else {
      const audience = [...new Set(effMgrs)].sort().join(",");
      if (!audience) return;
      if (!inactiveByAudience.has(audience)) inactiveByAudience.set(audience, []);
      inactiveByAudience.get(audience).push(rowObj);
    }
  });

  inactiveByAudience.forEach((group, audience) => dispatchOwnerReport(group, audience, null));
};

/**
* Daily trigger that warns users at 25/31 days of inactivity and deactivates at 32 days.
*/
function processInactiveUsers(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.processInactiveUsers();
}

backendServices.processInactiveUsers = function processInactiveUsers(allowedEmails = null) {
  const usersSheet = backendServices.getUsersSheet();
  const allUsersWithHeader = backendServices.decryptUsersMatrix(usersSheet.getDataRange().getValues());
  if (allUsersWithHeader.length <= 1) return "No users found";

  const allUsers = allUsersWithHeader.slice(1);
  const now = new Date().getTime();
  const props = PropertiesService.getScriptProperties();
  const oneDayMs = 24 * 60 * 60 * 1000;
  const portalUrl = getDynamicPortalUrl();

  const warnDay1 = getDynamicIntConfig("inactiveWarnDay1");
  const warnDay2 = getDynamicIntConfig("inactiveWarnDay2");
  const cols = getUsersColumnIndices(allUsersWithHeader[0] || []);
  const deactivateDays = getDynamicIntConfig("inactiveDeactivateDays");
  let countProcessed = 0;

  allUsers.forEach((userRow, idx) => {
    const userName = String(userRow[cols.nameCol] || "").trim();
    const userEmail = extractCleanEmail(userRow[cols.emailCol]);
    const userStatus = String(userRow[cols.statusCol] || "").trim();

    if (!userEmail || userStatus.toLowerCase() !== "active") return;
    if (allowedEmails && !allowedEmails.has(userEmail)) return;

    const lastLoginRaw = userRow[cols.lastLoginCol];
    let lastLoginDate = null;
    if (lastLoginRaw instanceof Date) {
      lastLoginDate = lastLoginRaw;
    } else if (lastLoginRaw) {
      const p = new Date(lastLoginRaw);
      if (!isNaN(p.getTime())) lastLoginDate = p;
    }

    if (!lastLoginDate) {
      const pinDateRaw = userRow[cols.pinDateCol];
      if (pinDateRaw instanceof Date) {
        lastLoginDate = pinDateRaw;
      } else if (pinDateRaw) {
        const p2 = new Date(pinDateRaw);
        if (!isNaN(p2.getTime())) lastLoginDate = p2;
      }
    }

    if (!lastLoginDate) return;

    const daysInactive = Math.floor((now - lastLoginDate.getTime()) / oneDayMs);

    if (daysInactive >= deactivateDays) {
      const propKey = "inactivity_deactivated_" + userEmail;
      if (!props.getProperty(propKey)) {
        const deactivated = withScriptLock(() => {
          const rowNumber = idx + 2;
          const width = usersSheet.getLastColumn();
          const [latest] = backendServices.decryptUsersMatrix([allUsersWithHeader[0],
            usersSheet.getRange(rowNumber, 1, 1, width).getValues()[0]]).slice(1);
          if (!latest || extractCleanEmail(latest[cols.emailCol]) !== userEmail ||
              !backendServices.isActiveAccount(latest[cols.statusCol]) ||
              String(latest[cols.lastLoginCol] ?? "") !== String(userRow[cols.lastLoginCol] ?? "") ||
              String(latest[cols.pinDateCol] ?? "") !== String(userRow[cols.pinDateCol] ?? "")) return false;
          usersSheet.getRange(rowNumber, cols.statusCol + 1).setValue(backendServices.encryptValue("Inactive"));
          backendServices.clearInactiveAccountFields(usersSheet, rowNumber, cols, width);
          if (String(latest[cols.roleCol]).trim().toLowerCase() === "manager") {
            backendServices.removeManagerFromAllUsers(userEmail, true);
          }
          invalidateSummaryCache_();
          return true;
        });
        if (!deactivated) return;
        const body = `
          <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; color:#1e293b; max-width:600px; margin:0 auto; padding:20px; line-height:1.6;">
            <h3 style="margin-top:0; color:#ef4444; font-size:18px;">Account Deactivated Due to Inactivity</h3>
            <p style="font-size:14px; color:#475569;">Hello ${userName.split("(")[0].trim()},</p>
            <p style="font-size:14px; color:#475569;">
              Your account on <strong>${escapeHtml(getDynamicAppName())}</strong> has been deactivated because you have not logged in for the past <strong>${deactivateDays} days</strong>.
            </p>
            <p style="font-size:13.5px; color:#64748b;">
              If you wish to restore access to your account and records, please contact a manager or request account reactivation.
            </p>
            <div style="margin:22px 0; text-align:center;">
              <a href="${escapeHtml(portalUrl)}" style="background-color:#7953a5; color:#ffffff; padding:12px 24px; text-decoration:none; border-radius:6px; font-weight:600; display:inline-block;">Open ${escapeHtml(getDynamicAppName())}</a>
            </div>
            <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
          </div>
        `;
        backendServices.sendMail(USER_LIFECYCLE_SUBJECT, userEmail, body, null, backendServices.getNotificationManagers(userEmail).join(","), false, null, { explicitRecipients: true, threadKey: userEmail });
        props.setProperty(propKey, new Date().toISOString());
        countProcessed++;
      }
    } else if (daysInactive >= warnDay2) {
      const propKey = "inactivity_warn_1day_" + userEmail;
      if (!props.getProperty(propKey)) {
        const body = `
          <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; color:#1e293b; max-width:600px; margin:0 auto; padding:20px; line-height:1.6;">
            <h3 style="margin-top:0; color:#f59e0b; font-size:18px;">Urgent: Account Deactivation in 1 Day</h3>
            <p style="font-size:14px; color:#475569;">Hello ${userName.split("(")[0].trim()},</p>
            <p style="font-size:14px; color:#475569;">
              Your account on <strong>${escapeHtml(getDynamicAppName())}</strong> has been inactive for <strong>${warnDay2} days</strong>.
            </p>
            <p style="font-size:14px; color:#dc2626; font-weight:600;">
              Your account will be deactivated tomorrow (in 1 day) if you do not sign in.
            </p>
            <div style="margin:22px 0; text-align:center;">
              <a href="${escapeHtml(portalUrl)}" style="background-color:#7953a5; color:#ffffff; padding:12px 24px; text-decoration:none; border-radius:6px; font-weight:600; display:inline-block;">Sign In Now to Stay Active</a>
            </div>
            <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
          </div>
        `;
        backendServices.sendMail(USER_LIFECYCLE_SUBJECT, userEmail, body, null, backendServices.getNotificationManagers(userEmail).join(","), false, null, { explicitRecipients: true, threadKey: userEmail });
        props.setProperty(propKey, new Date().toISOString());
        countProcessed++;
      }
    } else if (daysInactive >= warnDay1) {
      const propKey = "inactivity_warn_1week_" + userEmail;
      if (!props.getProperty(propKey)) {
        const body = `
          <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; color:#1e293b; max-width:600px; margin:0 auto; padding:20px; line-height:1.6;">
            <h3 style="margin-top:0; color:#f59e0b; font-size:18px;">Notice: Account Inactivity Warning (7 Days Remaining)</h3>
            <p style="font-size:14px; color:#475569;">Hello ${userName.split("(")[0].trim()},</p>
            <p style="font-size:14px; color:#475569;">
              We noticed that you have not logged in to <strong>${escapeHtml(getDynamicAppName())}</strong> for <strong>${warnDay1} days</strong>.
            </p>
            <p style="font-size:14px; color:#475569;">
              Accounts inactive for ${deactivateDays} days are automatically deactivated for security purposes. Please sign in within the next <strong>${Math.max(1, deactivateDays - warnDay1)} days</strong> to maintain active status.
            </p>
            <div style="margin:22px 0; text-align:center;">
              <a href="${escapeHtml(portalUrl)}" style="background-color:#7953a5; color:#ffffff; padding:12px 24px; text-decoration:none; border-radius:6px; font-weight:600; display:inline-block;">Sign In to ${escapeHtml(getDynamicAppName())}</a>
            </div>
            <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
          </div>
        `;
        backendServices.sendMail(USER_LIFECYCLE_SUBJECT, userEmail, body, null, backendServices.getNotificationManagers(userEmail).join(","), false, null, { explicitRecipients: true, threadKey: userEmail });
        props.setProperty(propKey, new Date().toISOString());
        countProcessed++;
      }
    }
  });

  return "Processed inactive users. Actions taken: " + countProcessed;
};

/**
* Processes a single queued App Details notification and audit log task.
*/
backendServices.processSingleAsyncNotificationTask = function processSingleAsyncNotificationTask(task) {
  if (!task || typeof task !== "object") return;
  if ((task.type === "scheduleMaintenance" || task.type === "cancelMaintenance") && task.revision &&
      task.revision !== PropertiesService.getScriptProperties().getProperty("maintenance_notice_revision")) return true;
  if (task.type === "appDetailChange") {
    try {
      backendServices.notifyAppDetailChange(task.action, task.key, task.oldVal, task.newVal, task.actorEmail);
      const setting = String(task.key || "").toLowerCase();
      if (setting === "appslist" || setting === "emaillist") {
        backendServices.notifyActiveUsersOnPricingChange(task.oldVal, task.newVal, task.actorEmail, setting);
      }
    } catch (nErr) {}
  } else if (task.type === "maxSafeUsersCheck") {
    return !String(backendServices.checkMaxSafeUsers()).startsWith("Error:");
  } else if (task.type === "scheduleMaintenance") {
    return backendServices.sendScheduledMaintenanceAlerts(null, task.actorEmail, task);
  } else if (task.type === "cancelMaintenance" && task.rawVal) {
    return backendServices.sendMaintenanceCancelledBroadcast(task.rawVal, task.actorEmail);
  } else if (task.type === "userDirectoryReport") {
    return backendServices.sendUserDirectoryReport(task);
  } else if (task.type === "pinTemporarilyBlocked") {
    const account = backendServices.findUserRowByIdentifier(task.email);
    if (!account || !backendServices.isActiveAccount(account.row[account.cols.statusCol]) || Number(task.expiresAt) <= Date.now()) return;
    const state = backendServices.getFailedLoginState(account.cols.failedLoginCol < 0 ? undefined : account.row[account.cols.failedLoginCol] ?? "",
      PropertiesService.getScriptProperties().getProperty(backendServices.failedLoginKey(task.email)), Date.now());
    if (state.count < FAILED_LOGIN_LIMIT || state.expiresAt !== Number(task.expiresAt)) return;
    const retryAt = formatDateIST(new Date(state.expiresAt), "MMM dd, yyyy 'at' h:mm a");
    const managers = backendServices.getNotificationManagers(task.email).join(",");
    return backendServices.sendMail("Sign-in Temporarily Blocked", task.email,
      "<p>Your sign-in was temporarily blocked after three incorrect PIN attempts. You can try again on <strong>" + escapeHtml(retryAt) + "</strong>.</p>" + backendServices.portalMailButton(getDynamicPortalUrl(), "Open the app"),
      null, managers, false, null, { explicitRecipients: true, replyToAccount: task.email, replyToManagers: managers, threadKey: task.email });
  } else if (task.type === "accountUpdated") {
    return backendServices.processAccountUpdateNotice(task);
  } else if (task.type === "birthdayCheck") {
    backendServices.triggerBirthdayWishIfDobIsToday(task.dob, task.email);
  } else if (task.type === "publicContact") {
    backendServices.processPublicContact(task);
  } else if (task.type === "financeInterestApprovalTask") {
    return backendServices.processFinanceInterestApprovalTask(task);
  } else if (task.type === "financeClosureReviewNotice") {
    return backendServices.sendFinanceClosureReviewNotice(task.partyId);
  } else if (task.type === "financeClosureReport") {
    backendServices.sendInterestProfitMail(task.partyId);
  } else if (task.type === "registrationWelcome") {
    return backendServices.sendRegistrationWelcome(task.status, task.email, task.name);
  } else if (task.type === "registrationReview") {
    const availableManagers = new Set(backendServices.getAllActiveManagerEmails());
    const managers = backendServices.mailboxes(task.managerEmails.join(",")).filter(email => availableManagers.has(email));
    if (!managers.length) return false;
    const description = task.description;
    backendServices.appendSystemTasks(managers, description, task.dueDate, "System", description);

    const portal = getDynamicPortalUrl();
    const applicant = task.applicantName || String(task.description || "").split(": ").slice(1).join(": ") || "the applicant";
    const reopened = task.reopened || /^Review account reopening/i.test(task.description || "");
    const reviewTitle = reopened ? "Account reopening review" : "New registration awaiting approval";
    const reviewAction = reopened ? "requested to reopen their account" : "signed up and is waiting for access";
    const dueLine = task.dueDate ? "<p><strong>Due date:</strong> " + escapeHtml(task.dueDate) + "</p>" : "";
    const body = "<h2>" + reviewTitle + "</h2><p><strong>" + escapeHtml(applicant) + "</strong> " + reviewAction + ". Review their details and approve or reject the request in the app.</p>" + dueLine + backendServices.portalMailButton(portal, "Open Plan My Day");
    const subject = PLAN_MY_DAY_TASK_SUBJECT;
    const options = {
      explicitRecipients: true,
      managerRecipientsOnly: true,
      replyToAccount: task.registrantEmail
    };
    return backendServices.enqueueAsyncAppDetailNotification({ type: "sendMail", subject, toEmail: managers.join(","), bodyHtml: body, options }) ||
      backendServices.sendMail(subject, managers.join(","), body, null, null, false, null, options);
  } else if (task.type === "purgeUserData" && task.targetEmail) {
    return backendServices.purgeUserDataAsync(task.targetEmail, task.actorEmail, task.reason, task.selfClosure === true, task.closureManagers || []);
  } else if (task.type === "emailChangeRequested") {
    return backendServices.sendEmailChangeRequestedNotice(task);
  } else if (task.type === "sendMail" && task.toEmail) {
    try {
      let attachment = null;
      if (task.icsSpec && task.icsSpec.content) {
        const calendar = task.icsSpec.content.split(/\r?\n/).map(line => {
          if (/^UID:/i.test(line)) return line;
          return backendServices.redactEmailAddresses(line);
        }).filter(line => !/^(?:ORGANIZER|ATTENDEE)(?:[;:])/i.test(line)).join("\r\n")
          .replace(/^METHOD:REQUEST$/im, "METHOD:PUBLISH");
        attachment = [Utilities.newBlob(calendar, "text/calendar; charset=utf-8; method=PUBLISH", task.icsSpec.filename || "task.ics")];
      }
      if (task.threadedBilling) {
        return backendServices.sendThreadedBillingEmail(task.subject, task.toEmail, task.bodyHtml, task.ccEmail || null, attachment, task.replyToEmail || null);
      } else {
        return backendServices.sendMail(task.subject, task.toEmail, task.bodyHtml, attachment, task.ccEmail || null, task.bccEmail !== undefined ? task.bccEmail : false, task.replyToEmail || null, task.options || undefined);
      }
    } catch (mErr) { return false; }
  } else if (task.type === "refreshChitOverview") {
    try {
      withScriptLock(() => {
        executionCache.finTabs = {};
        executionCache.summaryEpoch = "";
        backendServices.refreshChitOverview(task.owner ? new Set([task.owner]) : null);
      });
    } catch (rErr) { return false; }
  } else if (task.type === "syncNonAuctionId") {
    try {
      backendServices.syncNonAuctionIdReferences(task);
    } catch (sErr) {}
  } else if (task.type === "nonAuctionUpdateEmail") {
    try {
      backendServices.sendNonAuctionUpdateEmails(task);
    } catch (nErr) {}
  } else if (task.type === "syncChitSummaryFromNonAuction") {
    try {
      backendServices.syncChitSummaryFromNonAuction(task);
    } catch (cErr) {}
  } else if (task.type === "missingMobileTask") {
    try {
      backendServices.createMissingMobileTaskAsync(task);
    } catch (mmErr) {}
  }
  if (task.auditEvent) {
    try {
      writeSecurityAuditEventsBatchSync([{
          ts: Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd HH:mm:ss 'IST'"),
          eventType: task.auditEvent,
          severity: task.auditSeverity || "INFO",
          actorEmail: task.actorEmail,
          source: task.auditSource || "saveAppDetail",
          details: task.auditDetails || "",
          actionTaken: task.auditAction || ""
      }]);
    } catch (aErr) {}
  }
};

/**
* Refreshes ChitOverview table from active Parties and MonthlyLedger.
*/
backendServices.refreshChitOverview = function refreshChitOverview(allowedEmails = null) {
  const targetMonthIndex = new Date().getMonth();
  const chitSheetDetails = backendServices.getAllChitSheetDetails(targetMonthIndex).filter(chit => !allowedEmails || allowedEmails.has(extractCleanEmail(chit.whosChitIsThis)));
  const existingChitRows = backendServices.readDecryptedFinTab(FIN_TABS.CHIT).rows;
  if (!chitSheetDetails || chitSheetDetails.length === 0) {
    if (!allowedEmails) {
      backendServices.writeFinTabRows(FIN_TABS.CHIT, []);
    } else {
      const partyOwnerById = new Map(backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map((p) => [String(p[0] || ""), extractCleanEmail(p[2])]));
      const remaining = existingChitRows.filter((row) => !allowedEmails.has(partyOwnerById.get(String(row[0] || "")) || ""));
      backendServices.writeFinTabRows(FIN_TABS.CHIT, remaining);
    }
    backendServices.invalidateFinCache();
    return;
  }
  const newChitRows = chitSheetDetails.map((c) => {
    const existingTerms = backendServices.matchParty(existingChitRows,c.partyId,c.name)?.slice(3) || new Array(20).fill("");
    while (existingTerms.length < 20) existingTerms.push("");
    return [
      c.partyId || "",
      c.name,
      c.chitValue,
      ...existingTerms
    ];
  });

  const refreshed = new Set(newChitRows.map(row => String(row[0])));
  const untouched = allowedEmails ? existingChitRows.filter(row => !refreshed.has(String(row[0]))) : [];
  backendServices.writeFinTabRows(FIN_TABS.CHIT, [...untouched, ...newChitRows]);
  backendServices.updateChitOverviewAmount(chitSheetDetails);
};

/**
* Checks for missing zero entries at month-end and creates reminder tasks.
*/
function reminderForAssigningZero(event) {
  if (!backendServices.isClockTriggerEvent(event)) return;
  if (Number(formatDateIST(new Date(), "d")) === 27) {
    return backendServices.reminderForAssigningZero();
  }
}

backendServices.reminderForAssigningZero = function reminderForAssigningZero(allowedEmails = null) {
  const missingSheets = [];
  const currMonthIdx = date.getMonth();

  backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows
  .filter((p) => !backendServices.isClosedFinanceParty(p))
  .forEach((p) => {
    if (allowedEmails) {
      const pEm = extractCleanEmail(p[2]) || String(p[2] || "").trim().toLowerCase();
      if (!allowedEmails.has(pEm)) return;
    }
    const { grid } = backendServices.buildVirtualPartyGrid(p);
    const targetRow = grid[currMonthIdx + 2] || [];
    const chitReceivedCell = targetRow[9] !== undefined ? targetRow[9] : "";
    const chitTypeCell = targetRow[8] !== undefined ? targetRow[8] : "";
    let isChitMissing = false;
    let isInterestMissing = false;

    if (chitReceivedCell === "" && chitTypeCell !== "") {
      isChitMissing = true;
    }

    const cleanInterestType = String(p[6] || "").trim().toLowerCase();
    const interestReceivedCell = targetRow[6];
    const isInterestEmpty = (interestReceivedCell === "" || interestReceivedCell === null || interestReceivedCell === undefined);

    if (cleanInterestType === "monthly") {
      if (isInterestEmpty) isInterestMissing = true;
    } else if (cleanInterestType === "yearly") {
      let txDateObj = null;
      const rowTxDate = targetRow[1];
      if (rowTxDate) {
        const d = new Date(rowTxDate);
        if (!isNaN(d.getTime())) txDateObj = d;
      }
      if (!txDateObj) {
        for (let r = 2; r < 14; r++) {
          if (grid[r] && grid[r][1]) {
            const d = new Date(grid[r][1]);
            if (!isNaN(d.getTime())) {
              txDateObj = d;
              break;
            }
          }
        }
      }

      if (txDateObj && txDateObj.getMonth() === date.getMonth()) {
        if (isInterestEmpty) isInterestMissing = true;
      }
    }

    if (isChitMissing || isInterestMissing) {
      missingSheets.push({
        ownerRaw: String(p[2] || "").trim().toLowerCase(),
        name: p[1],
        isChitMissing: isChitMissing,
        isInterestMissing: isInterestMissing
      });
    }
  });

  if (missingSheets.length === 0) return;

  const allUsersFull = backendServices.decryptUsersMatrix(backendServices.getUsersSheet().getDataRange().getValues());
  const uCols = getUsersColumnIndices(allUsersFull[0] || []);
  const allUsers = allUsersFull.slice(1);
  const managerEmails = backendServices.getAllActiveManagerEmails();

  const dueDateStr = formatDateIST(date, "yyyy-MM") + "-27";
  const consolidatedByAssignee = new Map();

  missingSheets.forEach((item) => {
    const b1Raw = item.ownerRaw || "";
    const ownerAddress = extractCleanEmail(b1Raw);
    const ownerUser = allUsers.find((r) => {
      const email = extractCleanEmail(r[uCols.emailCol]) || String(r[uCols.emailCol] || "").trim().toLowerCase();
      const name = String(r[uCols.nameCol] || "").toLowerCase();
      return backendServices.isValidMailbox(ownerAddress) ? email === ownerAddress : Boolean(name && name === b1Raw);
    });
    const ownerEmail = ownerUser
      ? (extractCleanEmail(ownerUser[uCols.emailCol]) || String(ownerUser[uCols.emailCol] || "").toLowerCase())
      : (extractCleanEmail(b1Raw) || b1Raw);
    const ownerStatus = ownerUser ? String(ownerUser[uCols.statusCol] || "").trim().toLowerCase() : "";
    const isOwnerActive = ownerStatus === "active";
    const ownerMods = ownerUser ? normalizePortalModules(ownerUser[uCols.moduleAccessCol]) : [];
    const hasPlanAccess = ownerMods.includes("Plan My Day");
    const ownerMgrs = ownerEmail ? backendServices.getUserManagers(ownerEmail) : [];

    let assignees = [];
    if (ownerEmail && isOwnerActive && hasPlanAccess) {
      assignees = [ownerEmail];
    } else {
      assignees = ownerMgrs.length > 0 ? ownerMgrs.slice() : managerEmails.slice();
    }

    const reasons = [];
    if (item.isInterestMissing) reasons.push("Interest Received");
    if (item.isChitMissing) reasons.push("Chit Amount");
    const entryLabel = `${item.name} (${reasons.join(" & ")})`;

    assignees.forEach((assignee) => {
      const key = String(assignee || "").trim().toLowerCase();
      if (!key) return;
      if (!consolidatedByAssignee.has(key)) consolidatedByAssignee.set(key, []);
      consolidatedByAssignee.get(key).push(entryLabel);
    });
  });

  const monthLabel = `${monthNames[date.getMonth()]} ${date.getFullYear()}`;
  const reminder = `Update missing details for ${monthLabel}`;
  consolidatedByAssignee.forEach((itemsList, assignee) => {
    const desc = reminder + ": " + itemsList.join("; ");
    backendServices.createSystemTask(assignee, desc, dueDateStr, "System", reminder, true, {
      requireActiveRecipients: true
    });
  });
};

/**
* Annual trigger that archives and resets finance sheets for the new calendar year.
*/
function resetSheets(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.resetSheets();
}

backendServices.resetSheets = function resetSheets(date = new Date()) {
  if (formatDateIST(date, "yyyy-MM-dd").slice(5) !== "12-31") return;

  return withScriptLock(() => {
    const originalSpreadsheet = backendServices.getSpreadsheet();
    const b = backendServices;
    const id = originalSpreadsheet.getId();
    const store = PropertiesService.getScriptProperties();
    const key = "annual_rollover_" + id;
    const year = Number(formatDateIST(date,"yyyy-MM-dd").slice(0,4));
    const previous = JSON.parse(store.getProperty(key) || "null");
    if (previous && previous.year === year && previous.stage === "complete") return "Already completed";
    if (previous && (previous.year > year || (previous.year < year && previous.stage !== "complete")))
      throw new Error("Review the previous annual rollover before proceeding.");
    const record = previous && previous.year === year ? previous :
      {year,original:originalSpreadsheet.getName().trim()};
    if (["sending","review"].includes(record.stage)) throw new Error("Check Sent mail and the annual rollover checkpoint. Automatic resend blocked.");
    const checkpoint = stage => {
      record.stage = stage;
      store.setProperty(key,JSON.stringify(record));
    };
    const origName = record.original;
    const currYear = year;
    const nextYear = year + 1;
    const base = origName.replace(/\b\d{4}\b/g,"").replace(/\s{2,}/g," ").trim();
    const nextYearWbName = origName.includes(String(year)) ? origName.split(String(year)).join(String(nextYear)) : base+" "+nextYear;
    const readLive = tab => b.readDecryptedFinTab(tab,null,true).rows;
    const digest = rows => computeSha256Hex(JSON.stringify(rows.map(row => row.map(v => String(v ?? "").trim()))));
    const liveParties = readLive(FIN_TABS.PARTIES);
    const liveLedger = readLive(FIN_TABS.LEDGER);
    if (!liveParties.length || !liveLedger.length) throw new Error("Empty Finance data. Annual reset stopped.");
    if (!record.backup) {
      if (record.stage === "copying") throw new Error("Check Drive for an interrupted backup before retrying.");
      if (liveLedger.some(r=>Number(r[1])>=nextYear)) throw new Error("Next-year entries already exist. No reset performed.");
      record.parties = digest(liveParties);
      record.before = digest(liveLedger);
      checkpoint("copying");
      const copy = DriveApp.getFileById(id).makeCopy((origName.includes(String(year)) ? origName : base+" "+year)+" Backup");
      record.backup = copy.getId();
      if (!record.backup || record.backup===id) throw new Error("Backup creation failed.");
      checkpoint("backedUp");
    }
    const backup = SpreadsheetApp.openById(record.backup);
    const readBackup = tab => backup.getSheetByName(tab).getDataRange().getValues().slice(1)
      .map(row=>row.map(cell=>b.decryptValue(cell)));
    const partiesRows = readBackup(FIN_TABS.PARTIES);
    const allLedgerRows = readBackup(FIN_TABS.LEDGER);
    if (digest(partiesRows)!==record.parties || digest(liveParties)!==record.parties || digest(allLedgerRows)!==record.before)
      throw new Error("Finance and backup differ. No automatic overwrite.");
    const active = new Set(), knownIds = new Set();
    for (const row of partiesRows) {
      const partyId = String(row[0] ?? "").trim();
      if (!partyId || knownIds.has(partyId)) throw new Error("Check missing or duplicate party IDs.");
      knownIds.add(partyId);
      if (!b.isClosedFinanceParty(row)) active.add(row[0]);
    }
    const ledgers = new Map();
    for (const row of allLedgerRows) {
      if (!active.has(row[0]) || Number(row[1])!==year) continue;
      const month = monthNames.findIndex(m=>m.toLowerCase()===String(row[2]).trim().toLowerCase());
      if (!ledgers.has(row[0])) ledgers.set(row[0],new Map());
      if (month<0 || ledgers.get(row[0]).has(month)) throw new Error("Check duplicate or invalid Finance months.");
      ledgers.get(row[0]).set(month,row);
    }
    const monthsFor = p => {
      const rows = ledgers.get(p[0]);
      if (!rows || !rows.has(11)) throw new Error("Missing December ledger for an active party.");
      return monthNames.map((month,i)=>rows.get(i) || [p[0],String(year),month,...Array(11).fill("")]);
    };
    let totalActualInterestAmount = 0,
    totalAmountReceived = 0,
    totalChitAmount = 0,
    totalCurrentBalance = 0;

    let htmlBody = `Dear,<br>Please find the overview of interest amount & chit amount for the year of ${year}.<br><br><div style="width:100%; max-width:100%; margin:8px 0;"><table border='1' class='report-grid' width='100%' style='table-layout:fixed;word-break:break-word;width: 100%; border-collapse: collapse; font-size: 12.5px;'><thead><tr><th align='center' style='text-align:center;font-weight: bold; padding:6px 2px;'>Name</th><th align='center' style='text-align:center;font-weight: bold; padding:6px 2px;'>Total Actual Interest Amount</th><th align='center' style='text-align:center;font-weight: bold; padding:6px 2px;'>Total Interest Amount</th><th align='center' style='text-align:center;font-weight: bold; padding:6px 2px;'>Total Chit Amount</th><th align='center' style='text-align:center;font-weight: bold; padding:6px 2px;'>Balance</th></tr></thead><tbody>`;

    partiesRows
    .filter((p) => !backendServices.isClosedFinanceParty(p))
    .forEach((p) => {
      const { grid } = backendServices.buildVirtualPartyGrid(p,monthsFor(p));
      const totalRow = grid.find((r) => String(r[0] || "").trim().toLowerCase() === "total") || grid[14] || [];
      const actualInterestAmount = Number(totalRow[4]) || 0;
      const amountReceived = Number(totalRow[6]) || 0;
      const chitAmount = Number(totalRow[9]) || 0;
      const currentBalance = Number(totalRow[10]) || 0;

      htmlBody += `<tr><td align='center' style='text-align:center;padding:6px 2px;'>${escapeHtml(p[1])}</td><td align='center' style='text-align:center;padding:6px 2px;'>${actualInterestAmount}</td><td align='center' style='text-align:center;padding:6px 2px;'>${amountReceived}</td><td align='center' style='text-align:center;padding:6px 2px;'>${chitAmount}</td><td align='center' style='text-align:center;padding:6px 2px;'>${currentBalance}</td></tr>`;

      totalActualInterestAmount += actualInterestAmount;
      totalAmountReceived += amountReceived;
      totalChitAmount += chitAmount;
      totalCurrentBalance += currentBalance;
    });

    htmlBody += `<tr><th align='center' style='text-align:center;font-weight: bold; padding:6px 2px;'>Total</th><th align='center' style='text-align:center;font-weight: bold; padding:6px 2px;'>${totalActualInterestAmount}</th><th align='center' style='text-align:center;font-weight: bold; padding:6px 2px;'>${totalAmountReceived}</th><th align='center' style='text-align:center;font-weight: bold; padding:6px 2px;'>${totalChitAmount}</th><th align='center' style='text-align:center;font-weight: bold; padding:6px 2px;'>${totalCurrentBalance}</th></tr></tbody></table></div><br><b>${year} Backup Sheet Url:</b> ${backup.getUrl()}`;
    htmlBody += `<br><br><b><center>✨ Advance Happy New Year ${year + 1}!!! ✨</center></b><br><br><span>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</span>`;

    const attachment = Utilities.newBlob(b.redactEmailAddresses(htmlBody,true),"text/html","Yearly Report.html")
      .getAs(MimeType.PDF).setName(year+" - Yearly Report.pdf");
    if (!attachment || !attachment.getBytes().length) throw new Error("Empty annual PDF. Ledger unchanged.");
    const mgrTarget = b.getAllActiveManagerEmails().join(",");
    if (!mgrTarget) throw new Error("No active managers for annual report.");
    const nextLedgerRows = allLedgerRows.filter(r=>!active.has(r[0]) || Number(r[1])!==year);

    partiesRows
    .filter((p) => !backendServices.isClosedFinanceParty(p))
    .forEach((p) => {
      const mRows = monthsFor(p);
      const { calcRows } = backendServices.buildVirtualPartyGrid(p, mRows);
      const dec = calcRows.find((r) => String(r[2] || "").trim().toLowerCase() === "december") || calcRows[11] || calcRows[calcRows.length - 1] || [];
      const txDate = dec[3] || "";
      const principle = dec[4] !== undefined ? dec[4] : "";
      const interest = dec[5] !== undefined ? dec[5] : "";
      const janPrevBal = dec[13] !== "" && dec[13] !== undefined ? dec[13] : 0;

      let isThisChitSheet = dec[10] !== "" && dec[10] !== undefined;
      let chitTerm = isThisChitSheet ? Number(dec[10]) : 0;
      const chitType = isThisChitSheet ? (dec[11] || "") : "";
      const pc = backendServices.partyCols(p);
      const totalTerms = Math.max(1, Number(pc.totalChitTerms >= 0 ? p[pc.totalChitTerms] : 20) || 20);

      const yearRows = [];
      for (let i = 0; i < 12; i++) {
        let currentChitTerm = "";
        let currentChitType = "";
        if (isThisChitSheet) {
          if (chitTerm >= totalTerms) chitTerm = 0;
          currentChitTerm = ++chitTerm;
          currentChitType = chitType;
        }
        yearRows.push([
          p[0],
          String(nextYear),
          monthNames[i],
          txDate,
          principle,
          interest,
          "",
          i === 0 ? janPrevBal : "",
          "FALSE",
          "",
          currentChitTerm,
          currentChitType,
          "",
          ""
        ]);
      }
      nextLedgerRows.push(...backendServices.recalcPartyLedger(p, yearRows).rows);
    });

    const expected = digest(nextLedgerRows);
    const actual = digest(readLive(FIN_TABS.LEDGER));
    if (record.after && record.after !== expected) throw new Error("Rollover calculation changed. Review required.");
    if (digest(readLive(FIN_TABS.PARTIES)) !== record.parties) throw new Error("Parties changed during rollover.");
    if (actual !== expected) {
      if (record.stage === "written" || actual !== record.before)
        throw new Error("Ledger changed during rollover. No automatic overwrite.");
      record.after = expected;
      checkpoint("writing");
      b.writeFinTabRows(FIN_TABS.LEDGER,nextLedgerRows);
      SpreadsheetApp.flush();
      if (digest(readLive(FIN_TABS.LEDGER))!==expected) throw new Error("Annual ledger verification failed.");
    }
    checkpoint("written");
    if (originalSpreadsheet.getName() !== nextYearWbName) DriveApp.getFileById(id).setName(nextYearWbName);
    b.invalidateFinCache();
    checkpoint("sending");
    if (!b.sendMail("Yearly Finance Report",mgrTarget,htmlBody,[attachment])) {
      checkpoint("review");
      throw new Error("Annual delivery uncertain. Check Sent mail before retrying.");
    }
    checkpoint("complete");
    return "Annual reset complete";
  });
};

/**
* Calculates and emails profit summaries for chits reaching their final term.
*/
function sendChitProfitMail(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.sendChitProfitMail();
}

backendServices.sendChitProfitMail = function sendChitProfitMail(bypassDateCondition = false, allowedEmails = null) {
  if (bypassDateCondition !== true && !backendServices.isLastDayOfMonth(date)) return "Skipped - Not end of month";

  return withScriptLock(() => backendServices.deliverChitProfit(allowedEmails));
};

backendServices.deliverChitProfit = function deliverChitProfit(allowedEmails) {
  const tab = backendServices.readDecryptedFinTab(FIN_TABS.CHIT,null,true);
  const ov = backendServices.buildChitOverviewMatrix();
  const values = ov.values;
  if (!values || !values[0] || values[0].length <= 1) return "No chits found in overview sheet";
  const buckets = new Map();
  const data = tab.sheet.getDataRange().getValues();
  const header = "Profit Mail State";
  const stateCol = backendServices.stateColumn(data[0],header);
  if (stateCol !== data[0].length-1) throw new Error("Profit Mail State must be last. Check the ChitOverview header.");
  const byId = new Map();
  data.slice(1).forEach((row,i) => {
    const id = backendServices.decryptValue(row[0]);
    if (id) byId.set(id,byId.has(id) ? -1 : i+1);
  });
  const rowNumbers = new Map();
  const receipts = backendServices.profitReceipts(tab.sheet);
  let review = 0;

  const endingChitsCols = [];
  for (let col = 1; col < values[0].length; col++) {
    if (!values[0][col]) continue;
    if (allowedEmails) {
      const colOwnerEm = extractCleanEmail(values[6][col]) || String(values[6][col] || "").trim().toLowerCase();
      if (!allowedEmails.has(colOwnerEm)) continue;
    }
    const count = ov.termCounts?.[col-1] || 20;
    if (count > values.length-10 || ov.synthetic?.[col-1]) continue;
    let allTermsFilled = true;
    for (let r = 7; r < 7 + count; r++) {
      const v = values[r] ? values[r][col] : "";
      if (v === "" || v === null || v === undefined) {
        allTermsFilled = false;
        break;
      }
    }
    if (allTermsFilled && Number(values[values.length-1][col])>0 && !values.slice(7,7+count).some(row=>Number(row[col])>0)) {
      review++;
      continue;
    }
    if (allTermsFilled) {
      const id = ov.chitRows[col-1][0];
      const row = byId.get(id);
      if (!(row > 0)) throw new Error("Check missing or duplicate party ID before sending profit mail.");
      const prior = backendServices.readState(data[row][stateCol]);
      if (prior.status === "sent") {
        receipts.remember(id);
        continue;
      }
      if (receipts.has(id)) continue;
      if (data[row][stateCol]) { review++; continue; }
      rowNumbers.set(col,row);
      endingChitsCols.push(col);
    }
  }

  if (endingChitsCols.length > 0) {
    let htmlBody = `Dear,<br>The following chits are ending in ${monthNames[date.getMonth()]} ${date.getFullYear()}. Please find its profit details below.<center><h3>Chit Details</h3></center>`;
    const usersData = backendServices.getAllUserNameEmailPairs();

    endingChitsCols.forEach((col) => {
      const chitName = String(values[0][col] || "");
      const organiser = chitName.split("-")[0].trim();
      const type = values[3][col] === true ? "Auction" : "Non-Auction";
      const paidChitAmt = [];
      const count = ov.termCounts?.[col-1] || 20;
      for (let r = 7; r < 7 + count; r++) paidChitAmt.push(Number(values[r][col]) || 0);
      const totalPaidAmt = Number(values[values.length-3][col] || 0).toFixed(2);
      const profitAmt = Number(values[values.length-1][col] || 0);
      const chitValNum = Number(values[1][col] || 0);
      const commPctNum = Number(values[2][col] || 0);
      const commAmtNum = Number(values[values.length-2][col] || 0);
      const ownerEmail = String(values[6][col] || "");

      const interestForChitAmt_008Per = paidChitAmt.map((v, i) =>
      Number((v * 0.008 * (paidChitAmt.length - i)).toFixed(2)),
      );
      const interestForChitAmt_009Per = paidChitAmt.map((v, i) =>
      Number((v * 0.009 * (paidChitAmt.length - i)).toFixed(2)),
      );
      const interestForChitAmt_100Per = paidChitAmt.map((v, i) =>
      Number((v * 0.01 * (paidChitAmt.length - i)).toFixed(2)),
      );
      const interestForChitAmt_125Per = paidChitAmt.map((v, i) =>
      Number((v * 0.0125 * (paidChitAmt.length - i)).toFixed(2)),
      );

      // Computes total interest profit earned across a completed chit's linked records.
      function calculateInterests(paidChitAmt, profitAmt) {
        const arrLen = paidChitAmt.length,
        precision = 1e-12;
        const totalSimple = (rate) =>
        paidChitAmt.reduce(
        (sum, amt, i) => sum + amt * rate * (arrLen - i),
        0,
        );

        let slow = 0,
        shigh = 1;
        while (shigh - slow > precision) {
          const mid = (slow + shigh) / 2;
          totalSimple(mid) < profitAmt ? (slow = mid) : (shigh = mid);
        }

        const simpleRate = (slow + shigh) / 2;
        const simpleInterestArray = paidChitAmt.map((amt, i) =>
        Number((amt * simpleRate * (arrLen - i)).toFixed(2)),
        );

        const totalCompound = (rate) => {
          let balance = 0,
          principal = 0;
          paidChitAmt.forEach((c) => {
            balance += c;
            balance *= 1 + rate;
            principal += c;
          });
          return balance - principal;
        };

        let clow = 0,
        chigh = 0.01;
        for (let step=0;step<64 && totalCompound(chigh)<profitAmt;step++) chigh *= 2;
        if (!(totalCompound(chigh)>=profitAmt)) throw new Error("Check chit amounts before reporting interest.");
        for (let i = 0; i < 200; i++) {
          const mid = (clow + chigh) / 2;
          totalCompound(mid) > profitAmt ? (chigh = mid) : (clow = mid);
        }

        const compoundRate = (clow + chigh) / 2;
        let cbalance = 0,
        cprincipal = 0;
        const compoundInterestArray = paidChitAmt.map((c) => {
          cbalance += c;
          cbalance *= 1 + compoundRate;
          cprincipal += c;
          return Number((cbalance - cprincipal).toFixed(2));
        });

        return {
          simpleRate,
          simpleInterestArray,
          compoundRate,
          compoundInterestArray,
        };
      }

      const result = calculateInterests(paidChitAmt, profitAmt);
      const ownerNameRow = usersData.find((row) => row[1] === ownerEmail);
      const ownerName = ownerNameRow ? ownerNameRow[0] : ownerEmail;

      let sectionHtml = `<div align="center" style="width:100%;text-align:center;"><b><i><u>${chitName}</u></i></b><br><br><div align="center" style="text-align:center"><b>Owner:</b> ${ownerName}</div><b>Organiser:</b> ${organiser}<br><b>Value:</b> ${chitValNum}<br><b>Type:</b> ${type}<br><b>Commission Percentage:</b> ${commPctNum}<br><b>Commission Amount:</b> ${commAmtNum}<br><b>Paid Amount:</b> ${paidChitAmt.join(", ")}<br><b>Total Paid Amount:</b> ${totalPaidAmt}<br><b>Profit:</b> ${profitAmt}<br><b>Profit Interest Percentage(Simple Interest | Compound Interest):</b> ${result.simpleRate * 100}% | ${result.compoundRate * 100}%<br><br><b>Imaginary Scenarios:</b></div><div style='width:100%; max-width:100%; margin:8px 0;'><table class='report-grid' border='1' bordercolor='#cbd5e1' width='100%' style='table-layout:fixed;word-break:break-word;width:100%; border-collapse:collapse; font-size:12px; background-color:#ffffff; color:#1e293b;'><thead style='background-color:#1e293b; color:#ffffff; text-align:center;'><tr><th align='center' style='text-align:center;padding:6px 2px; border:1px solid #334155;'>Chit Term</th><th align='center' style='text-align:center;padding:6px 2px; border:1px solid #334155;'>Paid Amount</th><th align='center' style='text-align:center;padding:6px 2px; border:1px solid #334155;'>${(result.simpleRate * 100).toFixed(2)}% Interest</th><th align='center' style='text-align:center;padding:6px 2px; border:1px solid #334155;'>${(result.compoundRate * 100).toFixed(2)}% (Compound Interest)</th><th align='center' style='text-align:center;padding:6px 2px; border:1px solid #334155;'>0.8% Interest</th><th align='center' style='text-align:center;padding:6px 2px; border:1px solid #334155;'>0.9% Interest</th><th align='center' style='text-align:center;padding:6px 2px; border:1px solid #334155;'>1% Interest</th><th align='center' style='text-align:center;padding:6px 2px; border:1px solid #334155;'>1.25% Interest</th></tr></thead><tbody>`;

      for (let i = 0; i < paidChitAmt.length; i++) {
        const bgColor = i % 2 === 0 ? "#ffffff" : "#f8fafc";
        sectionHtml += `<tr style='background-color:${bgColor}; color:#1e293b;'><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #e2e8f0;'>${i + 1}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #e2e8f0;'>${paidChitAmt[i]}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #e2e8f0;'>${result.simpleInterestArray[i]}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #e2e8f0;'>${result.compoundInterestArray[i]}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #e2e8f0;'>${interestForChitAmt_008Per[i]}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #e2e8f0;'>${interestForChitAmt_009Per[i]}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #e2e8f0;'>${interestForChitAmt_100Per[i]}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #e2e8f0;'>${interestForChitAmt_125Per[i]}</td></tr>`;
      }

      sectionHtml += `<tr style='background-color:#f1f5f9; color:#0f172a; font-weight:bold;'><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #cbd5e1;'>Total</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #cbd5e1;'>${totalPaidAmt}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #cbd5e1;'>${result.simpleInterestArray.reduce((a, b) => a + b, 0).toFixed(2)}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #cbd5e1;'>${result.compoundInterestArray[result.compoundInterestArray.length - 1].toFixed(2)}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #cbd5e1;'>${interestForChitAmt_008Per.reduce((a, b) => a + b, 0).toFixed(2)}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #cbd5e1;'>${interestForChitAmt_009Per.reduce((a, b) => a + b, 0).toFixed(2)}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #cbd5e1;'>${interestForChitAmt_100Per.reduce((a, b) => a + b, 0).toFixed(2)}</td><td align='center' style='text-align:center;padding:6px 2px; border:1px solid #cbd5e1;'>${interestForChitAmt_125Per.reduce((a, b) => a + b, 0).toFixed(2)}</td></tr></tbody></table></div><br><hr>`;
      const recip = backendServices.resolveProfitMailRecipients(ownerEmail);
      const bucketKey = JSON.stringify([recip.to,recip.cc || ""]);
      if (!buckets.has(bucketKey)) buckets.set(bucketKey,{...recip,consentTarget:ownerEmail,html:"",rows:[]});
      const bucket = buckets.get(bucketKey);
      bucket.html += sectionHtml;
      bucket.rows.push(rowNumbers.get(col));
    });
    const footerStr = "<br><b>Thanks,<br>Team " + getDynamicAppName() + "</b>";
    for (const bucket of buckets.values()) {
      const mark = status => {
        for (const row of bucket.rows) {
          backendServices.writeState(tab.sheet,data,row,header,{status,at:new Date().toISOString()});
        }
        SpreadsheetApp.flush();
      };
      mark("pending");
      const sent = backendServices.sendMail("Chit Earnings Report", bucket.to, htmlBody + bucket.html + footerStr, null, bucket.cc, false, null, { explicitRecipients: true, replyToAccount: bucket.consentTarget });
      if (sent === true) for (const row of bucket.rows) receipts.remember(backendServices.decryptValue(data[row][0]));
      mark(sent === true ? "sent" : "review");
      if (sent !== true) review += bucket.rows.length;
    }
  }
  if (review) return "Error - Check Profit Mail State for " + review + " chits before retrying.";
  return endingChitsCols.length ? "Success - Chit profit emails sent (" + endingChitsCols.length + " ending chits processed)" : "Notice - No unsent chits ending in current cycle";
};

/**
* Daily trigger that sends birthday greetings to users whose birthday matches today.
*/
function sendDailyBirthdayGreetings(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.sendDailyBirthdayGreetings();
}

backendServices.sendDailyBirthdayGreetings = function sendDailyBirthdayGreetings(bypassDateCondition = false, onlyTargetEmail = "", allowedEmails = null) {
  try {
    const today = new Date();
    const todayMonth = today.getMonth();
    const todayDay = today.getDate();
    const filterEmail = onlyTargetEmail ? extractCleanEmail(onlyTargetEmail) : "";

    let countSent = 0;
    const birthday = backendServices.getVipBirthdaySettings();
    let vipStatus = "not configured";
    const due = birthday.date === formatDateIST(today, "MM-dd");
    const inScope = (!filterEmail || filterEmail === birthday.email) &&
      (!allowedEmails || allowedEmails.has(birthday.email));
    const vipDue = due && inScope;
    let failure = "";
    if (vipDue) {
      try {
        if (!backendServices.isValidMailbox(birthday.email)) failure = "Check vipBirthdayEmail.";
        else if (!birthday.subject || !birthday.message) failure = "Check vipBirthdaySubject and vipBirthdayMessage.";
        else {
          const name = birthday.name || backendServices.getUserNameByEmail(birthday.email);
          const body = "<h2>" + escapeHtml(birthday.subject) + "</h2><p>Hello " + escapeHtml(name) + ",</p><p>" +
            escapeHtml(birthday.message) + "</p>";
          const managers = backendServices.getNotificationManagers(birthday.email).join(",");
          const sent = backendServices.sendMail(birthday.subject, birthday.email, body, null, managers, null, null,
            { explicitRecipients: true, replyToAccount: birthday.email });
          if (sent) countSent++;
          else failure = "VIP send was not confirmed. Check Sent before retrying.";
        }
      } catch (err) {
        failure = "VIP birthday processing failed. Check Sent before retrying.";
      }
      vipStatus = failure ? "failed" : "sent";
    } else if (birthday.email || birthday.date) {
      if (!inScope) vipStatus = "outside scope";
      else if (!/^(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/.test(birthday.date)) {
        vipStatus = "invalid date";
        failure = "Check vipBirthdayDate. Expected MM-DD.";
      } else vipStatus = "not due";
    }

    const values = backendServices.getAllUsersSheetData();
    const bdayCols = getUsersColumnIndices(values[0] || []);

    for (let i = 1; i < values.length; i++) {
      const row = values[i];
      const name = String(row[bdayCols.nameCol] || "").trim();
      const email = extractCleanEmail(row[bdayCols.emailCol]) || String(row[bdayCols.emailCol] || "").trim().toLowerCase();
      const rawDob = row[bdayCols.dobCol];
      const status = String(row[bdayCols.statusCol] || "").trim();
      const role = String(row[bdayCols.roleCol] || "User").trim();

      if (status !== "Active" || !email || !rawDob) continue;
      if (filterEmail && email !== filterEmail) continue;
      if (allowedEmails && !allowedEmails.has(email.toLowerCase())) continue;
      if (vipDue && email === birthday.email) continue;

      let decDob = rawDob;
      if (typeof rawDob === "string") {
        decDob = backendServices.decryptValue(rawDob);
      }

      let isBirthday = false;
      if (decDob instanceof Date && !isNaN(decDob.getTime())) {
        if (decDob.getMonth() === todayMonth && decDob.getDate() === todayDay) {
          isBirthday = true;
        }
      } else {
        const dobStr = String(decDob).trim();
        const isoMatch = dobStr.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})/);
        if (isoMatch) {
          const m = parseInt(isoMatch[2], 10) - 1;
          const d = parseInt(isoMatch[3], 10);
          if (m === todayMonth && d === todayDay) isBirthday = true;
        } else {
          const parsed = new Date(dobStr);
          if (!isNaN(parsed.getTime())) {
            if (parsed.getMonth() === todayMonth && parsed.getDate() === todayDay) {
              isBirthday = true;
            }
          }
        }
      }

      if (isBirthday) {
        const isAdminOrManager = (role.toLowerCase() === "admin" || role.toLowerCase() === "manager");
        let subject = "Happy Birthday!";
        let bodyContent = "";

        if (isAdminOrManager) {
          bodyContent = `
            <div style="text-align: center; padding: 12px 0 22px 0;">
              <div style="font-size: 34px; margin-bottom: 8px;">&#127874; &#10024; &#128081;</div>
              <h2 style="margin: 0 0 6px 0; color: #1e293b; font-size: 21px; font-weight: 800; letter-spacing: -0.02em;">
                Warmest Birthday Greetings!
              </h2>
              <div style="display: inline-block; padding: 5px 16px; background: linear-gradient(135deg, #7953a5 0%, #603884 100%); color: #ffffff; border-radius: 20px; font-size: 11.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 12px; box-shadow: 0 2px 8px rgba(99, 102, 241, 0.35);">
                Executive Leadership &bull; ${role}
              </div>
            </div>

            <p style="font-size: 14.5px; line-height: 1.65; color: #334155; margin: 0 0 16px 0;">
              Dear <strong>${name}</strong>,
            </p>
            <p style="font-size: 14px; line-height: 1.65; color: #334155; margin: 0 0 16px 0;">
              On this special day, the entire ${escapeHtml(getDynamicAppName())} team extends our heartfelt congratulations, deepest gratitude, and warmest birthday greetings!
            </p>
            <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-left: 4px solid #7953a5; border-radius: 8px; padding: 16px 18px; margin: 20px 0;">
              <p style="margin: 0; font-size: 13.5px; line-height: 1.6; color: #334155; font-style: italic;">
                &ldquo;Thank you for your exceptional leadership, vision, and dedication in stewarding our financial management operations. Your strategic guidance inspires excellence, integrity, and trust across our entire family.&rdquo;
              </p>
            </div>
            <div style="background: linear-gradient(135deg, rgba(99, 102, 241, 0.08) 0%, rgba(124, 58, 237, 0.08) 100%); border: 1px solid rgba(99, 102, 241, 0.25); border-radius: 10px; padding: 16px 18px; margin: 18px 0; text-align: center;">
              <p style="margin: 0; font-size: 14px; font-weight: 700; color: #4338ca; line-height: 1.6;">
                &#10024; &ldquo;Through every milestone, challenge, and triumph, know that I'm there for you always! Thank you for walking beside us with unwavering dedication.&rdquo;
              </p>
            </div>
            <p style="font-size: 14px; line-height: 1.65; color: #334155; margin: 0 0 20px 0;">
              May your year ahead be blessed with good health, continued success, immense happiness, and great personal accomplishments!
            </p>
            <div style="border-top: 1px solid #e2e8f0; padding-top: 16px; margin-top: 20px;">
              <p style="margin: 0; font-size: 13px; color: #64748b;">
                With highest regards and endless gratitude,<br>
                <strong style="color: #1e293b;">Team ${escapeHtml(getDynamicAppName())}</strong>
              </p>
            </div>
          `;
        } else {
          bodyContent = `
            <div style="text-align: center; padding: 12px 0 22px 0;">
              <div style="font-size: 34px; margin-bottom: 8px;">&#127874; &#127880; &#127873;</div>
              <h2 style="margin: 0 0 6px 0; color: #1e293b; font-size: 20px; font-weight: 800; letter-spacing: -0.02em;">
                Happy Birthday, ${name}!
              </h2>
              <p style="margin: 0; color: #64748b; font-size: 13px;">Wishing you joy, health, and prosperity today and always!</p>
            </div>

            <p style="font-size: 14px; line-height: 1.65; color: #334155; margin: 0 0 16px 0;">
              Dear <strong>${name}</strong>,
            </p>
            <p style="font-size: 14px; line-height: 1.65; color: #334155; margin: 0 0 16px 0;">
              Wishing you a very joyful, blessed, and magnificent Birthday! May this upcoming year bring you abundant happiness, great health, and continued success in all your dreams and endeavors.
            </p>
            <div style="background: linear-gradient(135deg, rgba(99, 102, 241, 0.08) 0%, rgba(124, 58, 237, 0.08) 100%); border: 1px solid rgba(99, 102, 241, 0.25); border-radius: 10px; padding: 16px 18px; margin: 18px 0; text-align: center;">
              <p style="margin: 0; font-size: 14px; font-weight: 700; color: #4338ca; line-height: 1.6;">
                &#127800; &ldquo;On your special day and in every chapter ahead, know from the bottom of my heart: I'm there for you always! Have an unforgettable celebration! &#127881;&rdquo;
              </p>
            </div>
            <div style="border-top: 1px solid #e2e8f0; padding-top: 16px; margin-top: 20px;">
              <p style="margin: 0; font-size: 13px; color: #64748b;">
                Warmest regards and love,<br>
                <strong style="color: #1e293b;">Team ${escapeHtml(getDynamicAppName())}</strong>
              </p>
            </div>
          `;
        }

        if (backendServices.sendMail(subject, email, bodyContent, null, backendServices.getNotificationManagers(email).join(","))) countSent++;
        else if (!failure) failure = "Birthday send was not confirmed. Check Sent before retrying.";
        try {
          if (!globalThis.birthdayTasksByManager) globalThis.birthdayTasksByManager = new Map();
          const bMgrs = backendServices.getUserManagers(email);
          const targetMgrs = bMgrs.length > 0 ? bMgrs : backendServices.getAllActiveManagerEmails();
          targetMgrs.forEach((m) => {
            if (!globalThis.birthdayTasksByManager.has(m)) globalThis.birthdayTasksByManager.set(m, new Set());
            globalThis.birthdayTasksByManager.get(m).add(name);
          });
        } catch (bErr) {}
      }
    }
    if (globalThis.birthdayTasksByManager) {
      const todayDue = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
      globalThis.birthdayTasksByManager.forEach((namesSet, mgrEmail) => {
        const namesList = Array.from(namesSet);
        if (namesList.length > 0) {
          backendServices.createSystemTask(mgrEmail, `Wish Happy Birthday to: ${namesList.join(", ")}`, todayDue, "System", "wish happy birthday");
        }
      });
      delete globalThis.birthdayTasksByManager;
    }
    const result = { vip: vipStatus, sent: countSent };
    console.info("Birthday greetings " + JSON.stringify(result));
    if (failure) throw new Error(failure);
    return result;
  } catch (err) {
    console.error("Birthday greetings did not complete.");
    throw err;
  }
};

/**
* Runs on the 1st of every month to create Plan My Day tasks for chits ending in the next 2 months.
*/
function notifyChitsEndingInTwoMonths(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.notifyChitsEndingInTwoMonths();
}

backendServices.notifyChitsEndingInTwoMonths = function notifyChitsEndingInTwoMonths(bypassDateCondition = false, scopeSet = null) {
  const now = new Date();
  if (bypassDateCondition !== true && now.getDate() !== 1) {
    return "Skipped - Runs only on the 1st of every month";
  }

  const allUsersFull = backendServices.getAllUsersSheetData();
  const cols = getUsersColumnIndices(allUsersFull[0] || []);
  const userRows = allUsersFull.slice(1);
  const dueTwoMonthsStr = Utilities.formatDate(
    new Date(now.getFullYear(), now.getMonth() + 2, now.getDate()),
    "Asia/Kolkata",
    "yyyy-MM-dd"
  );

  const targetRow = now.getMonth() + 3;
  const tasksByRecipient = new Map();

  backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows
    .filter((p) => !backendServices.isClosedFinanceParty(p))
    .forEach((p) => {
      const { grid: block } = backendServices.buildVirtualPartyGrid(p);
      const ownerRaw = String((block[0] && block[0][1]) || p[2] || "").trim();
      const ownerEmail = extractCleanEmail(ownerRaw) || ownerRaw.toLowerCase();
      if (scopeSet && !scopeSet.has(ownerEmail)) return;
      const targetRowValues = block[targetRow - 1] || [];
      const chitTermThisMonth = Number(targetRowValues[7]) || 0;
      if (chitTermThisMonth <= 0) return;

      const pc = backendServices.partyCols(p);
      const totalTerms = Math.max(1, Number(pc.totalChitTerms >= 0 ? p[pc.totalChitTerms] : 20) || 20);
      const remainingTerms = totalTerms - chitTermThisMonth;
      if (remainingTerms !== 2) return;

      const endDate = new Date(now.getFullYear(), now.getMonth() + remainingTerms, 1);
      const endLabel = endDate.toLocaleDateString("en-US", { month: "long", year: "numeric" });
      const label = `${p[1]} (Term ${chitTermThisMonth}/${totalTerms}, ends ${endLabel})`;

      const uRow = userRows.find((r) => extractCleanEmail(r[cols.emailCol]) === ownerEmail);
      const isActive = uRow && String(uRow[cols.statusCol] || "").trim().toLowerCase() === "active";
      const hasTaskAccess = uRow && normalizePortalModules(uRow[cols.moduleAccessCol] || "").includes("Plan My Day");

      const recipients = (isActive && hasTaskAccess)
        ? [ownerEmail]
        : (backendServices.getUserManagers(ownerEmail).length > 0 ? backendServices.getUserManagers(ownerEmail) : backendServices.getAllActiveManagerEmails());

      recipients.forEach((rec) => {
        if (!rec) return;
        if (!tasksByRecipient.has(rec)) tasksByRecipient.set(rec, []);
        tasksByRecipient.get(rec).push(label);
      });
    });

  let created = 0;
  tasksByRecipient.forEach((chitsList, recipientEmail) => {
    const uniqueChits = Array.from(new Set(chitsList));
    const desc = `Chit Ending in 2 Months: Please follow up on upcoming chit completion for ${uniqueChits.join(", ")}.`;
    if (backendServices.createSystemTask(recipientEmail, desc, dueTwoMonthsStr, "System", "chit ending in 2 months")) {
      created++;
    }
  });

  return `Success - Created ${created} chit ending reminder task(s)`;
};

/**
* Sends daily live Gold and Silver price digest emails.
*/
function sendDailyGoldPriceEmail(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.sendDailyGoldPriceEmail();
}

backendServices.sendDailyGoldPriceEmail = function sendDailyGoldPriceEmail(bypassDateCondition = false, allowedEmails = null) {
  const now = new Date();
  const schedule = backendServices.parseMarketHours(backendServices.getRequiredAppDetail(liveBullionScheduleKey));
  if (!schedule) throw new Error("Invalid App Details setting: " + liveBullionScheduleKey);
  const weekday = new Intl.DateTimeFormat("en-US", { weekday: "long", timeZone: "Asia/Kolkata" }).format(now);
  if (!bypassDateCondition && !backendServices.hasActiveMarketMinutes(schedule.weekly_schedule[weekday].inactive_windows)) {
    return "Skipped - Market is closed today.";
  }

  const activeEmails = backendServices.getEmailSubscribers("goldSilver", allowedEmails);
  if (!activeEmails.length) return "Skipped - No subscribed users.";

  let liveData;
  try {
    liveData = JSON.parse(getCachedGoldLivePrice());
  } catch (e) {
    return "Error - Unable to parse live Gold price data.";
  }
  if (!Array.isArray(liveData) || liveData.length < 2) {
    return "Error - Live Gold price sheet data is unavailable.";
  }

  const parseCell = (row, col) => {
    const cellData =
    liveData[row] && liveData[row][col] ? String(liveData[row][col]) : "";
    const parts = cellData.split(" (");
    const rawValue = parts[0] ? Number(parts[0].replace(/,/g, "").slice(1)) : 0;
    const rawChange = parts[1] ? parts[1].replace(")", "").trim() : "0";
    const changeNum = Number(rawChange.replace(/,/g, "")) || 0;
    return { value: rawValue, change: changeNum };
  };

  const fmt = (n) =>
  "₹" +
  (Number(n) || 0).toLocaleString("en-IN", { maximumFractionDigits: 0 });

  const rate24Gram = parseCell(1, 1);
  const rate22Gram = parseCell(1, 2);
  const rate24Sovereign = parseCell(2, 1);
  const rate22Sovereign = parseCell(2, 2);

  const changeCell = (c) => {
    const color = c.change >= 0 ? "#10b981" : "#ef4444";
    const bg = c.change >= 0 ? "rgba(16, 185, 129, 0.1)" : "rgba(239, 68, 68, 0.1)";
    const arrow = c.change >= 0 ? "▲" : "▼";
    return `<span style="color:${color}; font-size:11.5px; font-weight:bold; background:${bg}; padding:2px 6px; border-radius:4px; white-space:normal;">(${fmt(Math.abs(c.change))} ${arrow})</span>`;
  };

  const todayStr = Utilities.formatDate(now, tz, "MMMM d, yyyy");

  let silverRowsHtml = "";
  try {
    const silverData = JSON.parse(getCachedSilverLivePrice());
    let silverList = [];
    if (Array.isArray(silverData) && silverData.length > 0) {
      const startRow = (silverData[0] && String(silverData[0][0]).toLowerCase().includes("gram")) ? 1 : 0;
      for (let r = startRow; r < silverData.length; r++) {
        const row = silverData[r];
        if (row && row[0] !== undefined && row[0] !== "") {
          silverList.push(row);
        }
      }
    }
    silverRowsHtml = silverList.map((row) => {
      const gram = row[0];
      const today = row[1] || "-";
      const yday = row[2] || "-";
      const chg = String(row[3] || "0").trim();
      const isNeg = chg.includes("-");
      const isPos = chg.includes("+") || (!isNeg && chg.trim() !== "0" && chg.trim() !== "₹0" && chg.trim() !== "-");
      const chgColor = isNeg ? "#ef4444" : (isPos ? "#10b981" : "#64748b");
      const chgBg = isNeg ? "rgba(239, 68, 68, 0.1)" : (isPos ? "rgba(16, 185, 129, 0.1)" : "rgba(148, 163, 184, 0.1)");
      const arrow = isNeg ? "▼" : (isPos ? "▲" : "");
      const gramNum = String(gram).replace(/[^0-9]/g, "");
      const gramLabel = gramNum === "1000" ? "1000g (1 kg)" : (String(gram).endsWith("g") ? gram : `${gram}g`);

      return `<tr>
      <td style="padding:9px 14px; border:1px solid #e2e8f0; font-weight:bold; text-align:center;">${escapeHtml(gramLabel)}</td>
      <td style="padding:9px 14px; border:1px solid #e2e8f0; text-align:center; font-weight:600;">
        <span style="color:#0f172a; font-weight:bold; margin-right:6px;">${escapeHtml(today)}</span>
        <span style="color:${chgColor}; font-size:11.5px; font-weight:bold; background:${chgBg}; padding:2px 6px; border-radius:4px; white-space:normal;">
          (${escapeHtml(chg)} ${arrow})
        </span>
      </td>
    </tr>`;
    }).join("");
  } catch (sErr) {}
  if (!silverRowsHtml) silverRowsHtml = '<tr><td colspan="2" style="padding:10px;">Live silver rates are unavailable.</td></tr>';

  const body = `
      <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; width:100%; color:#1e293b;">
          <!-- Gold Rates Section -->
          <div style="text-align:center; margin-bottom:10px;">
              <h2 style="color:#0f172a; margin:0; font-size:17px; font-weight:700;">Today's Gold Rates - ${todayStr}</h2>
          </div>
          <table class="summary-table" border="1" bordercolor="#cbd5e1" width="100%" style="table-layout:fixed;word-break:break-word;text-align:center;border-collapse: collapse; width: 100%; font-size:13px; margin-bottom: 24px;">
              <tr style="background:#f1f5f9;">
                  <th style="padding:10px; border:1px solid #e2e8f0; text-align:center;">Gold Purity</th>
                  <th style="padding:10px; border:1px solid #e2e8f0; text-align:center;">1 Gram</th>
                  <th style="padding:10px; border:1px solid #e2e8f0; text-align:center;">1 Sovereign (8g)</th>
              </tr>
              <tr>
                  <td style="padding:10px; border:1px solid #e2e8f0; font-weight:bold;">24K (Pure)</td>
                  <td style="padding:10px; border:1px solid #e2e8f0; text-align:center; font-weight:bold;"><span style="color:#0f172a; font-weight:bold; margin-right:4px;">${fmt(rate24Gram.value)}</span> ${changeCell(rate24Gram)}</td>
                  <td style="padding:10px; border:1px solid #e2e8f0; text-align:center; font-weight:bold;"><span style="color:#0f172a; font-weight:bold; margin-right:4px;">${fmt(rate24Sovereign.value)}</span> ${changeCell(rate24Sovereign)}</td>
              </tr>
              <tr>
                  <td style="padding:10px; border:1px solid #e2e8f0; font-weight:bold;">22K (Standard)</td>
                  <td style="padding:10px; border:1px solid #e2e8f0; text-align:center; font-weight:bold;"><span style="color:#0f172a; font-weight:bold; margin-right:4px;">${fmt(rate22Gram.value)}</span> ${changeCell(rate22Gram)}</td>
                  <td style="padding:10px; border:1px solid #e2e8f0; text-align:center; font-weight:bold;"><span style="color:#0f172a; font-weight:bold; margin-right:4px;">${fmt(rate22Sovereign.value)}</span> ${changeCell(rate22Sovereign)}</td>
              </tr>
          </table>

          <!-- Silver Rates Section -->
          <div style="text-align:center; margin-bottom:10px;">
              <h2 style="color:#0f172a; margin:0; font-size:17px; font-weight:700;">Today's Silver Rates - ${todayStr}</h2>
          </div>
          <table class="summary-table" border="1" bordercolor="#cbd5e1" width="100%" style="table-layout:fixed;word-break:break-word;text-align:center;border-collapse: collapse; width: 100%; font-size:13px; margin-bottom: 12px;">
              <tr style="background:#f1f5f9;">
                  <th style="padding:10px 14px; border:1px solid #e2e8f0; text-align:center; width:40%;">Gram</th>
                  <th style="padding:10px 14px; border:1px solid #e2e8f0; text-align:center; width:60%;">Today Price</th>
              </tr>
              ${silverRowsHtml}
          </table>
      </div>`;

  const sent = backendServices.sendMail("Live Gold & Silver Update", activeEmails.join(","), body, null, null, false, null, { replyToAllManagers: true });
  if (sent === false) {
    return "Error - Failed to send Live Gold & Silver Update email.";
  }
  return "Success - Live Gold & Silver price email sent to " + activeEmails.length + " active user(s).";
};

/**
* Fetches Live GMP Price data from the Gold, Silver & GMP workbook,.
*/
function sendDailyIpoGmpEmail(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.sendDailyIpoGmpEmail();
}

backendServices.sendDailyIpoGmpEmail = function sendDailyIpoGmpEmail(allowedEmails = null) {
  try {

    const activeEmails = backendServices.getEmailSubscribers("gmp", allowedEmails);
    if (!activeEmails.length) return "Skipped - No subscribed users.";

    const wb = backendServices.getGoldWorkbook();
    if (!wb) {
      return "Error: Gold, Silver & GMP workbook unavailable.";
    }

    let sheet = wb.getSheetByName("Live GMP Price") || wb.getSheetByName("Live GMP Prie");
    if (!sheet) {
      const allSheets = wb.getSheets();
      sheet = allSheets.find(s => s.getName().toLowerCase().includes("gmp"));
    }
    if (!sheet) {
      return "Error: 'Live GMP Price' sheet not found.";
    }

    const data = sheet.getDataRange().getValues();
    if (!data || data.length < 2) {

      return "No data found in Live GMP Price sheet.";
    }

    const headers = (data[0] || []).map(h => String(h || "").trim().toLowerCase());

    const idxCompany = headers.findIndex(h => h.includes("company") || h.includes("ipo") || h.includes("name"));
    const colCompany = idxCompany !== -1 ? idxCompany : 0;

    const colRating = headers.findIndex(h => /rating|fire|\uD83D\uDD25/.test(h) && !h.includes("gmp"));
    const colSub = headers.findIndex(h => /subscr|\bsub\b/.test(h) && !h.includes("gmp"));
    const colPrice = headers.findIndex(h => (h.includes("price") || h.includes("band")) && !h.includes("gmp") && !h.includes("listing"));

    const idxIpoSize = headers.findIndex(h => h.includes("ipo size") || (h.includes("size") && !h.includes("lot")));
    const colIpoSize = idxIpoSize !== -1 ? idxIpoSize : -1;

    const idxLot = headers.findIndex(h => h.includes("lot"));
    const colLot = idxLot !== -1 ? idxLot : -1;

    const idxOpen = headers.findIndex(h => h.includes("open"));
    const colOpen = idxOpen !== -1 ? idxOpen : -1;

    const idxClose = headers.findIndex(h => /clos|due|end/.test(h));
    const colDate = idxClose >= 0 ? idxClose : headers.indexOf("date");

    const idxBoa = headers.findIndex(h => h.includes("boa") || h.includes("allot"));
    const colBoa = idxBoa !== -1 ? idxBoa : -1;

    const idxType = headers.findIndex(h => h.includes("type") || h.includes("board") || h.includes("category"));
    const colType = idxType !== -1 ? idxType : -1;

    const cleanCellText = (val) => {
      if (val === undefined || val === null || val === "") return "-";
      if (val instanceof Date && !isNaN(val.getTime())) {
        return Utilities.formatDate(val, "Asia/Kolkata", "dd-MMM-yyyy");
      }
      const cleaned = String(val).replace(/\*/g, "").replace(/\s{2,}/g, " ").trim();
      return cleaned || "-";
    };

    const cleanCompanyName = (val) => {
      return String(val || "")
      .replace(/\*/g, "")
      .replace(/\s*IPO\s*[OCUT]*\b/gi, "")
      .replace(/IPO[OCUT]*$/gi, "")
      .replace(/\s{2,}/g, " ")
      .trim();
    };

    const cleanIpoField = val => cleanCellText(val).split(/\s*\(?\s*GMP\b/i)[0].trim() || "-";
    const countFires = val => {
      const raw = String(val ?? "").trim();
      const icons = (raw.match(/\uD83D\uDD25/g) || []).length;
      return icons || (/^\d+$/.test(raw) ? Number(raw) : 0);
    };

    const todayIstStr = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
    const [todayYear, todayMonthNum, todayDate] = todayIstStr.split("-").map(Number);
    const todayMonth = todayMonthNum - 1;

    const isDateToday = (val) => {
      if (!val) return false;
      if (val instanceof Date && !isNaN(val.getTime())) {
        return Utilities.formatDate(val, "Asia/Kolkata", "yyyy-MM-dd") === todayIstStr;
      }
      const dateOnlyStr = String(val).replace(/\*/g, "").split(/[\r\n]|gmp:/i)[0].trim().toLowerCase();
      if (!dateOnlyStr) return false;
      const ymd = dateOnlyStr.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$/);
      if (ymd) {
        return Number(ymd[1]) === todayYear && Number(ymd[2]) === todayMonthNum && Number(ymd[3]) === todayDate;
      }
      const dmy = dateOnlyStr.match(/^(\d{1,2})[-/](\d{1,2})[-/](\d{2,4})$/);
      if (dmy) {
        const y = dmy[3].length === 2 ? 2000 + Number(dmy[3]) : Number(dmy[3]);
        return y === todayYear && Number(dmy[2]) === todayMonthNum && Number(dmy[1]) === todayDate;
      }
      const months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
      const currentMonthStr = months[todayMonth];
      const dayRegex = new RegExp("\\b0?" + todayDate + "\\b");
      if (dateOnlyStr.includes(currentMonthStr) && dayRegex.test(dateOnlyStr)) {
        const yearMatch = dateOnlyStr.match(/\b(20\d{2})\b/);
        return !yearMatch || Number(yearMatch[1]) === todayYear;
      }
      const parsed = new Date(dateOnlyStr);
      if (!isNaN(parsed.getTime())) {
        return Utilities.formatDate(parsed, "Asia/Kolkata", "yyyy-MM-dd") === todayIstStr;
      }
      return false;
    };

    const isMainboard = (row) => {
      const typeStr = (colType !== -1 && colType < row.length ? String(row[colType] || "") : "").toLowerCase();
      const nameStr = (colCompany < row.length ? String(row[colCompany] || "") : "").toLowerCase();
      if (typeStr.includes("main")) return true;
      if (typeStr.includes("sme") || nameStr.includes("sme")) return false;
      return true;
    };

    const qualifyingIpos = [];

    for (let r = 1; r < data.length; r++) {
      const row = data[r];
      const company = cleanCompanyName(row[colCompany]);
      if (!company) continue;

      const dateVal = colDate < row.length ? row[colDate] : "";
      const isClosingToday = isDateToday(dateVal);
      const isMain = isMainboard(row);
      const fires = countFires(row[colRating]);
      if (isClosingToday && isMain && fires >= 3) {
        qualifyingIpos.push({
          company,
          sub: cleanIpoField(row[colSub]),
          price: cleanIpoField(row[colPrice]),
          ipoSize: colIpoSize !== -1 && colIpoSize < row.length ? cleanCellText(row[colIpoSize]) : "-",
          lot: colLot !== -1 && colLot < row.length ? cleanCellText(row[colLot]) : "-",
          openDate: colOpen !== -1 && colOpen < row.length ? cleanIpoField(row[colOpen]) : "-",
          closeDate: cleanIpoField(dateVal),
          boaDate: colBoa !== -1 && colBoa < row.length ? cleanCellText(row[colBoa]) : "-",
        });
      }
    }

    if (qualifyingIpos.length === 0) {
      return "No qualifying Mainboard IPOs with at least three fires closing today.";
    }

    let ipoCardsHtml = "";

    qualifyingIpos.forEach(ipo => {
      ipoCardsHtml += `
        <div style="background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 4px; margin-bottom: 16px; box-shadow: 0 2px 6px rgba(0,0,0,0.04);">
          <div style="display: flex; flex-wrap:wrap; justify-content: center; text-align:center; align-items: center; border-bottom: 1px solid #f1f5f9; padding-bottom: 10px; margin-bottom: 12px; flex-wrap: wrap; gap: 8px;">
            <div style="font-size: 16px; font-weight: 800; color: #0f172a;">${escapeHtml(ipo.company)}</div>
            <div style="display: inline-block; background: #ecfdf5; border: 1px solid #a7f3d0; color: #059669; font-size: 12px; font-weight: 800; padding: 3px 10px; border-radius: 14px;">
              Subscription: ${escapeHtml(ipo.sub)}
            </div>
          </div>
          <table class="summary-table" border="1" bordercolor="#cbd5e1" role="presentation" width="100%" cellspacing="0" cellpadding="0" style="table-layout:fixed;word-break:break-word;font-size: 13px; line-height: 1.5;">
            <tr>
              <td align="center" style="text-align:center;padding: 5px 0; color: #64748b; width: 34%;"><strong>Price (&#8377;):</strong> <span style="color: #1e293b;">${escapeHtml(ipo.price)}</span></td>
              <td align="center" style="text-align:center;padding: 5px 6px 5px 0; color: #64748b;"><strong>IPO Size:</strong> <span style="color: #1e293b;">${escapeHtml(ipo.ipoSize)}</span></td>
              <td align="center" style="text-align:center;padding: 5px 6px 5px 0; color: #64748b;"><strong>Lot:</strong> <span style="color: #1e293b;">${escapeHtml(ipo.lot)}</span></td>
            </tr>
            <tr>
              <td align="center" style="text-align:center;padding: 5px 0; color: #64748b;"><strong>BOA Dt:</strong> <span style="color: #1e293b;">${escapeHtml(ipo.boaDate)}</span></td>
              <td align="center" style="text-align:center;padding: 5px 6px 5px 0; color: #64748b;"><strong>Open:</strong> <span style="color: #1e293b;">${escapeHtml(ipo.openDate)}</span></td>
              <td align="center" style="text-align:center;padding: 5px 6px 5px 0; color: #64748b;"><strong>Close:</strong> <span style="color: #dc2626; font-weight: 700;">${escapeHtml(ipo.closeDate)}</span></td>
            </tr>
          </table>
        </div>
      `;
    });

    const emailSubject = "IPO Subscription Alert - Mainboard IPOs Closing Today";
    const emailBody = `
      <p style="font-size: 14px; color: #334155; line-height: 1.6; margin-top: 0; margin-bottom: 18px;">
        Mainboard IPOs closing today with a rating of at least three fires are shown below.
      </p>

      ${ipoCardsHtml}

      <div style="background-color: #f8fafc; border-left: 4px solid #7953a5; padding: 12px 14px; border-radius: 6px; margin: 18px 0; font-size: 12px; color: #475569; line-height: 1.5;">
        <strong>Reference:</strong> Subscription data from <em>investorgain.com</em>.
      </div>

      <div style="border-top: 1px solid #e2e8f0; padding-top: 16px; margin-top: 22px; font-size: 13px; color: #475569;">
        Thanks,<br>
        <strong style="color: #1e293b;">Team ${escapeHtml(getDynamicAppName())}</strong>
      </div>
    `;

    if (!backendServices.sendMail(emailSubject, activeEmails.join(","), emailBody, null, null, false, null, { replyToAllManagers: true })) return "Error - Failed to send the IPO Subscription Alert.";
    return "Success: Sent IPO Subscription Alert for " + qualifyingIpos.length + " IPOs to " + activeEmails.length + " active user(s).";
  } catch (err) {
    return "Error: " + (err.message || err);
  }
};

// ============================================================================

/**
* Daily trigger that emails each assignee a summary of their open tasks.
*/
function sendDailyTaskReminders(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.sendDailyTaskReminders();
}

backendServices.sendDailyTaskReminders = function sendDailyTaskReminders(allowedEmails = null) {
  try {
    const sheet = backendServices.getTasksSheet();
    const rows = sheet.getDataRange().getValues();
    if (rows.length <= 1) return "No tasks to remind.";

    const dataRows = rows.slice(1);
    const todayStr = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");

    const pendingByAssignee = new Map();

    const cols = getTaskSheetColumnIndices(rows[0]);
    dataRows.forEach((r) => {
      const isCol1Id = String(r[0] || "").startsWith("TSK-");
      const isRecAtD = isCol1Id && (cols.isHeaderRecAtD || cols.idxRec === 3 || rows[0].length >= 10);
      const rawAssignee = cols.idxAssignee !== -1 ? r[cols.idxAssignee] : (isCol1Id ? r[1] : r[0]);
      const assignee = backendServices.decryptValue(rawAssignee).trim().toLowerCase();
      const rawStatus = cols.idxStatus !== -1 ? r[cols.idxStatus] : (isCol1Id ? (isRecAtD ? (r[6] !== undefined ? r[6] : r[5]) : r[4]) : r[5]);
      const status = decryptTaskField_(rawStatus).toLowerCase() || "open";
      if (!assignee || ["closed", "completed", "hold"].includes(status)) return;

      const rawDue = cols.idxDueDate !== -1 ? r[cols.idxDueDate] : (isCol1Id ? (isRecAtD ? (r[7] !== undefined ? r[7] : r[6]) : r[5]) : r[4]);
      const dueDate = decryptTaskField_(rawDue, "yyyy-MM-dd");
      const rawPriority = cols.idxPriority !== -1 ? r[cols.idxPriority] : (isCol1Id ? (isRecAtD ? (r[5] !== undefined ? r[5] : r[4]) : r[3]) : r[3]);
      const rawDesc = cols.idxDesc !== -1 ? r[cols.idxDesc] : (isCol1Id ? r[2] : r[1]);
      const rawTaskId = (cols.idxTaskId !== -1 && String(r[cols.idxTaskId] || "").trim()) ? String(r[cols.idxTaskId]) : (isCol1Id ? String(r[0] || "") : String(r[7] || ""));

      const decPriority = backendServices.normalizeTaskPriority(rawPriority, r);

      const taskObj = {
        taskId: rawTaskId,
        description: backendServices.decryptValue(rawDesc) || "",
        priority: decPriority,
        dueDate: dueDate,
        isOverdue: dueDate && dueDate < todayStr,
        isDueToday: dueDate && dueDate === todayStr
      };

      if (!pendingByAssignee.has(assignee)) pendingByAssignee.set(assignee, []);
      pendingByAssignee.get(assignee).push(taskObj);
    });

    const portalUrl = getDynamicPortalUrl();
    const allUsers = backendServices.getAllUsersSheetData();
    const userStatusMap = {};
    if (allUsers && allUsers.length > 1) {
      const uCols = getUsersColumnIndices(allUsers[0] || []);
      allUsers.slice(1).forEach((r) => {
        const em = extractCleanEmail(r[uCols.emailCol]);
        if (em) userStatusMap[em] = String(r[uCols.statusCol] || "").trim().toLowerCase();
      });
    }

    let emailsSent = 0;
    pendingByAssignee.forEach((tasks, assigneeEmail) => {
      const cleanAssignee = extractCleanEmail(assigneeEmail) || String(assigneeEmail || "").trim().toLowerCase();
      if (allowedEmails && !allowedEmails.has(cleanAssignee)) return;
      if (cleanAssignee && userStatusMap[cleanAssignee] && userStatusMap[cleanAssignee] !== "active") {
        return;
      }
      let taskRowsHtml = "";
      tasks.forEach((t) => {
        const priorityColor = t.priority === "High" ? "#ef4444" : "#7953a5";
        let dueLabel = t.dueDate || "No deadline";
        if (t.isOverdue) dueLabel = `<span style="color:#ef4444; font-weight:700;">OVERDUE (${t.dueDate})</span>`;
        else if (t.isDueToday) dueLabel = `<span style="color:#f59e0b; font-weight:700;">DUE TODAY (${t.dueDate})</span>`;

        taskRowsHtml += `
          <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 10px 12px; font-weight: 700; color: ${priorityColor};">${t.priority}</td>
            <td style="padding: 10px 12px; color: #1e293b;">
              ${escapeHtml(String(t.description || "").length > 120 ? String(t.description || "").slice(0, 120).trim() + "..." : String(t.description || ""))}

            </td>
            <td style="padding: 10px 12px; text-align: center;">${dueLabel}</td>
          </tr>
        `;
      });

      const emailSubject = "Daily Plan My Day Briefing";
      const emailBody = `
        <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; width:100%; margin: 0 auto; color: #334155; line-height: 1.5;">
          <div style="background: linear-gradient(135deg, #312e81 0%, #603884 50%, #7953a5 100%); padding: 24px; border-radius: 8px 8px 0 0; color: #ffffff; text-align: center;">
            <h2 style="margin: 0; font-size: 20px; font-weight: 700;">Daily Plan My Day Briefing</h2>
            <p style="margin: 6px 0 0; font-size: 13px; opacity: 0.9;">${escapeHtml(getDynamicAppTitle())}</p>
          </div>
          <div style="padding: 16px 4px; background: #ffffff; border: 1px solid #e2e8f0; border-top: none; border-radius: 0 0 8px 8px;">
            <p style="font-size: 14px; margin-top: 0;">Good morning,</p>
            <p style="font-size: 14px;text-align:center;">Here is your summary of active tasks pending in the system as of today (<b>${todayStr}</b>):</p>
            <div style="width: 100%; max-width: 100%; margin: 16px 0;">
            <table class="summary-table" border="1" bordercolor="#cbd5e1" width="100%" style="table-layout:fixed;word-break:break-word;text-align:center;width: 100%; border-collapse: collapse; font-size: 13px; border: 1px solid #e2e8f0;">
              <thead>
                <tr bgcolor="#f8fafc" style="background-color: #f8fafc; text-align: center; border-bottom: 2px solid #e2e8f0;">
                  <th style="padding: 10px 12px; width: 26%;">Priority</th>
                  <th style="padding: 10px 12px;">Task Description</th>
                  <th style="padding: 10px 12px; width: 31%; text-align: center;">Due Date</th>
                </tr>
              </thead>
              <tbody>
                ${taskRowsHtml}
              </tbody>
            </table>
            </div>
            <div style="text-align: center; margin: 24px 0 12px;">
              <a href="${escapeHtml(portalUrl)}" style="background-color: #7953a5; color: #ffffff; padding: 10px 24px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block; font-size: 13.5px;">Open Plan My Day</a>
            </div>
            <p style="font-size: 12px; color: #94a3b8; text-align: center; margin-top: 20px;">This automated daily notification keeps your tasks on schedule.</p>
          </div>
        </div>
      `;

      const hasDueTodayOrOverdue = tasks.some((t) => t.isDueToday || t.isOverdue);
      const managers = hasDueTodayOrOverdue ? backendServices.getNotificationManagers(cleanAssignee) : [];
      const mgrCc = backendServices.mailboxes(managers.join(",")).filter(email => email !== cleanAssignee).join(",");
      if (backendServices.sendMail(emailSubject, assigneeEmail, emailBody, null, mgrCc)) emailsSent++;
    });

    return `Success - Sent daily task reminders to ${emailsSent} assignee(s).`;
  } catch (e) {
    return "Error - Failed to send reminders: " + (e.message || e);
  }
};

/**
* Checks active finance sheets for missing mobile numbers (I18) and sends threaded alerts to group or owner.
*/
/**
* Creates a deduplicated Plan My Day task asynchronously when a sheet/non-auction entry lacks or clears a contact number.
*/
backendServices.createMissingMobileTaskAsync = function createMissingMobileTaskAsync(task) {
  const sheetName = String(task?.sheetName || "").trim();
  if (!sheetName) return false;
  const ownerRaw = String(task?.owner || "").trim();
  const activeUsers = new Set(backendServices.getAllActiveUserEmails());
  const allMgrs = backendServices.getAllActiveManagerEmails();
  const resolved = backendServices.resolveTaskAssigneesForUser(ownerRaw);
  const targets = (resolved.length > 0 ? resolved : allMgrs)
    .map((em) => extractCleanEmail(em) || String(em || "").trim().toLowerCase())
    .filter((em) => em && activeUsers.has(em));
  const uniqueTargets = [...new Set(targets)];
  if (!uniqueTargets.length) return false;

  const dueStr = Utilities.formatDate(new Date(Date.now() + 2 * 24 * 60 * 60 * 1000), "Asia/Kolkata", "yyyy-MM-dd");
  const desc = `Update missing contact number for sheet: ${sheetName}`;
  const dedupeToken = desc.toLowerCase();
  let createdCount = 0;
  uniqueTargets.forEach((assignee) => {
    if (backendServices.createSystemTask(assignee, desc, dueStr, "System", dedupeToken, true, { requireActiveRecipients: true })) {
      createdCount++;
    }
  });
  return createdCount > 0;
};

/**
* Sends separate threaded monthly bill emails to active users on the last day of the month.
*/
function sendMonthlyBills(event) {
  if (!backendServices.isClockTriggerEvent(event)) return;
  if (backendServices.isLastDayOfMonth(new Date())) return backendServices.sendMonthlyBills();
}

backendServices.sendMonthlyBills = function sendMonthlyBills(bypassDateCheck = false, allowedEmails = null) {
  const now = new Date();
  if (!bypassDateCheck && !backendServices.isLastDayOfMonth(now)) return "Skipped - Today is not the last day of the month.";
  if (!bypassDateCheck) backendServices.accrueDailyBills(allowedEmails, now);
  return withScriptLock(() => {
    const sheet = backendServices.getUsersSheet();
    const rows = backendServices.decryptUsersMatrix(sheet.getDataRange().getValues());
    const cols = getUsersColumnIndices(rows[0]);
    if (!backendServices.isMonetaryBillHeader(rows[0]?.[cols.billPaidCol])) return "Skipped - No bill amount column is configured.";
    const month = formatDateIST(now, "yyyy-MM");
    let sent = 0;
    rows.slice(1).forEach((row, index) => {
      const email = extractCleanEmail(row[cols.emailCol]);
      const bill = backendServices.readBillAmount(row[cols.billPaidCol]);
      if (!email || !backendServices.isActiveAccount(row[cols.statusCol]) || (allowedEmails && !allowedEmails.has(email)) || bill.invoiceMonth === month) return;
      const name = escapeHtml(String(row[cols.nameCol] || "Portal user").split("(")[0].trim());
      const internal = isTruthyUserFlag(row[cols.internalEmployeeCol]);
      const text = internal ? "You are listed as an internal employee. No payment action is needed." :
        "Please settle the outstanding balance by day " + getDynamicIntConfig("billingEnforcementDay") + " of next month.";
      const body = "<p>Hello " + name + ",</p><p align=\"center\" style=\"text-align:center;width:100%;\">Your outstanding balance at the end of " + escapeHtml(formatDateIST(now, "MMMM yyyy")) + " is <strong>₹" + (bill.cents / 100).toFixed(2) + "</strong>.</p><p>" + text + "</p>" + backendServices.portalMailButton(getDynamicPortalUrl(), "Open the app");
      if (!backendServices.sendMailAsync("Monthly Bill", email, body, backendServices.getNotificationManagers(email).join(","), false, null, { replyToAccount: email })) return;
      sheet.getRange(index + 2, cols.billPaidCol + 1).setValue(backendServices.encodeBillAmount({ ...bill, invoiceMonth: month }));
      sent++;
    });
    if (sent) executionCache.allUsersSheetData = null;
    return "Success - Queued " + sent + " monthly bills.";
  });
};

/**
* Time-driven trigger that sends upcoming and active maintenance alerts to active users.
*/
function sendScheduledMaintenanceAlerts(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.sendScheduledMaintenanceAlerts();
}

backendServices.sendScheduledMaintenanceAlerts = function sendScheduledMaintenanceAlerts(allowedEmails = null, actorEmail = "", announcement = null) {
  const config = announcement ? null : backendServices.getAppDetailsConfig();
  const startTs = announcement ? announcement.start : Number(config.maintStartTs) || 0;
  const endTs = announcement ? announcement.end : Number(config.maintEndTs) || 0;
  if (!startTs || !endTs) return "No scheduled maintenance configured";

  const now = new Date().getTime();

  const props = PropertiesService.getScriptProperties();
  const maintKeyPrefix = "maint_alert_" + startTs + "_";
  if (props.getProperty(maintKeyPrefix + "cancelled")) {
    return "Maintenance was cancelled; skipping alert.";
  }

  let milestone = "";
  let milestoneTitle = "";
  let milestoneMessage = "";

  const oneWeekMs = 7 * 24 * 60 * 60 * 1000;
  const oneDayMs = 24 * 60 * 60 * 1000;

  if (now >= endTs) {
    milestone = "finished";
    milestoneTitle = "Maintenance Completed - Services Restored";
    milestoneMessage = "The scheduled system maintenance for " + getDynamicAppName() + " has completed successfully. All services, transaction updates, and access have been fully restored. Thank you for your patience.";
  } else if (now >= startTs && now < endTs) {
    milestone = "in_progress";
    milestoneTitle = "Maintenance in Progress";
    milestoneMessage = getDynamicAppName() + " is currently undergoing scheduled maintenance. Non-administrative logins and data submissions are temporarily paused. Live Gold and Silver prices remain accessible.";
  } else if (now >= (startTs - oneDayMs) && now < startTs) {
    milestone = "1_day";
    milestoneTitle = "Scheduled Maintenance Reminder (1 Day Away)";
    milestoneMessage = "This is a reminder that scheduled maintenance for " + getDynamicAppName() + " will begin in 24 hours. Please plan your transaction entries and task updates accordingly.";
  } else if (now >= (startTs - oneWeekMs) && now < startTs) {
    milestone = "1_week";
    milestoneTitle = "Advance Notice: Scheduled Maintenance (1 Week Away)";
    milestoneMessage = getDynamicAppName() + " has scheduled routine system maintenance starting in one week. Live bullion price tracking will remain available during this window.";
  }

  if (announcement && now < startTs) {
    if (!milestone) milestone = "scheduled";
    milestoneTitle = "Maintenance Scheduled";
    milestoneMessage = "Please plan your work around the maintenance window below.";
  }
  if (!milestone) return "No maintenance notification threshold reached";

  const propKey = maintKeyPrefix + milestone;
  if (props.getProperty(propKey)) {
    return "Maintenance alert for " + milestone + " already sent";
  }

  const activeUserEmails = backendServices.getAllActiveUserEmails().filter(email => !allowedEmails || allowedEmails.has(email));

  const tz = "Asia/Kolkata";
  const startFmt = Utilities.formatDate(new Date(startTs), tz, "dd MMM yyyy, hh:mm a");
  const endFmt = Utilities.formatDate(new Date(endTs), tz, "dd MMM yyyy, hh:mm a");

  const body = `
    <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; color:#1e293b; max-width:600px; margin:0 auto; padding:20px; line-height:1.6;">
      <h3 style="margin-top:0; color:#4338ca; font-size:18px;">${milestoneTitle}</h3>
      <p style="font-size:14px; color:#475569;">${milestoneMessage}</p>
      <div style="background:#f8fafc; border:1px solid #e2e8f0; border-radius:10px; padding:16px; margin:20px 0; font-size:13.5px;">
        <div style="margin-bottom:8px;"><strong>Scheduled Start:</strong> ${startFmt}</div>
        <div style="margin-bottom:8px;"><strong>Scheduled End:</strong> ${endFmt}</div>
        <div><strong>Status:</strong> <span style="display:inline-block; padding:3px 10px; border-radius:12px; background:${milestone === 'finished' ? '#dcfce7; color:#15803d' : '#fef3c7; color:#b45309'}; font-weight:700; font-size:12px;">${milestoneTitle}</span></div>
      </div>
      <p style="font-size:13px; color:#64748b;">During scheduled maintenance, live gold and silver rates remain accessible. Non-administrative users will be shown the maintenance screen during the active window.</p>
      <br>
      <b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
    </div>
  `;

  const planner = actorEmail || props.getProperty("maintenance_scheduled_by");
  if (!backendServices.sendMemberBroadcast("Scheduled Maintenance", body, planner, activeUserEmails)) return announcement ? false : "No eligible recipients";
  if (!allowedEmails) props.setProperty(propKey, new Date().toISOString());
  return "Sent maintenance alert for milestone: " + milestone;
};

/**
* Updates monthly chit payable amounts in the ChitOverview table.
*/
function updateChitOverviewAmount(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.updateChitOverviewAmount();
}

backendServices.updateChitOverviewAmount = function updateChitOverviewAmount(cachedDetails) {
  const chitSheetDetails = (Array.isArray(cachedDetails) && cachedDetails.length > 0)
  ? cachedDetails
  : backendServices.getAllChitSheetDetails();
  if (!Array.isArray(chitSheetDetails) || chitSheetDetails.length === 0) {
    backendServices.invalidateFinCache();
    return;
  }

  const currMonthIdx = new Date().getMonth();
  const currMonthName = monthNames[currMonthIdx].toLowerCase();
  const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.filter((p) => !backendServices.isClosedFinanceParty(p));
  const chitRows = backendServices.readDecryptedFinTab(FIN_TABS.CHIT).rows.map((r) => r.slice());

  chitSheetDetails.forEach((chitObj) => {
    let cRow = chitRows.find((r) => String(r[0]) === String(chitObj.partyId));
    if (!cRow) return;
    const party = partiesRows.find((p) => String(p[0]) === String(chitObj.partyId));
    if (!party) return;

    const mRows = backendServices.getPartyLedgerRows(party[0]);
    let currentMonthRow = null;
    mRows.forEach((row, rowIdx) => {
      const monthStr = String(row[2] || "").trim().toLowerCase();
      if (!monthStr) return;
      const term = Number(row[10]);
      const chitAmount = row[12];
      const isCurrentMonth = monthStr === currMonthName;
      const isPreviousMonth = rowIdx < currMonthIdx;
      if (isCurrentMonth) currentMonthRow = row;

      if (term >= 1 && term <= 120) {
        const termCol = 3 + (term - 1);
        while (cRow.length <= termCol) cRow.push("");
        if (isPreviousMonth || isCurrentMonth) {
          cRow[termCol] = (chitAmount !== "" && chitAmount !== null && chitAmount !== undefined && !isNaN(chitAmount)) ? Number(chitAmount) : "";
        }
      }
    });

    if (currentMonthRow && Number(currentMonthRow[10]) >= 1 && Number(currentMonthRow[10]) <= 120 && currentMonthRow[11] !== "") {
      const currTerm = Number(currentMonthRow[10]);
      const clearEnd = Math.max(20, cRow.length - 3);
      for (let t = currTerm; t < clearEnd; t++) {
        cRow[3 + t] = "";
      }
    }
  });

  backendServices.writeFinTabRows(FIN_TABS.CHIT, chitRows);
};

backendServices.userMilestones = function userMilestones(email, update) {
  const sheet = backendServices.getUsersSheet();
  const data = sheet.getDataRange().getValues();
  const cols = getUsersColumnIndices(data[0]);
  const matches = data.map((row,i) => i && backendServices.readUserIdentityEmail(row,cols) === email ? i : -1).filter(i=>i>0);
  if (matches.length !== 1) return null;
  const row = matches[0];
  const header = "Milestone Levels";
  const col = backendServices.stateColumn(data[0], header);
  const levels = backendServices.readState(data[row][col]);
  if (update && update(levels)) {
    backendServices.writeState(sheet,data,row,header,levels);
    if (typeof SpreadsheetApp !== "undefined" && SpreadsheetApp.flush) SpreadsheetApp.flush();
    executionCache.allUsersSheetData = null;
  }
  return levels;
};

/**
* Checks Principal and Gold milestones (personal and team) and returns newly reached milestones once per threshold.
*/
function checkLoginMilestones(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ milestones: [] });

  const principalStep = getDynamicIntConfig("principalMilestoneStep");
  const goldStep = getDynamicIntConfig("goldMilestoneStep");
  const isPrivileged = session.roleLower === "manager" || session.roleLower === "admin";
  const currMonthIdx = new Date().getMonth();

  let selfPrincipal = 0;
  let teamPrincipal = 0;
  try {
    const dash = backendServices.getDashboardFinanceChitsCached(session.email);
    teamPrincipal = Number(dash.totalPrincipal) || 0;
    const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.filter((p) => !backendServices.isClosedFinanceParty(p));
    partiesRows
      .filter((p) => !backendServices.isClosedFinanceParty(p))
      .forEach((p) => {
        const ownerEm = extractCleanEmail(p[2]) || String(p[2] || "").trim().toLowerCase();
        if (ownerEm === session.email) {
          const { grid } = backendServices.buildVirtualPartyGrid(p);
          selfPrincipal += Number((grid[currMonthIdx + 2] && grid[currMonthIdx + 2][2]) || 0) || 0;
        }
      });
  } catch (pErr) {}

  let selfGold = 0;
  let teamGold = 0;
  try {
    const gSheet = backendServices.getGoldSheet();
    const goldValues = gSheet ? gSheet.getDataRange().getValues() : [];
    const goldColumns = backendServices.getGoldTransactionColumns(goldValues[0]);
    for (let i = 1; i < goldValues.length; i++) {
      const row = goldValues[i];
      const decId = backendServices.decryptValue(String(row[0] || ""));
      if (!decId) continue;
      const rowOwnerRaw = String(backendServices.decryptValue(String(row[3] || "")) || row[3] || "").trim();
      const emailMatch = rowOwnerRaw.match(/\(([^)]+@[^)]+)\)/);
      let rowOwnerEmail = (emailMatch ? emailMatch[1] : (rowOwnerRaw.includes("@") ? rowOwnerRaw : "")).toLowerCase().trim();
      if (!rowOwnerEmail && rowOwnerRaw) {
        const matchedOwner = backendServices.findUserRowByIdentifier(rowOwnerRaw);
        if (matchedOwner && matchedOwner.row) {
          rowOwnerEmail = extractCleanEmail(matchedOwner.row[matchedOwner.cols.emailCol]) || "";
        }
      }
      const canAccess = canCallerAccessRecord(rowOwnerEmail || rowOwnerRaw, session.email);
      if (!canAccess) continue;
      const type = String(backendServices.decryptValue(String(row[2] || "")) || row[2] || "").trim();
      const price = backendServices.readGoldTransactionNumber(row, goldColumns.price);
      const delta = type === "Buy" ? price : -price;
      teamGold += delta;
      if (rowOwnerEmail === session.email) {
        selfGold += delta;
      }
    }
  } catch (gErr) {}

  const levels = backendServices.userMilestones(session.email);
  if (!levels) return JSON.stringify({ milestones: [] });
  const drops = {};
  const milestones = [];
  const checkMilestone = (scope, category, actualAmount, step) => {
    if (!step || step <= 0) return;
    const lvl = actualAmount >= step ? Math.floor(actualAmount / step) * step : 0;
    const levelKey = scope.toLowerCase() + "_" + category.toLowerCase();
    const prevLvl = Number(levels[levelKey] || 0) || 0;
    if (lvl > prevLvl) {
      const label = category === "Principal"
        ? (scope === "Personal" ? "personal Total Principal" : "combined Personal & Team Principal")
        : (scope === "Personal" ? "personal Gold Holdings" : "combined Personal & Team Gold Holdings");
      milestones.push({
        scope,
        category,
        milestoneAmount: lvl,
        actualAmount,
        title: `${scope} ${category} Milestone!`,
        message: `Congratulations! Your ${label} has crossed ₹${lvl.toLocaleString("en-IN")}!`
      });
    } else if (lvl < prevLvl) {
      drops[levelKey] = lvl;
    }
  };

  checkMilestone("Personal", "Principal", selfPrincipal, principalStep);
  if (isPrivileged && teamPrincipal > selfPrincipal) {
    checkMilestone("Team", "Principal", teamPrincipal, principalStep);
  }
  checkMilestone("Personal", "Gold", selfGold, goldStep);
  if (isPrivileged && teamGold > selfGold) {
    checkMilestone("Team", "Gold", teamGold, goldStep);
  }

  if (Object.keys(drops).length) withScriptLock(() => backendServices.userMilestones(session.email, current => {
    for (const key of Object.keys(drops)) if (current[key] === levels[key]) current[key] = drops[key];
    return true;
  }));
  return JSON.stringify({ milestones });
}

/**
* Records a milestone banner as dismissed by the user so it is not shown again until the next milestone.
*/
function acknowledgeLoginMilestone(authToken, scope, category, milestoneAmount) {
  const session = requireAuthSession(authToken);
  if (!session) return false;
  const cleanScope = String(scope || "").trim().toLowerCase();
  const cleanCat = String(category || "").trim().toLowerCase();
  const lvl = Number(milestoneAmount) || 0;
  if (!["personal", "team"].includes(cleanScope) || !["principal", "gold"].includes(cleanCat) || lvl <= 0) {
    return false;
  }
  if (!Number.isFinite(lvl)) return false;
  const key = cleanScope + "_" + cleanCat;
  return withScriptLock(() => !!backendServices.userMilestones(session.email, levels => {
    if (lvl <= Number(levels[key] || 0)) return false;
    levels[key] = lvl;
    return true;
  }));
}

/**
* Checks whether total user count exceeds maxSafeUsers in App Details and notifies all active managers on a shared thread.
*/
function checkMaxSafeUsersScheduled(event) {
  if (backendServices.isClockTriggerEvent(event)) {
    return backendServices.checkMaxSafeUsers();
  }
}

backendServices.checkMaxSafeUsers = function checkMaxSafeUsers() {
  try {
    const settings = backendServices.getAppDetailsConfig() || {};
    const key = Object.keys(settings).find(k => k.toLowerCase() === "maxsafeusers");
    if (!key || !(Number(settings[key]) > 0)) return "Skipped - maxSafeUsers not configured.";
    const maxSafe = getDynamicIntConfig("maxSafeUsers");
    const allUsers = backendServices.getAllUsersSheetData();
    const userCount = Math.max(0, (allUsers ? allUsers.length : 0) - 1);
    if (userCount <= maxSafe) return "OK - User count within limit.";
    const allMgrs = backendServices.getAllActiveManagerEmails();
    if (!allMgrs.length) return "Skipped - No active managers.";
    const mgrTarget = allMgrs.join(",");
    const body = `
      <p>The total number of users in <strong>${escapeHtml(getDynamicAppTitle())}</strong> has exceeded the configured <code>maxSafeUsers</code> threshold.</p>
      <ul style="list-style:none;padding:0;text-align:center;width:100%;">
        <li><strong>Current Users:</strong> ${userCount}</li>
        <li><strong>Max Safe Users:</strong> ${maxSafe}</li>
      </ul>
    `;
    const delivered = backendServices.sendMail("User Capacity Alert", mgrTarget, body, null, null, false, null, {
      replyToAllManagers: true,
      managerRecipientsOnly: true,
      threadKey: "max_safe_users_alert"
    });
    return delivered === false ? "Error: Capacity alert failed." : "Alert sent.";
  } catch (err) {
    return "Error: " + (err.message || err);
  }
};

/**
* Asynchronously propagates updated NonAuctionId across NonAuctionChits and Parties.
*/
backendServices.syncChitSummaryFromNonAuction = function syncChitSummaryFromNonAuction(task) {
  if (!task || !Array.isArray(task.parties) || !task.parties.length) return;
  withScriptLock(() => {
    const chitRows = backendServices.readDecryptedFinTab(FIN_TABS.CHIT).rows.map((r) => r.slice());
    const currTermByParty = new Map(task.currTermByParty || []);
    const visibleTermsByParty = new Map((task.visibleTermsByParty || []).map(([pid, arr]) => [pid, new Set(arr)]));
    const ledgerAmtByPartyTerm = new Map((task.ledgerAmtByPartyTerm || []).map(([pid, entries]) => [pid, new Map(entries)]));
    const updatedTerms = new Map((task.updatedTerms || []).map(({ term, value }) => [term, value]));
    let chitChanged = false;

    task.parties.forEach(({ id: pid, name: pName }) => {
      const currTerm = currTermByParty.get(pid) || 0;
      const visSet = visibleTermsByParty.get(pid) || new Set();
      const termAmtMap = ledgerAmtByPartyTerm.get(pid) || new Map();
      const cRow = backendServices.matchParty(chitRows,pid,pName);
      if (!cRow) return;
      const maxNeeded = Math.max(23, 3 + (task.hasTotalTerms ? Number(task.nextTotalTerms || 0) : 0));
      while (cRow.length < maxNeeded) cRow.push("");
      if (task.hasChitValue) { cRow[2] = Number(task.chitValue) || 0; chitChanged = true; }
      updatedTerms.forEach((val, term) => {
        if (visSet.has(term)) {
          const syncedAmt = termAmtMap.get(term);
          const nextVal = (syncedAmt !== "" && syncedAmt !== null && syncedAmt !== undefined) ? Number(syncedAmt) : "";
          if (cRow[3 + (term - 1)] !== nextVal) {
            cRow[3 + (term - 1)] = nextVal;
            chitChanged = true;
          }
        } else if (currTerm <= 0 || term < currTerm) {
          cRow[3 + (term - 1)] = val;
          chitChanged = true;
        }
      });
      if (task.hasTotalTerms) {
        for (let idx = 3 + Number(task.nextTotalTerms || 0); idx < cRow.length; idx++) {
          if (cRow[idx] !== "") { cRow[idx] = ""; chitChanged = true; }
        }
      }
    });
    if (chitChanged) backendServices.writeFinTabRows(FIN_TABS.CHIT, chitRows);
  });
};

backendServices.sendNonAuctionUpdateEmails = function sendNonAuctionUpdateEmails(task) {
  if (!task || !Array.isArray(task.partyOwners) || !task.partyOwners.length) return;
  const allUsers = backendServices.getAllUsersSheetData();
  const cols = allUsers && allUsers.length ? getUsersColumnIndices(allUsers[0] || []) : null;
  const userByEmail = new Map();
  if (cols && allUsers.length > 1) {
    for (let i = 1; i < allUsers.length; i++) {
      const r = allUsers[i];
      const em = extractCleanEmail(r[cols.emailCol]) || String(r[cols.emailCol] || "").trim().toLowerCase();
      if (em) userByEmail.set(em, r);
    }
  }
  const byOwner = new Map();
  task.partyOwners.forEach(({ partyName, ownerEmail }) => {
    const cleanEm = extractCleanEmail(ownerEmail) || String(ownerEmail || "").trim().toLowerCase();
    if (!cleanEm) return;
    if (!byOwner.has(cleanEm)) byOwner.set(cleanEm, new Set());
    if (partyName) byOwner.get(cleanEm).add(partyName);
  });

  const changesList = [];
  if (task.hasChitValue) changesList.push(`<li><strong>Chit Value:</strong> ₹${Number(task.chitValue || 0).toLocaleString("en-IN")}</li>`);
  if (task.hasComm) changesList.push(`<li><strong>Commission %:</strong> ${escapeHtml(String(task.commissionPercentage ?? ""))}%</li>`);
  if (task.hasTotalTerms) changesList.push(`<li><strong>Total Chit Terms:</strong> ${escapeHtml(String(task.totalTerms ?? ""))}</li>`);
  if (Array.isArray(task.updatedTerms) && task.updatedTerms.length) {
    const termStr = task.updatedTerms.map(({ term, value }) => `Term ${term}: ₹${Number(value || 0).toLocaleString("en-IN")}`).join(", ");
    changesList.push(`<li><strong>Updated Term(s):</strong> ${escapeHtml(termStr)}</li>`);
  }
  const actorName = backendServices.getUserNameByEmail(task.actorEmail) || "Manager";
  const allActiveMgrs = backendServices.getAllActiveManagerEmails();

  byOwner.forEach((sheetSet, ownerEmail) => {
    const uRow = userByEmail.get(ownerEmail);
    const isActive = uRow && cols && String(uRow[cols.statusCol] || "").trim().toLowerCase() === "active";
    const ownerName = uRow && cols ? (String(uRow[cols.nameCol] || "").split("(")[0].trim() || ownerEmail) : ownerEmail;
    const assignedMgrs = (uRow && cols && cols.managersCol >= 0)
      ? backendServices.parseUserManagers(uRow[cols.managersCol]).filter((m) => allActiveMgrs.includes(m))
      : [];
    const mgrRecipients = assignedMgrs.length ? assignedMgrs : allActiveMgrs;
    const replyToMgr = mgrRecipients[0] || extractCleanEmail(task.actorEmail) || "";
    const toEmail = isActive ? ownerEmail : mgrRecipients.join(",");
    const ccEmail = isActive ? mgrRecipients.join(",") : null;
    if (!toEmail) return;

    const bodyHtml = `<div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; width:100%; color: #1e293b;">
      <p>Hello ${escapeHtml(isActive ? ownerName : "Manager")},</p>
      <p>The Non-Auction Chit <strong>${escapeHtml(task.organiser || "")}</strong> has been updated by <strong>${escapeHtml(actorName)}</strong> for sheet(s): <strong>${escapeHtml([...sheetSet].join(", "))}</strong>.</p>
      ${changesList.length ? `<ul style="list-style:none;padding:0;text-align:center;width:100%;">${changesList.join("")}</ul>` : ""}
      ${!isActive ? `<p style="color:#64748b; font-size:12.5px;">Note: Owner <strong>${escapeHtml(ownerName)}</strong> is currently inactive, so this notice was routed to their manager.</p>` : ""}
    </div>`;

    backendServices.sendMail("Non-Auction Chit Update", toEmail, bodyHtml, null, ccEmail, false, replyToMgr, { replyToAccount: replyToMgr });
  });
};

backendServices.syncNonAuctionIdReferences = function syncNonAuctionIdReferences(task) {
  if (!task || !task.oldId) return;
  withScriptLock(() => {
    const nonAucTab = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION);
    const nonAucRows = nonAucTab.rows.map((r) => r.slice());
    const partiesTab = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES);
    const partiesRows = partiesTab.rows.map((r) => r.slice());

    let resolvedNewId = String(task.newId || "").trim();
    const oldId = String(task.oldId || "").trim();
    let naChanged = false;

    const naIdx = nonAucRows.findIndex((r) => {
      const nc = backendServices.nonAucCols(r, nonAucTab.headers);
      const id = nc.id >= 0 ? String(r[nc.id] || "").trim() : "";
      return id === oldId || (resolvedNewId && id === resolvedNewId);
    });
    if (naIdx >= 0) {
      const targetRow = nonAucRows[naIdx];
      const nc = backendServices.nonAucCols(targetRow, nonAucTab.headers);
      const effVal = Number(task.chitValue || targetRow[nc.chitValue]) || 0;
      const effTerms = Math.max(1, Number(task.totalTerms) || (targetRow.length - nc.termOffset) || 20);
      if (!resolvedNewId) {
        resolvedNewId = backendServices.generateNonAuctionId(
          String(targetRow[nc.organiser] || task.organiser || "").trim(),
          effTerms,
          effVal,
          nonAucRows.filter((_, idx) => idx !== naIdx),
          nonAucTab.headers
        );
      }
      if (nc.id >= 0 && String(targetRow[nc.id] || "").trim() !== resolvedNewId) {
        targetRow[nc.id] = resolvedNewId;
        naChanged = true;
      }
    }
    if (!resolvedNewId) return;

    let partiesChanged = false;
    partiesRows.forEach((p) => {
      const pc = backendServices.partyCols(p);
      if (pc.nonAuctionId >= 0 && String(p[pc.nonAuctionId] || "").trim() === oldId) {
        p[pc.nonAuctionId] = resolvedNewId;
        if (task.totalTerms && pc.totalChitTerms >= 0) p[pc.totalChitTerms] = Math.floor(Number(task.totalTerms));
        partiesChanged = true;
      }
    });

    if (naChanged) backendServices.writeFinTabRows(FIN_TABS.NON_AUCTION, nonAucRows, {id:resolvedNewId,oldId,fields:{}});
    if (partiesChanged) backendServices.writeFinTabRows(FIN_TABS.PARTIES, partiesRows);
  });
};

/**
* Returns all Active user emails from the Users sheet (excluding the system account).
*/
backendServices.getAllActiveUserEmails = function getAllActiveUserEmails() {
  try {
    const allUsers = backendServices.getAllUsersSheetData();
    if (!allUsers || allUsers.length <= 1) return [];
    const cols = getUsersColumnIndices(allUsers[0] || []);
    return [...new Set(
      allUsers.slice(1)
        .filter((r) => String(r[cols.statusCol] || "").trim().toLowerCase() === "active")
        .map((r) => (extractCleanEmail(r[cols.emailCol]) || String(r[cols.emailCol] || "")).trim().toLowerCase())
        .filter(Boolean)
    )];
  } catch (e) {
    return [];
  }
};