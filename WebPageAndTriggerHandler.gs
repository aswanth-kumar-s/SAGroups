/**
 * SA Groups — Core Backend & Web App RPC Handler
 * Purpose: Authentication, encrypted Google Sheets persistence, Finance/Chit/Non-Auction
 *          ledger engine, Gold, Events, Plan My Day tasks, User lifecycle, and Security guards.
 * Created: 2025-01-01 | By: Ashok Aswanth
 * Last Modified: 2026-12-28 | By: Ashok Aswanth
 * Version: V1.0
 * Version History:
 *   - V1.0 (2026-12-28, Ashok Aswanth): Production-ready release with Manager Portal isolation,
 *     Non-Auction validation, App Details Delete/Validation, Finance propagation, and security hardening.
 */
// ============================================================================
// SECTION 0: GLOBAL CONFIGURATION & CONSTANTS
// ============================================================================

// Object methods are internal to Apps Script. Top-level functions are browser or trigger entry points.
const backendServices = {};
let executionCache = {};
let scriptLockHeld = false;
let notificationWorkerRunning = false;
let manualTriggerAudience = null;

const SESSION_TTL_SECONDS = 21600;
const USER_LIFECYCLE_SUBJECT = "User Account Update";
const PIN_RESET_SUBJECT = "PIN Reset";
let qaOutbox = null;
const QA_MAILBOXES = new Set(["qa.member@example.com", "qa.manager@example.com", "qa.other.member@example.com", "qa.other.mgr@example.com", "qa.inactive@example.com", "new.qa.user@example.com", "visitor@example.com"]);
const PLAN_MY_DAY_TASK_SUBJECT = "[Plan My Day] Task Notification";

const SYSTEM_SHEET_NAMES = ["users", "app details", "gold", "event", "transactions", "tasks", "otp history", "forgot password history", "feedback"];

// --- 1.1 CORE INFRASTRUCTURE, SECURITY, CRYPTO, CACHE & SESSION AUTH ---

// ============================================================================
// SECTION 1: WEB APP METHODS (GROUPED BY FUNCTIONALITY)
// ============================================================================

/**
* Returns or initializes the per-deployment HMAC secret stored in ScriptProperties.
*/
backendServices.getHmacSecret = function getHmacSecret() {
  if (executionCache.hmacSecret) return executionCache.hmacSecret;
  const props = PropertiesService.getScriptProperties();
  const key = "APP_HMAC_SECRET";
  const existing = props.getProperty(key);
  if (existing) return (executionCache.hmacSecret = existing);

  return withScriptLock(() => {
    let secret = props.getProperty(key);
    if (!secret) {
      secret = Utilities.getUuid().replace(/-/g, "") + Utilities.getUuid().replace(/-/g, "");
      props.setProperty(key, secret);
    }
    return (executionCache.hmacSecret = secret);
  });
};

/**
* Computes lowercase hexadecimal SHA-256 digest for the given input string.
*/
function computeSha256Hex(input) {
  return Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, String(input || ""))
  .map((b) => ("0" + (b & 0xff).toString(16)).slice(-2))
  .join("");
}

/**
* Computes lowercase hexadecimal HMAC-SHA-256 signature for data using secret.
*/
function computeHmacSha256Hex(data, secret) {
  return Utilities.computeHmacSha256Signature(String(data || ""), String(secret || ""))
  .map((b) => ("0" + (b & 0xff).toString(16)).slice(-2))
  .join("");
}

/**
* Compares two strings in constant time to mitigate timing side-channel attacks.
*/
function constantTimeEquals(a, b) {
  const s1 = String(a || "");
  const s2 = String(b || "");
  let diff = s1.length ^ s2.length;
  const len = Math.max(s1.length, s2.length);
  for (let i = 0; i < len; i++) {
    diff |= (s1.charCodeAt(i) || 0) ^ (s2.charCodeAt(i) || 0);
  }
  return diff === 0;
}

/**
* Formats a Date or parseable date string in Asia/Kolkata timezone with fallback.
*/
function formatDateIST(dateVal, pattern = "yyyy-MM-dd") {
  if (!dateVal) return "";
  const d = dateVal instanceof Date ? dateVal : parseFlexibleDate(dateVal);
  if (!d || isNaN(d.getTime())) return String(dateVal);
  return Utilities.formatDate(d, "Asia/Kolkata", pattern);
}

/**
* Parses a Date object or common date string safely into a valid Date or null.
*/
function parseFlexibleDate(val) {
  if (!val) return null;
  if (val instanceof Date) return isNaN(val.getTime()) ? null : val;
  const parsed = new Date(val);
  return isNaN(parsed.getTime()) ? null : parsed;
}

/**
* Returns true when the given date string/object represents a calendar date after today in IST.
*/
function isFutureDateStringIST(val) {
  if (!val) return false;
  const isoMatch = String(val).trim().match(/^(\d{4})-(\d{2})-(\d{2})/);
  const todayIST = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
  if (isoMatch) {
    return `${isoMatch[1]}-${isoMatch[2]}-${isoMatch[3]}` > todayIST;
  }
  const parsed = parseFlexibleDate(val);
  if (!parsed) return false;
  const parsedIST = Utilities.formatDate(parsed, "Asia/Kolkata", "yyyy-MM-dd");
  return parsedIST > todayIST;
}

/**
* Neutralizes leading spreadsheet formula characters to prevent formula injection.
*/
function sanitizeSheetInput(val) {
  if (val === null || val === undefined) return "";
  if (typeof val === "number" || typeof val === "boolean" || val instanceof Date) return val;
  const str = String(val);
  return /^[=+\-@\t\r]/.test(str) ? "'" + str : str;
}

/**
* Executes a callback under a short-lived script lock to prevent concurrent sheet corruption.
*/
function withScriptLock(fn, waitMs = 1200) {
  if (scriptLockHeld) return fn();
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(waitMs)) {
    throw new Error("System is busy processing another request. Please try again.");
  }
  try {
    scriptLockHeld = true;
    return fn();
  } finally {
    scriptLockHeld = false;
    lock.releaseLock();
  }
}

/**
* Enforces sliding-window rate limits in ScriptCache and returns whether request is allowed.
*/
function checkRateLimit_(bucket, key, maxAttempts, windowSeconds) {
  const cleanKey = "rl_" + bucket + "_" + computeSha256Hex(String(key || "").toLowerCase().trim()).slice(0, 32);
  try {
    const cache = CacheService.getScriptCache();
    const raw = cache.get(cleanKey);
    const count = raw ? parseInt(raw, 10) || 0 : 0;
    if (count >= maxAttempts) return { allowed: false, count: count };
    cache.put(cleanKey, String(count + 1), windowSeconds);
    return { allowed: true, count: count + 1 };
  } catch (e) {
    return { allowed: true, count: 0 };
  }
}

/**
* Clears a rate-limit counter upon successful authentication or verification.
*/
function clearRateLimit_(bucket, key) {
  try {
    const cleanKey = "rl_" + bucket + "_" + computeSha256Hex(String(key || "").toLowerCase().trim()).slice(0, 32);
    CacheService.getScriptCache().remove(cleanKey);
  } catch (e) {}
}

/**
* Issues a signed session token and replaces the account's previous session.
*/
backendServices.createAuthSession = function createAuthSession(email, role, name) {
  const cleanEmail = extractCleanEmail(email);
  const now = Date.now();
  const jti = Utilities.getUuid().replace(/-/g, "");
  const payload = {
    e: cleanEmail,
    r: String(role || "User").trim(),
    n: String(name || "").trim(),
    iat: now,
    exp: now + SESSION_TTL_SECONDS * 1000,
    jti: jti,
  };
  const payloadB64 = Utilities.base64EncodeWebSafe(JSON.stringify(payload));
  const sig = computeHmacSha256Hex(payloadB64, backendServices.getHmacSecret());
  const sessionKey = "active_session_" + computeSha256Hex(cleanEmail);
  withScriptLock(() => PropertiesService.getScriptProperties().setProperty(sessionKey, jti));
  return payloadB64 + "." + sig;
};

/**
 * Reads a valid signed token and checks that it is the account's current session.
*/
backendServices.getCurrentSessionIdentity = function getCurrentSessionIdentity(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.trim().split(".");
  if (parts.length !== 2) return null;
  const [payloadB64, sig] = parts;
  if (!payloadB64 || !sig) return null;

  const expectedSig = computeHmacSha256Hex(payloadB64, backendServices.getHmacSecret());
  if (!constantTimeEquals(sig, expectedSig)) return null;

  let payload;
  try {
    const json = Utilities.newBlob(Utilities.base64DecodeWebSafe(payloadB64)).getDataAsString();
    payload = JSON.parse(json);
  } catch (e) {
    return null;
  }
  if (!payload || !payload.e || !payload.jti || !payload.exp || Date.now() > Number(payload.exp)) {
    return null;
  }
  const cleanEmail = extractCleanEmail(payload.e);
  if (!cleanEmail) return null;
  const emailKey = computeSha256Hex(cleanEmail);
  const props = PropertiesService.getScriptProperties();
  const sessionKey = "active_session_" + emailKey;
  if (props.getProperty(sessionKey) !== payload.jti) return null;
  const movedAt = Number(props.getProperty("email_moved_" + emailKey)) || 0;
  if (movedAt && Number(payload.iat || 0) <= movedAt) return null;
  return { email: cleanEmail, jti: payload.jti, sessionKey };
};

backendServices.verifyAuthSession = function verifyAuthSession(token) {
  const identity = backendServices.getCurrentSessionIdentity(token);
  if (!identity) return null;
  const cleanEmail = identity.email;
  const allUsersFull = backendServices.getAllUsersSheetData();
  if (!allUsersFull || allUsersFull.length <= 1) return null;
  const cols = getUsersColumnIndices(allUsersFull[0] || []);
  const allUsers = allUsersFull.slice(1);
  const userRow = allUsers.find(
  (r) => extractCleanEmail(r[cols.emailCol]) === cleanEmail && !r[cols.sharedInternalEmailCol] &&
    (backendServices.isActiveAccount(r[cols.statusCol]) || backendServices.isPendingModuleApproval(r[cols.statusCol]))
  );
  if (!userRow) return null;

  const liveRole = String(userRow[cols.roleCol] || "User").trim();
  return {
    email: cleanEmail,
    role: liveRole,
    roleLower: liveRole.toLowerCase(),
    name: String(userRow[cols.nameCol] || "").trim(),
    jti: identity.jti,
  };
};

/**
* Extracts and validates a session from token string or payload object and checks role requirements.
*/
function requireAuthSession(tokenOrObj, options = {}) {
  let token = "";
  if (typeof tokenOrObj === "string") {
    token = tokenOrObj;
  } else if (tokenOrObj && typeof tokenOrObj === "object") {
    token = tokenOrObj.sessionToken || tokenOrObj.authToken || "";
  }
  const session = backendServices.verifyAuthSession(token);
  if (!session) return null;
  if (options.requireAdmin && session.roleLower !== "admin") return null;
  if (options.requirePrivileged && session.roleLower !== "admin" && session.roleLower !== "manager") return null;
  return session;
}

/**
* Revokes the current session while preserving a replacement issued by a concurrent login.
*/
backendServices.revokeAuthSession = function revokeAuthSession(token) {
  const identity = backendServices.getCurrentSessionIdentity(token);
  if (!identity) return false;
  return withScriptLock(() => {
    const props = PropertiesService.getScriptProperties();
    if (props.getProperty(identity.sessionKey) !== identity.jti) return;
    props.deleteProperty(identity.sessionKey);
    const userProps = PropertiesService.getUserProperties();
    if (extractCleanEmail(userProps.getProperty("activeUserEmail")) === identity.email) {
      userProps.deleteProperty("activeUserEmail");
      userProps.deleteProperty("userRole");
      userProps.deleteProperty("userRoleIsUser");
    }
    return true;
  });
};

/**
* Creates a short-lived HMAC-signed action token for email approvals or closed account reopens.
*/
backendServices.signActionToken = function signActionToken(purpose, subject, ttlSeconds = 3600) {
  const exp = Date.now() + ttlSeconds * 1000;
  const cleanSubj = String(subject || "").trim().toLowerCase();
  const sig = computeHmacSha256Hex(`${purpose}|${cleanSubj}|${exp}`, backendServices.getHmacSecret());
  return `${exp}.${sig}`;
};

/**
* Validates a short-lived HMAC-signed action token against purpose, subject, and expiration.
*/
backendServices.verifyActionToken = function verifyActionToken(purpose, subject, tokenStr) {
  if (!tokenStr || typeof tokenStr !== "string") return false;
  const parts = tokenStr.trim().split(".");
  if (parts.length !== 2) return false;
  const exp = Number(parts[0]);
  const sig = parts[1];
  if (!exp || Date.now() > exp || !sig) return false;
  const cleanSubj = String(subject || "").trim().toLowerCase();
  const expectedSig = computeHmacSha256Hex(`${purpose}|${cleanSubj}|${exp}`, backendServices.getHmacSecret());
  return constantTimeEquals(sig, expectedSig);
};

/**
* Normalizes boolean/Yes/No sheet flag strings.
*/
function isTruthyUserFlag(val) {
  const s = String(val === undefined || val === null ? "" : val).trim().toLowerCase();
  return s === "yes" || s === "true" || s === "1";
}

/**
/**
* Parses comma/semicolon-separated manager emails from the Users Managers column.
*/
backendServices.parseUserManagers = function parseUserManagers(rawVal) {
  if (!rawVal) return [];
  if (typeof rawVal === "string" && rawVal.trim().startsWith("[")) {
    try { rawVal = JSON.parse(rawVal); } catch (err) {}
  }
  const tokens = Array.isArray(rawVal) ? rawVal : String(rawVal).split(/[;,|\n]+/);
  const seen = new Set();
  const out = [];
  tokens.forEach((tok) => {
    const clean = (extractCleanEmail(tok) || String(tok || "").trim()).toLowerCase();
    if (!clean || clean === "yes" || clean === "no" || clean === "none" || clean === "-") return;
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  });
  return out;
};

/**
* Returns the active Manager emails assigned to a user.
*/
backendServices.getUserManagers = function getUserManagers(emailOrName) {
  if (!emailOrName) return [];
  try {
    const found = backendServices.findUserRowByIdentifier(emailOrName);
    if (!found || !found.row) return [];
    const mCol = found.cols.managersCol !== undefined ? found.cols.managersCol : found.cols.managerViewCol;
    const assigned = backendServices.parseUserManagers(found.row[mCol]);
    if (assigned.length === 0) return [];
    const activeMgrSet = new Set(backendServices.getAllActiveManagerEmails());
    return assigned.filter((em) => activeMgrSet.has(em));
  } catch (e) {
    return [];
  }
};

/**
* Returns a Set of lowercase emails belonging to the given manager's team (including the manager itself).
*/
backendServices.getManagerTeamEmailsSet = function getManagerTeamEmailsSet(managerEmail) {
  const cleanMgr = (extractCleanEmail(managerEmail) || String(managerEmail || "")).trim().toLowerCase();
  if (!cleanMgr) return new Set();
  const allUsers = backendServices.getAllUsersSheetData();
  if (!allUsers || allUsers.length <= 1) return new Set([cleanMgr]);
  const cols = getUsersColumnIndices(allUsers[0] || []);
  const mCol = cols.managersCol !== undefined ? cols.managersCol : cols.managerViewCol;
  const members = allUsers.slice(1)
    .filter((r) => backendServices.parseUserManagers(r[mCol]).includes(cleanMgr))
    .map((r) => (extractCleanEmail(r[cols.emailCol]) || String(r[cols.emailCol] || "")).trim().toLowerCase())
    .filter(Boolean);
  return new Set([cleanMgr, ...members]);
};

/**
* Removes an inactivated or demoted manager's email from all other users' Managers lists.
*/
backendServices.removeManagerFromAllUsers = function removeManagerFromAllUsers(managerEmail) {
  const cleanMgr = (extractCleanEmail(managerEmail) || String(managerEmail || "")).trim().toLowerCase();
  if (!cleanMgr) return;
  try {
    const usersSheet = backendServices.getUsersSheet();
    const allUsers = backendServices.decryptUsersMatrix(usersSheet.getDataRange().getValues());
    if (!allUsers || allUsers.length <= 1) return;
    const cols = getUsersColumnIndices(allUsers[0] || []);
    const mCol = cols.managersCol !== undefined ? cols.managersCol : cols.managerViewCol;
    let changed = false;
    for (let i = 1; i < allUsers.length; i++) {
      const existing = backendServices.parseUserManagers(allUsers[i][mCol]);
      if (existing.includes(cleanMgr)) {
        const filtered = existing.filter((em) => em !== cleanMgr);
        const val = filtered.join(", ");
        usersSheet.getRange(i + 1, mCol + 1).setValue(val ? backendServices.encryptValue(val) : "");
        changed = true;
      }
    }
    if (changed) {
      executionCache.allUsersSheetData = null;
      invalidateSummaryCache_();
    }
  } catch (e) {}
};

/**
* Detects XSS, script tags, formula injection, and prototype/SQL probes in user-supplied input.
*/
function isSuspiciousInputPayload(val) {
  if (val === null || val === undefined) return false;
  const s = String(val);
  if (!s.trim()) return false;
  const patterns = [
    /<\s*script\b/i,
    /<\/\s*script\s*>/i,
    /javascript\s*:/i,
    /vbscript\s*:/i,
    /data\s*:\s*text\/html/i,
    /\bon(error|load|click|mouseover|focus|blur|submit|change|input)\s*=/i,
    /<\s*(iframe|svg|object|embed|meta|link|base|form)\b/i,
    /\b(eval|Function)\s*\(/i,
    /\bdocument\.(cookie|write|location)\b/i,
    /\bwindow\.location\b/i,
    /__proto__|constructor\.prototype/i,
    /^\s*[=+\-@]\s*(IMPORTXML|IMPORTHTML|IMPORTRANGE|IMPORTDATA|HYPERLINK|CMD|SYSTEM|EXEC|SHELL|QUERY)\s*\(/i,
    /(\bUNION\s+SELECT\b|\bDROP\s+TABLE\b|;\s*DELETE\s+FROM\b)/i
  ];
  return patterns.some((rx) => rx.test(s));
}

/**
* Recursively inspects an object, array, or string for malicious input patterns.
*/
function findSuspiciousField(inputVal, pathPrefix = "input") {
  if (inputVal === null || inputVal === undefined) return null;
  if (typeof inputVal === "string") {
    return isSuspiciousInputPayload(inputVal) ? { field: pathPrefix, value: inputVal.slice(0, 200) } : null;
  }
  if (Array.isArray(inputVal)) {
    for (let i = 0; i < inputVal.length; i++) {
      const hit = findSuspiciousField(inputVal[i], `${pathPrefix}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  if (typeof inputVal === "object") {
    const keys = Object.keys(inputVal);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (k === "sessionToken" || k === "authToken") continue;
      if (k === "__proto__" || k === "constructor" || k === "prototype") {
        return { field: `${pathPrefix}.${k}`, value: k };
      }
      const hit = findSuspiciousField(inputVal[k], `${pathPrefix}.${k}`);
      if (hit) return hit;
    }
  }
  return null;
}

/**
* Logs an operational/runtime error and sends a group notification email (rate-limited).
*/
function reportRuntimeError(source, errorMsg, actorEmail, requestDetails) {
  const cleanSource = String(source || "Application").trim();
  const cleanErr = String(errorMsg || "Unknown error").trim();
  const cleanActor = String(actorEmail || "Unknown").trim();
  const cleanReq = String(requestDetails || cleanSource).trim();
  try {
    const rl = checkRateLimit_("runtime_err", cleanSource + "|" + cleanErr.slice(0, 60), 3, 300);
    if (!rl.allowed) return;
    const mgrs = backendServices.getAllActiveManagerEmails();
    if (mgrs.length === 0) return;
    const mgrTarget = mgrs.join(",");
    const appTitle = getDynamicAppTitle();
    const ts = Utilities.formatDate(new Date(), "Asia/Kolkata", "dd MMM yyyy, hh:mm:ss a");
    const body = `
      <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; color: #1e293b; max-width: 600px; margin: 0 auto; padding: 20px;">
        <h3 style="margin-top: 0; color: #dc2626;">Runtime Error Alert - ${escapeHtml(appTitle)}</h3>
        <table style="width: 100%; border-collapse: collapse; font-size: 13.5px; margin: 14px 0;">
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: 700; width: 32%;">Time</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(ts)}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: 700;">Actor</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(cleanActor)}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: 700;">Request / Source</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(cleanReq)}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: 700; color: #dc2626;">Error</td><td style="padding: 8px; border: 1px solid #e2e8f0; color: #dc2626;">${escapeHtml(cleanErr)}</td></tr>
        </table>
      </div>
    `;
    backendServices.sendMail("System Error Alert", mgrTarget, body, null, null, false, mgrTarget, null);
  } catch (mailErr) {}
}

/**
* Client-callable endpoint to log and email runtime/load errors to the group.
*/
function logAndNotifyClientError(source, errorMsg, requestDetails, authToken) {
  const session = authToken ? backendServices.verifyAuthSession(authToken) : null;
  const actor = session ? session.email : "Unauthenticated / Client";
  const rl = checkRateLimit_("client_err", actor, 10, 300);
  if (!rl.allowed) return false;
  const safeSource = String(source || "").slice(0, 120);
  const safeMsg = String(errorMsg || "").slice(0, 1000);
  const safeReq = String(requestDetails || "").slice(0, 1000);
  reportRuntimeError(safeSource, safeMsg, actor, safeReq);
  return true;
}

/**
* Validates input payload and locks the app if malicious injection is detected.
*/
function checkAndBlockMaliciousInput(payload, source, actorEmail) {
  const hit = findSuspiciousField(payload, source || "payload");
  if (!hit) return false;
  backendServices.triggerEmergencyMaintenanceLock(`Malicious input detected in ${hit.field}`, actorEmail || "Unknown", source, hit.value);
  return true;
}

/**
* Checks whether a manager is permitted to view data for the given owner (via assigned Managers list).
*/
function canManagerViewUserData(ownerEmailOrName, managerEmail) {
  if (!ownerEmailOrName) return false;
  const cleanMgr = extractCleanEmail(managerEmail) || String(managerEmail || "").trim().toLowerCase();
  const role = backendServices.getUserRole(cleanMgr);
  if (role === "admin") return true;
  if (role !== "manager") return false;
  try {
    const ownerClean = extractCleanEmail(ownerEmailOrName) || String(ownerEmailOrName).trim().toLowerCase();
    if (ownerClean && cleanMgr && ownerClean === cleanMgr) return true;
    const mgrs = backendServices.getUserManagers(ownerEmailOrName);
    return mgrs.includes(cleanMgr);
  } catch (e) {
    return false;
  }
}

/**
* Checks whether caller can view a specific sheet or record based on role and Column J permissions.
*/
function canCallerAccessRecord(ownerEmailOrName, callerEmail) {
  const cleanCaller = callerEmail && String(callerEmail).includes("@")
  ? extractCleanEmail(callerEmail)
  : backendServices.getActiveOrLoggedInEmail(callerEmail);
  if (!cleanCaller) return false;
  const role = backendServices.getUserRole(cleanCaller);
  if (role === "admin") return true;
  const cleanTarget = extractCleanEmail(ownerEmailOrName) || String(ownerEmailOrName).trim().toLowerCase();
  const cleanName = String(ownerEmailOrName).split("(")[0].trim().toLowerCase();
  const callerName = backendServices.getUserNameByEmail(cleanCaller).split("(")[0].trim().toLowerCase();
  const isSelf = (cleanTarget && cleanTarget === cleanCaller) ||
  (!cleanTarget.includes("@") && cleanName && callerName && cleanName === callerName);
  if (isSelf) return true;
  if (role === "manager") {
    return canManagerViewUserData(ownerEmailOrName, cleanCaller);
  }
  return false;
}

// 1. GLOBAL RUNTIME VARIABLES.
const date = new Date();
const monthNames = [
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
];
const omitSheets = ["closed", "omit"];
const tz = Session.getScriptTimeZone();

// Retrieves application logo as a base64 Data URL directly from Google Drive.

// APP DETAILS & DYNAMIC SYSTEM CONFIGURATION.

const USERS_SHEET_CANDIDATES = ["Users", "User", "Users Directory", "User Directory", "User Details"];

/**
* Finds a sheet in workbook by exact name first, then trimmed case-insensitive match.
*/
function findSheetByNames(wb, candidateSheetNames) {
  if (!wb || !Array.isArray(candidateSheetNames)) return null;
  for (let i = 0; i < candidateSheetNames.length; i++) {
    const exact = wb.getSheetByName(candidateSheetNames[i]);
    if (exact) return exact;
  }
  const sheets = wb.getSheets ? wb.getSheets() : [];
  for (let i = 0; i < candidateSheetNames.length; i++) {
    const target = String(candidateSheetNames[i] || "").trim().toLowerCase();
    for (let j = 0; j < sheets.length; j++) {
      const sName = String(sheets[j].getName() || "").trim().toLowerCase();
      if (sName === target) return sheets[j];
    }
  }
  return null;
}

/**
* Opens the first accessible Google Drive spreadsheet matching candidateNames and optional requiredSheetName.
*/
function openWorkbookByNames(candidateNames, requiredSheetName, requirePopulated = false) {
  if (!Array.isArray(candidateNames)) return null;
  const reqList = Array.isArray(requiredSheetName)
  ? requiredSheetName
  : (requiredSheetName ? [requiredSheetName] : []);
  let firstSheetOnly = null;
  let firstOpen = null;
  let opensCount = 0;
  const scanStartMs = Date.now();
  for (let i = 0; i < candidateNames.length; i++) {
    if (opensCount >= 2 || (Date.now() - scanStartMs) > 2500) break;
    try {
      const files = DriveApp.getFilesByName(candidateNames[i]);
      while (files.hasNext()) {
        if (opensCount >= 2 || (Date.now() - scanStartMs) > 2500) break;
        const file = files.next();
        if (file.isTrashed && file.isTrashed()) continue;
        opensCount++;
        const wb = SpreadsheetApp.open(file);
        if (!wb) continue;
        if (!reqList.length) return wb;
        const matchedSheet = reqList === APP_DETAILS_SHEET_CANDIDATES
          ? backendServices.findAppDetailsSheet(wb) : findSheetByNames(wb, reqList);
        if (matchedSheet) {
          if (!requirePopulated || matchedSheet.getLastRow() > 1) return wb;
          if (!firstSheetOnly) firstSheetOnly = wb;
        }
        if (!firstOpen) firstOpen = wb;
      }
    } catch (e) {}
  }
  return firstSheetOnly || (requirePopulated ? null : firstOpen);
}

/**
* Searches accessible Google Drive spreadsheets for a populated Users sheet when exact names/URLs miss.
*/
function discoverPopulatedUsersWorkbookInDrive() {
  try {
    const query = "mimeType = 'application/vnd.google-apps.spreadsheet' and trashed = false and (title contains 'Users' or title contains 'User' or title contains 'App Data' or title contains 'Contribution' or title contains 'FTH' or title contains 'FM')";
    const files = DriveApp.searchFiles(query);
    let checked = 0;
    const scanStartMs = Date.now();
    let emptyMatch = null;
    while (files.hasNext() && checked < 2 && (Date.now() - scanStartMs) <= 2500) {
      const file = files.next();
      checked++;
      try {
        const wb = SpreadsheetApp.open(file);
        const sheet = findSheetByNames(wb, USERS_SHEET_CANDIDATES);
        if (sheet) {
          if (sheet.getLastRow() > 1) {
            try {
              PropertiesService.getScriptProperties().setProperty("AUTO_DISCOVERED_USERS_SPREADSHEET_URL", wb.getUrl());
            } catch (pErr) {}
            return wb;
          }
          if (!emptyMatch) emptyMatch = wb;
        }
      } catch (openErr) {}
    }
    return emptyMatch;
  } catch (e) {
    return null;
  }
}

const APP_DETAILS_SHEET_CANDIDATES = [
  "App Details",
  "AppDetails",
  "App Config",
  "App Settings",
  "Application Details",
  "App Configuration",
  "AppConfiguration",
  "Application Configuration",
  "Config",
  "Settings"
];

backendServices.findAppDetailsSheet = function findAppDetailsSheet(workbook) {
  const first = findSheetByNames(workbook, APP_DETAILS_SHEET_CANDIDATES);
  if (!first || first.getLastRow() > 1 || !workbook.getSheets) return first;
  const aliases = new Set(APP_DETAILS_SHEET_CANDIDATES.map(name => name.toLowerCase()));
  return workbook.getSheets().find(sheet =>
    aliases.has(sheet.getName().trim().toLowerCase()) && sheet.getLastRow() > 1) || first;
};

/**
* Searches accessible Google Drive spreadsheets for a populated App Details sheet when exact names/URLs miss.
*/
function discoverPopulatedAppDetailsWorkbookInDrive() {
  try {
    const query = "mimeType = 'application/vnd.google-apps.spreadsheet' and trashed = false and (title contains 'App' or title contains 'Users' or title contains 'Config' or title contains 'FTH' or title contains 'FM')";
    const files = DriveApp.searchFiles(query);
    let checked = 0;
    const scanStartMs = Date.now();
    let emptyMatch = null;
    while (files.hasNext() && checked < 2 && (Date.now() - scanStartMs) <= 2500) {
      const file = files.next();
      checked++;
      try {
        const wb = SpreadsheetApp.open(file);
        const sheet = backendServices.findAppDetailsSheet(wb);
        if (sheet) {
          if (sheet.getLastRow() > 1) {
            try {
              PropertiesService.getScriptProperties().setProperty("AUTO_DISCOVERED_APP_DETAILS_SPREADSHEET_URL", wb.getUrl());
            } catch (pErr) {}
            return wb;
          }
          if (!emptyMatch) emptyMatch = wb;
        }
      } catch (openErr) {}
    }
    return emptyMatch;
  } catch (e) {
    return null;
  }
}

/**
* Returns the workbook containing the populated App Details configuration sheet, checking configured locations first.
*/
backendServices.getAppDetailsWorkbook = function getAppDetailsWorkbook() {
  if (executionCache.appDetailsWorkbook) return executionCache.appDetailsWorkbook;
  let emptyFallbackWb = null;
  try {
    const props = PropertiesService.getScriptProperties();
    const fastKeys = [
      "APP_DETAILS_SPREADSHEET_URL",
      "AUTO_DISCOVERED_APP_DETAILS_SPREADSHEET_URL",
      "AUTO_DISCOVERED_APP_DETAILS_URL"
    ];
    for (let i = 0; i < fastKeys.length; i++) {
      const u = props.getProperty(fastKeys[i]);
      if (!u || !String(u).trim()) continue;
      try {
        const wb = SpreadsheetApp.openByUrl(String(u).trim());
        const ad = backendServices.findAppDetailsSheet(wb);
        if (ad && ad.getLastRow() > 1) return (executionCache.appDetailsWorkbook = wb);
        if (ad && !emptyFallbackWb) emptyFallbackWb = wb;
      } catch (eFast) {}
    }
  } catch (eFastWrap) {}
  try {
    const uWb = executionCache.usersWorkbook || (executionCache.usersSheet && executionCache.usersSheet.getParent ? executionCache.usersSheet.getParent() : null);
    if (uWb) {
      const uAd = backendServices.findAppDetailsSheet(uWb);
      if (uAd && uAd.getLastRow() > 1) return (executionCache.appDetailsWorkbook = uWb);
      if (uAd && !emptyFallbackWb) emptyFallbackWb = uWb;
    }
  } catch (uErr) {}
  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    if (active) {
      const ad = backendServices.findAppDetailsSheet(active);
      if (ad) {
        if (ad.getLastRow() > 1) return (executionCache.appDetailsWorkbook = active);
        emptyFallbackWb = active;
      }
    }
  } catch (e) {}

  try {
    const props = PropertiesService.getScriptProperties();
    const urlKeys = [
      "BASE_APP_DATA_SPREADSHEET_URL",
      "APP_DATA_SPREADSHEET_URL",
      "USERS_SPREADSHEET_URL"
    ];
    for (let i = 0; i < urlKeys.length; i++) {
      const u = props.getProperty(urlKeys[i]);
      if (!u || !String(u).trim()) continue;
      try {
        const wb = SpreadsheetApp.openByUrl(String(u).trim());
        const ad = backendServices.findAppDetailsSheet(wb);
        if (ad) {
          if (ad.getLastRow() > 1) return (executionCache.appDetailsWorkbook = wb);
          if (!emptyFallbackWb) emptyFallbackWb = wb;
        }
      } catch (eU) {}
    }
  } catch (e2) {}

  const baseCandidates = [
    "FTH - Users",
    "FM - Users",
    "FTH - App Data",
    "App Data",
    "FTH - App Data and Other Contributions",
    "FTH - App Data & Other Contributions",
    "FTH - Finance",
    "FM - Finance"
  ];
  const saveAppDetailsUrl = (wb) => {
    try {
      if (wb && wb.getUrl) PropertiesService.getScriptProperties().setProperty("AUTO_DISCOVERED_APP_DETAILS_URL", wb.getUrl());
    } catch (pErr) {}
    return wb;
  };
  const populated = openWorkbookByNames(baseCandidates, APP_DETAILS_SHEET_CANDIDATES, true);
  if (populated) return (executionCache.appDetailsWorkbook = saveAppDetailsUrl(populated));

  const discovered = discoverPopulatedAppDetailsWorkbookInDrive();
  if (discovered) {
    const dAd = backendServices.findAppDetailsSheet(discovered);
    if (dAd && dAd.getLastRow() > 1) return (executionCache.appDetailsWorkbook = saveAppDetailsUrl(discovered));
    if (!emptyFallbackWb) emptyFallbackWb = discovered;
  }

  const byName = openWorkbookByNames(baseCandidates, APP_DETAILS_SHEET_CANDIDATES, false);
  if (byName) return (executionCache.appDetailsWorkbook = saveAppDetailsUrl(byName));
  if (emptyFallbackWb) return (executionCache.appDetailsWorkbook = saveAppDetailsUrl(emptyFallbackWb));
  return (executionCache.appDetailsWorkbook = backendServices.getBaseAppDataWorkbook());
};

/**
* Returns the base application spreadsheet containing Users and App Details.
*/
backendServices.getBaseAppDataWorkbook = function getBaseAppDataWorkbook() {
  if (executionCache.baseAppDataWorkbook) return executionCache.baseAppDataWorkbook;
  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    if (active) {
      const ad = backendServices.findAppDetailsSheet(active);
      const us = findSheetByNames(active, USERS_SHEET_CANDIDATES);
      if ((ad && ad.getLastRow() > 1) || (us && us.getLastRow() > 1)) {
        return (executionCache.baseAppDataWorkbook = active);
      }
    }
  } catch (e) {}
  try {
    const props = PropertiesService.getScriptProperties();
    const propUrl =
    props.getProperty("AUTO_DISCOVERED_BASE_APP_DATA_URL") ||
    props.getProperty("AUTO_DISCOVERED_APP_DETAILS_URL") ||
    props.getProperty("BASE_APP_DATA_SPREADSHEET_URL") ||
    props.getProperty("APP_DATA_SPREADSHEET_URL") ||
    props.getProperty("USERS_SPREADSHEET_URL");
    if (propUrl && String(propUrl).trim()) {
      return (executionCache.baseAppDataWorkbook = SpreadsheetApp.openByUrl(String(propUrl).trim()));
    }
  } catch (e2) {}
  const saveBaseWbUrl = (wb) => {
    try {
      if (wb && wb.getUrl) PropertiesService.getScriptProperties().setProperty("AUTO_DISCOVERED_BASE_APP_DATA_URL", wb.getUrl());
    } catch (pErr) {}
    return wb;
  };
  const baseCandidates = ["FTH - Users", "FM - Users", "FTH - App Data", "App Data", "FTH - Finance", "FM - Finance"];
  const populatedAppDetails = openWorkbookByNames(baseCandidates, APP_DETAILS_SHEET_CANDIDATES, true);
  if (populatedAppDetails) return (executionCache.baseAppDataWorkbook = saveBaseWbUrl(populatedAppDetails));
  const byAppDetails = openWorkbookByNames(baseCandidates, APP_DETAILS_SHEET_CANDIDATES, false);
  if (byAppDetails) return (executionCache.baseAppDataWorkbook = saveBaseWbUrl(byAppDetails));
  const byUsers = openWorkbookByNames(["FTH - Users", "FM - Users", "FTH - App Data", "Users"], USERS_SHEET_CANDIDATES, true);
  if (byUsers) return (executionCache.baseAppDataWorkbook = saveBaseWbUrl(byUsers));
  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    if (active) return (executionCache.baseAppDataWorkbook = active);
  } catch (e3) {}
  throw new Error("Unable to access base application spreadsheet. Bind script or set BASE_APP_DATA_SPREADSHEET_URL in Script Properties.");
};

/**
* Returns or creates the App Details configuration sheet from the populated App Details workbook.
*/
backendServices.getAppDetailsSheet = function getAppDetailsSheet() {
  if (executionCache.appDetailsSheet) return executionCache.appDetailsSheet;
  const wb = backendServices.getAppDetailsWorkbook();
  let sheet = backendServices.findAppDetailsSheet(wb);
  if (!sheet && wb) {
    sheet = wb.insertSheet("App Details");
    sheet.getRange(1, 1, 1, 3).setValues([["Key", "Description", "Value"]]);
    sheet.getRange(1, 1, 1, 3).setFontWeight("bold").setBackground("#f1f5f9");
  }
  if (wb) {
    try {
      const props = PropertiesService.getScriptProperties();
      if (!props.getProperty("AUTO_DISCOVERED_APP_DETAILS_URL") && wb.getUrl) {
        props.setProperty("AUTO_DISCOVERED_APP_DETAILS_URL", wb.getUrl());
      }
    } catch (pErr) {}
  }
  executionCache.appDetailsSheet = sheet;
  return sheet;
};

/**
* Returns the primary finance workbook spreadsheet with cached Drive lookup fallback.
*/
backendServices.getSpreadsheet = function getSpreadsheet() {
  if (executionCache.spreadsheet) return executionCache.spreadsheet;
  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    if (active) return (executionCache.spreadsheet = active);
  } catch (e) {}
  const byName = openWorkbookViaCacheOrDrive("wb_url_finance", ["FTH - Finance", "FM - Finance"], null);
  if (byName) return (executionCache.spreadsheet = byName);
  return (
  executionCache.spreadsheet ||
  (executionCache.spreadsheet = SpreadsheetApp.getActiveSpreadsheet())
  );
};

/**
* Executes invalidateFinCache_.
*/
backendServices.invalidateFinCache = function invalidateFinCache() {
  executionCache.finTabs = {};
  executionCache.workbook = null;
  invalidateSummaryCache_();
};

/**
* Returns the workbook hosting Users and operational data sheets.
*/
backendServices.getUsersWorkbook = function getUsersWorkbook() {
  if (executionCache.usersWorkbook) return executionCache.usersWorkbook;
  let emptyFallbackWb = null;
  const urlCandidates = [];
  try {
    const cfg = executionCache.appDetailsConfig || backendServices.getCachedAppDetailsConfigOnly();
    if (cfg) {
      [cfg.appDataAndOtherContributionsSpreadsheetUrl, cfg.appDataSpreadsheetUrl].forEach((u) => {
        if (u && String(u).trim() && urlCandidates.indexOf(String(u).trim()) === -1) urlCandidates.push(String(u).trim());
      });
    }
  } catch (e) {}
  try {
    const props = PropertiesService.getScriptProperties();
    ["USERS_SPREADSHEET_URL", "BASE_APP_DATA_SPREADSHEET_URL", "APP_DATA_SPREADSHEET_URL"].forEach((k) => {
      const u = props.getProperty(k);
      if (u && String(u).trim() && urlCandidates.indexOf(String(u).trim()) === -1) urlCandidates.push(String(u).trim());
    });
  } catch (eProp) {}

  for (let i = 0; i < urlCandidates.length; i++) {
    try {
      const wb = SpreadsheetApp.openByUrl(urlCandidates[i]);
      const sheet = findSheetByNames(wb, USERS_SHEET_CANDIDATES);
      if (sheet) {
        if (sheet.getLastRow() > 1) return (executionCache.usersWorkbook = wb);
        if (!emptyFallbackWb) emptyFallbackWb = wb;
      }
    } catch (eUrl) {}
  }

  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    const activeUsers = findSheetByNames(active, USERS_SHEET_CANDIDATES);
    if (activeUsers) {
      if (activeUsers.getLastRow() > 1) return (executionCache.usersWorkbook = active);
      if (!emptyFallbackWb) emptyFallbackWb = active;
    }
  } catch (eAct) {}

  const nameCandidates = [
    "FTH - Users",
    "FM - Users",
    "FTH - App Data",
    "App Data",
    "FTH - App Data and Other Contributions",
    "FTH - App Data & Other Contributions",
    "Users",
    "FTH - Finance",
    "FM - Finance",
  ];
  const driveUsersWb = openWorkbookByNames(nameCandidates, USERS_SHEET_CANDIDATES, true);
  if (driveUsersWb) return (executionCache.usersWorkbook = driveUsersWb);

  try {
    const cachedUrl = PropertiesService.getScriptProperties().getProperty("AUTO_DISCOVERED_USERS_SPREADSHEET_URL");
    if (cachedUrl && String(cachedUrl).trim()) {
      const cachedWb = SpreadsheetApp.openByUrl(String(cachedUrl).trim());
      const cachedSheet = findSheetByNames(cachedWb, USERS_SHEET_CANDIDATES);
      if (cachedSheet && cachedSheet.getLastRow() > 1) return (executionCache.usersWorkbook = cachedWb);
    }
  } catch (eCached) {}

  const discoveredWb = discoverPopulatedUsersWorkbookInDrive();
  if (discoveredWb) {
    const dSheet = findSheetByNames(discoveredWb, USERS_SHEET_CANDIDATES);
    if (dSheet && dSheet.getLastRow() > 1) return (executionCache.usersWorkbook = discoveredWb);
    if (!emptyFallbackWb) emptyFallbackWb = discoveredWb;
  }

  try {
    const baseWb = backendServices.getBaseAppDataWorkbook();
    if (baseWb && findSheetByNames(baseWb, USERS_SHEET_CANDIDATES)) return (executionCache.usersWorkbook = baseWb);
  } catch (eBase) {}

  if (emptyFallbackWb) return (executionCache.usersWorkbook = emptyFallbackWb);
  return (executionCache.usersWorkbook = backendServices.getBaseAppDataWorkbook());
};

/**
* Extracts a lowercase email address from raw or encrypted strings or 'Name (email)' format.
*/
function extractCleanEmail(str) {
  if (!str) return "";
  let rawStr = String(str).trim();
  if (rawStr.startsWith("ENC_") && typeof decryptValue === "function") {
    rawStr = String(backendServices.decryptValue(rawStr) || rawStr).trim();
  }
  const s = rawStr.toLowerCase();
  if (backendServices.isValidMailbox(s)) return s;
  const parenMatch = s.match(/\(([^)]+@[^)]+)\)/);
  if (parenMatch) return parenMatch[1].trim().toLowerCase();
  const directMatch = s.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
  if (directMatch) return directMatch[0].trim().toLowerCase();
  return s;
}

/**
* Executes wrapModernEmailTemplate.
*/
function wrapModernEmailTemplate(subject, body, options = {}) {
  if (!body) return "";
  const trimmed = body.toString().trim();
  if (trimmed.startsWith("<!DOCTYPE") || trimmed.startsWith("<html") || trimmed.includes("<body")) {
    return trimmed;
  }

  const titleText = subject ? subject.toString().replace(/</g, "&lt;").replace(/>/g, "&gt;") : getDynamicAppName() + " Notification";
  const dateStr = new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  }).format(new Date());

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="X-UA-Compatible" content="IE=edge">
  <meta name="color-scheme" content="light dark">
  <meta name="supported-color-schemes" content="light dark">
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;600;700&amp;display=swap">
  <title>${titleText}</title>
  <style>
    :root {
      color-scheme: light dark;
      supported-color-schemes: light dark;
    }
    @media (prefers-color-scheme: dark) {
      body, .email-outer-wrap { background-color: #000 !important; }
      .email-main-card, .email-footer { background-color: #17141b !important; border-color: #39343e !important; }
      .email-body-cell { color: #f0f1f3 !important; }
      .email-title { color: #ffffff !important; }
      .email-subtitle { color: #ffffff !important; }
      .email-footer-note { color: #cbd5e1 !important; }
    }
    .email-body-cell { overflow-wrap: anywhere; }
    .email-body-cell th, .email-body-cell td { text-align: left !important; }
    @media only screen and (max-width: 640px) {
      .email-outer-wrap { padding: 0 !important; }
      .email-card-cell { padding: 14px 12px !important; }
      .email-body-cell { padding: 14px 12px !important; font-size: 13px !important; }
      .email-body-cell table { width: 100% !important; min-width: 0 !important; max-width: 100% !important; font-size: 12px !important; }
      .email-body-cell th, .email-body-cell td { padding: 6px 4px !important; white-space: normal !important; overflow-wrap: anywhere; word-break: break-word !important; }
    }
  </style>
</head>
<body style="margin:0; padding:0; background-color:#f1f5f9; font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; -webkit-font-smoothing:antialiased; color:#1e293b;">
  <table role="presentation" width="100%" border="0" cellspacing="0" cellpadding="0" class="email-outer-wrap" style="background-color:#f1f5f9; padding:0;">
    <tr>
      <td align="center">
        <!-- Main Card Container -->
        <table role="presentation" width="100%" border="0" cellspacing="0" cellpadding="0" class="email-main-card" style="max-width:100%; width:100%; background-color:#ffffff; border-radius:0; overflow:visible; border:1px solid #e2e8f0; box-shadow:0 4px 6px -1px rgba(0,0,0,0.06);">
          <!-- Header -->
          <tr>
            <td class="email-card-cell" style="background:#342447; padding:22px 28px; text-align:left; border-bottom: 2px solid #d7bef7;">
              <table role="presentation" width="100%" border="0" cellspacing="0" cellpadding="0">
                <tr>
                  <td>
                    <div class="email-title" style="color:#ffffff !important; font-size:18px; font-weight:700; letter-spacing:-0.02em;">${getDynamicAppName()}</div>
                    <div class="email-subtitle" style="color:#ffffff !important; font-size:12.5px; font-weight:600; margin-top:3px;">${getDynamicAppVersion()} &bull; Automated Operations &amp; Finance System</div>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Content Body -->
          <tr>
            <td class="email-body-cell" style="padding:26px 28px; line-height:1.65; font-size:14px; color:#334155; word-break:break-word;">
              ${trimmed}
            </td>
          </tr>

          <!-- Security Callout -->
          <tr>
            <td class="email-card-cell" style="padding:0 28px 20px 28px;">
              <table role="presentation" width="100%" border="0" cellspacing="0" cellpadding="0" style="background-color:#f8fafc; border:1px solid #e2e8f0; border-radius:8px; padding:12px 14px;">
                <tr>
                  <td style="font-size:11.5px; color:#475569; line-height:1.5;">
                    <strong style="color:#1e293b;">Security Notice:</strong> This is an automated communication. Never share your security PIN, OTP, or account credentials with anyone.
                    <!--APP_MAIL_SECURITY_DETAILS-->
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Footer -->
          <tr>
            <td class="email-footer" style="background-color:#f8fafc; padding:18px 28px; border-top:1px solid #e2e8f0; text-align:center;">
              <p class="email-footer-note" style="margin:0 0 4px; font-size:11.5px; color:#475569 !important; font-weight:600;">
                Generated on ${dateStr}
              </p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;
}

/**
* Evaluates Manager view consent for email recipients and strips group email from non-consented mails.
*/
/**
* Returns all active Manager emails from the Users sheet.
*/
backendServices.getAllActiveManagerEmails = function getAllActiveManagerEmails() {
  try {
    const allUsers = backendServices.getAllUsersSheetData();
    if (!allUsers || allUsers.length <= 1) return [];
    const cols = getUsersColumnIndices(allUsers[0] || []);
    return [...new Set(
      allUsers.slice(1)
        .filter((r) => String(r[cols.statusCol] || "").trim().toLowerCase() === "active" && String(r[cols.roleCol] || "").trim().toLowerCase() === "manager")
        .map((r) => (extractCleanEmail(r[cols.emailCol]) || String(r[cols.emailCol] || "")).trim().toLowerCase())
        .filter(Boolean)
    )];
  } catch (e) {
    return [];
  }
};

/**
* Resolves the intended audience before the sender delivers private copies.
*/
backendServices.resolveMailRecipients = function resolveMailRecipients(emailAddress, ccEmail, bccEmail, mailMeta) {
  if (mailMeta?.directRecipient) return { to: backendServices.mailboxes(emailAddress), cc: [], bcc: [] };
  if (mailMeta?.explicitRecipients) return { to: backendServices.mailboxes(emailAddress), cc: backendServices.mailboxes(ccEmail), bcc: backendServices.mailboxes(bccEmail) };

  const isDeliverable = mailbox => {
    const user = backendServices.findUserRowByIdentifier(mailbox);
    return user ? backendServices.isActiveAccount(user.row[user.cols.statusCol]) : !mailMeta?.requireActiveRecipients;
  };
  const to = backendServices.mailboxes(emailAddress).flatMap(mailbox => {
    if (isDeliverable(mailbox)) return [mailbox];
    return mailMeta?.routeInactiveToManagers ? backendServices.getUserManagers(mailbox) : [];
  });
  return { to: [...new Set(to)], cc: backendServices.mailboxes(ccEmail).filter(isDeliverable), bcc: backendServices.mailboxes(bccEmail).filter(isDeliverable) };
};

backendServices.getNotificationManagers = function getNotificationManagers(email) {
  const assigned = backendServices.getUserManagers(email);
  return assigned.length ? assigned : backendServices.getAllActiveManagerEmails();
};

backendServices.portalMailButton = function portalMailButton(url, label) {
  return '<p align="center" style="text-align:center;margin:16px 0;"><a style="display:inline-block;padding:8px 14px;border-radius:6px;background:#7953a5;color:#fff;text-decoration:none;font-weight:600;" href="' + escapeHtml(url) + '">' + escapeHtml(label) + '</a></p>';
};

backendServices.resolveManagerReplyTo = function resolveManagerReplyTo(emailAddress, to, mailMeta) {
  const activeManagers = backendServices.mailboxes(backendServices.getAllActiveManagerEmails().join(","));
  if (mailMeta?.replyToAllManagers || !activeManagers.length) return activeManagers;
  const previousManagers = backendServices.mailboxes(mailMeta?.replyToManagers).filter(manager => activeManagers.includes(manager));
  const owner = mailMeta?.replyToAccount || mailMeta?.consentTargetEmail;
  const addressedManagers = to.filter(recipient => activeManagers.includes(recipient));
  if (!owner && !previousManagers.length && addressedManagers.length === to.length) return addressedManagers;
  const owners = backendServices.mailboxes(owner || emailAddress);
  const assigned = [...new Set([...owners.flatMap(account => backendServices.getUserManagers(account)), ...previousManagers])]
    .filter(manager => activeManagers.includes(manager));
  return assigned.length ? assigned : (addressedManagers.length === to.length ? addressedManagers : activeManagers);
};

/**
* Resolves a clean, professional sender display name from the email subject.
*/
function getEmailSenderDisplayName(subject) {
  const s = String(subject || "").trim().toLowerCase();
  if (/maintenance|app configuration|pricing|user directory|system error|data archive/.test(s)) return "Portal Manager";
  if (/\b(?:otp|verification|password|pin|security)\b|runtime error/.test(s)) return "Security Manager";
  if (s.includes("birthday")) return "Relations Manager";
  if (/account|welcome|reopen|user email/.test(s)) return "Account Manager";
  if (/\b(?:gold|silver)\b/.test(s)) return "Bullion Manager";
  if (/\b(?:gmp|ipo|market)\b/.test(s)) return "Market Manager";
  if (/feedback|contact us/.test(s)) return "Support Manager";
  if (/\btasks?\b|\bplan my day\b|\[tsk-/.test(s)) return "Task Manager";
  if (/\bceremon|\bevents?\b/.test(s)) return "Event Manager";
  if (/\b(?:finance|chits?|interest|bill|billing|payment|ledger|loan)\b/.test(s)) return "Finance Manager";
  return "Portal Manager";
}

/**
* Dispatches HTML formatted emails with context-aware sender display names.
*/
backendServices.getDisposableEmailDomainsSet = function getDisposableEmailDomainsSet() {
  const domains = new Set();
  try {
    const cfg = typeof backendServices.getAppDetailsConfig === "function" ? backendServices.getAppDetailsConfig() : null;
    const raw = cfg ? getAppConfigValue(cfg, ["disposableEmailDomains"]) : "";
    if (!raw) return domains;
    let items = [];
    if (Array.isArray(raw)) {
      items = raw;
    } else {
      const str = String(raw).trim();
      if (str.startsWith("[")) {
        try {
          const parsed = JSON.parse(str);
          if (Array.isArray(parsed)) items = parsed;
        } catch (e) {}
      }
      if (!items.length) {
        items = str.split(/[\s,;]+/);
      }
    }
    items.forEach((d) => {
      const clean = String(d || "").trim().toLowerCase().replace(/^@+/, "");
      if (clean) domains.add(clean);
    });
  } catch (e) {}
  return domains;
};

backendServices.isDisposableEmailDomain = function isDisposableEmailDomain(email) {
  const clean = String(email || "").trim().toLowerCase();
  const atIdx = clean.lastIndexOf("@");
  if (atIdx < 0) return false;
  const domain = clean.slice(atIdx + 1);
  if (!domain) return false;
  return backendServices.getDisposableEmailDomainsSet().has(domain);
};

backendServices.isValidMailbox = function isValidMailbox(value) {
  // Escape punctuation that the Apps Script editor can mistake for comment or template delimiters.
  if (!/^[a-z0-9.!#$%&\x27\x2A+\x2F=?^_\x60{|}~-]+@(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/i.test(value)) {
    return false;
  }
  return !backendServices.isDisposableEmailDomain(value);
};

const MAIL_CONTACT_NOTE = "This mailbox is not monitored. Use Contact Us in the app for help.";

backendServices.mailboxes = function mailboxes(value) {
  return [...new Set(String(value || "").split(",").map(extractCleanEmail).filter(backendServices.isValidMailbox))];
};

backendServices.redactEmailAddresses = function redactEmailAddresses(value, html = false, useDisplayNames = true) {
  return String(value ?? "").replace(
    /[a-z0-9.!#$%&'*+/=?^_{}|~\x60-]+(?:@|%40|&#0*64;|&#x0*40;|&commat;)[a-z0-9-]+(?:\.[a-z0-9-]+)+/gi,
    address => {
      if (!useDisplayNames) return "";
      const email = address.replace(/%40|&#0*64;|&#x0*40;|&commat;/gi, "@").toLowerCase();
      const user = backendServices.isValidMailbox(email) ? backendServices.findUserRowByIdentifier(email) : null;
      const userName = String(user?.row?.[user.cols.nameCol] || "").trim();
      const name = userName.includes("@") ? userName.split("(")[0].trim() : userName;
      return name.includes("@") ? "" : (html ? escapeHtml(name) : name);
    }
  ).replace(/\s*\((?:\s|&nbsp;)*\)/g, "");
};

backendServices.encodeMimePart = function encodeMimePart(value) {
  return Utilities.base64Encode(value).match(/.{1,76}/g)?.join("\r\n") || "";
};

backendServices.findMailThreadMessage = function findMailThreadMessage(subject, mail, sender, conversation, legacyConversation, providedMessages) {
  const key = addresses => [...addresses].sort().join(",");
  const toKey = key(mail.to);
  const matches = message => {
    if (!message || extractCleanEmail(message.getFrom()) !== sender) return false;
    if (message.getSubject().replace(/^re:\s*/i, "") !== subject) return false;
    if (backendServices.mailboxes(message.getTo()).sort().join(",") !== toKey) return false;
    const marker = message.getHeader("X-App-Conversation");
    if (marker === conversation) return true;
    if (marker ? marker !== legacyConversation : mail.requireMarker) return false;
    return key(backendServices.mailboxes(message.getHeader("Cc"))) === key(mail.cc) &&
      key(backendServices.mailboxes(message.getHeader("Bcc"))) === key(mail.bcc);
  };
  if (providedMessages?.length) {
    const match = [...providedMessages].reverse().find(matches);
    if (match) return match;
  }
  const querySubject = subject.replace(/["\\]/g, " ").trim();
  if (!querySubject) return null;
  const threads = GmailApp.search('in:sent to:"' + mail.to[0] + '" subject:"' + querySubject + '"', 0, 20);
  for (const thread of threads) {
    const match = thread.getMessages().reverse().find(matches);
    if (match) return match;
  }
  return null;
};

backendServices.sendGmailMessage = function sendGmailMessage(subject, mail, senderName, plainBody, htmlBody, attachments, previousMessages) {
  const sender = executionCache.mailSender || (executionCache.mailSender = extractCleanEmail(
    Session.getEffectiveUser()?.getEmail() || Gmail.Users.getProfile("me").emailAddress
  ));
  if (!backendServices.isValidMailbox(sender)) throw new Error("Missing Gmail sender");
  const conversation = computeSha256Hex(JSON.stringify([subject, [...mail.to].sort(), [...mail.cc].sort(), [...mail.bcc].sort(), mail.threadKey]));
  const legacyConversation = computeSha256Hex(JSON.stringify([subject, [...mail.to].sort(), mail.threadKey]));
  const anchorKey = "gmail_anchor_" + computeSha256Hex(sender + "|" + conversation);
  let anchorCache;
  let previous = null;
  let candidates = previousMessages;
  try {
    anchorCache = CacheService.getScriptCache();
    const anchor = anchorCache.get(anchorKey);
    if (anchor) candidates = [...(previousMessages || []), GmailApp.getMessageById(anchor)];
  } catch (err) {
    // A deleted message or unavailable cache can still be recovered through the sent-mail search.
  }
  try {
    previous = backendServices.findMailThreadMessage(subject, mail, sender, conversation, legacyConversation, candidates);
  } catch (err) {
    console.error("Could not look up the Gmail conversation");
  }
  const messageId = previous?.getHeader("Message-ID")?.trim();
  const canThread = /^<[^<>\s]+>$/.test(messageId || "");
  const threadId = canThread ? previous.getThread().getId() : "";
  const encoded = value => "=?UTF-8?B?" + Utilities.base64Encode(value) + "?=";
  const boundary = "mail-" + Utilities.getUuid();
  const alternative = boundary + "-alt";
  const headers = [
    "From: " + encoded(senderName) + " <" + sender + ">",
    "To: " + mail.to.join(", "),
    "Subject: " + encoded(subject),
    "Date: " + new Date().toUTCString(),
    "X-App-Conversation: " + conversation,
    "MIME-Version: 1.0"
  ];
  if (mail.cc.length) headers.push("Cc: " + mail.cc.join(", "));
  if (mail.bcc.length) headers.push("Bcc: " + mail.bcc.join(", "));
  if (mail.replyTo.length) headers.push("Reply-To: " + mail.replyTo.join(", "));
  if (threadId) {
    const references = String(previous.getHeader("References") || "").match(/<[^<>\s]+>/g) || [];
    headers.push("In-Reply-To: " + messageId, "References: " + [...references.slice(-6), messageId].join(" "));
  }
  const parts = [
    ...headers, 'Content-Type: multipart/mixed; boundary="' + boundary + '"', "",
    "--" + boundary, 'Content-Type: multipart/alternative; boundary="' + alternative + '"', "",
    "--" + alternative, "Content-Type: text/plain; charset=UTF-8", "Content-Transfer-Encoding: base64", "", backendServices.encodeMimePart(plainBody),
    "--" + alternative, "Content-Type: text/html; charset=UTF-8", "Content-Transfer-Encoding: base64", "", backendServices.encodeMimePart(htmlBody),
    "--" + alternative + "--"
  ];
  for (const attachment of attachments) {
    const type = String(attachment.getContentType() || "").split(";")[0];
    const safeType = /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(type) ? type : "application/octet-stream";
    const name = String(attachment.getName() || "attachment").replace(/[^a-z0-9_.-]/gi, "_");
    parts.push("--" + boundary, "Content-Type: " + safeType + (safeType === "text/calendar" ? "; method=PUBLISH" : ""),
      'Content-Disposition: attachment; filename="' + name + '"', "Content-Transfer-Encoding: base64", "", backendServices.encodeMimePart(attachment.getBytes()));
  }
  parts.push("--" + boundary + "--", "");
  const payload = { raw: Utilities.base64EncodeWebSafe(parts.join("\r\n")) };
  if (threadId) payload.threadId = threadId;
  const sent = Gmail.Users.Messages.send(payload, "me");
  if (sent?.id) {
    try { anchorCache?.put(anchorKey, sent.id, 21600); } catch (err) {}
  }
};

backendServices.stripMailTimezoneLabel = function stripMailTimezoneLabel(value) {
  return String(value ?? "").replace(/[ \t]*(?:\(\s*IST\s*\)|\bIST\b)/g, "");
};

// Keep the legacy positional reply address for existing calls and queued mail.
backendServices.sendMail = function sendMail(subject, emailAddress, body, attachment = null, ccEmail = null,
    bccEmail = null, legacyReplyTo = null, mailMeta = null, previousMessages = null) {
  const recipients = backendServices.resolveMailRecipients(emailAddress, ccEmail, bccEmail, mailMeta);
  if (!qaOutbox) {
    for (const field of ["to", "cc", "bcc"]) recipients[field] = recipients[field].filter(address => !QA_MAILBOXES.has(address));
  }
  if (manualTriggerAudience) {
    for (const field of ["to", "cc", "bcc"]) recipients[field] = recipients[field].filter(email => manualTriggerAudience.has(email));
  }
  const eligibleManagers = mailMeta?.managerRecipientsOnly ? new Set(backendServices.getAllActiveManagerEmails()) : null;
  const to = eligibleManagers ? recipients.to.filter(email => eligibleManagers.has(email)) : recipients.to;
  if (!to.length) return mailMeta?.requireActiveRecipients === true;
  const cc = recipients.cc.filter(email => !to.includes(email));
  const bcc = recipients.bcc.filter(email => !to.includes(email) && !cc.includes(email));
  const creator = extractCleanEmail(mailMeta?.taskCreator || '');
  const replyTo = subject === PLAN_MY_DAY_TASK_SUBJECT && creator && (to.includes(creator) || cc.includes(creator))
    ? [creator] : backendServices.resolveManagerReplyTo(emailAddress, to, mailMeta);
  if (!qaOutbox && replyTo.some(address => QA_MAILBOXES.has(address))) return false;
  const mail = { to, cc, bcc, replyTo, requireMarker: Boolean(mailMeta?.threadKey), threadKey: mailMeta?.threadKey || "" };
  const suppliedSubject = backendServices.stripMailTimezoneLabel(backendServices.redactEmailAddresses(subject)).replace(/^re:\s*/i, "").replace(/[\r\n]+/g, " ").trim();
  let cleanSubject = suppliedSubject || "Portal Notification";
  if (/^(?:(?:user )?account updated|user updated|user account update)$/i.test(suppliedSubject)) {
    cleanSubject = USER_LIFECYCLE_SUBJECT;
  } else if (/^(?:pin reset(?: otp)?|reset pin|security pin updated)$/i.test(suppliedSubject)) {
    cleanSubject = PIN_RESET_SUBJECT;
  }
  const compactBody = String(body || "").replace(/(?:<br\s*\/?>(?:\s|&nbsp;)*)+(?=<(?:p|b|strong)\b[^>]*>(?:\s*<(?:b|strong|i)\b[^>]*>)*\s*(?:Thanks|Thank you|Best regards|Warm regards)\b)/gi, "");
  const tightenedBody = compactBody.replace(/<(p|div|span)(\b[^>]*)>(?=\s*(?:<(?:b|strong|i|em)\b[^>]*>\s*)*(?:Thanks|Best regards|Warmest regards)\b)/gi, (tag, name, attrs) => {
    const spacing = "margin-top:6px !important;padding-top:0 !important;";
    return /\bstyle\s*=\s*(["'])/.test(attrs)
      ? "<" + name + attrs.replace(/(\bstyle\s*=\s*["'])/, "$1" + spacing) + ">"
      : "<" + name + attrs + ' style="' + spacing + '">';
  });
  const hasGreeting = /^\s*(?:<[^>]+>\s*)*(?:Dear|Hello|Hi)\b/i.test(tightenedBody) || /^\s*<(?:!DOCTYPE|html)\b/i.test(tightenedBody);
  let bodyWithGreeting = tightenedBody.replace(/^(\s*(?:<[^>]+>\s*)*)Hello(\s*[^,<]*,)/i, "$1Dear$2");
  if (!hasGreeting) {
    let resolvedRecipientName = "";
    if (to.length === 1 && !mailMeta?.unverifiedContent) {
      const lookedUp = backendServices.getUserNameByEmail(to[0]);
      const cleanLookedUp = String(lookedUp || "").split("(")[0].trim();
      if (cleanLookedUp && !cleanLookedUp.includes("@")) resolvedRecipientName = cleanLookedUp;
    }
    const greetingLine = resolvedRecipientName ? `Dear ${escapeHtml(resolvedRecipientName)},` : "Dear,";
    bodyWithGreeting = `<p style="margin:0 0 12px; font-weight:600;">${greetingLine}</p>${bodyWithGreeting}`;
  }
  const wrappedBody = wrapModernEmailTemplate(cleanSubject, bodyWithGreeting)
    .replace(/href\s*=\s*(["\x27])mailto:[\s\S]*?\1/gi, "")
    .replace(/(<[^>]*>)|([^<]+)/g, (part, tag) => tag ? part : backendServices.stripMailTimezoneLabel(part));
  const masked = backendServices.redactEmailAddresses(wrappedBody, true, !mailMeta?.unverifiedContent);
  const loginEmail = mailMeta?.approvalLoginEmail;
  const loginNote = loginEmail && to.length === 1 && loginEmail === to[0] && !cc.length && !bcc.length
    ? "<p><strong>Email for login:</strong> " + escapeHtml(loginEmail) + "</p>" : "";
  const contactNote = masked.includes(MAIL_CONTACT_NOTE) ? "" : '<p style="margin:6px 0 0;">' + MAIL_CONTACT_NOTE + "</p>";
  const emailChange = mailMeta?.emailChange;
  const changeNote = emailChange && to.length === 1 && to[0] === emailChange.next && !bcc.length &&
    backendServices.isValidMailbox(emailChange.previous) && backendServices.isValidMailbox(emailChange.next)
    ? "<p>Your sign-in email changed from <strong>" + escapeHtml(emailChange.previous) + "</strong> to <strong>" + escapeHtml(emailChange.next) + "</strong>. Use the new address to sign in.</p>" : "";
  const securityDetails = loginNote + changeNote + contactNote;
  const securityMarker = "<!--APP_MAIL_SECURITY_DETAILS-->";
  const fallbackNotice = '<div style="max-width:600px;margin:12px auto;padding:12px 16px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;color:#475569;font-size:12px;"><strong>Security Notice</strong>' + securityDetails + "</div>";
  const htmlBody = masked.includes(securityMarker) ? masked.replace(securityMarker, () => securityDetails)
    : (!securityDetails ? masked : (/<\/body>/i.test(masked) ? masked.replace(/<\/body>/i, () => fallbackNotice + "</body>") : masked + fallbackNotice));
  const plainChange = changeNote ? "Your sign-in email changed from " + emailChange.previous + " to " + emailChange.next + ". Use the new address to sign in.\n\n" : "";
  const plainBody = plainChange + (loginNote ? "Use " + loginEmail + " and your PIN to sign in.\n\n" : "") + MAIL_CONTACT_NOTE;
  const senderName = getEmailSenderDisplayName(cleanSubject);
  const attachments = attachment ? (Array.isArray(attachment) ? attachment : [attachment]) : [];

  try {
    if (qaOutbox) {
      qaOutbox.messages.push({ to: to.join(","), cc: cc.join(","), bcc: bcc.join(","), replyTo: replyTo.join(","), subject: cleanSubject, body: plainBody, htmlBody });
      return true;
    }
    if (typeof Gmail !== "undefined" && Gmail.Users?.Messages) {
      backendServices.sendGmailMessage(cleanSubject, mail, senderName, plainBody, htmlBody, attachments, previousMessages);
    } else {
      const options = { name: senderName, htmlBody };
      if (replyTo.length) options.replyTo = replyTo[0];
      if (cc.length) options.cc = cc.join(",");
      if (bcc.length) options.bcc = bcc.join(",");
      if (attachments.length) options.attachments = attachments;
      MailApp.sendEmail(to.join(","), cleanSubject, plainBody, options);
    }
    return true;
  } catch (err) {
    console.error("Mail delivery failed for " + getEmailSenderDisplayName(cleanSubject));
    return false;
  }
};

// The prior message is only a thread candidate. Every delivery uses freshly resolved headers.
backendServices.replyMail = function replyMail(subject, emails, emailAddress, body, attachment = null, ccEmail = null, bccEmail = null, mailMeta = null) {
  return backendServices.sendMail(subject, emailAddress, body, attachment, ccEmail, bccEmail, null, mailMeta, emails);
};

/**
* Converts a 1-based column number into an Excel/Sheets A1 column letter.
*/
function getColumnLetter(colIndex) {
  let temp, letter = '';
  while (colIndex > 0) {
    temp = (colIndex - 1) % 26;
    letter = String.fromCharCode(temp + 65) + letter;
    colIndex = Math.floor((colIndex - temp - 1) / 26);
  }
  return letter;
}

/**
* Returns true when d falls on the last calendar day of its month in Asia/Kolkata.
*/
backendServices.isLastDayOfMonth = function isLastDayOfMonth(d) {
  const dt = d || new Date();
  const y = Number(Utilities.formatDate(dt, "Asia/Kolkata", "yyyy"));
  const m = Number(Utilities.formatDate(dt, "Asia/Kolkata", "M"));
  const day = Number(Utilities.formatDate(dt, "Asia/Kolkata", "d"));
  return day === new Date(y, m, 0).getDate();
};

/**
* Resolves task assignees for a user: returns [userEmail] if active with Plan My Day access, else active managers.
*/
backendServices.resolveTaskAssigneesForUser = function resolveTaskAssigneesForUser(ownerEmailOrName) {
  const cleanOwner = extractCleanEmail(ownerEmailOrName) || String(ownerEmailOrName || "").trim().toLowerCase();
  const found = cleanOwner ? backendServices.findUserRowByIdentifier(cleanOwner) : null;
  if (found && found.row) {
    const st = String(found.row[found.cols.statusCol] || "").trim().toLowerCase();
    const mods = normalizePortalModules(found.row[found.cols.moduleAccessCol]);
    const email = extractCleanEmail(found.row[found.cols.emailCol]) || cleanOwner;
    if (st === "active" && mods.includes("Plan My Day") && email) {
      return [email];
    }
    const mgrs = backendServices.getUserManagers(email || cleanOwner);
    if (mgrs.length > 0) return mgrs;
  }
  return backendServices.getAllActiveManagerEmails();
};

/**
* Creates a task in Plan My Day (with optional dedupe prefix) and sends a Plan My Day notification email.
*/
backendServices.escapeCalendarText = function escapeCalendarText(value) {
  return backendServices.redactEmailAddresses(value).replace(/\\/g, "\\\\").replace(/\r?\n|\r/g, "\\n")
    .replace(/;/g, "\\;").replace(/,/g, "\\,");
};

backendServices.buildTaskCalendarIcs = function buildTaskCalendarIcs(taskId, description, dueDate, priority, sequence = 0) {
  const day = /^\d{4}-\d{2}-\d{2}$/.test(dueDate) ? new Date(dueDate + "T00:00:00Z") : new Date();
  if (!Number.isFinite(day.getTime())) return null;
  const followingDay = new Date(day.getTime() + 24 * 60 * 60 * 1000);
  const dateOnly = value => Utilities.formatDate(value, "UTC", "yyyyMMdd");
  return [
    "BEGIN:VCALENDAR", "PRODID:-//Plan My Day//EN", "VERSION:2.0", "CALSCALE:GREGORIAN",
    "METHOD:PUBLISH", "BEGIN:VEVENT",
    "UID:" + backendServices.escapeCalendarText(taskId) + "@wealthmanagement.app",
    "DTSTAMP:" + Utilities.formatDate(new Date(), "UTC", "yyyyMMdd'T'HHmmss'Z'"),
    "SUMMARY:" + backendServices.escapeCalendarText("Plan My Day: " + description.slice(0, 50)),
    "DESCRIPTION:" + backendServices.escapeCalendarText("Task: " + description + "\nPriority: " + priority),
    "DTSTART;VALUE=DATE:" + dateOnly(day), "DTEND;VALUE=DATE:" + dateOnly(followingDay),
    "STATUS:CONFIRMED", "SEQUENCE:" + sequence, "END:VEVENT", "END:VCALENDAR", ""
  ].join("\r\n");
};

backendServices.appendSystemTasks = function appendSystemTasks(assignees, desc, dueStr, creator, dedupeContains, prepend = false) {
  const targets = backendServices.mailboxes(assignees.join(","));
  if (!targets.length || !desc) return [];

  return withScriptLock(() => {
    const sheet = backendServices.getTasksSheet();
    if (!sheet) throw new Error("Plan My Day sheet is unavailable");
    const values = sheet.getDataRange().getValues();
    const cols = getTaskSheetColumnIndices(values[0] || []);
    const hasId = cols.idxTaskId >= 0;
    const hasCalendar = !hasId || cols.idxCal >= 0 || cols.headers.length >= 10;
    const openDuplicates = new Set();
    if (dedupeContains) {
      const token = String(dedupeContains).toLowerCase();
      const assigneeColumn = cols.idxAssignee >= 0 ? cols.idxAssignee : Number(hasId);
      const textColumn = cols.idxDesc >= 0 ? cols.idxDesc : Number(hasId) + 1;
      const statusColumn = cols.idxStatus >= 0 ? cols.idxStatus : (hasId && hasCalendar ? 6 : 5);
      for (const row of values.slice(1)) {
        if (decryptTaskField_(row[statusColumn]).toLowerCase() === "closed") continue;
        const assignee = extractCleanEmail(decryptTaskField_(row[assigneeColumn]));
        if (targets.includes(assignee) && decryptTaskField_(row[textColumn]).toLowerCase().includes(token)) {
          openDuplicates.add(assignee);
        }
      }
    }
    const created = targets.filter(assignee => !openDuplicates.has(assignee));
    if (!created.length) return [];

    const now = new Date();
    const zone = "Asia/Kolkata";
    const timestamp = Utilities.formatDate(now, zone, "yyyy-MM-dd HH:mm:ss");
    const idDate = Utilities.formatDate(now, zone, "yyyyMMdd");
    const rowId = () => "TSK-" + idDate + "-" + Math.floor(1000 + Math.random() * 9000);
    const rows = created.map(assignee => {
      if (cols.idxAssignee >= 0 && cols.idxDesc >= 0 && cols.idxStatus >= 0) {
        const row = Array(cols.headers.length).fill("");
        if (hasId) row[cols.idxTaskId] = rowId();
        for (const [index, value] of [
          [cols.idxAssignee, assignee], [cols.idxDesc, desc], [cols.idxRec, "None"], [cols.idxCal, "No"],
          [cols.idxPriority, "High"], [cols.idxStatus, "Open"], [cols.idxDueDate, dueStr],
          [cols.idxCreatedDate, timestamp], [cols.idxCreatedBy, creator]
        ]) {
          if (index >= 0) row[index] = backendServices.encryptValue(value);
        }
        return row;
      }
      const fields = [assignee, desc, "None", ...(hasCalendar ? ["No"] : []), "High", "Open", dueStr, timestamp, creator];
      return [...(hasId ? [rowId()] : []), ...fields.map(value => backendServices.encryptValue(value))];
    });
    if (prepend) {
      sheet.insertRowsBefore(2, rows.length);
      sheet.getRange(2, 1, rows.length, rows[0].length).setValues(rows.reverse());
    } else if (rows.length === 1) {
      sheet.appendRow(rows[0]);
    } else {
      const firstRow = sheet.getLastRow() + 1;
      const maxRows = sheet.getMaxRows();
      const missingRows = firstRow + rows.length - 1 - maxRows;
      if (missingRows > 0) sheet.insertRowsAfter(maxRows, missingRows);
      sheet.getRange(firstRow, 1, rows.length, rows[0].length).setValues(rows);
    }
    invalidateSummaryCache_();
    return created;
  }, prepend ? 30000 : 1200);
};

backendServices.createSystemTask = function createSystemTask(assigneeEmail, desc, dueDateStr, createdByEmail, dedupeContains, notify = true, mailMeta = null) {
  const cleanAssignee = extractCleanEmail(assigneeEmail);
  if (!backendServices.isValidMailbox(cleanAssignee) || !desc || (manualTriggerAudience && !manualTriggerAudience.has(cleanAssignee))) return false;
  try {
    const creatorEmail = extractCleanEmail(createdByEmail);
    const creator = backendServices.isValidMailbox(creatorEmail) ? creatorEmail : "System";
    const dueStr = dueDateStr || Utilities.formatDate(new Date(Date.now() + 2 * 86400000), "Asia/Kolkata", "yyyy-MM-dd");
    if (!backendServices.appendSystemTasks([cleanAssignee], desc, dueStr, creator, dedupeContains).length) return false;
    if (!notify) return true;

    const cleanCreatorEmail = creator === "System" ? "" : extractCleanEmail(creator);
    const ccCreator = cleanCreatorEmail.includes("@") && cleanCreatorEmail !== cleanAssignee ? cleanCreatorEmail : null;
    const assigneeDisplay = backendServices.getUserNameByEmail(cleanAssignee) || cleanAssignee.split("@")[0];
    const creatorDisplay = cleanCreatorEmail ? (backendServices.getUserNameByEmail(cleanCreatorEmail) || cleanCreatorEmail.split("@")[0]) : "System";
    const taskBody = `
      <div style="font-size:15px; font-weight:600; color:#1e293b; margin-bottom:12px;">New Task Assigned</div>
      <p>A new task has been assigned to <b>${escapeHtml(assigneeDisplay)}</b> in Plan My Day:</p>
      <table style="width:100%; border-collapse:collapse; margin:16px 0; font-size:13.5px;">
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Description</td><td style="padding:8px; border:1px solid #e2e8f0;">${escapeHtml(desc)}</td></tr>
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Priority</td><td style="padding:8px; border:1px solid #e2e8f0;">High</td></tr>
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Status</td><td style="padding:8px; border:1px solid #e2e8f0; color:#7953a5; font-weight:bold;">Open</td></tr>
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Due Date</td><td style="padding:8px; border:1px solid #e2e8f0;">${escapeHtml(dueStr)}</td></tr>
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Assignee</td><td style="padding:8px; border:1px solid #e2e8f0;">${escapeHtml(assigneeDisplay)}</td></tr>
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Assigned By</td><td style="padding:8px; border:1px solid #e2e8f0;">${escapeHtml(creatorDisplay)}</td></tr>
      </table>
      <div style="margin:20px 0; text-align:center;">
        <a href="${escapeHtml(getDynamicPortalUrl())}" style="background-color:#7953a5; color:#ffffff; padding:10px 20px; text-decoration:none; border-radius:6px; font-weight:600; display:inline-block;">View in Portal</a>
      </div>
      <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
    `;
    backendServices.sendMailAsync(PLAN_MY_DAY_TASK_SUBJECT, cleanAssignee, taskBody, ccCreator, false, null, mailMeta);
    return true;
  } catch (e) {
    return false;
  }
};

/**
* Creates a Plan My Day approval task when a finance party's principal is fully settled.
*/
backendServices.partyCols = function partyCols(party) {
  const len = Array.isArray(party) ? party.length : 15;
  if (len >= 13) {
    return {
      totalChitTerms: 8,
      commissionPct: 9,
      description: 10,
      status: 11,
      closedDate: 12,
      closureApproved: 13,
      nonAuctionId: len >= 15 ? 14 : -1
    };
  }
  return { totalChitTerms: -1, commissionPct: 8, description: -1, status: 9, closedDate: 10, closureApproved: 11, nonAuctionId: -1 };
};

backendServices.nonAucCols = function nonAucCols(row, headers) {
  const hasIdHeader = Array.isArray(headers) && String(headers[0] || "").trim().toLowerCase().replace(/\s+/g, "") === "nonauctionid";
  const looksLikeIdRow = Array.isArray(row) && row.length >= 3 && typeof row[0] === "string" && row[0].includes("_") && isNaN(Number(row[0])) && !isNaN(Number(row[2]));
  if (hasIdHeader || looksLikeIdRow) {
    return { id: 0, organiser: 1, chitValue: 2, termOffset: 3 };
  }
  return { id: -1, organiser: 0, chitValue: 1, termOffset: 2 };
};

backendServices.generateNonAuctionId = function generateNonAuctionId(organiserName, totalTerms, chitValue, existingRows = [], headers = null) {
  const cleanOrg = String(organiserName || "Chit").trim().replace(/\s+/g, "").replace(/[^a-zA-Z0-9]/g, "") || "Chit";
  const cleanTerms = Math.max(1, Math.floor(Number(totalTerms) || 20));
  const cleanVal = Math.max(0, Math.round(Number(chitValue) || 0));
  const prefix = `${cleanOrg}_${cleanTerms}_${cleanVal}_`;
  const used = new Set();
  (existingRows || []).forEach((r) => {
    const nc = backendServices.nonAucCols(r, headers);
    const existingId = nc.id >= 0 ? String(r[nc.id] || "").trim() : "";
    if (existingId) used.add(existingId.toLowerCase());
  });
  let n = 1;
  while (used.has((prefix + n).toLowerCase())) n++;
  return prefix + n;
};

backendServices.partyHasChitDetails = function partyHasChitDetails(party, ledgerRowsOpt = null) {
  if (!party) return false;
  const pc = backendServices.partyCols(party);
  if (
    String(party[7] || "").trim() !== "" ||
    (pc.totalChitTerms >= 0 && String(party[pc.totalChitTerms] || "").trim() !== "") ||
    String(party[pc.commissionPct] || "").trim() !== ""
  ) {
    return true;
  }
  const rows = Array.isArray(ledgerRowsOpt) ? ledgerRowsOpt : [];
  return rows.some((r) =>
    (r[10] !== "" && r[10] !== null && r[10] !== undefined) ||
    (r[11] !== "" && r[11] !== null && r[11] !== undefined) ||
    (r[12] !== "" && r[12] !== null && r[12] !== undefined)
  );
};

backendServices.sendMailToCloseSheets = function sendMailToCloseSheets(partyNameOrId, hasChitOpt = null) {
  const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map((r) => r.slice());
  const pIdx = partiesRows.findIndex((p) => String(p[0]) === String(partyNameOrId) || String(p[1] || "").toLowerCase() === String(partyNameOrId || "").toLowerCase());
  if (pIdx === -1) return;
  const party = partiesRows[pIdx];
  const pc = backendServices.partyCols(party);
  if (String(party[pc.closureApproved] || "").toUpperCase() === "TRUE") return;

  const name = party[1];
  if (party[pc.closedDate]) return;
  party[pc.closedDate] = formatDateIST(new Date(), "MMM dd, yyyy");
  backendServices.writeFinTabRows(FIN_TABS.PARTIES, partiesRows);

  const hasChit = hasChitOpt !== null
    ? Boolean(hasChitOpt)
    : backendServices.partyHasChitDetails(party, backendServices.getPartyLedgerRows(party[0]));
  const taskPayload = {
    type: "financeInterestApprovalTask",
    partyId: party[0],
    partyName: name,
    ownerRaw: party[2],
    hasChit: hasChit
  };
  if (!backendServices.enqueueAsyncAppDetailNotification(taskPayload)) {
    backendServices.processFinanceInterestApprovalTask(taskPayload);
  }
};

backendServices.processFinanceInterestApprovalTask = function processFinanceInterestApprovalTask(task) {
  if (!task || !task.partyName) return false;
  const assignees = backendServices.resolveTaskAssigneesForUser(task.ownerRaw);
  const todayDue = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
  if (task.hasChit) {
    const desc = `Review & approve interest approval date: ${task.partyName} (auto-filled date today, update if necessary)`;
    const dedupeToken = "approve interest approval date: " + task.partyName;
    const created = backendServices.appendSystemTasks(assignees, desc, todayDue, "System", dedupeToken);
    created.forEach((cleanAssignee) => {
      const assigneeDisplay = backendServices.getUserNameByEmail(cleanAssignee) || cleanAssignee.split("@")[0];
      const taskBody = `
        <div style="font-size:15px; font-weight:600; color:#1e293b; margin-bottom:12px;">New Task Assigned</div>
        <p>A new task has been assigned to <b>${escapeHtml(assigneeDisplay)}</b> in Plan My Day:</p>
        <table style="width:100%; border-collapse:collapse; margin:16px 0; font-size:13.5px;">
          <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Description</td><td style="padding:8px; border:1px solid #e2e8f0;">${escapeHtml(desc)}</td></tr>
          <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Priority</td><td style="padding:8px; border:1px solid #e2e8f0;">High</td></tr>
          <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Status</td><td style="padding:8px; border:1px solid #e2e8f0; color:#7953a5; font-weight:bold;">Open</td></tr>
          <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Due Date</td><td style="padding:8px; border:1px solid #e2e8f0;">${escapeHtml(todayDue)}</td></tr>
          <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Assignee</td><td style="padding:8px; border:1px solid #e2e8f0;">${escapeHtml(assigneeDisplay)}</td></tr>
          <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Assigned By</td><td style="padding:8px; border:1px solid #e2e8f0;">System</td></tr>
        </table>
        <div style="margin:20px 0; text-align:center;">
          <a href="${escapeHtml(getDynamicPortalUrl())}" style="background-color:#7953a5; color:#ffffff; padding:10px 20px; text-decoration:none; border-radius:6px; font-weight:600; display:inline-block;">View in Portal</a>
        </div>
        <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
      `;
      backendServices.sendMail(PLAN_MY_DAY_TASK_SUBJECT, cleanAssignee, taskBody, null, null, false, null,
        { explicitRecipients: true, replyToAccount: task.ownerRaw, threadKey: "task_" + cleanAssignee + "_" + task.partyId });
    });
    return true;
  }
  const desc = `Review & approve closed transaction: ${task.partyName} (auto-filled closing date today, update if necessary)`;
  backendServices.appendSystemTasks(assignees, desc, todayDue, "System", "approve closed transaction: " + task.partyName);
  return backendServices.sendFinanceClosureReviewNotice(task.partyId);
};

backendServices.sendFinanceClosureReviewNotice = function sendFinanceClosureReviewNotice(partyId) {
  const party = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.find(row => String(row[0]) === String(partyId));
  const pc = backendServices.partyCols(party);
  if (!party || !party[pc.closedDate] || String(party[pc.closureApproved]).toUpperCase() === "TRUE") return;
  const recipients = backendServices.resolveProfitMailRecipients(party[2]);
  if (!recipients.to) return;
  const body = "<h2>Finance closure awaiting approval</h2><p>The transaction <strong>" + escapeHtml(party[1]) + "</strong> is ready for closure review.</p>";
  return backendServices.sendMail("Finance Closure Review", recipients.to, body, null, recipients.cc, false, null,
    { explicitRecipients: true, replyToAccount: party[2], threadKey: party[0] });
};

/**
* Executes sendThreadedBillingEmail_.
*/
backendServices.sendThreadedBillingEmail = function sendThreadedBillingEmail(subject, toEmail, bodyHtml, ccEmail, attachment = null, replyToEmail = null) {
  return backendServices.sendMail(subject, toEmail, bodyHtml, attachment, ccEmail, false, replyToEmail, { explicitRecipients: true, replyToAccount: toEmail });
};

/**
* Queues an email dispatch to run asynchronously via the 1-second background trigger.
*/
backendServices.sendMailAsync = function sendMailAsync(subject, toEmail, bodyHtml, ccEmail = null, bccEmail = false, replyToEmail = null, options = null, icsSpec = null) {
  if (manualTriggerAudience) {
    const restrict = value => backendServices.mailboxes(value).filter(email => manualTriggerAudience.has(email)).join(",");
    toEmail = restrict(toEmail);
    ccEmail = restrict(ccEmail);
    bccEmail = restrict(bccEmail);
    if (!toEmail) return false;
  }
  return backendServices.enqueueAsyncAppDetailNotification({
    type: "sendMail",
    subject: subject,
    toEmail: toEmail,
    bodyHtml: bodyHtml,
    ccEmail: ccEmail || null,
    bccEmail: bccEmail === undefined ? false : bccEmail,
    replyToEmail: replyToEmail || null,
    options: options || null,
    icsSpec: icsSpec || null
  });
};

/**
* Queues a threaded billing/account email dispatch to run asynchronously.
*/
backendServices.sendThreadedBillingEmailAsync = function sendThreadedBillingEmailAsync(subject, toEmail, bodyHtml, ccEmail = null, replyToEmail = null) {
  backendServices.enqueueAsyncAppDetailNotification({
    type: "sendMail",
    threadedBilling: true,
    subject: subject,
    toEmail: toEmail,
    bodyHtml: bodyHtml,
    ccEmail: ccEmail || null,
    replyToEmail: replyToEmail || null
  });
};

/**
* Escapes HTML special characters to prevent XSS in generated markup and emails.
*/
function escapeHtml(str) {
  return String(str || "")
  .replace(/&/g, "&amp;")
  .replace(/</g, "&lt;")
  .replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;")
  .replace(/'/g, "&#039;");
}

/**
* Returns and caches the encryption key once per execution (avoids thousands of PropertiesService RPCs).
*/
backendServices.getEncryptKey = function getEncryptKey() {
  if (executionCache.encryptKey) return executionCache.encryptKey;
  let key = "";
  try {
    const props = PropertiesService.getScriptProperties();
    key = props.getProperty("encryptKey") || "";
    if (!key) {
      key = "Finance Management Encryption";
      props.setProperty("encryptKey", key);
    }
  } catch (e) {
    key = "Finance Management Encryption";
  }
  executionCache.encryptKey = key;
  executionCache.encryptKeyCodes = key.split("").map((c) => c.charCodeAt(0));
  return key;
};

/**
* Obfuscates sensitive text values with the script encryption key for sheet storage.
*/
backendServices.encryptValue = function encryptValue(val) {
  if (val === null || val === undefined || val === "") return "";
  const str = String(val);
  if (str.startsWith("ENC_")) return str;
  const dataKey = dataCipherKey_(false);
  if (dataKey) return sealDataCell_(str, dataKey);
  const key = backendServices.getEncryptKey();
  const keyCodes = executionCache.encryptKeyCodes;
  const keyLen = keyCodes.length;
  const bytes = new Array(str.length);
  for (let i = 0; i < str.length; i++) {
    bytes[i] = (str.charCodeAt(i) ^ keyCodes[i % keyLen]) & 0xFF;
  }
  return "ENC_" + Utilities.base64Encode(bytes);
};

/**
* Decodes obfuscated sheet values back to plaintext while preserving dates.
*/
backendServices.decryptValue = function decryptValue(val) {
  if (val === null || val === undefined) return "";
  if (val instanceof Date) {
    return Utilities.formatDate(val, "Asia/Kolkata", "yyyy-MM-dd");
  }
  const str = String(val).trim();
  if (str.startsWith("ENC_GCM:")) return openDataCell_(str);
  if (!str) return "";
  if (/^\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}/.test(str)) {
    return str;
  }
  backendServices.getEncryptKey();
  const keyCodes = executionCache.encryptKeyCodes;
  const keyLen = keyCodes.length;

  if (str.startsWith("ENC_")) {
    try {
      const bytes = Utilities.base64Decode(str.substring(4));
      const chars = new Array(bytes.length);
      for (let i = 0; i < bytes.length; i++) {
        chars[i] = String.fromCharCode((bytes[i] & 0xFF) ^ keyCodes[i % keyLen]);
      }
      return chars.join("");
    } catch (e) {
      return str;
    }
  }

  try {
    const bytes = Utilities.base64Decode(str);
    if (bytes && bytes.length > 0) {
      let decoded = "";
      for (let i = 0; i < bytes.length; i++) {
        decoded += String.fromCharCode((bytes[i] & 0xFF) ^ keyCodes[i % keyLen]);
      }
      if (/^[\x20-\x7E\s]+$/.test(decoded)) {
        return decoded;
      }
    }
  } catch (e) {}

  return str;
};

const SUMMARY_CACHE_TTL_SECONDS = 1800;

/**
* Returns the current shared summary cache epoch token stored in ScriptCache.
*/
function getSummaryCacheEpoch() {
  if (typeof executionCache !== "undefined" && executionCache && executionCache.summaryEpoch) return executionCache.summaryEpoch;
  try {
    const val = CacheService.getScriptCache().get("summary_cache_epoch");
    if (val) {
      if (typeof executionCache !== "undefined" && executionCache) executionCache.summaryEpoch = val;
      return val;
    }
  } catch (e) {}
  return "1";
}

/**
* Returns a cached summary JSON payload or computes and caches a fresh result.
*/
function getOrComputeSummary_(cacheKey, computeFn, refresh = false) {
  const rawEpochKey = "v2_" + getSummaryCacheEpoch() + "_" + cacheKey;
  const fullKey = rawEpochKey.length > 220 ? ("h_" + computeSha256Hex(rawEpochKey)) : rawEpochKey;
  if (!refresh && executionCache[fullKey]) {
    return executionCache[fullKey];
  }
  const sc = CacheService.getScriptCache();
  const uc = CacheService.getUserCache();
  try {
    const cached = refresh ? null : sc.get(fullKey) || uc.get(fullKey);
    if (cached) {
      let val = cached;
      if (typeof cached === "string" && cached.indexOf('{"__wrappedJson":true,') === 0) {
        try {
          val = JSON.parse(cached).data;
        } catch (pErr) {
          val = null;
        }
      }
      const isEmptyCached = (val === null || val === undefined || val === "[]" || (Array.isArray(val) && val.length === 0));
      if (!isEmptyCached) {
        if (typeof executionCache !== "undefined" && executionCache) executionCache[fullKey] = val;
        return val;
      }
    }
  } catch (e) {}

  const result = computeFn();
  try {
    const isEmptyResult = (result === null || result === undefined || result === "[]" || (Array.isArray(result) && result.length === 0));
    if (!isEmptyResult) {
      if (typeof executionCache !== "undefined" && executionCache) executionCache[fullKey] = result;
      const serialized = (typeof result === "string") ? result : JSON.stringify({ __wrappedJson: true, data: result });
      if (serialized && serialized.length < 95000) {
        sc.put(fullKey, serialized, SUMMARY_CACHE_TTL_SECONDS);
        uc.put(fullKey, serialized, SUMMARY_CACHE_TTL_SECONDS);
      }
    } else if (refresh) {
      delete executionCache[fullKey];
      sc.remove(fullKey);
      uc.remove(fullKey);
    }
  } catch (e) {}
  return result;
}

/**
* Clears execution, ScriptCache, and UserCache summary keys by bumping the cache epoch after mutations.
*/
function invalidateSummaryCache_() {
  try {
    const nextEpoch = String(Date.now());
    try {
      CacheService.getScriptCache().put("summary_cache_epoch", nextEpoch, 21600);
    } catch (scErr) {}
    if (typeof executionCache !== "undefined" && executionCache) {
      const preserveConfig = executionCache.appDetailsConfig;
      const preserveSpreadsheet = executionCache.masterSpreadsheet;
      const preserveUsersData = executionCache.usersSheetData;
      const preserveFinWb = executionCache.spreadsheet;
      const preserveGoldWb = executionCache.goldWorkbook;
      const preserveCerWb = executionCache.ceremonialWorkbook;
      const preserveTasksWb = executionCache.tasksWorkbook;
      const preserveUsersWb = executionCache.usersWorkbook;
      executionCache = {
        appDetailsConfig: preserveConfig,
        masterSpreadsheet: preserveSpreadsheet,
        usersSheetData: preserveUsersData,
        spreadsheet: preserveFinWb,
        goldWorkbook: preserveGoldWb,
        ceremonialWorkbook: preserveCerWb,
        tasksWorkbook: preserveTasksWb,
        usersWorkbook: preserveUsersWb,
        summaryEpoch: nextEpoch
      };
    }
    const userEmail = extractCleanEmail(
    String(
    backendServices.getLoggedInUserEmail() ||
    PropertiesService.getUserProperties().getProperty("activeUserEmail") ||
    ""
    ).trim()
    );
    const keys = [
      "interestSummary",
      "currentMonthData",
      "chitSummary",
      "dashboardSummary",
      "dashboardSummary",
      "allActiveChitsDetails",
      "ceremonialContributions",
      "ceremonialSummary",
      "ceremonialToWhom",
      "ceremonyNames",
      "allSheetsMeta",
    ];
    if (userEmail) {
      keys.push("ceremonialContributions_" + userEmail);
      keys.push("ceremonialSummary_" + userEmail);
      keys.push("ceremonialToWhom_" + userEmail);
      keys.push("ceremonyNames_" + userEmail);
      keys.push("dashboardSummary_" + userEmail);
      keys.push("dashboardSummary_v7_" + userEmail);
      keys.push("interestSummary_" + userEmail);
      keys.push("currentMonthData_" + userEmail);
      keys.push("chitSummary_" + userEmail);
      keys.push("allActiveChitsDetails_" + userEmail);
    }
    CacheService.getUserCache().removeAll(keys);
  } catch (e) {
  }
}

// --- 1.2 USER AUTHENTICATION, SIGNUP, OTP & ACCOUNT MANAGEMENT ---

/**
* Opens a workbook via ScriptCache URL fast-path before scanning Drive candidate names.
*/
function openWorkbookViaCacheOrDrive(cachePropKey, candidateNames, requiredSheetName) {
  try {
    const cachedUrl = CacheService.getScriptCache().get(cachePropKey);
    if (cachedUrl) {
      const wb = SpreadsheetApp.openByUrl(cachedUrl);
      if (wb) return wb;
    }
  } catch (e) {}
  const scriptPropKey = "CACHED_URL_" + String(cachePropKey || "").toUpperCase();
  try {
    const propUrl = PropertiesService.getScriptProperties().getProperty(scriptPropKey);
    if (propUrl) {
      const wbProp = SpreadsheetApp.openByUrl(propUrl);
      if (wbProp) {
        try { CacheService.getScriptCache().put(cachePropKey, propUrl, 21600); } catch (eC) {}
        return wbProp;
      }
    }
  } catch (eProp) {}
  const byName = openWorkbookByNames(candidateNames, requiredSheetName, false);
  if (byName) {
    const wbUrl = byName.getUrl();
    try { CacheService.getScriptCache().put(cachePropKey, wbUrl, 21600); } catch (cErr) {}
    try { PropertiesService.getScriptProperties().setProperty(scriptPropKey, wbUrl); } catch (pErr) {}
    return byName;
  }
  return null;
}

/**
* Returns and caches the list of sheets in the primary finance workbook.
*/
backendServices.getWorkbook = function getWorkbook() {
  return executionCache.workbook || (executionCache.workbook = backendServices.getSpreadsheet().getSheets());
};

const FIN_TABS = {
  PARTIES: "Parties",
  LEDGER: "MonthlyLedger",
  CHIT: "ChitOverview",
  NON_AUCTION: "NonAuctionChits"
};

const FIN_HEADERS = {
  Parties: [
    "Party Id", "Sheet Name", "Owner Email", "Living Area",
    "Contact Number", "Email", "Interest Type", "Is Auction Chit",
    "Total Chit Terms", "Commission Pct", "Description",
    "Status", "Closed Date", "Closure Approved", "Non Auction Id"
  ],
  MonthlyLedger: [
    "Party Id", "Year", "Month", "Transaction Date", "Principal", "Interest Rate",
    "Expected Interest", "Previous Month Balance", "Prev Bal Manual Override", "Amount Received",
    "Chit Term", "Chit Type", "Chit Amount", "Current Balance"
  ],
  ChitOverview: [
    "Party Id", "Sheet Name", "Chit Value",
    ...Array.from({ length: 20 }, (_, i) => `Term ${i + 1}`)
  ],
  NonAuctionChits: [
    "Non Auction Id", "Organiser", "Chit Value",
    ...Array.from({ length: 20 }, (_, i) => `Term ${i + 1}`)
  ]
};

/**
* Decrypts a Users sheet data matrix (preserving header row, UUID salt, and PIN hash columns).
*/
backendServices.readSharedUserIdentity = function readSharedUserIdentity(value) {
  const text = String(value ?? "");
  if (!text.startsWith("shared:")) return null;
  const identity = JSON.parse(backendServices.decryptValue(text.slice(7)));
  if (!identity.salt || !backendServices.isValidMailbox(identity.email)) throw new Error("Invalid shared account identity.");
  return identity;
};

backendServices.encodeSharedUserIdentity = function encodeSharedUserIdentity(salt, email) {
  return "shared:" + backendServices.encryptValue(JSON.stringify({ salt, email }));
};

backendServices.readUserIdentityEmail = function readUserIdentityEmail(row, cols) {
  return backendServices.readSharedUserIdentity(row[cols.uuidCol])?.email ||
    extractCleanEmail(backendServices.decryptValue(row[cols.emailCol]));
};

backendServices.decryptUsersMatrix = function decryptUsersMatrix(vals) {
  if (!vals || vals.length <= 1) return vals || [];
  const cols = getUsersColumnIndices(vals[0] || []);
  const needsSharedView = cols.sharedInternalEmailCol < 0 && vals.slice(1).some(row => String(row[cols.uuidCol] ?? "").startsWith("shared:"));
  const sharedCol = needsSharedView ? vals[0].length : cols.sharedInternalEmailCol;
  return vals.map((row, idx) => {
    if (idx === 0) return needsSharedView ? [...row, "Shared Internal Email"] : row.slice();
    const clean = row.map((cell, cIdx) => {
      if (cIdx === cols.uuidCol || cIdx === cols.pinCol) return cell;
      if (cell instanceof Date) return cell;
      const s = String(cell !== undefined && cell !== null ? cell : "");
      if (s.startsWith("ENC_")) return backendServices.decryptValue(s);
      return cell;
    });
    const identity = backendServices.readSharedUserIdentity(row[cols.uuidCol]);
    if (identity) {
      clean[sharedCol] = clean[cols.emailCol];
      clean[cols.emailCol] = identity.email;
      clean[cols.uuidCol] = identity.salt;
    }
    return clean;
  });
};

/**
* Returns cached decrypted rows from the Users sheet for the current execution.
*/
backendServices.getAllUsersSheetData = function getAllUsersSheetData() {
  if (executionCache.allUsersSheetData) return executionCache.allUsersSheetData;
  try {
    const sheet = backendServices.getUsersSheet();
    const vals = sheet ? backendServices.decryptUsersMatrix(sheet.getDataRange().getValues()) : [];
    return (executionCache.allUsersSheetData = vals);
  } catch (e) {
    return [];
  }
};

/**
* Returns [Name, Email] pairs for all rows in the Users sheet using header-resolved column indices.
*/
backendServices.getAllUserNameEmailPairs = function getAllUserNameEmailPairs() {
  const allUsers = backendServices.getAllUsersSheetData();
  if (!allUsers || allUsers.length <= 1) return [];
  const cols = getUsersColumnIndices(allUsers[0] || []);
  return allUsers.slice(1).map((r) => [
    r[cols.nameCol] !== undefined ? r[cols.nameCol] : r[0],
    r[cols.emailCol] !== undefined ? r[cols.emailCol] : r[1]
  ]);
};

/**
* Looks up a user's display name by email address with title-case fallback.
*/
backendServices.getUserNameByEmail = function getUserNameByEmail(email) {
  if (!email) return "";
  const clean = String(email).trim().toLowerCase();
  try {
    const pairs = backendServices.getAllUserNameEmailPairs();
    const match = pairs.find((r) => extractCleanEmail(r[1]) === clean || String(r[1] || "").trim().toLowerCase() === clean);
    if (match && match[0]) return String(match[0]).trim();
  } catch (e) {}
  return clean.split("@")[0].replace(/[._-]/g, " ").replace(/\b\w/g, (l) => l.toUpperCase());
};

/**
* Returns the server-authenticated email from UserProperties or Google Session (never trusts arbitrary client input).
*/
backendServices.getActiveOrLoggedInEmail = function getActiveOrLoggedInEmail(verifiedEmail) {
  if (verifiedEmail && String(verifiedEmail).includes(".") && backendServices.verifyAuthSession(verifiedEmail)) {
    return backendServices.verifyAuthSession(verifiedEmail).email;
  }
  try {
    const activeEmail = PropertiesService.getUserProperties().getProperty("activeUserEmail");
    if (activeEmail && String(activeEmail).trim()) {
      return String(activeEmail).trim().toLowerCase();
    }
  } catch (e) {}
  try {
    const sessionEmail = Session.getActiveUser().getEmail();
    if (sessionEmail && String(sessionEmail).trim()) {
      return String(sessionEmail).trim().toLowerCase();
    }
  } catch (e) {}
  return "";
};

/**
* Returns the active or logged in user email.
*/
backendServices.getLoggedInUserEmail = function getLoggedInUserEmail() {
  return backendServices.getActiveOrLoggedInEmail();
};

/**
* Checks if the user has an active privileged role (Admin or Manager).
*/
backendServices.isPrivilegedUserRole = function isPrivilegedUserRole(email) {
  const role = backendServices.getUserRole(email);
  return role === "manager" || role === "admin";
};

/**
* Checks if the user has an active Admin role.
*/
backendServices.isAdminUserRole = function isAdminUserRole(email) {
  return backendServices.getUserRole(email) === "admin";
};

/**
* Returns the normalized active user role ('admin', 'manager', or 'user').
*/
backendServices.getUserRole = function getUserRole(email) {
  const targetEmail = email && String(email).includes("@")
  ? extractCleanEmail(email)
  : backendServices.getActiveOrLoggedInEmail(email);
  if (!targetEmail) return "user";
  try {
    const allUsersFull = backendServices.getAllUsersSheetData();
    if (!allUsersFull || allUsersFull.length <= 1) return "user";
    const cols = getUsersColumnIndices(allUsersFull[0] || []);
    const allUsers = allUsersFull.slice(1);
    const userRow = allUsers.find(
    (r) => extractCleanEmail(r[cols.emailCol]) === targetEmail &&
    String(r[cols.statusCol] || "").trim().toLowerCase() === "active"
    );
    if (!userRow) return "user";
    const role = String(userRow[cols.roleCol] || "User").trim().toLowerCase();
    return role;
  } catch (e) {
    return "user";
  }
};

/**
* Finds a populated Users sheet row by email, full name, or unambiguous pure name.
*/
backendServices.findUserRowByIdentifier = function findUserRowByIdentifier(emailOrName) {
  if (!emailOrName) return null;
  const allUsers = backendServices.getAllUsersSheetData();
  if (!allUsers || allUsers.length <= 1) return null;
  const headers = allUsers[0] || [];
  const cols = getUsersColumnIndices(headers);
  const rows = allUsers.slice(1);
  const cleanTarget = extractCleanEmail(emailOrName) || String(emailOrName).trim().toLowerCase();
  const cleanName = String(emailOrName).split("(")[0].trim().toLowerCase();

  let exact = rows.find((r) => {
    const uEmail = extractCleanEmail(r[cols.emailCol]) || String(r[cols.emailCol] || "").trim().toLowerCase();
    const uName = String(r[cols.nameCol] || "").trim().toLowerCase();
    const uPureName = uName.split("(")[0].trim();
    return (cleanTarget && uEmail === cleanTarget) ||
    (cleanTarget && uName === cleanTarget) ||
    (cleanName && uPureName === cleanName);
  });
  if (exact) return { row: exact, cols: cols, rowIndex: allUsers.indexOf(exact) };

  if (cleanName && cleanName.length >= 2) {
    const prefixMatches = rows.filter((r) => {
      const uPureName = String(r[cols.nameCol] || "").split("(")[0].trim().toLowerCase();
      return uPureName && (uPureName.startsWith(cleanName + " ") || cleanName.startsWith(uPureName + " "));
    });
    if (prefixMatches.length === 1) return { row: prefixMatches[0], cols: cols, rowIndex: allUsers.indexOf(prefixMatches[0]) };
  }
  return null;
};

const PORTAL_MODULES_CANONICAL = ["Plan My Day", "Finance", "Gold", "Event"];

/**
* Resolves semantic column indices in the Users sheet header row with safe defaults. Resolves column indices by Users sheet header name (A..N).
*/
backendServices.normalizeUserColumnHeader = function normalizeUserColumnHeader(header) {
  return String(header || "").normalize("NFKC").replace(/[\u200B-\u200D\uFEFF]/g, "")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
};

backendServices.isMonetaryBillHeader = function isMonetaryBillHeader(header) {
  return /^(?:(?:pending |outstanding |due )?bill amount(?: (?:due|inr|rs|in rupees|rupees|in inr))?|outstanding (?:amount|balance)|amount due)$/.test(backendServices.normalizeUserColumnHeader(header));
};

backendServices.findBillAmountColumn = function findBillAmountColumn(headers) {
  const names = headers.map(backendServices.normalizeUserColumnHeader);
  const canonical = names.flatMap((name, index) => name === "bill amount" ? [index] : []);
  if (canonical.length) return canonical.length === 1 ? canonical[0] : -1;
  const aliases = /^(?:(?:pending |outstanding |due )?bill amount(?: (?:due|inr|rs|in rupees|rupees|in inr))?|(?:mark )?bill (?:as )?paid(?: (?:yes no|yes or no|y n|status))?|bill (?:payment(?: status)?|outstanding)|outstanding (?:bill|amount|balance)|amount due)$/;
  const matches = names.flatMap((name, index) => aliases.test(name) ? [index] : []);
  return matches.length === 1 ? matches[0] : -1;
};

function getUsersColumnIndices(headers) {
  const hList = Array.isArray(headers) ? headers.map(backendServices.normalizeUserColumnHeader) : [];
  const billIndex = backendServices.findBillAmountColumn(Array.isArray(headers) ? headers : []);
  const findCol = (pred, fallback) => {
    const idx = hList.findIndex(pred);
    return idx !== -1 ? idx : fallback;
  };
  const isAttemptHeader = h => /(?:failed|invalid|unsuccessful|incorrect)/.test(h) && /(?:attempt|login|count|tries)/.test(h) || /^(?:login|pin) (?:attempts|attempt count|tries)$/.test(h);
  const pinChangedAt = findCol(h => h.includes("pin") && (h.includes("chang") || h.includes("date") || h.includes("update") || h.includes("time")), -1);
  return {
    sharedInternalEmailCol: findCol(h => h === "shared internal email", -1),
    oldPinsCol: findCol(h => /^(?:old pins?|pin history|previous pins?)$/.test(h), -1),
    failedLoginCol: findCol(isAttemptHeader, pinChangedAt === 11 && !hList[12] ? 12 : -1),
    needsFailedLoginHeader: pinChangedAt === 11 && !hList[12] && !hList.some(isAttemptHeader),
    nameCol: findCol((h) => h === "name" || h === "full name" || h === "user name" || h === "username" || h.includes("member name"), 0),
    emailCol: findCol((h) => h === "email" || h === "e mail" || h === "email id" || h === "email address" || h === "user email" || h === "mail", 1),
    statusCol: findCol((h) => h === "status" || h.includes("account status"), 2),
    roleCol: findCol((h) => h === "role" || h.includes("user role"), 3),
    moduleAccessCol: findCol((h) => h === "current access" || h === "access to" || h.includes("access to") || h.includes("accessible tab") || h.includes("portal module") || h.includes("allowed module") || h === "modules" || h === "tabs", 4),
    pendingModulesCol: findCol((h) => h === "changed modules" || h === "new access requested" || h === "requested modules" || h.includes("requested module") || h.includes("pending module") || h.includes("requested access"), 5),
    billPaidCol: billIndex < 0 ? 6 : billIndex,
    internalEmployeeCol: findCol((h) => h.includes("internal employee") || h.includes("internal emp"), 7),
    lastLoginCol: findCol((h) => h.includes("last log") || h.includes("last login") || h.includes("last sign"), 8),
    dobCol: findCol((h) => h === "dob" || h.includes("date of birth") || h.includes("birth"), 9),
    pinDateCol: findCol((h) => h.includes("pin") && (h.includes("date") || h.includes("change") || h.includes("update") || h.includes("modified") || h.includes("time")), 10),
    managersCol: findCol((h) => h === "managers" || h === "assigned managers" || (h.includes("manager") && (h.includes("view") || h.includes("data") || h.includes("consent") || h.includes("list"))), 11),
    managerViewCol: findCol((h) => h === "managers" || h === "assigned managers" || (h.includes("manager") && (h.includes("view") || h.includes("data") || h.includes("consent") || h.includes("list"))), 11),
    uuidCol: findCol((h) => h.includes("uuid") || h.includes("uid") || h === "id" || h.includes("salt"), 12),
    pinCol: findCol((h) => !/^(?:old pins?|pin history|previous pins?)$/.test(h) && !isAttemptHeader(h) && (h.includes("pin") || h.includes("password")) && !h.includes("date") && !h.includes("change") && !h.includes("update") && !h.includes("modified") && !h.includes("expiry"), 13)
  };
}

backendServices.inactiveAccountColumns = function inactiveAccountColumns(cols, width) {
  return [...new Set([cols.pinCol, cols.oldPinsCol, cols.pinDateCol, cols.lastLoginCol, cols.pendingModulesCol])]
    .filter(index => Number.isInteger(index) && index >= 0 && index < width);
};

backendServices.clearInactiveAccountFields = function clearInactiveAccountFields(sheet, rowNumber, cols, width) {
  for (const index of backendServices.inactiveAccountColumns(cols, width)) {
    sheet.getRange(rowNumber, index + 1).setValue("");
  }
  executionCache.allUsersSheetData = null;
};

/**
* Normalizes semicolon/comma lists or arrays of module selections into canonical portal tab names.
*/
function normalizePortalModules(rawInput) {
  if (!rawInput) return [];
  let input = rawInput;
  if (typeof input === "string" && /^[\s]*[\[{]/.test(input)) {
    try { input = JSON.parse(input); } catch (err) { return []; }
  }
  const tokens = Array.isArray(input) ? input : (typeof input === "object" ? Object.keys(input || {}) : String(input).split(/[;,|\n]+/));
  const matched = new Set();
  tokens.forEach((tok) => {
    const clean = String(typeof tok === "object" && tok ? tok.name || tok.app || tok.key || "" : tok || "").trim().toLowerCase();
    if (!clean || clean.startsWith("email:")) return;
    if (clean === "plan my day" || clean === "tasks" || clean === "plan" || clean.includes("plan my day")) {
      matched.add("Plan My Day");
    } else if (clean === "finance" || clean === "interestandchit" || clean.includes("interest") || clean.includes("chit") || clean.includes("finance")) {
      matched.add("Finance");
    } else if (clean === "gold" || clean.includes("gold") || clean.includes("silver")) {
      matched.add("Gold");
    } else if (clean === "event" || clean.includes("event") || clean === "ceremony" || clean.includes("ceremon")) {
      matched.add("Event");
    }
  });
  return PORTAL_MODULES_CANONICAL.filter((m) => matched.has(m));
}

/**
* Formats normalized portal modules as a semicolon-delimited string.
*/
backendServices.normalizeCurrentAccess = function normalizeCurrentAccess(value) {
  let tokens = value;
  if (typeof value === "string" && /^\s*\[/.test(value)) {
    try { tokens = JSON.parse(value); } catch (error) { return []; }
  }
  if (!Array.isArray(tokens)) tokens = String(tokens || "").split(/[;,|\n]+/);
  const subscriptions = new Set();
  for (const item of tokens) {
    const key = String(typeof item === "object" && item ? item.name || item.key || "" : item || "").trim().toLowerCase();
    if (/^email:(?:[a-z0-9_.!~*'()-]|%[0-9a-f]{2})+$/.test(key)) subscriptions.add(key);
  }
  return [...normalizePortalModules(value), ...[...subscriptions].sort()];
};

backendServices.getEmailAccessOptions = function getEmailAccessOptions(raw) {
  if (!raw) return [];
  let entries;
  try { entries = Array.isArray(raw) ? raw : JSON.parse(raw); } catch (error) { return []; }
  if (!Array.isArray(entries)) return [];
  const choices = new Map();
  for (const item of entries) {
    const name = String(item?.role || item?.key || "").trim();
    const cents = backendServices.billCents(item?.price ?? item?.name ?? item?.value);
    if (!name || name.length > 120 || /[@\r\n<>]|https?:|www\./i.test(name) || cents === null) continue;
    const key = "email:" + encodeURIComponent(name.toLowerCase()).toLowerCase();
    if (!choices.has(key)) choices.set(key, { key, name, price: cents / 100 });
  }
  return [...choices.values()];
};

backendServices.getConfiguredEmailAccess = function getConfiguredEmailAccess(config = backendServices.getAppDetailsConfig()) {
  const key = Object.keys(config || {}).find(name => name.toLowerCase() === "emaillist");
  return backendServices.getEmailAccessOptions(key ? config[key] : null);
};

backendServices.normalizeSelectableAccess = function normalizeSelectableAccess(value) {
  const access = backendServices.normalizeCurrentAccess(value);
  const subscriptions = access.filter(key => key.startsWith("email:"));
  if (!subscriptions.length) return access;
  const options = backendServices.getConfiguredEmailAccess();
  const configured = new Set(options.map(option => option.key));
  return subscriptions.every(key => configured.has(key)) ? access : null;
};

backendServices.getEmailSubscribers = function getEmailSubscribers(category, allowedEmails) {
  const choices = backendServices.getEmailAccessOptions(backendServices.getRequiredAppDetail("emailList"));
  const topic = category === "gmp" ? /\bgmp\b/i : /\b(?:gold|silver|sliver)\b/i;
  const keys = new Set(choices.filter(choice => topic.test(choice.name)).map(choice => choice.key));
  if (!keys.size) return [];
  const rows = backendServices.getAllUsersSheetData();
  const cols = getUsersColumnIndices(rows[0]);
  const recipients = rows.slice(1).flatMap(row => {
    const email = extractCleanEmail(row[cols.emailCol]);
    if (!backendServices.isValidMailbox(email) || !backendServices.isActiveAccount(row[cols.statusCol]) ||
      (allowedEmails && !allowedEmails.has(email))) return [];
    return backendServices.normalizeCurrentAccess(row[cols.moduleAccessCol]).some(key => keys.has(key)) ? [email] : [];
  });
  return [...new Set(recipients)];
};

backendServices.describeCurrentAccess = function describeCurrentAccess(raw, options) {
  const names = new Map(options.map(option => [option.key, option.name]));
  return backendServices.normalizeCurrentAccess(raw)
    .map(key => key.startsWith("email:") ? names.get(key) : key).filter(Boolean).join(", ");
};

backendServices.encodeCurrentAccess = function encodeCurrentAccess(value) {
  return backendServices.encryptValue(JSON.stringify(backendServices.normalizeCurrentAccess(value).map(name => ({ name }))));
};

backendServices.encodeAccessRequest = function encodeAccessRequest(current, wanted) {
  const before = backendServices.normalizeCurrentAccess(current);
  const after = backendServices.normalizeCurrentAccess(wanted);
  return backendServices.encryptValue(JSON.stringify({ added: after.filter(name => !before.includes(name)), removed: before.filter(name => !after.includes(name)) }));
};

backendServices.requestedAccess = function requestedAccess(current, request) {
  if (request && /^\s*\{/.test(String(request))) {
    try {
      const delta = JSON.parse(String(request));
      if (Array.isArray(delta.added) && Array.isArray(delta.removed)) {
        const removed = backendServices.normalizeCurrentAccess(delta.removed);
        return backendServices.normalizeCurrentAccess([...backendServices.normalizeCurrentAccess(current).filter(name => !removed.includes(name)), ...backendServices.normalizeCurrentAccess(delta.added)]);
      }
    } catch (error) {}
  }
  return backendServices.normalizeCurrentAccess(request);
};

function formatPortalModules(rawInput) {
  return backendServices.normalizeCurrentAccess(rawInput).join(";");
}

backendServices.describeAccessChange = function describeAccessChange(previous, next) {
  const emailOptions = backendServices.getConfiguredEmailAccess();
  return {
    field: "Current Access",
    oldVal: backendServices.describeCurrentAccess(previous, emailOptions) || "-",
    newVal: backendServices.describeCurrentAccess(next, emailOptions) || "-"
  };
};

backendServices.getRemovedDataApps = function getRemovedDataApps(previous, next) {
  const granted = new Set(normalizePortalModules(next));
  return normalizePortalModules(previous).filter(app => !granted.has(app));
};

/**
* Returns active Administrator email addresses for private admin-only lifecycle notifications.
*/
backendServices.getActiveAdminEmails = function getActiveAdminEmails() {
  try {
    const allUsers = backendServices.getAllUsersSheetData();
    if (!allUsers || allUsers.length <= 1) return [];
    const cols = getUsersColumnIndices((allUsers[0] || []).map((h) => String(h || "").trim().toLowerCase()));
    return [...new Set(
      allUsers.slice(1)
        .filter((r) => String(r[cols.statusCol] || "").trim().toLowerCase() === "active" && String(r[cols.roleCol] || "").trim().toLowerCase() === "admin")
        .map((r) => extractCleanEmail(r[cols.emailCol] !== undefined ? r[cols.emailCol] : r[1]))
        .filter(Boolean)
    )];
  } catch (e) {
    return [];
  }
};

/**
* Returns active Manager emails from the Users sheet (falls back to active Admins if no Managers exist).
*/
backendServices.getActiveManagerEmails = function getActiveManagerEmails() {
  const mgrs = backendServices.getAllActiveManagerEmails();
  return mgrs.length > 0 ? mgrs : backendServices.getActiveAdminEmails();
};

/**
* Returns the Users directory sheet from the operational workbook.
*/
backendServices.getUsersSheet = function getUsersSheet() {
  if (executionCache.usersSheet) return executionCache.usersSheet;
  try {
    const wb = backendServices.getUsersWorkbook();
    if (wb) {
      const sheet = findSheetByNames(wb, USERS_SHEET_CANDIDATES);
      if (sheet) return (executionCache.usersSheet = sheet);
    }
  } catch (e) {}
  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = findSheetByNames(active, USERS_SHEET_CANDIDATES);
    if (sheet) return (executionCache.usersSheet = sheet);
  } catch (e3) {}
  return null;
};

/**
* Sends a birthday wish immediately via sendDailyBirthdayGreetings if an updated DOB matches today.
*/
function formatDateToYYYYMMDD(value) {
  if (!value) return "";
  if (value instanceof Date) {
    return isNaN(value.getTime()) ? "" : formatDateIST(value, "yyyy-MM-dd");
  }
  const s = String(value).trim();
  if (!s) return "";
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
  const isoPrefix = s.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})/);
  if (isoPrefix) {
    return `${isoPrefix[1]}-${String(isoPrefix[2]).padStart(2, "0")}-${String(isoPrefix[3]).padStart(2, "0")}`;
  }
  const slashMatch = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
  if (slashMatch) {
    const p1 = Number(slashMatch[1]), p2 = Number(slashMatch[2]), yr = Number(slashMatch[3]);
    const d = p2 > 12 ? new Date(yr, p1 - 1, p2) : new Date(yr, p2 - 1, p1);
    return isNaN(d.getTime()) ? "" : formatDateIST(d, "yyyy-MM-dd");
  }
  const parsed = new Date(s);
  return isNaN(parsed.getTime()) ? "" : formatDateIST(parsed, "yyyy-MM-dd");
}

function getActiveManagersList(authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return JSON.stringify([]);
  const usersSheet = backendServices.getUsersSheet();
  const allUsers = backendServices.decryptUsersMatrix(usersSheet.getDataRange().getValues());
  const cols = getUsersColumnIndices(allUsers[0] || []);
  const out = [];
  const seen = new Set();
  for (let i = 1; i < allUsers.length; i++) {
    const r = allUsers[i];
    const em = extractCleanEmail(r[cols.emailCol]) || String(r[cols.emailCol] || "").trim().toLowerCase();
    const role = String(r[cols.roleCol] || "").trim().toLowerCase();
    const st = String(r[cols.statusCol] || "").trim().toLowerCase();
    const name = String(r[cols.nameCol] || "").trim();
    if (!em || seen.has(em) || role !== "manager" || st !== "active") continue;
    seen.add(em);
    out.push({ name: `${name || em.split("@")[0]} (${em})`, email: em, role: "manager", status: "active" });
  }
  return JSON.stringify(out);
}

backendServices.triggerBirthdayWishIfDobIsToday = function triggerBirthdayWishIfDobIsToday(dobVal, userEmail) {
  try {
    const cleanEmail = extractCleanEmail(userEmail);
    if (!dobVal || !cleanEmail) return;
    const today = new Date();
    const todayMonth = today.getMonth();
    const todayDay = today.getDate();
    let isToday = false;
    if (dobVal instanceof Date && !isNaN(dobVal.getTime())) {
      isToday = (dobVal.getMonth() === todayMonth && dobVal.getDate() === todayDay);
    } else {
      const dobStr = String(dobVal).trim();
      const isoMatch = dobStr.match(/^(\d{4})[-/](\d{1,2})[-/](\d{1,2})/);
      if (isoMatch) {
        isToday = (parseInt(isoMatch[2], 10) - 1 === todayMonth && parseInt(isoMatch[3], 10) === todayDay);
      } else {
        const parsed = new Date(dobStr);
        if (!isNaN(parsed.getTime())) {
          isToday = (parsed.getMonth() === todayMonth && parsed.getDate() === todayDay);
        }
      }
    }
    if (isToday) {
      backendServices.sendDailyBirthdayGreetings(false, cleanEmail);
    }
  } catch (e) {}
};

/**
* Returns active/filtered user list for the "Send Email to Users" trigger modal.
*/
function getUsersDirectoryForEmail(authToken, purpose = "compose") {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return [];
  const allUsers = backendServices.getAllUsersSheetData();
  if (!allUsers || allUsers.length <= 1) return [];
  const cols = getUsersColumnIndices(allUsers[0] || []);
  const emailOptions = backendServices.getConfiguredEmailAccess();
  const mCol = cols.managersCol !== undefined ? cols.managersCol : cols.managerViewCol;
  const requester = session.email.toLowerCase();
  const inactiveCleanup = purpose === "inactiveCleanup";
  return allUsers.slice(1)
    .map((r) => {
      const email = extractCleanEmail(r[cols.emailCol]);
      if (!backendServices.isValidMailbox(email) || email === requester ||
          !backendServices.parseUserManagers(r[mCol]).includes(requester)) return null;
      if (inactiveCleanup && String(r[cols.statusCol] || "").trim().toLowerCase() !== "inactive") return null;
      if (inactiveCleanup) return { name: String(r[cols.nameCol] || email).split("(")[0].trim(), email, status: "Inactive" };
      return {
        name: String(r[cols.nameCol] || email).split("(")[0].trim(),
        email,
        status: String(r[cols.statusCol] || "").trim() || "Unknown",
        role: String(r[cols.roleCol] || "User").trim(),
        managers: backendServices.parseUserManagers(r[mCol]).join(", "),
        dob: r[cols.dobCol] ? (r[cols.dobCol] instanceof Date ? formatDateIST(r[cols.dobCol], "yyyy-MM-dd") : String(backendServices.decryptValue(r[cols.dobCol]) || r[cols.dobCol]).slice(0, 10)) : "",
        pinChangedOn: r[cols.pinDateCol] ? (r[cols.pinDateCol] instanceof Date ? formatDateIST(r[cols.pinDateCol], "yyyy-MM-dd") : String(r[cols.pinDateCol]).slice(0, 10)) : "",
        lastLogin: r[cols.lastLoginCol] ? (r[cols.lastLoginCol] instanceof Date ? formatDateIST(r[cols.lastLoginCol], "yyyy-MM-dd") : String(r[cols.lastLoginCol]).slice(0, 10)) : "",
        accessibleTabs: backendServices.describeCurrentAccess(r[cols.moduleAccessCol], emailOptions),
        billAmount: r[cols.billPaidCol] === "" || r[cols.billPaidCol] == null ? "" : backendServices.readBillAmount(r[cols.billPaidCol]).cents / 100,
        internalEmployee: isTruthyUserFlag(r[cols.internalEmployeeCol]) ? "Yes" : "No"
      };
    })
    .filter(Boolean)
    .sort((a, b) => a.name.localeCompare(b.name));
}

/**
* Serves the hardened single-page web application or processes signed user-approval links.
*/
function doGet(e) {
  if (e && e.parameter && (e.parameter.action === "approve_user" || e.parameter.approveUser)) {
    const targetEmail = e.parameter.email || e.parameter.approveUser;
    const approvalToken = e.parameter.token || "";
    const isTokenValid = backendServices.verifyActionToken("approve_user", targetEmail, approvalToken);
    const approveResult = isTokenValid
    ? backendServices.approveUserDirectInternal(targetEmail)
    : "Error - Unauthorized or expired approval link. Please sign in as a manager to approve users.";
    const isSuccess = String(approveResult).toLowerCase().includes("success");
    const portalUrl = getDynamicPortalUrl();
    const appTitle = getDynamicAppTitle();
    const logoUrl = backendServices.normalizeAppLogoUrl(getAppConfigValue(backendServices.getAppDetailsConfig(), ["appLogoUrl"]));
    const approvalOut = HtmlService.createHtmlOutput(`
    <!DOCTYPE html>
    <html>
    <head>
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>${escapeHtml(appTitle)} - User Approval</title>
      <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;600;700&amp;display=swap">
      <style>
        body { font-size: 12px; font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; background: #0b1329; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; box-sizing: border-box; }
        .card { background: #111e38; border: 1px solid rgba(255,255,255,0.1); border-radius: 16px; box-shadow: 0 20px 40px rgba(0,0,0,0.5); padding: 36px 28px; max-width: 480px; width: 100%; text-align: center; border-top: 5px solid ${isSuccess ? '#10b981' : '#ef4444'}; }
        h2 { margin-top: 0; font-size: 12px; font-weight: 700; color: #ffffff; }
        p { color: #94a3b8; font-size: 12px; line-height: 1.6; margin: 12px 0 20px; }
        .badge { display: inline-block; padding: 6px 14px; background: ${isSuccess ? 'rgba(16, 185, 129, 0.15)' : 'rgba(239, 68, 68, 0.15)'}; color: ${isSuccess ? '#34d399' : '#f87171'}; border: 1px solid ${isSuccess ? 'rgba(16, 185, 129, 0.3)' : 'rgba(239, 68, 68, 0.3)'}; border-radius: 20px; font-weight: 600; font-size: 12px; margin-bottom: 16px; }
        .btn { display: inline-block; padding: 12px 28px; background: #7953a5; color: #ffffff; text-decoration: none; border-radius: 8px; font-weight: 600; font-size: 12px; transition: background 0.2s; }
        .btn:hover { background: #603884; }
      </style>
    </head>
    <body style="font-size: 12px;">
      <div class="card">
        <h2>${isSuccess ? 'User Access Approved' : 'Approval Request Status'}</h2>
        <div class="badge">${escapeHtml(approveResult)}</div>
        <p>${isSuccess ? `User account for <strong>${escapeHtml(targetEmail)}</strong> has been successfully approved and activated. The user has been notified via email.` : `Action could not be completed: ${escapeHtml(approveResult)}`}</p>
      <a class="btn" href="${escapeHtml(portalUrl)}">Open ${escapeHtml(getDynamicAppName())}</a>
      </div>
      </body>
      </html>
      `)
      .addMetaTag("viewport", "width=device-width, initial-scale=1.0, viewport-fit=cover")
      .setTitle(appTitle + " - User Approval")
      .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.DEFAULT);
      return backendServices.setPortalFavicon(approvalOut, logoUrl);
    }

      try {
        const cachedAppDetails = backendServices.getCachedAppDetailsConfigOnly();
        if (!cachedAppDetails) {
          // Fast cold-start shell: return WebPage immediately without blocking on SpreadsheetApp/DriveApp; client fetches getPublicAppConfig() async.
          return HtmlService.createHtmlOutputFromFile("WebPage")
          .addMetaTag("viewport", "width=device-width, initial-scale=1.0, viewport-fit=cover")
          .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.DEFAULT);
        }

        const publicCfg = buildPublicAppConfig(cachedAppDetails);
        const dynamicAppName = publicCfg.appName;
        const dynamicAppTitle = publicCfg.appTitle;

        // Never expose internal spreadsheet URLs, Drive links, or private emails to unauthenticated pre-login HTML.
        const sanitizeJsonForHtml = (val) => JSON.stringify(val === undefined ? "" : val)
        .replace(/</g, "\\u003c")
        .replace(/>/g, "\\u003e")
        .replace(/&/g, "\\u0026")
        .replace(/\u2028/g, "\\u2028")
        .replace(/\u2029/g, "\\u2029");

        const safeAppConfigJson = sanitizeJsonForHtml(publicCfg);

        const escapeHtmlAttrText = (str) => String(str === undefined || str === null ? "" : str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");

    const brandVersion = publicCfg.appVersion
      ? `<span class="brand-version app-version-display">(${escapeHtmlAttrText(publicCfg.appVersion)})</span>`
      : '<span class="brand-version app-version-display" hidden></span>';
    const serverBrandInnerHtml = `<span class="app-name-display">${escapeHtmlAttrText(dynamicAppName)}</span>${brandVersion}`;

    const hydratedHtml = HtmlService.createHtmlOutputFromFile("WebPage").getContent()
    .replace(/<title>[\s\S]*?<\/title>/i, () => "<title>" + escapeHtmlAttrText(dynamicAppTitle) + "</title>")
    .replace(/(<h2\b[^>]*\bid="navbar-brand-title"[^>]*>)[\s\S]*?(<\/h2>)/i, (_, a, b) => a + serverBrandInnerHtml + b)
    .replace(/(<div id="server-app-config"[^>]*>)[\s\S]*?(<\/div>)/i, (_, a, b) => a + escapeHtmlAttrText(safeAppConfigJson) + b);

    const output = HtmlService.createHtmlOutput(hydratedHtml)
    .addMetaTag("viewport", "width=device-width, initial-scale=1.0, viewport-fit=cover")
    .setTitle(dynamicAppTitle)
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.DEFAULT);
    return backendServices.setPortalFavicon(output,
      backendServices.normalizeAppLogoUrl(getAppConfigValue(cachedAppDetails, ["appLogoUrl"])));
  } catch (err) {
    const safeMsg = escapeHtml(err && err.message ? err.message : err);
    return HtmlService.createHtmlOutput(
    "<link rel=\"stylesheet\" href=\"https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;600;700&amp;display=swap\">" +
    "<div style=\"font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif;font-size: 12px;padding:30px;color:#d32f2f;background:#fff8f8;border:1px solid #ffcdd2;border-radius:8px;max-width:600px;margin:40px auto;\">" +
    "<h2>Application Initialization Error</h2>" +
    "<p><b>Message:</b> " + safeMsg + "</p>" +
    "<p style='color:#555;'>Please ensure both WebPageAndTriggerHandler.gs and WebPage.html are saved and deployed as a New Deployment.</p>" +
    "</div>"
    )
    .setTitle(getDynamicAppTitle())
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.DEFAULT);
  }
}

/**
* Registers a new user (or re-registers a closed/inactive user) with strict role/status validation.
*/
backendServices.isManagedEmailAlias = function isManagedEmailAlias(email) {
  return String(email || "").endsWith("@inactive.portal.invalid");
};

backendServices.checkManagedEmail = function checkManagedEmail(rows, cols, email, status, employee, exceptIndex = -1) {
  const matches = rows.filter((row, index) => index > 0 && index !== exceptIndex &&
    (extractCleanEmail(row[cols.emailCol]) === email || extractCleanEmail(row[cols.sharedInternalEmailCol]) === email));
  if (!matches.length) return { shared: false };
  if (!isTruthyUserFlag(employee) || String(status || "").trim().toLowerCase() !== "inactive" ||
      matches.some(row => !isTruthyUserFlag(row[cols.internalEmployeeCol]))) {
    return { error: "Error - Email address: A shared address requires an Inactive internal employee, and everyone using the address must be internal." };
  }
  return { shared: true };
};

function saveNewUser(data) {
  const registration = withScriptLock(() => {
    const userData = JSON.parse(data);
    if (checkAndBlockMaliciousInput(userData, "saveNewUser", userData.email || "")) {
      return "Error - Security alert triggered. Request blocked.";
    }
    const callerSession = requireAuthSession(userData, { requirePrivileged: true });
    if (!callerSession) {
      const signupError = backendServices.getPublicSignupError(backendServices.getAppDetailsConfig());
      if (signupError) return signupError;
    }
    if (!callerSession && userData.termsAccepted !== true) {
      return "Error - Please accept the Privacy Policy and Terms & Conditions.";
    }
    const usersSheet = backendServices.getUsersSheet();
    const rawUsers = usersSheet.getDataRange().getValues();
    const allUsers = backendServices.decryptUsersMatrix(rawUsers);
    const cols = getUsersColumnIndices(allUsers[0] || []);

    let userName = sanitizeSheetInput(String(userData.name || "").trim());
    if (!userName || /^\d+$/.test(userName) || userName.length < 2) {
      return "Error - Full name cannot be numeric or a PIN. Please enter a valid name.";
    }

    const cleanPinStr = String(userData.pin || "").trim();
    if (!callerSession || cleanPinStr) {
      const pinErr = backendServices.validateStrongPin(cleanPinStr, { label: "PIN", dob: userData.dob });
      if (pinErr) return pinErr;
    }

    const cleanNewUserEmail = String(userData.email || "").trim().toLowerCase();
    if (!backendServices.isValidMailbox(cleanNewUserEmail)) {
      return "Error - Please enter a valid email address.";
    }
    const rawReferralEmail = String(userData.referralEmail || "").trim();
    const referralEmails = rawReferralEmail ? [...new Set(rawReferralEmail.split(",").map(email => email.trim().toLowerCase()))] : [];
    if (referralEmails.some(email => !backendServices.isValidMailbox(email))) {
      return "Error - Please enter valid referral manager email address(es) separated by commas.";
    }
    if (userData.dob && isFutureDateStringIST(userData.dob)) {
      return "Error - Date of Birth cannot be a future date.";
    }

    const allActiveMgrs = backendServices.getAllActiveManagerEmails();
    const requestedManagers = callerSession
      ? backendServices.parseUserManagers(userData.managers ?? userData.managerView)
      : (referralEmails.length ? referralEmails : allActiveMgrs.filter(email => email !== cleanNewUserEmail));
    const managersList = requestedManagers.filter(email => email !== cleanNewUserEmail && allActiveMgrs.includes(email));
    if (!callerSession && !referralEmails.length && !managersList.length) {
      return "Error - Signup is temporarily unavailable because no manager is available to review your registration.";
    }
    if (!managersList.length || managersList.length !== requestedManagers.length) {
      return "Error - Select at least one valid active manager for this user.";
    }

    if (!callerSession) {
      const signUpOtp = String(userData.otp || "").trim();
      if (!signUpOtp) return "Error - Please enter the 6-digit OTP sent to your email.";
      const otpRes = backendServices.verifyEmailOtpCode(cleanNewUserEmail, signUpOtp, "signup");
      if (!otpRes.ok) return otpRes.message;
    }

    if (backendServices.isManagedEmailAlias(cleanNewUserEmail)) return "Error - Email address: Enter a real email address.";
    const status = callerSession ? (userData.status || "Pending") : "Pending";
    const sharing = callerSession
      ? backendServices.checkManagedEmail(allUsers, cols, cleanNewUserEmail, status, userData.internalEmployee)
      : { shared: false };
    if (sharing.error) return sharing.error;
    if (!callerSession && allUsers.slice(1).some(row => extractCleanEmail(row[cols.sharedInternalEmailCol]) === cleanNewUserEmail)) {
      return "Error - An account with this email already exists. Please sign in using the Sign in option below.";
    }
    const existingUserIndex = allUsers.findIndex((row, idx) => idx > 0 && extractCleanEmail(row[cols.emailCol]) === cleanNewUserEmail);
    if (existingUserIndex !== -1 && !sharing.shared) {
      const existingRow = allUsers[existingUserIndex];
      if (existingRow[cols.sharedInternalEmailCol]) {
        return "Error - An account with this email already exists. Use Contact Us for help.";
      }
      const existingStatus = String(existingRow[cols.statusCol] || "").toLowerCase().trim();

      if (existingStatus === "closed" || existingStatus === "reopen requested" || existingStatus === "inactive" || existingStatus === "rejected") {
        const sheetRow = existingUserIndex + 1;
        const uuid = String(existingRow[cols.uuidCol] || Utilities.getUuid()).trim();
        const stored = String(existingRow[cols.pinCol] || "");
        if (cleanPinStr && (backendServices.isPreviouslyUsedPin(cleanPinStr, uuid, existingRow, cols) || stored && (backendServices.pinDigestMatches(stored, computeSha256Hex(cleanPinStr + uuid)) || constantTimeEquals(backendServices.decryptValue(stored), cleanPinStr)))) {
          return "Error - Choose a PIN that differs from your current and last three PINs.";
        }
        if (cleanPinStr) backendServices.writeOldPinHistory(usersSheet, sheetRow, cols, existingRow, uuid);
        const encryptedPIN = cleanPinStr ? backendServices.newPinHash(cleanPinStr, uuid) : "";
        usersSheet.getRange(sheetRow, cols.nameCol + 1).setValue(backendServices.encryptValue(userName));
        usersSheet.getRange(sheetRow, cols.emailCol + 1).setValue(backendServices.encryptValue(cleanNewUserEmail));
        usersSheet.getRange(sheetRow, cols.managerViewCol + 1).setValue(backendServices.encryptValue(managersList.join(", ")));
        backendServices.getUsersSheet().getRange(sheetRow, cols.dobCol + 1).setValue(backendServices.encryptValue(userData.dob || ""));
        backendServices.getUsersSheet().getRange(sheetRow, cols.statusCol + 1).setValue(backendServices.encryptValue("Pending"));
        const requested = userData.portalModules ?? userData.moduleAccess ?? userData.accessTo;
        if (requested !== undefined) usersSheet.getRange(sheetRow, cols.pendingModulesCol + 1).setValue(backendServices.encodeAccessRequest(existingRow[cols.moduleAccessCol], requested));
        backendServices.getUsersSheet().getRange(sheetRow, cols.uuidCol + 1).setValue(uuid);
        if (encryptedPIN) backendServices.getUsersSheet().getRange(sheetRow, cols.pinCol + 1).setValue(encryptedPIN);
        backendServices.getUsersSheet().getRange(sheetRow, cols.pinDateCol + 1).setValue(backendServices.encryptValue(formatDateIST(new Date(), "yyyy-MM-dd HH:mm:ss")));

        executionCache.allUsersSheetData = null;
        invalidateSummaryCache_();
        return { email: cleanNewUserEmail, name: userName, status: "reopened", managers: managersList, id: uuid };
      }
      return "Error - An account with this email already exists. Please sign in using the Sign in option below.";
    }

    // Never allow public sign-up to self-assign privileged roles or Active status.
    let role = callerSession ? (userData.role || "User") : "User";
    if (String(role).trim().toLowerCase() === "admin" && (!callerSession || callerSession.roleLower !== "admin")) {
      role = "User";
    }

    if (String(role).trim().toLowerCase() === "manager" && String(status).trim().toLowerCase() === "active") {
      let activeManagerCount = 0;
      for (let i = 1; i < allUsers.length; i++) {
        const rRole = String(allUsers[i][cols.roleCol] || "").trim().toLowerCase();
        const rStat = String(allUsers[i][cols.statusCol] || "").trim().toLowerCase();
        if (rRole === "manager" && rStat === "active") activeManagerCount++;
      }
      const maxMgrs = getDynamicMaxActiveManagers();
      if (activeManagerCount >= maxMgrs) {
        return "Error - Cannot assign Manager role: Maximum of " + maxMgrs + " active managers allowed in the system.";
      }
    }

    const rawModInput = userData.portalModules !== undefined
    ? userData.portalModules
    : (userData.moduleAccess !== undefined ? userData.moduleAccess : userData.accessTo);
    const hasExplicitMods = rawModInput !== undefined && rawModInput !== null;
    const normalizedMods = hasExplicitMods ? backendServices.normalizeSelectableAccess(rawModInput) : [];
    if (normalizedMods === null) return "Error - One or more email subscriptions are no longer available.";
    if (String(status).trim().toLowerCase() === "active" && normalizedMods.length === 0) {
      return "Error - Select at least one app or email when activating an account.";
    }
    const moduleAccessStr = normalizedMods.length > 0 ? normalizedMods.join(";") : "";

    const uuid = Utilities.getUuid().replace(/-/g, "");
    const encryptedPIN = cleanPinStr ? backendServices.newPinHash(cleanPinStr, uuid) : "";
    const effCols = cols;
    const identityEmail = sharing.shared ? uuid + "@inactive.portal.invalid" : cleanNewUserEmail;

    const rowWidth = Math.max(14, (rawUsers[0] || []).length, effCols.nameCol + 1, effCols.emailCol + 1, effCols.dobCol + 1, effCols.statusCol + 1, effCols.roleCol + 1, effCols.uuidCol + 1, effCols.pinCol + 1, effCols.pinDateCol + 1, effCols.lastLoginCol + 1, effCols.managerViewCol + 1, effCols.moduleAccessCol + 1, effCols.pendingModulesCol + 1, effCols.billPaidCol + 1, effCols.internalEmployeeCol + 1);
    const newRow = new Array(rowWidth).fill("");
    newRow[effCols.nameCol] = backendServices.encryptValue(userName);
    newRow[effCols.emailCol] = backendServices.encryptValue(cleanNewUserEmail);
    newRow[effCols.dobCol] = backendServices.encryptValue(userData.dob || "");
    newRow[effCols.statusCol] = backendServices.encryptValue(sanitizeSheetInput(status));
    newRow[effCols.roleCol] = backendServices.encryptValue(sanitizeSheetInput(role));
    const initialCents = callerSession && userData.billAmount !== undefined ? backendServices.billCents(userData.billAmount) : 0;
    if (initialCents === null) return "Error - Bill amount must be non-negative with up to two decimal places.";
    const rawEmp = String(userData.internalEmployee || "").trim().toLowerCase();
    if (callerSession && rawEmp !== "yes" && rawEmp !== "no") return "Error - Internal Employee is required.";
    const internalEmployeeVal = rawEmp === "yes" && callerSession ? "Yes" : "No";
    newRow[effCols.billPaidCol] = callerSession && userData.billAmount !== undefined
      ? backendServices.encodeBillAmount({ cents: initialCents, day: "", invoiceMonth: "" }) : "";
    newRow[effCols.internalEmployeeCol] = backendServices.encryptValue(internalEmployeeVal);
    newRow[effCols.uuidCol] = sharing.shared ? backendServices.encodeSharedUserIdentity(uuid, identityEmail) : uuid;
    newRow[effCols.pinCol] = encryptedPIN;
    if (effCols.oldPinsCol >= 0) newRow[effCols.oldPinsCol] = backendServices.encryptValue("[]");
    newRow[effCols.pinDateCol] = backendServices.encryptValue(formatDateIST(new Date(), "yyyy-MM-dd HH:mm:ss"));
    newRow[effCols.lastLoginCol] = "";
    const managersStr = managersList.join(", ");
    newRow[effCols.managerViewCol] = managersStr ? backendServices.encryptValue(sanitizeSheetInput(managersStr)) : "";
    const awaitsApproval = !backendServices.isActiveAccount(status);
    newRow[effCols.moduleAccessCol] = backendServices.encodeCurrentAccess(awaitsApproval ? [] : moduleAccessStr);
    if (awaitsApproval && normalizedMods.length) newRow[effCols.pendingModulesCol] = backendServices.encodeAccessRequest([], normalizedMods);
    if (String(status).trim().toLowerCase() === "inactive") {
      for (const index of backendServices.inactiveAccountColumns(effCols, newRow.length)) newRow[index] = "";
    }

    usersSheet.insertRowBefore(2);
    usersSheet.getRange(2, 1, 1, newRow.length).setValues([newRow]);
    executionCache.allUsersSheetData = null;
    invalidateSummaryCache_();

    return { email: identityEmail, name: userName, status: String(status).trim().toLowerCase(), managers: managersList, id: uuid, dob: userData.dob || "" };
  });
  if (typeof registration === "string") return registration;


  const { status, email, name, managers, id, dob } = registration;
  if (status !== "reopened") {
    backendServices.queueAlert({ type: "maxSafeUsersCheck" });
  }
  const pending = ["pending", "pending approval", "reopened"].includes(status);
  const failed = [];
  if (pending) {
    const dueDate = Utilities.formatDate(new Date(Date.now() + 2 * 86400000), "Asia/Kolkata", "yyyy-MM-dd");
    const action = status === "reopened" ? "Review account reopening" : "Review & approve new user registration";
    const task = {
      type: "registrationReview", managerEmails: managers, registrantEmail: email, dueDate,
      description: action + ": " + name, applicantName: name, reopened: status === "reopened", registrationId: id
    };
    if (!backendServices.completeRegistrationStep(task)) failed.push("the manager review task");
  }
  if (pending || status === "active") {
    if (!backendServices.completeRegistrationStep({ type: "registrationWelcome", status, email, name })) failed.push("the welcome email");
  }
  if (status === "active" && dob) {
    backendServices.enqueueAsyncAppDetailNotification({ type: "birthdayCheck", email, dob });
  }

  if (failed.length) {
    return "Success - Your account was saved, but we could not complete " + failed.join(" or ") + ". Use Contact Us for help.";
  }
  if (status === "active") return "Success - Account created and activated.";
  if (status === "inactive") return "Success - Inactive user saved.";
  return "Success - Registration received. Your account is pending approval.";
}

backendServices.completeRegistrationStep = function completeRegistrationStep(task) {
  try {
    if (backendServices.processSingleAsyncNotificationTask(task) !== false) return true;
  } catch (err) {
    console.error("Registration step could not complete immediately: " + task.type);
  }
  return backendServices.enqueueAsyncAppDetailNotification(task);
};

/**
* Sends the applicant confirmation to the registered address.
*/
backendServices.sendRegistrationWelcome = function sendRegistrationWelcome(status, cleanNewUserEmail, userName) {
  const appName = getDynamicAppName();
  const portalUrl = getDynamicPortalUrl();
  const managersArr = backendServices.getNotificationManagers(cleanNewUserEmail);
  const cc = managersArr.join(",");
  const options = { explicitRecipients: true, replyToAccount: cleanNewUserEmail, replyToManagers: managersArr, threadKey: cleanNewUserEmail };
  const support = "<p>Questions? Contact a person copied on this email or use Contact Us in the app.</p>";
  if (status === "reopened") {
    const body = "<p>Hello <strong>" + escapeHtml(userName) + "</strong>,</p>" +
      "<p>We received your request to reopen your account. Your registration is pending manager approval.</p>" +
      backendServices.portalMailButton(portalUrl, "Open the portal");
    return backendServices.sendMail(USER_LIFECYCLE_SUBJECT, cleanNewUserEmail, body + support, null, cc, false, null, options);
  }
  if (["pending", "pending approval"].includes(status)) {
    const userWelcomeBody = `
    <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Welcome to ${escapeHtml(appName)}!</div>
    <p style="margin: 0 0 12px; font-size: 14px; color: #334155;">Dear <b>${escapeHtml(userName)}</b>,</p>
    <p style="margin: 0 0 14px; font-size: 13.5px; line-height: 1.6; color: #334155;">
    Welcome to <strong>${escapeHtml(appName)}</strong>! Your account registration has been received successfully.
    </p>
    <div style="background-color: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 8px; padding: 12px 16px; margin: 16px 0; font-size: 13.5px; color: #166534; line-height: 1.6;">
    ⏳ <strong>Status:</strong> Your access is pending approval and will be approved within 48 hours.
    </div>
    <p style="margin: 14px 0; font-size: 13.5px; line-height: 1.6; color: #334155;">
    Questions? Contact a person copied on this email or use Contact Us in the app.
    </p>
    <div style="margin: 24px 0; text-align: center;">
    <a href="${escapeHtml(portalUrl)}" style="background-color: #7953a5; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Go to ${escapeHtml(appName)}</a>
    </div>
    <p style="margin: 6px 0 0; font-size: 13px; color: #64748b;">
    <b>Thanks,<br>Team ${escapeHtml(appName)}</b>
    </p>
    `;
    return backendServices.sendMail(USER_LIFECYCLE_SUBJECT, cleanNewUserEmail, userWelcomeBody, null, cc, false, null, options);
  } else if (status === "active") {
    const welcomeBody = `
    <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Welcome to ${escapeHtml(appName)}!</div>
    <p>Dear <b>${escapeHtml(userName)}</b>,</p>
    <p>Welcome! Your account for <strong>${escapeHtml(appName)}</strong> has been created with Active status.</p>
    <p>You can now sign in to access your portfolio, track transactions, manage chits, gold holdings, and assigned tasks securely.</p>
    <div style="margin: 24px 0; text-align: center;">
    <a href="${escapeHtml(portalUrl)}" style="background-color: #7953a5; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Open ${escapeHtml(appName)}</a>
    </div>
    <br><b>Thanks,<br>Team ${escapeHtml(appName)}</b>
    `;
    return backendServices.sendMail("Welcome - Account Activated", cleanNewUserEmail, welcomeBody.replace(/<br><b>Thanks/, () => support + "<b>Thanks"), null, cc, false, null, options);
  }
  return false;
};

/**
* Updates a user's PIN or profile details after verifying either an active session + current PIN or a valid OTP.
*/
backendServices.pinKey = function(required) {
  const props = PropertiesService.getScriptProperties();
  let key = props.getProperty("PIN_PEPPER");
  let check = props.getProperty("PIN_KEY_CHECK");
  if (!key || !check) {
    const previousKey = props.getProperty("PIN_PEPPER_V2");
    const previousCheck = props.getProperty("PIN_KEY_CHECK_V2");
    if ((key && previousKey && key !== previousKey) || (check && previousCheck && check !== previousCheck)) {
      throw new Error("Conflicting PIN settings. Verify the original backup.");
    }
    key = key || previousKey;
    check = check || previousCheck;
  }
  if (!key && !check && !required) return "";
  if (!key || !check || computeSha256Hex(key) !== check) throw new Error("PIN key unavailable. Restore the original Script Properties.");
  return key;
};

backendServices.protectPinDigest = function(digest, key) {
  return key && /^[a-f0-9]{64}$/i.test(digest)
    ? "PIN2$" + computeHmacSha256Hex("pin-v2|" + digest.toLowerCase(), key) : digest;
};

backendServices.newPinHash = function(pin, uuid) {
  return backendServices.protectPinDigest(computeSha256Hex(pin + uuid), backendServices.pinKey(false));
};

backendServices.pinDigestMatches = function(stored, digest) {
  const key = String(stored).startsWith("PIN2$") ? backendServices.pinKey(true) : "";
  return constantTimeEquals(stored, backendServices.protectPinDigest(digest, key));
};

backendServices.readOldPinHashes = function readOldPinHashes(value) {
  try {
    const entries = JSON.parse(String(value || "[]"));
    return Array.isArray(entries) ? entries.filter(entry => typeof entry === "string" && /^(?:PIN2\$)?[a-f0-9]{64}$/i.test(entry)).slice(0, 3) : [];
  } catch (error) { return []; }
};

backendServices.isPreviouslyUsedPin = function isPreviouslyUsedPin(pin, uuid, row, cols) {
  const hash = computeSha256Hex(pin + uuid);
  return backendServices.readOldPinHashes(row[cols.oldPinsCol]).some(previous => backendServices.pinDigestMatches(previous, hash));
};

backendServices.writeOldPinHistory = function writeOldPinHistory(sheet, rowNumber, cols, row, uuid) {
  if (cols.oldPinsCol < 0) return;
  const previous = String(row[cols.pinCol] || "").trim();
  const legacy = /^(?:PIN2\$)?[a-f0-9]{64}$/i.test(previous) ? "" : backendServices.decryptValue(previous);
  const hash = /^(?:PIN2\$)?[a-f0-9]{64}$/i.test(previous) ? previous : (/^\d{4,6}$/.test(legacy) ? computeSha256Hex(legacy + uuid) : "");
  const key = backendServices.pinKey(false);
  const hashes = [...new Set([hash, ...backendServices.readOldPinHashes(row[cols.oldPinsCol])].filter(Boolean).map(h => backendServices.protectPinDigest(h, key)))].slice(0, 3);
  sheet.getRange(rowNumber, cols.oldPinsCol + 1).setValue(backendServices.encryptValue(JSON.stringify(hashes)));
};

function saveUserDetails(data) {
  return withScriptLock(() => {
    const userData = JSON.parse(data);
    const allUsers = backendServices.decryptUsersMatrix(backendServices.getUsersSheet().getDataRange().getValues());
    const cols = getUsersColumnIndices(allUsers[0] || []);
    const session = requireAuthSession(userData);

    const reqId = String(userData.loggeduseridentifier || userData.email || "").trim().toLowerCase();
    const reqCleanEmail = extractCleanEmail(reqId);

    let matchingIndex = -1;
    if (session) {
      matchingIndex = allUsers.findIndex(
      (row, idx) => idx > 0 && extractCleanEmail(row[cols.emailCol]) === session.email
      );
    } else if (reqId && userData.loggeduserotp) {
      matchingIndex = allUsers.findIndex((row, idx) => {
        if (idx === 0) return false;
        const rowEmail = String(row[cols.emailCol] || "").trim().toLowerCase();
        const rowName = String(row[cols.nameCol] || "").trim().toLowerCase();
        const pureRowEmail = extractCleanEmail(rowEmail);
        const pureName = rowName.split("(")[0].trim();
        return (
        rowEmail === reqId ||
        pureRowEmail === reqId ||
        (reqCleanEmail && pureRowEmail === reqCleanEmail) ||
        rowName === reqId ||
        pureName === reqId ||
        rowEmail.split("@")[0].toLowerCase() === reqId
        );
      });
    } else if (!reqId && !userData.loggeduserotp && !session) {
      const newName = String(userData.loggedusername || userData.name || "").trim();
      const newEmail = reqCleanEmail || (reqId && reqId.includes("@") ? reqId : "");
      const newPin = String(userData.loggeduserpin || userData.pin || "").trim();
      if (newName && newEmail && newPin) {
        return saveNewUser(JSON.stringify({
          name: newName,
          email: newEmail,
          dob: userData.loggeduserdob || userData.dob || "",
          pin: newPin,
          status: "Pending",
          role: "User"
        }));
      }
      return "Error - Unauthorized: Valid session or OTP verification is required.";
    }

    if (matchingIndex === -1) {
      return userData.loggeduserotp ? "Error - User not found or unauthorized." : "Error - Your session expired. Sign in again to change your PIN.";
    }

    const userRowIndex = matchingIndex;
    const sheetRow = matchingIndex + 1;
    const existingRow = allUsers[userRowIndex];
    if (!backendServices.isActiveAccount(existingRow[cols.statusCol]) && !(session && backendServices.isPendingModuleApproval(existingRow[cols.statusCol]))) return backendServices.inactivePinResetMessage();
    const targetUserEmail = extractCleanEmail(existingRow[cols.emailCol]);
    const uuid = String(existingRow[cols.uuidCol] || Utilities.getUuid());
    const oldPin = existingRow[cols.pinCol];

    const hasOtp = Boolean(userData.loggeduserotp && String(userData.loggeduserotp).trim());
    const hasOldPin = Boolean("loggeduseroldpin" in userData && userData.loggeduseroldpin && String(userData.loggeduseroldpin).trim());

    // Fail-closed: require either a verified OTP or an authenticated session with verified old PIN.
    if (!hasOtp && !(session && hasOldPin)) {
      return "Error - Authentication or OTP verification is required to update security credentials.";
    }

    const cleanNewPin = String(userData["loggeduserpin"] || "").trim();
    const newPinErr = backendServices.validateStrongPin(cleanNewPin, {
      label: "New PIN",
      dob: userData.loggeduserdob || userData.dob || existingRow[cols.dobCol]
    });
    if (newPinErr) return newPinErr;
    const otpRes = hasOtp ? backendServices.verifyEmailOtpCode(targetUserEmail, userData.loggeduserotp, "pin_reset", true) : null;
    if (otpRes && !otpRes.ok) return otpRes.message;
    const encryptedPIN = backendServices.newPinHash(cleanNewPin, uuid);
    const existingPinStr = String(oldPin !== undefined && oldPin !== null ? oldPin : "").trim();

    if (hasOldPin) {
      const inputOldPin = String(userData.loggeduseroldpin).trim();
      const encryptedInputOldPin = computeSha256Hex(inputOldPin + uuid);
      if (!/^\d{4,6}$/.test(inputOldPin)) return "Error - Current PIN is incorrect";
      const isOldMatch = backendServices.pinDigestMatches(existingPinStr, encryptedInputOldPin) ||
      constantTimeEquals(existingPinStr, inputOldPin) ||
      constantTimeEquals(backendServices.decryptValue(existingPinStr), inputOldPin);
      if (!isOldMatch) {
        return "Error - Current PIN is incorrect";
      }
    }

    const isSameAsExisting = Boolean(existingPinStr) && (
      backendServices.pinDigestMatches(existingPinStr, computeSha256Hex(cleanNewPin + uuid)) ||
      constantTimeEquals(existingPinStr, cleanNewPin) ||
      constantTimeEquals(backendServices.decryptValue(existingPinStr), cleanNewPin)
    );
    if (isSameAsExisting) {
      return "Error - New PIN cannot be the same as your current PIN.";
    }
    if (backendServices.isPreviouslyUsedPin(cleanNewPin, uuid, existingRow, cols)) return "Error - Choose a PIN that differs from your last three PINs.";

    if ("loggeduserdob" in userData || "dob" in userData) {
      const newDob = userData.hasOwnProperty("loggeduserdob") ? (userData.loggeduserdob || "") : (userData.dob || "");
      if (newDob && isFutureDateStringIST(newDob)) {
        return "Error - Date of Birth cannot be a future date.";
      }
      backendServices.getUsersSheet().getRange(sheetRow, cols.dobCol + 1).setValue(backendServices.encryptValue(newDob));
    }

    if ("loggedusername" in userData && userData["loggedusername"] && String(userData["loggedusername"]).trim()) {
      const cleanLoggedName = sanitizeSheetInput(String(userData["loggedusername"]).trim());
      if (!/^\d+$/.test(cleanLoggedName) && cleanLoggedName.length >= 2) {
        backendServices.getUsersSheet().getRange(sheetRow, cols.nameCol + 1).setValue(backendServices.encryptValue(cleanLoggedName));
        invalidateSummaryCache_();
      }
    }

    const pinSheet = backendServices.getUsersSheet();
    if (otpRes?.consume) otpRes.consume();
    if (!existingRow[cols.uuidCol]) pinSheet.getRange(sheetRow, cols.uuidCol + 1).setValue(uuid);
    backendServices.writeOldPinHistory(pinSheet, sheetRow, cols, existingRow, uuid);
    pinSheet.getRange(sheetRow, cols.pinCol + 1).setValue(encryptedPIN);
    PropertiesService.getScriptProperties().deleteProperty(backendServices.legacyPinEmailKey(uuid));
    backendServices.getUsersSheet().getRange(sheetRow, cols.pinDateCol + 1).setValue(backendServices.encryptValue(formatDateIST(new Date(), "yyyy-MM-dd HH:mm:ss")));
    executionCache.allUsersSheetData = null;

    try {
      if (targetUserEmail && targetUserEmail.includes("@")) {
        const pinUserName = String((userData.loggedusername || existingRow[cols.nameCol] || targetUserEmail)).split("(")[0].trim();
        const portalUrl = getDynamicPortalUrl();
        const pinChangedBody = `
          <p>Dear <b>${escapeHtml(pinUserName)}</b>,</p>
          <p>Your security PIN for <strong>${escapeHtml(getDynamicAppTitle())}</strong> was updated on ${escapeHtml(formatDateIST(new Date(), "MMM dd, yyyy hh:mm a"))}.</p>
          <p style="font-size:13px; color:#dc2626; font-weight:600;">If you did not change your PIN, please immediately reset your PIN in the portal or contact your manager.</p>
          <div style="margin: 16px 0; text-align: center;">
            <a href="${escapeHtml(portalUrl)}" style="background-color: #7953a5; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Open Portal / Reset PIN</a>
          </div>
          <b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        `;
        const mgrEmails = backendServices.getNotificationManagers(targetUserEmail).filter(m => m !== targetUserEmail);
        backendServices.sendMailAsync(PIN_RESET_SUBJECT, targetUserEmail, pinChangedBody, mgrEmails.length ? mgrEmails.join(",") : null, false, null, { replyToAccount: targetUserEmail });
      }
    } catch (pinMailErr) {}

    if ("loggeduserdob" in userData || "dob" in userData) {
      const updatedDobVal = userData.hasOwnProperty("loggeduserdob") ? (userData.loggeduserdob || "") : (userData.dob || "");
      const oldDobNorm = formatDateToYYYYMMDD(existingRow[cols.dobCol]);
      const newDobNorm = formatDateToYYYYMMDD(updatedDobVal);
      if (newDobNorm && newDobNorm !== oldDobNorm) {
        if (!backendServices.enqueueAsyncAppDetailNotification({ type: "birthdayCheck", email: targetUserEmail, dob: updatedDobVal })) {
          backendServices.triggerBirthdayWishIfDobIsToday(updatedDobVal, targetUserEmail);
        }
      }
    }

    if (session && ("portalModules" in userData || "moduleAccess" in userData || "accessTo" in userData)) {
      const { loggeduserpin, pin, loggeduseroldpin, loggeduserotp, loggedusername, loggeduserdob, ...profile } = userData;
      return saveAccountDetails(JSON.stringify(profile));
    }
    return "Success - User data updated successfully";
  });
}

/**
* Authenticates a user with rate-limited PIN verification and issues a signed session token.
*/
const FAILED_LOGIN_LIMIT = 3;

backendServices.failedLoginKey = function failedLoginKey(email) {
  return "failed_login_" + computeSha256Hex(email);
};

backendServices.nextLoginReset = function nextLoginReset(now) {
  const today = Utilities.formatDate(now, "Asia/Kolkata", "yyyy-MM-dd");
  return new Date(today + "T06:00:00+05:30").getTime() + 86400000;
};

backendServices.setFailedLoginCount = function setFailedLoginCount(sheet, cols, rowNumber, email, count, expiresAt) {
  const props = PropertiesService.getScriptProperties();
  const key = backendServices.failedLoginKey(email);
  const stored = count ? backendServices.encryptValue(JSON.stringify({ count, expiresAt })) : "";
  if (cols.failedLoginCol >= 0) {
    if (cols.needsFailedLoginHeader) sheet.getRange(1, cols.failedLoginCol + 1).setValue("Failed Login Attempts");
    sheet.getRange(rowNumber, cols.failedLoginCol + 1).setValue(stored);
    props.deleteProperty(key);
  } else if (stored) {
    props.setProperty(key, stored);
  } else {
    props.deleteProperty(key);
  }
};

backendServices.getFailedLoginState = function getFailedLoginState(sheetValue, propertyValue, now) {
  const legacy = sheetValue !== undefined && /^\d+$/.test(String(sheetValue).trim());
  try {
    const raw = String((sheetValue === undefined || legacy ? propertyValue : sheetValue) || "").trim();
    const saved = raw.startsWith("ENC_") ? backendServices.decryptValue(raw) : raw;
    const state = saved ? JSON.parse(saved) : null;
    const count = legacy ? Number(sheetValue) : state?.count;
    const expiresAt = state?.expiresAt || (legacy ? backendServices.nextLoginReset(new Date(now)) : 0);
    if (Number.isInteger(count) && count > 0 && expiresAt > now) return { count, expiresAt, legacy };
  } catch (error) {}
  return { count: 0, expiresAt: 0 };
};

backendServices.invalidPinResult = function invalidPinResult(count, waitMessage) {
  const attemptsRemaining = Math.max(0, FAILED_LOGIN_LIMIT - count);
  return {
    success: false,
    invalidCredentials: true,
    attemptsRemaining,
    attemptBlocked: attemptsRemaining === 0,
    message: attemptsRemaining ? "Error - Invalid PIN entered." : "Temporarily blocked after too many invalid PIN attempts. " + waitMessage
  };
};

function resetFailedLoginAttempts(event) {
  if (backendServices.isClockTriggerEvent(event)) return backendServices.resetFailedLoginAttempts();
}

backendServices.resetFailedLoginAttempts = function resetFailedLoginAttempts(allowedEmails = null, force = false) {
  return withScriptLock(() => {
    const sheet = backendServices.getUsersSheet();
    const rows = backendServices.decryptUsersMatrix(sheet.getDataRange().getValues());
    const cols = getUsersColumnIndices(rows[0] || []);
    const props = PropertiesService.getScriptProperties();
    const saved = props.getProperties();
    let cleared = 0;
    rows.slice(1).forEach((row, index) => {
      const email = extractCleanEmail(row[cols.emailCol]);
      if (!email || (allowedEmails && !allowedEmails.has(email))) return;
      const state = saved[backendServices.failedLoginKey(email)];
      const sheetValue = cols.failedLoginCol < 0 ? undefined : row[cols.failedLoginCol] ?? "";
      if (!state && !sheetValue) return;
      if (!force && backendServices.getFailedLoginState(sheetValue, state, Date.now()).expiresAt && (state || !/^\d+$/.test(String(sheetValue)))) return;
      backendServices.setFailedLoginCount(sheet, cols, index + 2, email, 0, 0);
      cleared++;
    });
    return cleared;
  });
};

function executeManualResetFailedLoginAttempts(authToken) {
  return backendServices.executeManualTriggerAction(session => "Success - Reset failed login attempts for " +
    backendServices.resetFailedLoginAttempts(backendServices.getManualTriggerScopeSet(session), true) + " account(s).", "", authToken, "executeManualResetFailedLoginAttempts");
}

function loginUser(identifier, pin, portalMode, remember) {
  try {
    return withScriptLock(() => backendServices.loginUserWithAttemptCheck(identifier, pin, portalMode, remember === true));
  } catch (error) {
    return { success: false, message: "Sign-in is temporarily unavailable. Please try again." };
  }
}

backendServices.validateStrongPin = function validateStrongPin(pin, options = {}) {
  const cleanPin = String(pin || "").trim();
  const label = options.label || "PIN";
  const errs = [];
  if (!cleanPin || !/^\d+$/.test(cleanPin)) {
    errs.push(`${label} must contain numbers only.`);
  } else {
    if (cleanPin.length < 4) errs.push(`${label} must be at least 4 digits.`);
    if (cleanPin.length > 6) errs.push(`${label} cannot exceed 6 digits.`);
    if (cleanPin.length >= 4 && cleanPin.length <= 6) {
      if (/^(\d)\1+$/.test(cleanPin)) {
        errs.push(`${label} cannot be all the same digit.`);
      } else if ("01234567890".includes(cleanPin) || "09876543210".includes(cleanPin)) {
        errs.push(`${label} cannot be sequential digits (e.g., 1234 or 9876).`);
      } else if (/^(\d{1,3})\1+$/.test(cleanPin)) {
        errs.push(`${label} cannot use a repeated pattern.`);
      }
      if (new Set(cleanPin.split("")).size < 3) {
        errs.push(`${label} is too weak; use at least 3 different digits.`);
      }
      const dobStr = options.dob instanceof Date && !isNaN(options.dob.getTime())
        ? Utilities.formatDate(options.dob, "Asia/Kolkata", "yyyy-MM-dd")
        : String(options.dob || "").trim();
      let yyyy = "", mm = "", dd = "";
      let m = /^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$/.exec(dobStr);
      if (m) {
        yyyy = m[1]; mm = m[2].padStart(2, "0"); dd = m[3].padStart(2, "0");
      } else if ((m = /^(\d{1,2})[-/](\d{1,2})[-/](\d{4})$/.exec(dobStr))) {
        dd = m[1].padStart(2, "0"); mm = m[2].padStart(2, "0"); yyyy = m[3];
      }
      if (yyyy && mm && dd) {
        const yy = yyyy.slice(2, 4);
        if ([yyyy, mm + dd, dd + mm, yy + mm + dd, dd + mm + yy, mm + dd + yy, mm + yyyy].includes(cleanPin)) {
          errs.push(`${label} cannot match your Date of Birth.`);
        }
      }
    }
  }
  return errs.length ? "Error - " + errs.join("; ") : "";
};

backendServices.legacyPinEmailKey = function legacyPinEmailKey(uuid) {
  return uuid ? "previous_pin_email_" + computeSha256Hex(uuid) : "";
};

backendServices.legacyPinEmails = function legacyPinEmails(props, key) {
  if (!key) return [];
  try {
    const aliases = JSON.parse(backendServices.decryptValue(props.getProperty(key)) || "[]");
    return Array.isArray(aliases) ? aliases.filter(backendServices.isValidMailbox) : [];
  } catch (err) { return []; }
};

backendServices.loginUserWithAttemptCheck = function loginUserWithAttemptCheck(identifier, pin, portalMode, remember) {
  let cleanId = String(identifier || "").replace(/\u00a0/g, " ").replace(/\s+/g, " ").trim().toLowerCase();
  const cleanPin = String(pin || "").trim();

  if (!cleanId) return { success: false, message: "Please enter your username or email." };
  if (!cleanPin || cleanPin.length < 4) return { success: false, message: "Please enter a valid PIN (at least 4 digits)." };
  if (!/^\d{4,32}$/.test(cleanPin)) return { success: false, message: "Error - Invalid PIN entered." };

  const uSheet = backendServices.getUsersSheet();
  if (!uSheet) {
    return {
      success: false,
      isConfigError: true,
      message: "Unable to access the Users sheet. Set usersSpreadsheetUrl or appDataAndOtherContributionsSpreadsheetUrl in App Details (or USERS_SPREADSHEET_URL in Script Properties).",
    };
  }
  const allUsersWithHeader = backendServices.decryptUsersMatrix(uSheet.getDataRange().getValues());
  if (!allUsersWithHeader || allUsersWithHeader.length <= 1) {
    return {
      success: false,
      isConfigError: true,
      message: "Users sheet appears empty (no user rows found). Please ensure your Users spreadsheet has registered users.",
    };
  }
  const headerRow = allUsersWithHeader[0] || [];
  const headers = headerRow.map((h) => String(h || "").trim().toLowerCase());
  const allUsers = allUsersWithHeader.slice(1);
  const userCols = getUsersColumnIndices(headers);

  const nameCol = userCols.nameCol;
  const emailCol = userCols.emailCol;
  const statusCol = userCols.statusCol;
  const roleCol = userCols.roleCol;

  const contactCol = userCols.contactCol;
  const deviceTag = (prefix, email) => computeHmacSha256Hex("remember|" + prefix + "|" + email, backendServices.getHmacSecret());
  if (cleanId.startsWith("device:")) {
    const parts = cleanId.split(":");
    const prefix = parts.slice(0, 3).join(":");
    const matched = /^device:\d{13}:[a-f0-9]{32}:[a-f0-9]{64}$/.test(cleanId) && Number(parts[1]) > Date.now() &&
      allUsers.find(row => !row[userCols.sharedInternalEmailCol] && constantTimeEquals(parts[3], deviceTag(prefix, extractCleanEmail(row[emailCol]))));
    if (!matched) return {success:false, forgetDevice:true, message:"Please enter your email again."};
    cleanId = extractCleanEmail(matched[emailCol]);
  }
  const cleanIdEmail = extractCleanEmail(cleanId);
  const cleanIdDigits = cleanId.replace(/\D/g, "");
  const isEmailInput = cleanId.includes("@");

  const candidateIndices = [];
  allUsers.forEach((r, idx) => {
    const rowName = String(r[nameCol] !== undefined ? r[nameCol] : (r[0] || "")).replace(/\u00a0/g, " ").replace(/\s+/g, " ").trim().toLowerCase();
    const rowEmail = String(r[emailCol] !== undefined ? r[emailCol] : (r[1] || "")).replace(/\u00a0/g, " ").replace(/\s+/g, " ").trim().toLowerCase();
    const pureRowEmail = extractCleanEmail(rowEmail);
    const pureName = rowName.split("(")[0].trim();
    const emailInName = extractCleanEmail(rowName);

    let matched = false;
    if (isEmailInput) {
      if (rowEmail === cleanId || (cleanIdEmail && (pureRowEmail === cleanIdEmail || emailInName === cleanIdEmail)) || pureRowEmail === cleanId) {
        matched = true;
      }
    } else {
      if (
        rowName === cleanId ||
        pureName === cleanId ||
        rowEmail.split("@")[0].toLowerCase() === cleanId ||
        pureName.split(" ")[0].toLowerCase() === cleanId
      ) {
        matched = true;
      } else if (contactCol !== undefined && contactCol !== -1 && cleanIdDigits.length >= 7) {
        const rowContactDigits = String(r[contactCol] || "").replace(/\D/g, "");
        if (rowContactDigits && (rowContactDigits === cleanIdDigits || rowContactDigits.endsWith(cleanIdDigits) || cleanIdDigits.endsWith(rowContactDigits))) {
          matched = true;
        }
      }
    }

    if (matched) candidateIndices.push(idx);
  });

  if (candidateIndices.length === 0) {
    const rate = checkRateLimit_("login_unknown", cleanIdEmail || cleanId, FAILED_LOGIN_LIMIT, 900);
    return backendServices.invalidPinResult(rate.count || 1, "Please try again after 6 AM tomorrow.");
  }

  const attemptEmail = candidateIndices.length === 1 ? extractCleanEmail(allUsers[candidateIndices[0]][emailCol]) : "";
  const now = new Date();
  const props = PropertiesService.getScriptProperties();
  const readAttempt = (row, email) => backendServices.getFailedLoginState(userCols.failedLoginCol < 0 ? undefined : row[userCols.failedLoginCol] ?? "",
    props.getProperty(backendServices.failedLoginKey(email)), now.getTime());
  const attempt = attemptEmail ? readAttempt(allUsers[candidateIndices[0]], attemptEmail) : { count: 0, expiresAt: 0 };
  const sameDay = attempt.expiresAt && Utilities.formatDate(new Date(attempt.expiresAt), "Asia/Kolkata", "yyyy-MM-dd") === Utilities.formatDate(now, "Asia/Kolkata", "yyyy-MM-dd");
  const waitMessage = sameDay ? "Please try again after 6 AM." : "Please try again after 6 AM tomorrow.";
  if (attempt.count >= FAILED_LOGIN_LIMIT) {
    if (attempt.legacy) backendServices.setFailedLoginCount(uSheet, userCols, candidateIndices[0] + 2, attemptEmail, attempt.count, attempt.expiresAt);
    return backendServices.invalidPinResult(attempt.count, waitMessage);
  }
  const headerPinCol = userCols.pinCol;
  const headerUuidCol = userCols.uuidCol;

  let authenticatedIndex = -1;
  let authenticatedRow = null;
  let authenticatedPinCol = -1;
  let authenticatedStoredStr = "";
  let authenticatedSha256WithUuid = "";

  for (const idx of candidateIndices) {
    const r = allUsers[idx];
    if (r[userCols.sharedInternalEmailCol]) continue;
    const uEmail = extractCleanEmail(r[emailCol]);
    if (!attemptEmail && uEmail && readAttempt(r, uEmail).count >= FAILED_LOGIN_LIMIT) continue;
    const uuid = headerUuidCol !== -1 ? String(r[headerUuidCol] || "").trim() : String(r[userCols.uuidCol] || "").trim();

    const candidatePinCells = [];
    if (headerPinCol !== -1 && r[headerPinCol] !== undefined) {
      candidatePinCells.push({ val: r[headerPinCol], col: headerPinCol });
    } else {
      if (r[userCols.pinCol] !== undefined) candidatePinCells.push({ val: r[userCols.pinCol], col: userCols.pinCol });
      if (r[6] !== undefined && !candidatePinCells.some(c => c.col === 6)) candidatePinCells.push({ val: r[6], col: 6 });
      if (r[5] !== undefined && !candidatePinCells.some(c => c.col === 5)) candidatePinCells.push({ val: r[5], col: 5 });
      if (r[7] !== undefined && !candidatePinCells.some(c => c.col === 7)) candidatePinCells.push({ val: r[7], col: 7 });
    }

    let pinMatches = false;

    for (const cellObj of candidatePinCells) {
      const storedPIN = cellObj.val;
      if (storedPIN === undefined || storedPIN === null || storedPIN === "" || storedPIN instanceof Date) continue;
      const storedStr = String(storedPIN).trim();
      if (storedStr.includes("GMT") || /^\d{4}[-/]\d{1,2}[-/]\d{1,2}/.test(storedStr)) continue;

      const pinKey = storedStr.startsWith("PIN2$") ? backendServices.pinKey(true) : "";
      const digestMatches = digest => constantTimeEquals(storedStr, backendServices.protectPinDigest(digest, pinKey));
      const sha256WithUuid = computeSha256Hex(cleanPin + uuid);
      const sha256WithStrippedUuid = computeSha256Hex(cleanPin + uuid.replace(/-/g, ""));
      const sha256Plain = computeSha256Hex(cleanPin);

      const isPlaintextMatch = constantTimeEquals(storedStr, cleanPin);
      const isNumericPlaintextMatch = (!isNaN(cleanPin) && !isNaN(storedStr) && Number(cleanPin) === Number(storedStr)) ||
      (storedStr.padStart(cleanPin.length, "0") === cleanPin) ||
      (cleanPin.padStart(storedStr.length, "0") === storedStr);

      let isLegacyCipherMatch = false;
      try {
        const dec = backendServices.decryptValue(storedStr);
        if (constantTimeEquals(dec, cleanPin) || (dec && !isNaN(cleanPin) && !isNaN(dec) && Number(cleanPin) === Number(dec))) {
          isLegacyCipherMatch = true;
        }
      } catch (e) {}

      let isEncryptedMatch = false;
      try {
        if (!storedStr.startsWith("ENC_") && !dataCipherKey_(false) && constantTimeEquals(backendServices.encryptValue(cleanPin), storedStr)) isEncryptedMatch = true;
      } catch (e) {}

      let isEmailSaltMatch = false;
      if (uEmail && !digestMatches(sha256WithUuid)) {
        const aliases = [uEmail, ...backendServices.legacyPinEmails(props, backendServices.legacyPinEmailKey(uuid))];
        isEmailSaltMatch = aliases.some(email => digestMatches(computeSha256Hex(cleanPin + email)) ||
          digestMatches(computeSha256Hex(cleanPin + email.split("@")[0])));
      }

      let isMd5Match = false;
      try {
        const md5Uuid = Utilities.computeDigest(Utilities.DigestAlgorithm.MD5, cleanPin + uuid).map((b) => ("0" + (b & 0xff).toString(16)).slice(-2)).join("");
        const md5Plain = Utilities.computeDigest(Utilities.DigestAlgorithm.MD5, cleanPin).map((b) => ("0" + (b & 0xff).toString(16)).slice(-2)).join("");
        if (constantTimeEquals(storedStr, md5Uuid) || constantTimeEquals(storedStr, md5Plain)) isMd5Match = true;
      } catch (e) {}

      pinMatches = digestMatches(sha256WithUuid) ||
      digestMatches(sha256WithStrippedUuid) ||
      digestMatches(sha256Plain) ||
      isPlaintextMatch ||
      isNumericPlaintextMatch ||
      isLegacyCipherMatch ||
      isEncryptedMatch ||
      isEmailSaltMatch ||
      isMd5Match;

      if (pinMatches) {
        authenticatedIndex = idx;
        authenticatedRow = r;
        authenticatedPinCol = cellObj.col;
        authenticatedStoredStr = storedStr;
        authenticatedSha256WithUuid = backendServices.protectPinDigest(sha256WithUuid, pinKey || backendServices.pinKey(false));
        break;
      }
    }

    if (authenticatedIndex !== -1) break;
  }

  if (authenticatedIndex === -1) {
    const activeNoPin = candidateIndices.some((idx) => {
      const row = allUsers[idx];
      return row && backendServices.isActiveAccount(row[statusCol]) && !String(row[userCols.pinCol] || "").trim();
    });
    if (activeNoPin) {
      return { success: false, message: "Your account was reactivated or reset. Please use Forgot PIN? to set a new PIN." };
    }
    if (attemptEmail) {
      const count = attempt.count + 1;
      const expiresAt = count >= FAILED_LOGIN_LIMIT ? backendServices.nextLoginReset(now) : (attempt.expiresAt || backendServices.nextLoginReset(now));
      backendServices.setFailedLoginCount(uSheet, userCols, candidateIndices[0] + 2, attemptEmail, count, expiresAt);
      if (count === FAILED_LOGIN_LIMIT) backendServices.enqueueAsyncAppDetailNotification({ type: "pinTemporarilyBlocked", email: attemptEmail, expiresAt });
      return backendServices.invalidPinResult(count, "Please try again after 6 AM tomorrow.");
    }
    return { success: false, invalidCredentials: true, message: "Error - Invalid PIN entered." };
  }

  const authenticatedEmail = extractCleanEmail(authenticatedRow[emailCol]);
  if (authenticatedEmail && (attempt.count || (userCols.failedLoginCol >= 0 && authenticatedRow[userCols.failedLoginCol]))) {
    backendServices.setFailedLoginCount(uSheet, userCols, authenticatedIndex + 2, authenticatedEmail, 0, 0);
  }

  const userRowIndex = authenticatedIndex;
  const userRow = authenticatedRow;
  const storedStr = authenticatedStoredStr;
  const sha256WithUuid = authenticatedSha256WithUuid;

  const status = String(userRow[statusCol] || "").trim();
  const cleanUserEmail = extractCleanEmail(userRow[emailCol] !== undefined ? userRow[emailCol] : userRow[1]);
  const displayUserName = String(userRow[nameCol] !== undefined ? userRow[nameCol] : (userRow[0] || "")).trim();
  if (status.toLowerCase() === "closed") {
    return {
      success: false,
      isClosed: true,
      userEmail: cleanUserEmail,
      userName: displayUserName.split("(")[0].trim(),
      reopenToken: backendServices.signActionToken("reopen_account", cleanUserEmail, 900),
      message: "Your account is closed. Would you like to request to reopen your account?"
    };
  }
  if (status.toLowerCase() === "reopen requested") {
    return {
      success: false,
      message: "Pending - Your request to reopen your account is currently awaiting manager review and approval."
    };
  }
  if (status.toLowerCase() === "inactive" || status.toLowerCase() === "rejected") {
    return { success: false, message: "Error - Your account is " + status + ". Please contact manager." };
  }
  if (status.toLowerCase() === "pending bill payment") {
    return { success: false, isPendingBill: true, message: "Your account is pending bill payment. Please clear your monthly bill to restore access." };
  }
  if (["pending", "pending approval", "pending access approval"].includes(status.toLowerCase())) {
    return { success: false, isPending: true, message: "Your account registration is pending approval. You can contact manager using Contact Us button." };
  }
  if (!backendServices.isActiveAccount(status)) {
    return { success: false, message: "Your account is not active. Use Contact Us for help." };
  }

  if (storedStr !== sha256WithUuid) {
    try {
      const targetPinCol = authenticatedPinCol !== -1 ? authenticatedPinCol : userCols.pinCol;
      const cell = backendServices.getUsersSheet().getRange(userRowIndex + 2, targetPinCol + 1);
      if (String(cell.getValues()[0][0]).trim() !== storedStr) throw new Error("PIN changed");
      cell.setValue(sha256WithUuid);
      const oldSaltKey = backendServices.legacyPinEmailKey(String(userRow[userCols.uuidCol] || ""));
      if (oldSaltKey) props.deleteProperty(oldSaltKey);
    } catch (upgradeErr) {}
  }

  const userRoleStr = String(userRow[roleCol] || "User").trim();
  const isPrivileged = (userRoleStr === "Manager" || userRoleStr === "Admin");
  const loginConfig = backendServices.getAppDetailsConfig(true);
  const maintWindow = checkIsUnderMaintenance();
  const isMaintenanceActive = maintWindow.isUnderMaintenance;

  if (isMaintenanceActive && !isPrivileged) {
    return {
      success: false,
      isUnderMaintenance: true,
      message: "Application is currently under scheduled maintenance. Non-manager access is temporarily restricted. Please try again later."
    };
  }

  let sessionToken;
  try {
    sessionToken = backendServices.createAuthSession(cleanUserEmail, userRoleStr, displayUserName);
  } catch (error) {
    return { success: false, message: "Could not start your session. Please try signing in again." };
  }

  try {
    const userProps = PropertiesService.getUserProperties();
    userProps.setProperty("userRoleIsUser", String(!isPrivileged));
    userProps.setProperty("userRole", userRoleStr);
    userProps.setProperty("activeUserEmail", cleanUserEmail);
    try {
      const sp = PropertiesService.getScriptProperties();
      sp.deleteProperty("inactivity_warn_1week_" + cleanUserEmail);
      sp.deleteProperty("inactivity_warn_1day_" + cleanUserEmail);
      sp.deleteProperty("inactivity_deactivated_" + cleanUserEmail);
    } catch (spErr) {}
  } catch (e) {}

  const prevLastLoggedIn = userRow[userCols.lastLoginCol];
  const prevLoginDate = prevLastLoggedIn instanceof Date ? prevLastLoggedIn : (prevLastLoggedIn ? new Date(String(prevLastLoggedIn).replace(" ", "T") + (String(prevLastLoggedIn).includes("T") || String(prevLastLoggedIn).includes("+") ? "" : "+05:30")) : null);
  const lastLoggedInStr = (prevLoginDate && !isNaN(prevLoginDate.getTime())) ? formatDateIST(prevLoginDate, "MMM dd, yyyy hh:mm:ss a") : (prevLastLoggedIn ? String(prevLastLoggedIn) : "");

  try {
    backendServices.getUsersSheet().getRange(userRowIndex + 2, userCols.lastLoginCol + 1).setValue(backendServices.encryptValue(formatDateIST(new Date(), "yyyy-MM-dd HH:mm:ss")));
    executionCache.allUsersSheetData = null;
  } catch (logErr) {}

  const configuredExpiryDays = getDynamicIntConfig("pinExpiryDays");
  let pinExpiryDays = configuredExpiryDays;
  try {
    const rawPinDate = userRow[userCols.pinDateCol];
    if (!rawPinDate || String(rawPinDate).trim() === "") {
      pinExpiryDays = 0;
    } else {
      const pinDate = rawPinDate instanceof Date ? rawPinDate : new Date(String(rawPinDate).replace(" ", "T") + (String(rawPinDate).includes("T") || String(rawPinDate).includes("+") ? "" : "+05:30"));
      if (!isNaN(pinDate.getTime())) {
        const daysElapsed = Math.floor((new Date() - pinDate) / (1000 * 60 * 60 * 24));
        pinExpiryDays = Math.max(0, configuredExpiryDays - daysElapsed);
      } else {
        pinExpiryDays = 0;
      }
    }
  } catch (expErr) {}

  let rawDob = userRow[userCols.dobCol];
  let dobStr = rawDob ? backendServices.decryptValue(rawDob) : "";
  if (rawDob instanceof Date) {
    dobStr = formatDateIST(rawDob, "yyyy-MM-dd");
  }

  const managerViewVal = String(userRow[userCols.managerViewCol] !== undefined ? userRow[userCols.managerViewCol] : "Yes").trim() || "Yes";
  const portalModulesVal = formatPortalModules(userRow[userCols.moduleAccessCol]);

  const safeProfile = [
    displayUserName,
    userRow[emailCol] !== undefined ? userRow[emailCol] : userRow[1],
    dobStr || "",
    status,
    userRoleStr,
    "",
    "dummy",
    userRow[userCols.pinDateCol] instanceof Date ? formatDateIST(userRow[userCols.pinDateCol], "yyyy-MM-dd") : (userRow[userCols.pinDateCol] || ""),
    lastLoggedInStr,
    managerViewVal,
    portalModulesVal
  ];

  const uniqueNameSet = [];
  const seenEmails = new Set();
  const loggedRoleLower = String(userRoleStr || "").trim().toLowerCase();
  allUsers.forEach((row) => {
    const name = String(row[nameCol] !== undefined ? row[nameCol] : (row[0] || "")).trim();
    const email = String(row[emailCol] !== undefined ? row[emailCol] : (row[1] || "")).trim();
    const rowStatus = String(row[userCols.statusCol] || "").trim().toLowerCase();
    const rowRole = String(row[userCols.roleCol] || "").trim().toLowerCase();
    const rowManagers = backendServices.parseUserManagers(row[userCols.managerViewCol]);
    if (!name || !email) return;
    const isSelfRow = (email.toLowerCase() === cleanUserEmail);
    const isTeamMember = (loggedRoleLower === "manager" && rowManagers.includes(cleanUserEmail));
    const isOtherActiveMgr = (loggedRoleLower === "manager" && rowRole === "manager" && rowStatus === "active");
    if (loggedRoleLower !== "admin" && !isSelfRow && !isTeamMember && !isOtherActiveMgr) return;
    if (!seenEmails.has(email.toLowerCase())) {
      seenEmails.add(email.toLowerCase());
      const mods = normalizePortalModules(row[userCols.moduleAccessCol]);
      uniqueNameSet.push({
        name: `${name} (${email})`,
        email: email,
        modules: mods,
        managers: rowManagers,
        role: rowRole,
        status: rowStatus,
        managerView: (rowManagers.length > 0)
      });
    }
  });

  let isBirthdayToday = false;
  let isChildBirthday = false;
  let childBirthdayName = "";
  try {
    const sheetTz = SpreadsheetApp.getActiveSpreadsheet().getSpreadsheetTimeZone() || Session.getScriptTimeZone() || "Asia/Kolkata";
    const todayMMDD = Utilities.formatDate(new Date(), sheetTz, "MM-dd");

    const birthday = backendServices.getVipBirthdaySettings();
    if (birthday.email && cleanUserEmail === birthday.email && todayMMDD === birthday.date) {
      isBirthdayToday = true;
      isChildBirthday = true;
      childBirthdayName = birthday.name || String(userRow[userCols.nameCol] || "").split("(")[0].trim();
    }

    if (rawDob instanceof Date && !isNaN(rawDob.getTime())) {
      if (Utilities.formatDate(rawDob, sheetTz, "MM-dd") === todayMMDD) isBirthdayToday = true;
    } else if (rawDob || dobStr) {
      const s = String(dobStr || rawDob).trim();
      const parts = s.split(/[-/T .]/).filter(Boolean);
      let m = -1, d = -1;
      if (parts.length >= 2) {
        if (parts[0].length === 4) {
          m = parseInt(parts[1], 10);
          d = parseInt(parts[2], 10);
        } else if (parts.length >= 3 && parts[2].length === 4) {
          const p0 = parseInt(parts[0], 10);
          const p1 = parseInt(parts[1], 10);
          if (p0 > 12) { d = p0; m = p1; }
          else if (p1 > 12) { d = p1; m = p0; }
          else { d = p0; m = p1; }
        }
      }
      if (m > 0 && d > 0) {
        const mStr = (m < 10 ? "0" : "") + m;
        const dStr = (d < 10 ? "0" : "") + d;
        if ((mStr + "-" + dStr) === todayMMDD) isBirthdayToday = true;
      } else {
        const pDate = new Date(s);
        if (!isNaN(pDate.getTime()) && Utilities.formatDate(pDate, sheetTz, "MM-dd") === todayMMDD) {
          isBirthdayToday = true;
        }
      }
    }
  } catch (bdayErr) {}

  const prefix = remember ? "device:" + (Date.now() + 30 * 86400000) + ":" + Utilities.getUuid().replace(/-/g, "") : "";
  return {
    success: true,
    sessionToken: sessionToken,
    rememberedDevice: prefix ? prefix + ":" + deviceTag(prefix, cleanUserEmail) : "",
    birthdayTag: computeHmacSha256Hex("birthday|" + cleanUserEmail, backendServices.getHmacSecret()).slice(0, 32),
    publicConfig: buildPublicAppConfig(loginConfig),
    message: "Success - Logging in",
    user: safeProfile,
    userNames: uniqueNameSet,
    lastLoggedIn: lastLoggedInStr,
    pinExpiryDays: pinExpiryDays,
    isBirthday: isBirthdayToday,
    isChildBirthday: isChildBirthday,
    childBirthdayName: childBirthdayName,
    isUnderMaintenance: isMaintenanceActive,
    maintenanceStart: maintWindow.startStr,
    maintenanceEnd: maintWindow.endStr
  };
};

/**
* Revokes the active session token and clears stored session state on logout.
*/
function logoutUser(authToken) {
  if (backendServices.revokeAuthSession(authToken)) clearAppDetailsCache_();
  return "Success - Logged out";
}

function isCurrentLoginSession(authToken) {
  return Boolean(backendServices.getCurrentSessionIdentity(authToken));
}

/**
* Validates user credentials or verifies an authenticated user's PIN.
*/
function validateUser(value) {
  let parsed;
  try {
    parsed = JSON.parse(value);
  } catch (e) {
    parsed = value;
  }
  if (parsed && typeof parsed === "object" && (parsed.identifier || parsed.pin)) {
    const res = loginUser(parsed.identifier, parsed.pin);
    return res.message;
  }
  const session = requireAuthSession(parsed && parsed.sessionToken ? parsed.sessionToken : "");
  if (!session) return "Error - Unauthorized";
  const allUsersFull = backendServices.getAllUsersSheetData();
  const cols = getUsersColumnIndices(allUsersFull[0] || []);
  const allUsers = allUsersFull.slice(1);
  const userRow = allUsers.find((r) => extractCleanEmail(r[cols.emailCol]) === session.email);
  if (!userRow) return "Error - User not found";

  const uuid = userRow[cols.uuidCol];
  const storedPIN = userRow[cols.pinCol];
  const encryptedPIN = computeSha256Hex(String(parsed && parsed.pin ? parsed.pin : parsed) + uuid);

  return backendServices.pinDigestMatches(storedPIN, encryptedPIN)
  ? "Success - Logging in"
  : "Error - Invalid PIN";
}

/**
* Returns list of users strictly for Administrator management preserving the Users sheet column order (supports server-side pagination). Sends a Reset PIN email to the target user, CC'd to the triggering admin/manager, with Reply-To set to groupEmail.
*/
function adminSendResetPasswordEmail(targetEmail, authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return { success: false, message: "Unauthorized: Manager session required." };
  const cleanTarget = extractCleanEmail(targetEmail);
  if (!cleanTarget || !cleanTarget.includes("@")) return { success: false, message: "Valid target user email is required." };
  const found = backendServices.findUserRowByIdentifier(cleanTarget);
  if (!found?.row || extractCleanEmail(found.row[found.cols.emailCol]) !== cleanTarget ||
      cleanTarget === extractCleanEmail(session.email) ||
      !backendServices.parseUserManagers(found.row[found.cols.managersCol]).includes(extractCleanEmail(session.email))) {
    return { success: false, message: "Reset PIN is only available for active users assigned to you." };
  }
  if (!backendServices.isActiveAccount(found.row[found.cols.statusCol])) {
    return { success: false, message: "Reset PIN is only available for Active users." };
  }
  const userName = String(found.row[found.cols.nameCol] || cleanTarget).split("(")[0].trim();
  if (found.rowIndex >= 0 && found.cols && found.cols.pinDateCol !== undefined && found.cols.pinDateCol !== -1) {
    backendServices.getUsersSheet().getRange(found.rowIndex + 1, found.cols.pinDateCol + 1).setValue("");
    executionCache.allUsersSheetData = null;
    invalidateSummaryCache_();
  }
  const appTitle = getDynamicAppTitle();
  const portalUrl = getDynamicPortalUrl();
  const subject = PIN_RESET_SUBJECT;
  const body = `
    <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; color: #1e293b; max-width: 600px; margin: 0 auto;">
      <p style="margin: 0 0 10px;">Dear <b>${escapeHtml(userName)}</b>,</p>
      <p style="margin: 0 0 12px;">Your PIN has been reset by a manager for <strong>${escapeHtml(appTitle)}</strong>.</p>
      <p style="margin: 0 0 14px;">Please sign in to the portal; you will be prompted to set a new PIN:</p>
      <div style="margin: 16px 0; text-align: center;">
        <a href="${escapeHtml(portalUrl)}" style="background-color: #7953a5; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Open Portal</a>
      </div>
      <b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
    </div>
  `;
  const userMgrs = backendServices.getNotificationManagers(cleanTarget);
  const ccSet = new Set(userMgrs);
  if (session.email && session.email !== cleanTarget) ccSet.add(session.email.toLowerCase());
  const ccEmail = ccSet.size > 0 ? Array.from(ccSet).join(",") : null;
  backendServices.sendMailAsync(subject, cleanTarget, body, ccEmail, false, null, { replyToAccount: cleanTarget });
  return { success: true, message: "PIN reset for " + cleanTarget + ". They will be prompted to set a new PIN on next login." };
}

/**
* Executes getUsers.
*/
function getUsers(authToken, options) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return options ? JSON.stringify({ rows: [], page: 1, pageSize: 10, totalCount: 0, totalPages: 0 }) : JSON.stringify([]);
  const isMgrScoped = session.roleLower === "manager";
  const cacheKey = isMgrScoped ? ("usersDirectoryTeam_" + session.email) : "usersDirectoryAdmin";
  const fullJson = getOrComputeSummary_(cacheKey, () => {
    const userSheetValues = backendServices.getAllUsersSheetData();
    if (!userSheetValues || userSheetValues.length === 0) return JSON.stringify([]);
    const rawHeaders = userSheetValues[0] || [];
    const cols = getUsersColumnIndices(rawHeaders);
    const managerEmail = isMgrScoped ? extractCleanEmail(session.email) : "";
    const hiddenCols = new Set([cols.uuidCol, cols.pinCol, cols.oldPinsCol]);
    const visibleColIndices = [];
    for (let c = 0; c < rawHeaders.length; c++) {
      if (!hiddenCols.has(c)) visibleColIndices.push(c);
    }
    const filteredSourceRows = [userSheetValues[0]];
    for (let r = 1; r < userSheetValues.length; r++) {
      if (isMgrScoped) {
        const row = userSheetValues[r];
        if (extractCleanEmail(row[cols.emailCol]) !== managerEmail &&
            !backendServices.parseUserManagers(row[cols.managersCol]).includes(managerEmail)) continue;
      }
      filteredSourceRows.push(userSheetValues[r]);
    }
    const safeData = filteredSourceRows.map((row, idx) => {
      if (idx === 0) {
        return visibleColIndices.map((c) => String(rawHeaders[c] || "").trim());
      }
      return visibleColIndices.map((c) => {
        if (c === cols.dobCol) {
          const rowDob = row[c];
          return rowDob ? (rowDob instanceof Date ? formatDateIST(rowDob, "yyyy-MM-dd") : backendServices.decryptValue(rowDob)) : "";
        }
        if (c === cols.pinDateCol) {
          if (row[c] instanceof Date) return formatDateIST(row[c], "yyyy-MM-dd");
          const pStr = String(row[c] || "").trim();
          return pStr ? pStr.slice(0, 10) : "";
        }
        if (c === cols.lastLoginCol) {
          if (!row[c]) return "";
          if (row[c] instanceof Date) return formatDateIST(row[c], "MMM dd, yyyy hh:mm:ss a");
          const d = new Date(String(row[c]).replace(" ", "T") + (String(row[c]).includes("T") || String(row[c]).includes("+") ? "" : "+05:30"));
          return !isNaN(d.getTime()) ? formatDateIST(d, "MMM dd, yyyy hh:mm:ss a") : String(row[c]);
        }
        if (c === cols.pendingModulesCol) return row[c] ? backendServices.requestedAccess(row[cols.moduleAccessCol], row[c]).join(";") : "";
        if (c === cols.moduleAccessCol) return formatPortalModules(row[c]);
        if (c === cols.managersCol) return backendServices.parseUserManagers(row[c]).join(", ");
        if (c === cols.billPaidCol) return row[c] === "" || row[c] == null ? "" : backendServices.readBillAmount(row[c]).cents / 100;
        if (c === cols.internalEmployeeCol) {
          return isTruthyUserFlag(row[c]) ? "Yes" : "No";
        }
        return row[c] !== undefined && row[c] !== null ? row[c] : "";
      });
    });

    const header = safeData[0];
    const nameVisIdx = Math.max(0, visibleColIndices.indexOf(cols.nameCol));
    const userRows = safeData.slice(1).sort((a, b) => {
      const nameA = String(a[nameVisIdx] || "").trim().toLowerCase();
      const nameB = String(b[nameVisIdx] || "").trim().toLowerCase();
      return nameA.localeCompare(nameB);
    });
    return JSON.stringify([header, ...userRows]);
  }, options?.refresh === true);
  if (options && typeof options === "object" && options.page) {
    const parsed = JSON.parse(fullJson || "[]");
    if (!Array.isArray(parsed) || parsed.length <= 1) {
      return JSON.stringify({ rows: parsed || [], page: 1, pageSize: 10, totalCount: 0, totalPages: 1 });
    }
    const header = parsed[0];
    const dataRows = parsed.slice(1);
    const pageSize = Math.max(1, Math.min(50, Number(options.pageSize) || 10));
    const totalCount = dataRows.length;
    const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
    const page = Math.max(1, Math.min(totalPages, Number(options.page) || 1));
    const startIdx = (page - 1) * pageSize;
    return JSON.stringify({
      rows: [header, ...dataRows.slice(startIdx, startIdx + pageSize)],
      page,
      pageSize,
      totalCount,
      totalPages
    });
  }
  return fullJson;
}

/**
* Updates an existing user record with role, status, DOB, Manager consent, or Column K Portal Modules.
*/
function updateUser(data) {
  return withScriptLock(() => {
    const userData = JSON.parse(data);
    if (userData && (userData.loggeduserpin || userData.pin || userData.loggeduseroldpin)) {
      return saveUserDetails(data);
    }
    const session = requireAuthSession(userData);
    if (!session) return "Error - Unauthorized: Valid session required.";
    if (checkAndBlockMaliciousInput(userData, "updateUser", session.email)) {
      return "Error - Security alert triggered. Request blocked.";
    }

    const activeEmail = session.email;
    const isAdmin = session.roleLower === "admin";
    const isPrivileged = isAdmin || session.roleLower === "manager";
    const targetEmail = isPrivileged
    ? extractCleanEmail(userData.email || userData.loggeduseridentifier || activeEmail)
    : activeEmail;
    const isSelf = Boolean(activeEmail && targetEmail && activeEmail.toLowerCase() === targetEmail.toLowerCase());

    if (!isPrivileged && !isSelf) return "Error - Unauthorized: Manager session required to manage other users.";

    const usersSheet = backendServices.getUsersSheet();
    const allUsers = backendServices.decryptUsersMatrix(usersSheet.getDataRange().getValues());
    const cols = getUsersColumnIndices(allUsers[0] || []);
    const matchingIndex =
    allUsers.findIndex((row, idx) => idx > 0 && extractCleanEmail(row[cols.emailCol]) === targetEmail) + 1;

    if (matchingIndex === 0) return "Error - User not found";
    const existingRow = allUsers[matchingIndex - 1] || [];

    const sheetRow = matchingIndex;
    const userRowIndex = matchingIndex - 1;
    const userStatus = allUsers[userRowIndex][cols.statusCol];
    const sharedEmail = extractCleanEmail(allUsers[userRowIndex][cols.sharedInternalEmailCol]);
    const nextStatus = String(userData.status ?? userStatus).trim().toLowerCase();
    const nextEmployee = userData.internalEmployee ?? userData.internalemployee ?? allUsers[userRowIndex][cols.internalEmployeeCol];
    if (sharedEmail && (nextStatus !== "inactive" || !isTruthyUserFlag(nextEmployee))) {
      return "Error - Email address: Set a unique email before activating the account or changing its internal employee status.";
    }
    if (!isTruthyUserFlag(nextEmployee) && allUsers.slice(1).some(row => extractCleanEmail(row[cols.sharedInternalEmailCol]) === targetEmail)) {
      return "Error - Email address: This address is shared with internal employees.";
    }
    const updatedCents = userData.billAmount === undefined ? null : backendServices.billCents(userData.billAmount);
    if (userData.billAmount !== undefined && (!isPrivileged || updatedCents === null)) return "Error - Bill amount must be non-negative with up to two decimal places and can only be set by a manager.";
    if (userStatus === "Pending Bill Payment" && backendServices.isActiveAccount(userData.status) && !isTruthyUserFlag(allUsers[userRowIndex][cols.internalEmployeeCol]) && (updatedCents ?? backendServices.readBillAmount(allUsers[userRowIndex][cols.billPaidCol]).cents) > 0) return "Error - Clear the outstanding bill before activating this account.";
    let userName = allUsers[userRowIndex][cols.nameCol];
    const currentRole = String(allUsers[userRowIndex][cols.roleCol] || "").trim();
    const oldDobRaw = allUsers[userRowIndex][cols.dobCol] ? (allUsers[userRowIndex][cols.dobCol] instanceof Date ? formatDateIST(allUsers[userRowIndex][cols.dobCol], "yyyy-MM-dd") : backendServices.decryptValue(allUsers[userRowIndex][cols.dobCol])) : "";
    const oldModulesStr = formatPortalModules(allUsers[userRowIndex][cols.moduleAccessCol] || "");
    const changes = [];

    const modInput = userData.hasOwnProperty("portalModules")
    ? userData.portalModules
    : (userData.hasOwnProperty("moduleAccess") ? userData.moduleAccess : (userData.hasOwnProperty("accessTo") ? userData.accessTo : undefined));
    let normalizedModulesStr = null;
    const requestedStatusForMod = userData.hasOwnProperty("status") ? String(userData.status).trim() : String(userStatus).trim();
    if (modInput !== undefined) {
      const modsArr = backendServices.normalizeSelectableAccess(modInput);
      if (modsArr === null) return "Error - One or more email subscriptions are no longer available.";
      if (requestedStatusForMod.toLowerCase() === "active" && modsArr.length === 0 && !backendServices.isPendingModuleApproval(userStatus)) {
        return "Error - Select at least one app or email when activating an account.";
      }
      normalizedModulesStr = modsArr.join(";");
    }

    const requestedRole = userData.hasOwnProperty("role") ? String(userData.role).trim() : "";
    if (!isPrivileged && (requestedRole || userData.hasOwnProperty("status") || userData.hasOwnProperty("managerView") || userData.hasOwnProperty("managerview"))) {
      return "Error - Unauthorized: Only Managers can modify roles, status, or Manager view permissions.";
    }
    const managerFieldProvided = isPrivileged && ["managers", "managerView", "managerview"].some(key => Object.prototype.hasOwnProperty.call(userData, key));
    if (isPrivileged) {
      const requestedManagers = managerFieldProvided
        ? backendServices.parseUserManagers(userData.managers ?? userData.managerView ?? userData.managerview)
        : backendServices.parseUserManagers(allUsers[userRowIndex][cols.managerViewCol]);
      const available = backendServices.getAllActiveManagerEmails();
      if (!requestedManagers.length || requestedManagers.some(email => !available.includes(email))) {
        return "Error - Select at least one valid active manager for this user.";
      }
    }
    if (!isAdmin && !isSelf && !backendServices.getManagerTeamEmailsSet(activeEmail).has(targetEmail)) {
      return "Error - You can only update users assigned to your team.";
    }
    if (!isAdmin && !isSelf && currentRole.toLowerCase() === "admin") {
      return "Error - Unauthorized: Managers cannot modify higher-privilege Manager accounts.";
    }
    if (!isAdmin && requestedRole && requestedRole.toLowerCase() === "admin" && currentRole.toLowerCase() !== "admin") {
      return "Error - Unauthorized: Only authorized Managers can assign this role.";
    }

    const requestedStatus = userData.hasOwnProperty("status") ? String(userData.status).trim() : String(userStatus).trim();
    const willBeManager = requestedRole ? requestedRole.toLowerCase() === "manager" : currentRole.toLowerCase() === "manager";
    const willBeActive = requestedStatus.toLowerCase() === "active";

    if (willBeManager && willBeActive) {
      let activeManagerCount = 0;
      for (let i = 1; i < allUsers.length; i++) {
        if (i === sheetRow - 1) continue;
        const rRole = String(allUsers[i][cols.roleCol] || "").trim().toLowerCase();
        const rStat = String(allUsers[i][cols.statusCol] || "").trim().toLowerCase();
        if (rRole === "manager" && rStat === "active") activeManagerCount++;
      }
      const maxMgrs = getDynamicMaxActiveManagers();
      if (activeManagerCount >= maxMgrs) {
        return "Error - Cannot assign Manager role: Maximum of " + maxMgrs + " active managers allowed in the system.";
      }
    }

    const cleanName = userData.hasOwnProperty("name") ? sanitizeSheetInput(String(userData.name || "").trim()) : "";
    if (userData.hasOwnProperty("dob") && userData.dob && isFutureDateStringIST(userData.dob)) {
      return "Error - Date of Birth cannot be a future date.";
    }
    const pendingModsStr = (cols.pendingModulesCol !== -1)
      ? backendServices.requestedAccess(allUsers[userRowIndex][cols.moduleAccessCol], allUsers[userRowIndex][cols.pendingModulesCol]).join(";")
      : "";
    const requestedNewStatus = (isPrivileged && userData.hasOwnProperty("status")) ? sanitizeSheetInput(String(userData.status || "").trim()) : "";
    if (backendServices.isPendingModuleApproval(userStatus) && requestedNewStatus === "Active" && activeEmail === targetEmail) return "Error - Ask another manager to approve your access request.";
    const isApprovingPendingAccess = requestedNewStatus === "Active" && (backendServices.isPendingModuleApproval(userStatus) || Boolean(allUsers[userRowIndex][cols.pendingModulesCol]));
    const isRejectingPendingAccess = (userStatus === "Pending Access Approval" && (requestedNewStatus === "Reject" || requestedNewStatus === "Rejected"));
    let effectiveNewModulesStr = normalizedModulesStr;
    if (isApprovingPendingAccess && (effectiveNewModulesStr === null || effectiveNewModulesStr === oldModulesStr)) {
      effectiveNewModulesStr = pendingModsStr;
    }
    if (isRejectingPendingAccess) effectiveNewModulesStr = null;
    if (willBeManager && effectiveNewModulesStr !== null && !normalizePortalModules(effectiveNewModulesStr).includes("Plan My Day")) {
      return "Error - Manager must retain Plan My Day access.";
    }

    const accessChange = effectiveNewModulesStr !== null && effectiveNewModulesStr !== oldModulesStr
      ? backendServices.describeAccessChange(oldModulesStr, effectiveNewModulesStr) : null;
    const removedDataApps = accessChange && isApprovingPendingAccess && backendServices.isPendingModuleApproval(userStatus)
      ? backendServices.getRemovedDataApps(oldModulesStr, effectiveNewModulesStr) : [];
    if (removedDataApps.length && !backendServices.enqueueAsyncAppDetailNotification({
      type: "accountUpdated", targetEmail, userName: cleanName || userName, actorEmail: activeEmail, actorName: session.name,
      finalStatus: "active", approved: true, changes: [accessChange], removedDataApps,
      accountId: String(allUsers[userRowIndex][cols.uuidCol] || "")
    })) {
      return "Error - Access removal could not be scheduled. The request is still pending. Please try again.";
    }

    if (cleanName && cols.nameCol >= 0) {
      if (cleanName !== String(userName || "").trim()) {
        changes.push({ field: "Name", oldVal: String(userName || "").trim() || "-", newVal: cleanName });
      }
      usersSheet.getRange(sheetRow, cols.nameCol + 1).setValue(backendServices.encryptValue(cleanName));
      userName = cleanName;
    }
    if (userData.hasOwnProperty("dob") && cols.dobCol >= 0) {
      const nextDob = String(userData.dob || "").trim();
      if (nextDob !== String(oldDobRaw || "").trim()) {
        changes.push({ field: "Date of Birth", oldVal: String(oldDobRaw || "").trim() || "-", newVal: nextDob || "-" });
      }
      usersSheet.getRange(sheetRow, cols.dobCol + 1).setValue(userData.dob ? backendServices.encryptValue(userData.dob) : "");
    }

    if (isPrivileged && userData.hasOwnProperty("status") && cols.statusCol >= 0) {
      const nextStatus = isRejectingPendingAccess ? "Active" : requestedNewStatus;
      if (nextStatus !== String(userStatus || "").trim()) {
        changes.push({ field: "Status", oldVal: String(userStatus || "").trim() || "-", newVal: nextStatus || "-" });
      }
      usersSheet.getRange(matchingIndex, cols.statusCol + 1).setValue(backendServices.encryptValue(nextStatus));
    }
    if (isPrivileged && userData.hasOwnProperty("role") && cols.roleCol >= 0) {
      const nextRole = sanitizeSheetInput(String(userData.role || "").trim());
      if (nextRole !== currentRole) {
        changes.push({ field: "Role", oldVal: currentRole || "-", newVal: nextRole || "-" });
      }
      usersSheet.getRange(matchingIndex, cols.roleCol + 1).setValue(backendServices.encryptValue(nextRole));
      if (currentRole.toLowerCase() === "manager" && nextRole.toLowerCase() !== "manager") {
        backendServices.removeManagerFromAllUsers(targetEmail);
      }
    }
    if (isPrivileged && userData.hasOwnProperty("status")) {
      const nextStLower = String(userData.status || "").trim().toLowerCase();
      if (nextStLower && nextStLower !== "active") {
        backendServices.removeManagerFromAllUsers(targetEmail);
      }
    }
    if (isPrivileged && cols.managerViewCol >= 0 && (userData.hasOwnProperty("managers") || userData.hasOwnProperty("managerView") || userData.hasOwnProperty("managerview"))) {
      const oldMgrs = backendServices.parseUserManagers(allUsers[userRowIndex][cols.managerViewCol]);
      const rawMgrInput = userData.hasOwnProperty("managers") ? userData.managers : (userData.managerView !== undefined ? userData.managerView : userData.managerview);
      const nextMgrs = backendServices.parseUserManagers(rawMgrInput);
      const nextMgrStr = nextMgrs.join(", ");
      const oldMgrStr = oldMgrs.join(", ");
      if (nextMgrStr !== oldMgrStr) {
        changes.push({ field: "Managers", oldVal: oldMgrStr || "-", newVal: nextMgrStr || "-" });
      }
      usersSheet.getRange(matchingIndex, cols.managerViewCol + 1).setValue(nextMgrStr ? backendServices.encryptValue(sanitizeSheetInput(nextMgrStr)) : "");
    }
    if (effectiveNewModulesStr !== null && cols.moduleAccessCol >= 0) {
      if (accessChange) changes.push(accessChange);
      usersSheet.getRange(matchingIndex, cols.moduleAccessCol + 1).setValue(backendServices.encodeCurrentAccess(effectiveNewModulesStr));
    }
    if ((isApprovingPendingAccess || isRejectingPendingAccess) && cols.pendingModulesCol !== -1) {
      usersSheet.getRange(matchingIndex, cols.pendingModulesCol + 1).setValue("");
    }
    if (isPrivileged && cols.internalEmployeeCol >= 0 && (userData.hasOwnProperty("internalEmployee") || userData.hasOwnProperty("internalemployee"))) {
      const nextIntEmp = isTruthyUserFlag(userData.internalEmployee !== undefined ? userData.internalEmployee : userData.internalemployee) ? "Yes" : "No";
      const oldIntEmp = isTruthyUserFlag(allUsers[userRowIndex][cols.internalEmployeeCol]) ? "Yes" : "No";
      if (nextIntEmp !== oldIntEmp) {
        changes.push({ field: "Internal Employee", oldVal: oldIntEmp, newVal: nextIntEmp });
      }
      usersSheet.getRange(matchingIndex, cols.internalEmployeeCol + 1).setValue(backendServices.encryptValue(nextIntEmp));
    }
    if (isPrivileged && cols.billPaidCol >= 0 && (userData.billAmount !== undefined || isTruthyUserFlag(userData.markBillPaid))) {
      const currentBill = backendServices.readBillAmount(allUsers[userRowIndex][cols.billPaidCol]);
      const cents = userData.billAmount !== undefined ? backendServices.billCents(userData.billAmount) : 0;
      usersSheet.getRange(matchingIndex, cols.billPaidCol + 1).setValue(backendServices.encodeBillAmount({ ...currentBill, cents }));
      if (currentBill.cents !== cents) changes.push({ field: "Bill Amount", oldVal: (currentBill.cents / 100).toFixed(2), newVal: (cents / 100).toFixed(2) });
      if (userStatus === "Pending Bill Payment" && cents === 0 && requestedNewStatus.toLowerCase() !== "inactive") {
        if (cols.statusCol >= 0) usersSheet.getRange(matchingIndex, cols.statusCol + 1).setValue(backendServices.encryptValue("Active"));
        changes.push({ field: "Status", oldVal: userStatus, newVal: "Active" });
      }
    }
    if (isPrivileged && cols.pinDateCol >= 0 && userData.hasOwnProperty("lastpinchangedate")) {
      const pinDtVal = userData.lastpinchangedate instanceof Date ? formatDateIST(userData.lastpinchangedate, "yyyy-MM-dd HH:mm:ss") : String(userData.lastpinchangedate || "");
      usersSheet.getRange(sheetRow, cols.pinDateCol + 1).setValue(pinDtVal ? backendServices.encryptValue(pinDtVal) : "");
    }
    if (isPrivileged && userData.hasOwnProperty("status") && requestedNewStatus.toLowerCase() === "inactive") {
      backendServices.clearInactiveAccountFields(usersSheet, matchingIndex, cols, allUsers[0].length);
    }
    executionCache.allUsersSheetData = null;
    invalidateSummaryCache_();

    if (!removedDataApps.length && changes.length > 0 && targetEmail) {
      const finalStatus = String(changes.filter(change => change.field === "Status").pop()?.newVal ?? userStatus).trim().toLowerCase();
      const previousStatus = String(userStatus || "").trim().toLowerCase();
      const approved = finalStatus === "active" && /^(pending|pending approval|pending access approval|reopen requested)$/.test(previousStatus);
      backendServices.enqueueAsyncAppDetailNotification({
        type: "accountUpdated", targetEmail, userName, actorEmail: activeEmail,
        actorName: session.name, finalStatus, changes, approved
      });
    }
    const dobChange = changes.find(c => c.field === "Date of Birth");
    if (dobChange && Object.prototype.hasOwnProperty.call(userData, "dob") && userData.dob) {
      backendServices.enqueueAsyncAppDetailNotification({ type: "birthdayCheck", email: targetEmail, dob: userData.dob });
    }

    return "Success - User updated successfully";
  });
}

// 32-DAY USER INACTIVITY MANAGEMENT & NOTIFICATION LIFECYCLE.

/**
* Approves a pending user account strictly after Admin or Manager session verification.
*/
backendServices.sendAccountUpdateNotice = function sendAccountUpdateNotice(task) {
  const { targetEmail, actorEmail, finalStatus, approved, changes } = task;
  const account = backendServices.findUserRowByIdentifier(targetEmail);
  const status = account ? account.row[account.cols.statusCol] : finalStatus;
  const name = escapeHtml(task.userName || "Portal user");
  const actor = escapeHtml(task.actorName || (actorEmail && backendServices.getUserNameByEmail(actorEmail)) || "Manager");
  const subject = USER_LIFECYCLE_SUBJECT;
  const address = getDynamicPortalUrl();
  const button = backendServices.portalMailButton(address, "Open the portal");
  const managers = backendServices.getNotificationManagers(targetEmail);
  const formatChange = change => "<li><strong>" + escapeHtml(change.field) + ":</strong> " +
    escapeHtml(change.oldVal) + " &rarr; " + escapeHtml(change.newVal) + "</li>";
  if (approved) {
    if (account && !backendServices.isActiveAccount(status)) return true;
    const accessChange = changes.find(change => change.field === "Current Access");
    const summary = changes.length ? "<ul>" + changes.map(formatChange).join("") + "</ul>" : "";
    const cleared = task.clearedDataApps?.length ?
      "<p>Records you owned in these apps were cleared: <strong>" + escapeHtml(task.clearedDataApps.join(", ")) + "</strong>.</p>" : "";
    const body = "<p>Hello " + name + ",</p><p>" +
      (accessChange ? "Your access change has been approved." : "Your access has been approved.") +
      " Use your sign-in email and PIN to sign in.</p>" + summary + cleared + button;
    return backendServices.sendMail(subject, targetEmail, body, null, managers.join(","), false, null, {
      explicitRecipients: true, approvalLoginEmail: targetEmail, replyToAccount: targetEmail,
      replyToManagers: managers, threadKey: targetEmail
    });
  }
  if (!targetEmail) return false;
  const isRejected = String(finalStatus || "").toLowerCase() === "rejected";
  const updates = changes.map(formatChange).join("");
  const msgBody = isRejected
    ? "<p>Your account request has been declined (<strong>" + escapeHtml(changes[0]?.oldVal || "Pending") + " &rarr; Rejected</strong>).</p><p>If you have any questions or need assistance, please reach out to us via Contact Us using the button below.</p>" + button
    : "<p>Your account details have been updated by <strong>" + actor + "</strong>:</p><ul>" + updates + "</ul>" + button;
  return backendServices.sendMail(subject, targetEmail, msgBody, null, managers.join(","), false, null, {
    explicitRecipients: true, replyToAccount: targetEmail, replyToManagers: managers, threadKey: targetEmail
  });
};

function approveUserDirect(userEmail, authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return "Error - Unauthorized: Manager session required.";
  if (session.roleLower === "manager" && !backendServices.getManagerTeamEmailsSet(session.email).has(extractCleanEmail(userEmail))) {
    return "Error - You can only approve users assigned to your team.";
  }
  return backendServices.approveUserDirectInternal(userEmail, session);
}

/**
* Activates a user account in Users sheet and sends confirmation emails (called after auth or signed link verification).
*/
backendServices.approveUserDirectInternal = function approveUserDirectInternal(userEmail, session = null) {
  return withScriptLock(() => {
    const targetEmail = String(userEmail || "").trim().toLowerCase();
    if (!targetEmail) return "Error - Invalid user email";

    const usersSheet = backendServices.getUsersSheet();
    const allUsers = backendServices.decryptUsersMatrix(usersSheet.getDataRange().getValues());
    const cols = getUsersColumnIndices(allUsers[0] || []);
    const matchingIndex = allUsers.findIndex(
    (row, idx) => idx > 0 && String(row[cols.emailCol] || "").trim().toLowerCase() === targetEmail
    );

    if (matchingIndex === -1) return "Error - User not found in Users directory";

    if (allUsers[matchingIndex][cols.sharedInternalEmailCol]) return "Error - Email address: Set a unique email before activating this account.";
    const rowNum = matchingIndex + 1;
    const userName = allUsers[matchingIndex][cols.nameCol] || "User";
    const userRole = String(allUsers[matchingIndex][cols.roleCol] || "").trim().toLowerCase();

    if (userRole === "manager") {
      let activeManagerCount = 0;
      for (let i = 1; i < allUsers.length; i++) {
        if (i === matchingIndex) continue;
        const rRole = String(allUsers[i][cols.roleCol] || "").trim().toLowerCase();
        const rStat = String(allUsers[i][cols.statusCol] || "").trim().toLowerCase();
        if (rRole === "manager" && rStat === "active") activeManagerCount++;
      }
      const maxMgrs = getDynamicMaxActiveManagers();
      if (activeManagerCount >= maxMgrs) {
        return "Error - Cannot activate Manager: Maximum of " + maxMgrs + " active managers allowed in the system.";
      }
    }

    const curStatus = String(allUsers[matchingIndex][cols.statusCol] || "").trim().toLowerCase();
    if (curStatus === "active") return "Success - User is already active.";
    if (curStatus === "pending bill payment" && !isTruthyUserFlag(allUsers[matchingIndex][cols.internalEmployeeCol]) && backendServices.readBillAmount(allUsers[matchingIndex][cols.billPaidCol]).cents > 0) {
      return "Error - Clear the outstanding bill before activating this account.";
    }
    if (!backendServices.getUserManagers(targetEmail).length) return "Error - Assign an active manager before approving this user.";
    if (backendServices.isPendingModuleApproval(curStatus) && !session) return "Error - Sign in as a manager to approve an access change.";
    if (backendServices.isPendingModuleApproval(curStatus) && session?.email === targetEmail) return "Error - Ask another manager to approve your access request.";
    const changes = [];
    let removedDataApps = [];
    const approvalNotice = {
      type: "accountUpdated", targetEmail, userName, actorEmail: session?.email || "",
      actorName: session?.name || "Manager", finalStatus: "active", changes, approved: true
    };
    if (cols.pendingModulesCol !== -1 && allUsers[matchingIndex][cols.pendingModulesCol]) {
      const oldAccess = allUsers[matchingIndex][cols.moduleAccessCol];
      const pendingMods = backendServices.requestedAccess(oldAccess, allUsers[matchingIndex][cols.pendingModulesCol]).join(";");
      const change = backendServices.describeAccessChange(oldAccess, pendingMods);
      if (change.oldVal !== change.newVal) changes.push(change);
      if (backendServices.isPendingModuleApproval(curStatus)) {
        removedDataApps = backendServices.getRemovedDataApps(oldAccess, pendingMods);
      }
      if (removedDataApps.length && !backendServices.enqueueAsyncAppDetailNotification({
        ...approvalNotice, removedDataApps, accountId: String(allUsers[matchingIndex][cols.uuidCol] || "")
      })) {
        return "Error - Access removal could not be scheduled. The request is still pending. Please try again.";
      }
      usersSheet.getRange(rowNum, cols.moduleAccessCol + 1).setValue(backendServices.encodeCurrentAccess(pendingMods));
      usersSheet.getRange(rowNum, cols.pendingModulesCol + 1).setValue("");
    } else if (allUsers[matchingIndex][cols.moduleAccessCol]) {
      const grantedDesc = backendServices.describeCurrentAccess(allUsers[matchingIndex][cols.moduleAccessCol]);
      if (grantedDesc) changes.push({ field: "Current Access", oldVal: "Pending Approval", newVal: grantedDesc });
    }
    usersSheet.getRange(rowNum, cols.statusCol + 1).setValue(backendServices.encryptValue("Active"));
    executionCache.allUsersSheetData = null;

    if (!removedDataApps.length) {
      if (!backendServices.enqueueAsyncAppDetailNotification(approvalNotice)) {
        backendServices.sendAccountUpdateNotice(approvalNotice);
      }
    }

    invalidateSummaryCache_();
    return `Success - User ${targetEmail} approved and activated (confirmation email will arrive shortly)`;
  });
};

/**
* Rejects a user access or reopen request strictly after Admin or Manager session verification.
*/
function rejectUserDirect(userEmail, authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return "Error - Unauthorized: Manager session required.";
  if (session.roleLower === "manager" && !backendServices.getManagerTeamEmailsSet(session.email).has(extractCleanEmail(userEmail))) {
    return "Error - You can only review users assigned to your team.";
  }
  try {
    return withScriptLock(() => {
      const cleanEmail = String(userEmail || "").trim().toLowerCase();
      if (!cleanEmail) return "Error - Invalid user email";

      const usersSheet = backendServices.getUsersSheet();
      const allUsers = backendServices.decryptUsersMatrix(usersSheet.getDataRange().getValues());
      const cols = getUsersColumnIndices(allUsers[0] || []);
      const matchingIndex = allUsers.findIndex(
      (row, idx) => idx > 0 && String(row[cols.emailCol] || "").trim().toLowerCase() === cleanEmail
      );

      if (matchingIndex === -1) return "Error - User not found in Users directory";

      const rowNum = matchingIndex + 1;
      const userName = allUsers[matchingIndex][cols.nameCol] || "User";
      const curStatus = String(allUsers[matchingIndex][cols.statusCol] || "").trim().toLowerCase();
      if (curStatus === "pending access approval") {
        if (cols.pendingModulesCol !== -1) {
          usersSheet.getRange(rowNum, cols.pendingModulesCol + 1).setValue("");
        }
        usersSheet.getRange(rowNum, cols.statusCol + 1).setValue(backendServices.encryptValue("Active"));
        executionCache.allUsersSheetData = null;
        invalidateSummaryCache_();
        backendServices.enqueueAsyncAppDetailNotification({
          type: "accountUpdated", targetEmail: cleanEmail, userName, actorEmail: session.email, actorName: session.name,
          finalStatus: "active", changes: [{ field: "Tab access request", oldVal: "Pending", newVal: "Declined" }]
        });
        return `Success - Tab access request for ${cleanEmail} declined; existing access kept Active`;
      }
      usersSheet.getRange(rowNum, cols.statusCol + 1).setValue(backendServices.encryptValue("Rejected"));
      executionCache.allUsersSheetData = null;

      backendServices.enqueueAsyncAppDetailNotification({
        type: "accountUpdated", targetEmail: cleanEmail, userName, actorEmail: session.email, actorName: session.name,
        finalStatus: "rejected", changes: [{ field: "Account request", oldVal: curStatus, newVal: "Rejected" }]
      });

      invalidateSummaryCache_();
      return `Success - User ${cleanEmail} request rejected`;
    });
  } catch (err) {
    return "Error - Failed to reject user: " + (err.message || err);
  }
}

/**
* Closes the authenticated user's own account and sends confirmation notifications.
*/
function requestAccountClosure(authToken) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return "Error - Unauthorized: Must be logged in to close your account.";
    const targetEmail = session.email;

    return withScriptLock(() => {
      const usersSheet = backendServices.getUsersSheet();
      const allUsers = usersSheet.getDataRange().getValues();
      const cols = getUsersColumnIndices(allUsers[0] || []);
      const matchingIndex = allUsers.findIndex(
      (row, idx) => idx > 0 && backendServices.readUserIdentityEmail(row, cols) === targetEmail.toLowerCase()
      );

      if (matchingIndex === -1) return "Error - User not found in Users directory.";
      if (allUsers[matchingIndex][cols.sharedInternalEmailCol] || backendServices.readSharedUserIdentity(allUsers[matchingIndex][cols.uuidCol])) {
        return "Error - Use User Management to set a unique email before reopening this account.";
      }

      const rowNum = matchingIndex + 1;
      const oldStatus = allUsers[matchingIndex][cols.statusCol];
      usersSheet.getRange(rowNum, cols.statusCol + 1).setValue(backendServices.encryptValue("Inactive"));
      executionCache.allUsersSheetData = null;
      if (!backendServices.enqueueAsyncAppDetailNotification({ type: "purgeUserData", targetEmail, actorEmail: targetEmail, reason: "Account Closed by User", selfClosure: true, closureManagers: backendServices.getNotificationManagers(targetEmail) })) {
        usersSheet.getRange(rowNum, cols.statusCol + 1).setValue(oldStatus);
        executionCache.allUsersSheetData = null;
        return "Error - Could not schedule account closure. Please try again.";
      }

      backendServices.clearInactiveAccountFields(usersSheet, rowNum, cols, allUsers[0].length);
      backendServices.revokeAuthSession(authToken);
      invalidateSummaryCache_();
      return "Success - Your account has been closed and all associated data is being deleted. You will now be logged out.";
    });
  } catch (err) {
    return "Error - Failed to close account: " + (err.message || err);
  }
}

/**
 * Asynchronously deletes all Finance, Gold, Ceremonial Events, and Tasks data for an inactive/closed user,
 * keeping only the Users directory row (Inactive). Sends a backup copy to groupEmail only if Manager View is enabled.
 */
backendServices.purgeUserDataAsync = function purgeUserDataAsync(targetEmail, actorEmail, reason, selfClosure = false, notifiedManagers = [], removedApps = null) {
  const cleanEmail = extractCleanEmail(targetEmail);
  if (!cleanEmail) return;
  const purgeApp = app => !removedApps || removedApps.includes(app);

  const userName = backendServices.getUserNameByEmail(cleanEmail) || cleanEmail;
  const closureManagers = selfClosure ? notifiedManagers.filter(email => backendServices.getAllActiveManagerEmails().includes(email)) : [];
  if (selfClosure) {
    const user = backendServices.findUserRowByIdentifier(cleanEmail);
    if (!user || String(user.row[user.cols.statusCol] || "").trim().toLowerCase() !== "inactive") return;
  }
  const archive = {
    userName: userName,
    userEmail: cleanEmail,
    actorEmail: actorEmail || cleanEmail,
    reason: reason || "Account Inactive / Closed",
    timestamp: Utilities.formatDate(new Date(), "Asia/Kolkata", "MMM dd, yyyy hh:mm a"),
    parties: [],
    ledger: [],
    gold: [],
    events: [],
    tasks: []
  };

  withScriptLock(() => {
    // 1. Finance: Parties, MonthlyLedger, ChitOverview
    try {
      const partiesRows = purgeApp("Finance") ? backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows : [];
      const purgedPartyIds = new Set();
      const remainingParties = [];
      partiesRows.forEach((p) => {
        const ownerClean = extractCleanEmail(p[2]);
        if (ownerClean === cleanEmail) {
          if (p[0]) purgedPartyIds.add(String(p[0]));
          const pc = backendServices.partyCols(p);
          archive.parties.push({
            partyId: p[0] || "", sheetName: p[1] || "", livingArea: p[3] || "",
            contact: p[4] || "", email: p[5] || "", interestType: p[6] || "",
            isAuction: p[7] || "", status: p[pc.status] || ""
          });
        } else {
          remainingParties.push(p);
        }
      });
      if (archive.parties.length) {
        const ledgerRows = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER).rows;
        const remainingLedger = [];
        ledgerRows.forEach((l) => {
          if (purgedPartyIds.has(String(l[0] || ""))) {
            archive.ledger.push({
              partyId: l[0] || "", year: l[1] || "", month: l[2] || "", txDate: l[3] || "",
              principal: l[4] !== "" ? l[4] : "", rate: l[5] !== "" ? l[5] : "",
              amtReceived: l[8] !== "" ? l[8] : "", chitTerm: l[9] !== "" ? l[9] : "",
              chitAmt: l[11] !== "" ? l[11] : "", balance: l[12] !== "" ? l[12] : ""
            });
          } else {
            remainingLedger.push(l);
          }
        });
        backendServices.writeFinTabRows(FIN_TABS.LEDGER, remainingLedger);

        const chitRows = backendServices.readDecryptedFinTab(FIN_TABS.CHIT).rows;
        const retainedNames = new Set(remainingParties.map(party => String(party[1] || "").trim().toLowerCase()));
        const ownedNames = new Set(archive.parties.map(party => String(party.sheetName).trim().toLowerCase())
          .filter(name => name && !retainedNames.has(name)));
        const remainingChit = chitRows.filter(row => row[0] ? !purgedPartyIds.has(String(row[0]))
          : !removedApps || !ownedNames.has(String(row[1] || "").trim().toLowerCase()));
        if (remainingChit.length !== chitRows.length) {
          backendServices.writeFinTabRows(FIN_TABS.CHIT, remainingChit);
        }
        if (removedApps) {
          // Legacy non-auction rows may be shared by several owners with the same organiser.
          const retainedOrganisers = new Set(remainingParties.map(party => backendServices.normalizeOrganiserName(party[1])));
          const ownedOrganisers = new Set(partiesRows
            .filter(party => extractCleanEmail(party[2]) === cleanEmail && /^false$/i.test(String(party[7])))
            .map(party => backendServices.normalizeOrganiserName(party[1]))
            .filter(name => name && !retainedOrganisers.has(name)));
          if (ownedOrganisers.size) {
            const rows = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION).rows;
            const retained = rows.filter(row => !ownedOrganisers.has(backendServices.normalizeOrganiserName(row[0])));
            if (retained.length !== rows.length) backendServices.writeFinTabRows(FIN_TABS.NON_AUCTION, retained);
          }
        }
        backendServices.writeFinTabRows(FIN_TABS.PARTIES, remainingParties);
      }
    } catch (eFin) { if (selfClosure || removedApps) throw eFin; }

    // 2. Gold Transactions
    try {
      const gSheet = purgeApp("Gold") ? backendServices.getGoldSheet() : null;
      if (gSheet) {
        const gData = gSheet.getDataRange().getValues();
        const goldColumns = backendServices.getGoldTransactionColumns(gData[0]);
        const rowsToDelete = [];
        for (let i = 1; i < gData.length; i++) {
          const rowOwner = extractCleanEmail(backendServices.decryptValue(String(gData[i][3] || "")) || gData[i][3]);
          if (rowOwner === cleanEmail) {
            archive.gold.push({
              date: backendServices.decryptValue(String(gData[i][1] || "")) || gData[i][1] || "",
              type: backendServices.decryptValue(String(gData[i][2] || "")) || gData[i][2] || "",
              description: goldColumns.description < 0 ? "" : backendServices.decryptValue(String(gData[i][goldColumns.description] || "")),
              carat: backendServices.decryptValue(String(gData[i][goldColumns.carat] || "")) || gData[i][goldColumns.carat] || "",
              gram: backendServices.decryptValue(String(gData[i][goldColumns.gram] || "")) || gData[i][goldColumns.gram] || "",
              price: backendServices.decryptValue(String(gData[i][goldColumns.price] || "")) || gData[i][goldColumns.price] || ""
            });
            rowsToDelete.push(i + 1);
          }
        }
        for (let r = rowsToDelete.length - 1; r >= 0; r--) {
          gSheet.deleteRow(rowsToDelete[r]);
        }
      }
    } catch (eGold) { if (selfClosure || removedApps) throw eGold; }

    // 3. Ceremonial / Events
    try {
      const evSheet = purgeApp("Event") ? backendServices.getEventSheet(!removedApps) : null;
      if (evSheet) {
        const colMap = getEventColumnMap(evSheet);
        const evData = evSheet.getDataRange().getValues();
        const rowsToDelete = [];
        const emailIdx = colMap.emailCol >= 0 ? colMap.emailCol : 2;
        for (let i = 1; i < evData.length; i++) {
          const rowEmail = extractCleanEmail(backendServices.decryptValue(String(evData[i][emailIdx] || "")) || evData[i][emailIdx]);
          if (rowEmail === cleanEmail) {
            archive.events.push({
              date: colMap.dateCol >= 0 ? (backendServices.decryptValue(String(evData[i][colMap.dateCol] || "")) || evData[i][colMap.dateCol] || "") : "",
              ceremony: colMap.ceremonyNameCol >= 0 ? (backendServices.decryptValue(String(evData[i][colMap.ceremonyNameCol] || "")) || evData[i][colMap.ceremonyNameCol] || "") : "",
              type: colMap.typeCol >= 0 ? (backendServices.decryptValue(String(evData[i][colMap.typeCol] || "")) || evData[i][colMap.typeCol] || "") : "",
              toWhom: colMap.toWhomCol >= 0 ? (backendServices.decryptValue(String(evData[i][colMap.toWhomCol] || "")) || evData[i][colMap.toWhomCol] || "") : "",
              desc: colMap.descCol >= 0 ? (backendServices.decryptValue(String(evData[i][colMap.descCol] || "")) || evData[i][colMap.descCol] || "") : "",
              amount: colMap.amountCol >= 0 ? (backendServices.decryptValue(String(evData[i][colMap.amountCol] || "")) || evData[i][colMap.amountCol] || "") : ""
            });
            rowsToDelete.push(i + 1);
          }
        }
        for (let r = rowsToDelete.length - 1; r >= 0; r--) {
          evSheet.deleteRow(rowsToDelete[r]);
        }
      }
    } catch (eEv) { if (selfClosure || removedApps) throw eEv; }

    // 4. Plan My Day Tasks
    try {
      const tSheet = purgeApp("Plan My Day") ? backendServices.getTasksSheet(!removedApps) : null;
      if (tSheet) {
        const tData = tSheet.getDataRange().getValues();
        const tCols = getTaskSheetColumnIndices(tData[0] || []);
        const rowsToDelete = [];
        let activeAssignees;
        if (removedApps && tData.length > 1) {
          const users = backendServices.getAllUsersSheetData();
          const cols = getUsersColumnIndices(users[0] || []);
          if (users.length < 2 || cols.statusCol < 0 || cols.emailCol < 0 || tCols.idxAssignee < 0 || tCols.idxStatus < 0 || tCols.idxCreatedBy < 0) {
            throw new Error("Cannot verify task ownership or account status.");
          }
          activeAssignees = new Set(users.slice(1).filter(row => backendServices.isActiveAccount(row[cols.statusCol]))
            .map(row => extractCleanEmail(row[cols.emailCol])).filter(Boolean));
        }
        for (let i = 1; i < tData.length; i++) {
          const ownerColumn = removedApps ? tCols.idxCreatedBy : tCols.idxAssignee;
          if (extractCleanEmail(decryptTaskField_(tData[i][ownerColumn])) === cleanEmail) {
            const status = tCols.idxStatus >= 0 ? decryptTaskField_(tData[i][tCols.idxStatus]) : "";
            if (removedApps && !["closed", "completed", "hold"].includes(status.toLowerCase())) {
              const assignee = extractCleanEmail(decryptTaskField_(tData[i][tCols.idxAssignee]));
              if (assignee !== cleanEmail && activeAssignees.has(assignee)) continue;
            }
            archive.tasks.push({
              taskId: tCols.idxTaskId >= 0 ? String(tData[i][tCols.idxTaskId] || "") : "",
              desc: tCols.idxDesc >= 0 ? decryptTaskField_(tData[i][tCols.idxDesc]) : "",
              priority: tCols.idxPriority >= 0 ? decryptTaskField_(tData[i][tCols.idxPriority]) : "",
              status,
              dueDate: tCols.idxDueDate >= 0 ? decryptTaskField_(tData[i][tCols.idxDueDate]) : "",
              recurrence: tCols.idxRec >= 0 ? decryptTaskField_(tData[i][tCols.idxRec]) : ""
            });
            if (tCols.idxCal >= 0 && tData[i][tCols.idxCal]) {
              try {
                const calEvt = CalendarApp.getDefaultCalendar().getEventById(decryptTaskField_(tData[i][tCols.idxCal]));
                if (calEvt) calEvt.deleteEvent();
              } catch (eCal) {}
            }
            rowsToDelete.push(i + 1);
          }
        }
        for (let r = rowsToDelete.length - 1; r >= 0; r--) {
          tSheet.deleteRow(rowsToDelete[r]);
        }
      }
    } catch (eTask) { if (selfClosure || removedApps) throw eTask; }

    backendServices.invalidateFinCache();
    invalidateSummaryCache_();
    if (removedApps) return;
    backendServices.removeManagerFromAllUsers(cleanEmail);
    if (selfClosure) {
      const user = backendServices.findUserRowByIdentifier(cleanEmail);
      if (user?.rowIndex >= 0) backendServices.getUsersSheet().getRange(user.rowIndex + 1, user.cols.managersCol + 1).setValue("");
      executionCache.allUsersSheetData = null;
    }
  });

  if (removedApps) return true;
  if (selfClosure) {
    const body = "<p>Hello " + escapeHtml(userName) + ",</p><p>Your account was closed and its Finance, Gold, Events, and Plan My Day data was cleared.</p>" + backendServices.portalMailButton(getDynamicPortalUrl(), "Open the app");
    const copies = (closureManagers.length ? closureManagers : backendServices.getNotificationManagers(cleanEmail)).join(",");
    return backendServices.sendMail("Account Closure Processed", cleanEmail, body, null, copies, false, null,
      { explicitRecipients: true, replyToManagers: copies });
  }
  const userMgrs = backendServices.getUserManagers(cleanEmail);
  const mgrTargets = (userMgrs.length > 0 ? userMgrs : backendServices.getAllActiveManagerEmails()).join(",");
  if (mgrTargets) {
    try {
      const tpl = HtmlService.createTemplateFromFile("UserDataPurgeArchiveMail");
      tpl.archive = archive;
      const htmlBody = tpl.evaluate().getContent();
      backendServices.sendMail(
        `Deleted Data Archive (${userName}) - ${getDynamicAppTitle()}`,
        mgrTargets,
        htmlBody,
        null,
        null,
        false,
        mgrTargets
      );
    } catch (eMail) {}
  }
};

backendServices.processAccountUpdateNotice = function processAccountUpdateNotice(task) {
  if (!task.removedDataApps?.length) return backendServices.sendAccountUpdateNotice(task);

  const notice = withScriptLock(() => {
    const rows = backendServices.getAllUsersSheetData();
    const cols = getUsersColumnIndices(rows[0] || []);
    const account = rows.slice(1).find(row => task.accountId
      ? String(row[cols.uuidCol] || "") === task.accountId
      : extractCleanEmail(row[cols.emailCol]) === task.targetEmail);
    if (!account) return null;
    const targetEmail = extractCleanEmail(account[cols.emailCol]);
    if (!backendServices.isValidMailbox(targetEmail)) return null;

    const granted = new Set(normalizePortalModules(account[cols.moduleAccessCol]));
    const clearedDataApps = PORTAL_MODULES_CANONICAL.filter(app => task.removedDataApps.includes(app) && !granted.has(app));
    if (!clearedDataApps.length) return null;
    backendServices.purgeUserDataAsync(targetEmail, task.actorEmail, "Approved access removal", false, [], clearedDataApps);
    return { ...task, targetEmail, clearedDataApps };
  });
  return !notice || backendServices.sendAccountUpdateNotice(notice);
};

/**
* Submits a reopen request for a closed account using a verified reopenToken or privileged session.
*/
function requestReopenAccount(userEmail, reopenToken) {
  try {
    const cleanEmail = extractCleanEmail(userEmail);
    if (!cleanEmail) return "Error - Invalid email address.";

    const privSession = requireAuthSession(reopenToken, { requirePrivileged: true });
    if (!privSession && !backendServices.verifyActionToken("reopen_account", cleanEmail, reopenToken)) {
      return "Error - Unauthorized or expired reopen request. Please sign in with your PIN to request reopening.";
    }

    return withScriptLock(() => {
      const usersSheet = backendServices.getUsersSheet();
      const allUsers = backendServices.decryptUsersMatrix(usersSheet.getDataRange().getValues());
      const cols = getUsersColumnIndices(allUsers[0] || []);
      const matchingIndex = allUsers.findIndex(
      (row, idx) => idx > 0 && extractCleanEmail(row[cols.emailCol]) === cleanEmail
      );

      if (matchingIndex === -1) return "Error - User not found in Users directory.";

      const rowNum = matchingIndex + 1;
      const userName = allUsers[matchingIndex][cols.nameCol] || "User";
      usersSheet.getRange(rowNum, cols.statusCol + 1).setValue(backendServices.encryptValue("Reopen Requested"));
      executionCache.allUsersSheetData = null;

      const managers = backendServices.getNotificationManagers(cleanEmail);
      if (managers.length) {
        const body = "<p><strong>" + escapeHtml(userName) + "</strong> requested to reopen their account. Please review the request in User Management.</p>" + backendServices.portalMailButton(getDynamicPortalUrl(), "Open User Management");
        backendServices.sendMailAsync("Action Required: Account Reopen Request", managers.join(","), body, cleanEmail, false, null,
          { explicitRecipients: true, managerRecipientsOnly: true, replyToAccount: cleanEmail });
      }

      invalidateSummaryCache_();
      return "Success - Reopen request submitted successfully. You will receive an email once a manager reapproves your account.";
    });
  } catch (err) {
    return "Error - Failed to submit reopen request: " + (err.message || err);
  }
}

/**
* Removes the authenticated Manager from a specific user's Managers list and refreshes caches.
*/
function removeSelfAsManager(targetUserEmail, authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return "Error - Unauthorized: Privileged session required.";
  const cleanTarget = extractCleanEmail(targetUserEmail) || String(targetUserEmail || "").trim().toLowerCase();
  const cleanMgr = extractCleanEmail(session.email) || String(session.email || "").trim().toLowerCase();
  if (!cleanTarget || !cleanMgr) return "Error - Invalid user or manager email.";

  return withScriptLock(() => {
    const usersSheet = backendServices.getUsersSheet();
    const allUsers = backendServices.decryptUsersMatrix(usersSheet.getDataRange().getValues());
    if (!allUsers || allUsers.length <= 1) return "Error - Users directory is empty.";
    const cols = getUsersColumnIndices(allUsers[0] || []);
    const mCol = cols.managersCol !== undefined ? cols.managersCol : cols.managerViewCol;
    const rowIdx = allUsers.findIndex((r, idx) => idx > 0 && (extractCleanEmail(r[cols.emailCol]) || String(r[cols.emailCol] || "").trim().toLowerCase()) === cleanTarget);
    if (rowIdx === -1) return "Error - User not found.";

    const existing = backendServices.parseUserManagers(allUsers[rowIdx][mCol]);
    if (!existing.includes(cleanMgr)) return "Notice - You are not assigned as a manager for this user.";
    const remaining = existing.filter((em) => em !== cleanMgr);
    if (remaining.length === 0) {
      return "Error - Every user must have at least one manager assigned.";
    }
    const val = remaining.join(", ");
    usersSheet.getRange(rowIdx + 1, mCol + 1).setValue(val ? backendServices.encryptValue(val) : "");
    executionCache.allUsersSheetData = null;
    invalidateSummaryCache_();
    const targetName = String(allUsers[rowIdx][cols.nameCol] || cleanTarget).split("(")[0].trim();
    const targetStatus = String(allUsers[rowIdx][cols.statusCol] || "Active").trim().toLowerCase();
    backendServices.enqueueAsyncAppDetailNotification({
      type: "accountUpdated",
      targetEmail: cleanTarget,
      userName: targetName,
      actorEmail: cleanMgr,
      actorName: session.name,
      finalStatus: targetStatus,
      changes: [{ field: "Managers", oldVal: existing.join(", ") || "-", newVal: val || "-" }],
      approved: false
    });
    return "Success - Removed you as manager for " + targetName + ".";
  });
}

/**
* Updates the authenticated user's own profile name, DOB, PIN, or Portal Modules (Col K).
*/
backendServices.authorizedEmailChange = function authorizedEmailChange(authToken, oldEmail, newEmail, profile) {
  const session = requireAuthSession(authToken);
  if (!session) return { error: "Error - Sign in again to change an email address." };
  const previous = String(oldEmail || "").trim().toLowerCase();
  const next = String(newEmail || "").trim().toLowerCase();
  if (!backendServices.isValidMailbox(previous) || !backendServices.isValidMailbox(next) || backendServices.isManagedEmailAlias(next)) {
    return { error: "Error - Email address: Enter a different valid email address." };
  }
  const target = backendServices.findUserRowByIdentifier(previous);
  if (!target || extractCleanEmail(target.row[target.cols.emailCol]) !== previous) return { error: "Error - Account not found." };
  const role = String(target.row[target.cols.roleCol] || "User").trim().toLowerCase();
  const permitted = session.email === previous || session.roleLower === "admin" ||
    (session.roleLower === "manager" && role === "user" && canCallerAccessRecord(previous, session.email));
  if (!permitted) return { error: "Error - You cannot change that account's email address." };
  const managed = profile?.mode === "manage" && ["admin", "manager"].includes(session.roleLower);
  const currentShared = extractCleanEmail(target.row[target.cols.sharedInternalEmailCol]);
  if (next === (currentShared || previous)) return { error: "Error - Email address: Enter a different address." };
  const changes = profile?.changes || {};
  const rows = backendServices.getAllUsersSheetData();
  const choice = backendServices.checkManagedEmail(rows, target.cols, next,
    managed ? (changes.status ?? target.row[target.cols.statusCol]) : "",
    managed ? (changes.internalEmployee ?? changes.internalemployee ?? target.row[target.cols.internalEmployeeCol]) : "",
    target.rowIndex);
  if (choice.error) return { error: choice.error };
  return { session, previous, next, currentShared, shared: choice.shared,
    rowIndex: target.rowIndex, cols: target.cols, purpose: "email_change:" + session.email + ":" + previous };
};

function requestUserEmailChange(oldEmail, newEmail, authToken, profile) {
  const request = backendServices.authorizedEmailChange(authToken, oldEmail, newEmail, profile);
  if (request.error) return request.error;
  const rate = checkRateLimit_("email_change", request.session.email, 4, 900);
  if (!rate.allowed) return "Error - Too many requests. Please try again later.";
  const outcome = backendServices.issueAndStoreEmailOtp(request.next, "Portal user", "verify your new sign-in address", "Email Change Verification",
    "Success - Verification code sent to the new address.", request.purpose, { replyToAccount: request.previous });
  if (/^Success\b/i.test(outcome)) {
    try { backendServices.notifyEmailVerificationRequested(request); }
    catch (error) { console.error("Could not queue an email change security notice"); }
  }
  return outcome;
}

backendServices.notifyEmailVerificationRequested = function notifyEmailVerificationRequested(request) {
  const managers = backendServices.getNotificationManagers(request.previous);
  const previous = backendServices.isManagedEmailAlias(request.previous) ? "" : request.previous;
  const to = previous || managers.join(",");
  if (!to) return;
  const cache = CacheService.getScriptCache();
  const key = "email_verification_notice_" + computeSha256Hex(request.previous + "|" + request.next);
  if (cache.get(key)) return;
  const notice = { type: "emailChangeRequested", previous, managers };
  const sent = backendServices.enqueueAsyncAppDetailNotification(notice) || backendServices.sendEmailChangeRequestedNotice(notice);
  if (sent) cache.put(key, "1", Math.min(21600, getDynamicIntConfig("otpExpiryMinutes") * 60));
};

backendServices.sendEmailChangeRequestedNotice = function sendEmailChangeRequestedNotice(notice) {
  const active = new Set(backendServices.getAllActiveManagerEmails());
  const managers = notice.managers.filter(address => active.has(address)).join(",");
  const to = notice.previous || managers;
  if (!to) return true;
  const body = "<p>A request was made to change this account's sign-in email. If you did not request it, contact your managers or use Contact Us in the app.</p>" +
    backendServices.portalMailButton(getDynamicPortalUrl(), "Open the app");
  return backendServices.sendMail("Email Change Requested", to, body, null, notice.previous ? managers : null, false, null,
    { explicitRecipients: true, replyToAccount: notice.previous, replyToManagers: managers });
};

function confirmUserEmailChange(oldEmail, newEmail, code, authToken, profile) {
  return withScriptLock(() => {
    executionCache.allUsersSheetData = null;
    const request = backendServices.authorizedEmailChange(authToken, oldEmail, newEmail, profile);
    if (request.error) return request.error;
    const checked = backendServices.verifyEmailOtpCode(request.next, code, request.purpose, true);
    if (!checked.ok) return checked.message;
    const changes = profile?.changes;
    let profileResult = "";
    if (changes && typeof changes === "object" && !Array.isArray(changes) && Object.keys(changes).some(key => key !== "email")) {
      const update = JSON.stringify({ ...changes, email: request.previous, sessionToken: authToken });
      if (profile.mode === "account" && request.session.email === request.previous) profileResult = saveAccountDetails(update);
      else if (profile.mode === "manage") profileResult = updateUser(update);
      else return "Error - You cannot edit this profile.";
      if (!/^Success\b/i.test(profileResult)) return profileResult;
    }
    const outcome = backendServices.applyManagedEmailChange(request, request.session.name || "Portal user");
    if (/^Success\b/i.test(outcome)) checked.consume();
    if (/^Success\b/i.test(outcome) && /pending access approval/i.test(profileResult)) {
      return outcome + " Your access changes are pending manager approval.";
    }
    return outcome;
  });
}

backendServices.applyManagedEmailChange = function applyManagedEmailChange(request, actor) {
  if (request.shared) {
    const sheet = backendServices.getUsersSheet();
    const raw = sheet.getDataRange().getValues();
    const cols = getUsersColumnIndices(raw[0]);
    const oldRow = raw[request.rowIndex];
    const row = backendServices.decryptUsersMatrix(raw)[request.rowIndex];
    if (!row || extractCleanEmail(row[cols.emailCol]) !== request.previous ||
        String(row[cols.statusCol]).trim().toLowerCase() !== "inactive" || !isTruthyUserFlag(row[cols.internalEmployeeCol])) {
      return "Error - Email address: Save the user as an Inactive internal employee before sharing an address.";
    }
    if (!row[cols.uuidCol]) return "Error - This account is missing its user identifier.";
    backendServices.writeSharedUserEmail(sheet, request.rowIndex + 1, cols, oldRow, request.next, row[cols.uuidCol], request.previous);
    executionCache.allUsersSheetData = null;
    invalidateSummaryCache_();
    return "Success - Shared address saved. The account remains Inactive.";
  }
  return backendServices.migrateRegisteredEmail(request.previous, request.next, actor);
};

backendServices.writeSharedUserEmail = function writeSharedUserEmail(sheet, rowNumber, cols, original, address, salt, identityEmail) {
  const entries = [
    [cols.uuidCol, backendServices.encodeSharedUserIdentity(salt, identityEmail)],
    [cols.emailCol, backendServices.encryptValue(address)]
  ];
  if (cols.sharedInternalEmailCol >= 0 && original[cols.sharedInternalEmailCol]) entries.push([cols.sharedInternalEmailCol, ""]);
  const written = [];
  try {
    for (const [index, value] of entries) {
      const range = sheet.getRange(rowNumber, index + 1);
      range.setValue(value);
      written.push([range, original[index] ?? ""]);
    }
  } catch (error) {
    for (const [range, value] of written.reverse()) range.setValue(value);
    throw error;
  }
};

backendServices.migrateRegisteredEmail = function migrateRegisteredEmail(previous, next, actorName) {
  const users = backendServices.getUsersSheet();
  const matrix = users.getDataRange().getValues();
  const cols = getUsersColumnIndices(matrix[0]);
  const mailbox = value => extractCleanEmail(backendServices.decryptValue(value));
  const oldRows = matrix.slice(1).filter(row => backendServices.readUserIdentityEmail(row, cols) === previous);
  const newRows = matrix.slice(1).filter(row => backendServices.readUserIdentityEmail(row, cols) === next);
  if (oldRows.length !== 1 || newRows.length !== 0) {
    return "Error - The original account was not found or the new address is already registered.";
  }
  const changes = [];
  const inspected = new Map();
  const ownerRow = oldRows[0];
  const sharedIdentity = backendServices.readSharedUserIdentity(ownerRow[cols.uuidCol]);
  const saltHistoryKey = backendServices.legacyPinEmailKey(String(sharedIdentity?.salt || ownerRow[cols.uuidCol] || ""));
  const addressPattern = new RegExp(previous.replace(/[.*+?^\u0024{}()|[\]\\]/g, "\\$&"), "ig");
  function replacement(value) {
    if (mailbox(value) !== previous) return value;
    return backendServices.encryptValue(String(backendServices.decryptValue(value) || "").replace(addressPattern, next));
  }
  function columnUpdate(sheet, values, column, change = replacement) {
    if (!sheet || column < 0 || values.length < 2) return;
    if (!inspected.has(sheet)) inspected.set(sheet, new Set());
    const columns = inspected.get(sheet);
    if (columns.has(column)) return;
    columns.add(column);
    const entries = values.slice(1).map((row, index) => {
      const before = row[column] ?? "";
      return { rowNumber: index + 2, before, after: change(before, row) };
    }).filter(entry => entry.before !== entry.after);
    if (!entries.length) return;
    const firstRow = entries[0].rowNumber;
    const lastRow = entries[entries.length - 1].rowNumber;
    const formulas = sheet.getRange(firstRow, column + 1, lastRow - firstRow + 1, 1).getFormulas?.() || [];
    let batch = null;
    for (const entry of entries) {
      if (formulas[entry.rowNumber - firstRow]?.[0]) continue;
      if (!batch || batch.startRow + batch.after.length !== entry.rowNumber) {
        batch = { sheet, column, startRow: entry.rowNumber, before: [], after: [] };
        changes.push(batch);
      }
      batch.before.push([entry.before]);
      batch.after.push([entry.after]);
    }
  }
  function updateIdentityColumns(sheet, resolve) {
    if (!sheet) return;
    const values = sheet.getDataRange().getValues();
    for (const col of new Set(resolve(values[0] || [], sheet))) columnUpdate(sheet, values, col);
  }
  const emailColumns = headers => headers.flatMap((header, index) =>
    /\b(?:e mail|email|mailbox)\b/i.test(backendServices.normalizeUserColumnHeader(header)) ? [index] : []);
  const partiesSheet = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).sheet;
  updateIdentityColumns(partiesSheet, headers => [2, ...emailColumns(headers)]);
  const financeWorkbook = partiesSheet?.getParent?.();
  [FIN_TABS.NON_AUCTION, FIN_TABS.LEDGER, FIN_TABS.CHIT].forEach(name => {
    updateIdentityColumns(financeWorkbook?.getSheetByName(name), emailColumns);
  });
  updateIdentityColumns(backendServices.getGoldSheet(), headers => [3, ...emailColumns(headers)]);
  updateIdentityColumns(backendServices.getEventSheet(), headers => [
    2, ...emailColumns(headers), ...headers.flatMap((name, index) =>
      /^(?:owner|user|created by)$/i.test(backendServices.normalizeUserColumnHeader(name)) ? [index] : [])
  ]);
  updateIdentityColumns(backendServices.getTasksSheet(), headers => {
    const fields = getTaskSheetColumnIndices(headers);
    return [fields.idxAssignee, fields.idxCreatedBy];
  });
  updateIdentityColumns(findSheetByNames(backendServices.getUsersWorkbook(), ["Feedback"]), emailColumns);
  columnUpdate(users, matrix, cols.managersCol, value => {
    const managers = backendServices.parseUserManagers(backendServices.decryptValue(value));
    return managers.includes(previous) ? backendServices.encryptValue([...new Set(managers.map(manager => manager === previous ? next : manager))].join(", ")) : value;
  });
  columnUpdate(users, matrix, cols.nameCol, (value, row) => row === ownerRow ? replacement(value) : value);
  columnUpdate(users, matrix, cols.emailCol, (value, row) => row === ownerRow ? backendServices.encryptValue(next) : value);
  if (sharedIdentity) columnUpdate(users, matrix, cols.uuidCol, (value, row) => row === ownerRow ? sharedIdentity.salt : value);
  columnUpdate(users, matrix, cols.sharedInternalEmailCol, (value, row) => row === ownerRow ? "" : value);
  if (!changes.some(entry => entry.sheet === users && entry.column === cols.emailCol)) {
    return "Error - The Users email cell could not be updated. No linked records were changed.";
  }
  const props = PropertiesService.getScriptProperties();
  const applied = [];
  try {
    for (const entry of changes) {
      const range = entry.sheet.getRange(entry.startRow, entry.column + 1, entry.after.length, 1);
      range.setValues(entry.after);
      applied.push({ range, before: entry.before });
    }
    if (saltHistoryKey && ownerRow[cols.pinCol]) {
      const aliases = [...new Set([previous, ...backendServices.legacyPinEmails(props, saltHistoryKey)])].slice(0, 3);
      props.setProperty(saltHistoryKey, backendServices.encryptValue(JSON.stringify(aliases)));
    }
    props.setProperty("email_moved_" + computeSha256Hex(previous), String(Date.now()));
    props.deleteProperty(backendServices.failedLoginKey(previous));
  } catch (err) {
    for (const entry of applied.reverse()) {
      try { entry.range.setValues(entry.before); } catch (rollbackError) { console.error("Could not roll back an email migration write"); }
    }
    backendServices.invalidateFinCache();
    throw err;
  }
  executionCache.allUsersSheetData = null;
  backendServices.invalidateFinCache();
  const body = "<p>" + escapeHtml(actorName) + " updated your sign-in address.</p>" + backendServices.portalMailButton(getDynamicPortalUrl(), "Open the app");
  const options = { explicitRecipients: true, replyToAccount: next };
  if (!backendServices.isManagedEmailAlias(previous)) options.emailChange = { previous, next };
  const cc = backendServices.getNotificationManagers(next).join(",");
  if (!backendServices.sendMailAsync("User Email Changed", next, body, cc, false, null, options)) backendServices.sendMail("User Email Changed", next, body, null, cc, false, null, options);
  return "Success - Email updated. Use the new address the next time you sign in.";
};

function getMyAccountModules(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return null;
  const found = backendServices.findUserRowByIdentifier(session.email);
  if (!found) return null;
  const pending = backendServices.isPendingModuleApproval(found.row[found.cols.statusCol]);
  const activeModules = formatPortalModules(found.row[found.cols.moduleAccessCol]);
  const requestedModules = pending ? backendServices.requestedAccess(found.row[found.cols.moduleAccessCol], found.row[found.cols.pendingModulesCol]).join(";") : activeModules;
  return { activeModules, requestedModules, pending };
}

function saveAccountDetails(data) {
  const userData = JSON.parse(data);
  const session = requireAuthSession(userData);
  if (!session) return "Error - Unauthorized: Valid session required.";

  if (userData.loggeduserpin || userData.pin) {
    userData.email = session.email;
    userData.loggeduseridentifier = session.email;
    return saveUserDetails(JSON.stringify(userData));
  }

  return withScriptLock(() => {
    const targetEmail = session.email;
    const usersSheet = backendServices.getUsersSheet();
    const allUsers = backendServices.decryptUsersMatrix(usersSheet.getDataRange().getValues());
    const cols = getUsersColumnIndices(allUsers[0] || []);
    const matchingIndex =
    allUsers.findIndex((row, idx) => idx > 0 && extractCleanEmail(row[cols.emailCol]) === targetEmail) + 1;

    if (matchingIndex === 0) return "Error - User not found";
    const existingRow = allUsers[matchingIndex - 1] || [];

    if (checkAndBlockMaliciousInput(userData, "saveAccountDetails", targetEmail)) {
      return "Error - Security alert triggered. Request blocked.";
    }
    const modInput = userData.hasOwnProperty("portalModules")
    ? userData.portalModules
    : (userData.hasOwnProperty("moduleAccess") ? userData.moduleAccess : (userData.hasOwnProperty("accessTo") ? userData.accessTo : undefined));
    let normalizedModulesStr = null;
    if (modInput !== undefined) {
      const modsArr = backendServices.normalizeSelectableAccess(modInput);
      if (modsArr === null) return "Error - One or more email subscriptions are no longer available.";
      normalizedModulesStr = modsArr.join(";");
    }

    const sheetRow = matchingIndex;
    if (userData.hasOwnProperty("name") || userData.hasOwnProperty("loggedusername")) {
      const newName = sanitizeSheetInput(String(userData.name || userData.loggedusername || "").trim());
      if (newName && !/^\d+$/.test(newName) && newName.length >= 2) {
        usersSheet.getRange(sheetRow, cols.nameCol + 1).setValue(backendServices.encryptValue(newName));
      }
    }
    if (userData.hasOwnProperty("dob") || userData.hasOwnProperty("loggeduserdob")) {
      const newDob = userData.dob || userData.loggeduserdob || "";
      if (newDob && isFutureDateStringIST(newDob)) {
        return "Error - Date of Birth cannot be a future date.";
      }
      usersSheet.getRange(sheetRow, cols.dobCol + 1).setValue(newDob ? backendServices.encryptValue(newDob) : "");
    }
    let accessApprovalRequested = false;
    if (normalizedModulesStr !== null) {
      if (String(existingRow[cols.roleCol] || "").trim().toLowerCase() === "manager" && !normalizePortalModules(normalizedModulesStr).includes("Plan My Day")) {
        return "Error - Manager must retain Plan My Day access.";
      }
      const existingModsStr = formatPortalModules(existingRow[cols.moduleAccessCol]);
      if (backendServices.isPendingModuleApproval(existingRow[cols.statusCol]) && normalizedModulesStr === existingModsStr) {
        usersSheet.getRange(sheetRow, cols.pendingModulesCol + 1).setValue("");
        usersSheet.getRange(sheetRow, cols.statusCol + 1).setValue(backendServices.encryptValue("Active"));
      } else if (normalizedModulesStr !== existingModsStr) {
        usersSheet.getRange(sheetRow, cols.pendingModulesCol + 1).setValue(backendServices.encodeAccessRequest(existingModsStr, normalizedModulesStr));
        usersSheet.getRange(sheetRow, cols.statusCol + 1).setValue(backendServices.encryptValue("Pending Access Approval"));
        accessApprovalRequested = true;
        try {
          const requesterName = String(existingRow[cols.nameCol] || "User").split("(")[0].trim();
          const due = formatDateIST(new Date(Date.now() + 2 * 86400000), "yyyy-MM-dd");
          const description = "Review access change for " + requesterName;
          backendServices.getNotificationManagers(targetEmail).filter(manager => manager !== targetEmail).forEach(manager => {
            backendServices.createSystemTask(manager, description, due, "System", description);
          });
        } catch (mailErr) {}
      }
    }
    executionCache.allUsersSheetData = null;
    invalidateSummaryCache_();

    if (userData.hasOwnProperty("dob") || userData.hasOwnProperty("loggeduserdob")) {
      const updatedDobVal = userData.dob || userData.loggeduserdob || "";
      const oldDobNorm = formatDateToYYYYMMDD(existingRow[cols.dobCol]);
      const newDobNorm = formatDateToYYYYMMDD(updatedDobVal);
      if (newDobNorm && newDobNorm !== oldDobNorm) {
        if (!backendServices.enqueueAsyncAppDetailNotification({ type: "birthdayCheck", email: targetEmail, dob: updatedDobVal })) {
          backendServices.triggerBirthdayWishIfDobIsToday(updatedDobVal, targetEmail);
        }
      }
    }

    return accessApprovalRequested
      ? "Success - Profile updated. Your requested access change is Pending Access Approval from a Manager."
      : "Success - Account details updated successfully.";
  });
}

/**
* Generates a rate-limited 6-digit OTP, emails it, and stores its SHA-256 hash for 10-minute verification. Verifies a 6-digit email OTP against the OTP sheet and marks it Used on success.
*/
backendServices.otpHash = function otpHash(email, otp, purpose) {
  return purpose + ":" + computeHmacSha256Hex(JSON.stringify([purpose, email, otp]), backendServices.getHmacSecret());
};

backendServices.otpCacheKey = function otpCacheKey(email, purpose) {
  return "active_otp_" + computeSha256Hex(purpose + "|" + email).slice(0, 32);
};

backendServices.verifyEmailOtpCode = function verifyEmailOtpCode(targetEmail, rawOtp, purpose, deferConsumption = false) {
  const cleanEmail = String(targetEmail || "").trim().toLowerCase();
  const cleanOtp = String(rawOtp || "").trim();
  if (!cleanEmail || !/^\d{6}$/.test(cleanOtp)) {
    return { ok: false, message: "Error - Please enter a valid 6-digit OTP." };
  }
  const otpRate = checkRateLimit_("otp_verify", cleanEmail, 5, 600);
  if (!otpRate.allowed) {
    return { ok: false, message: "Error - Too many failed OTP attempts. Please request a new OTP later." };
  }
  const forgotSheet = backendServices.getUsersWorkbook().getSheetByName("OTP History");
  if (!forgotSheet || forgotSheet.getLastRow() < 2) {
    return { ok: false, message: "Error - Invalid or expired OTP. Please request a new OTP." };
  }
  const historyVals = forgotSheet.getDataRange().getValues();
  const expectedOtpSha = backendServices.otpHash(cleanEmail, cleanOtp, purpose);
  const otpExpiryMs = getDynamicIntConfig("otpExpiryMinutes") * 60 * 1000;
  for (let r = 1; r < historyVals.length; r++) {
    const hEmail = String(backendServices.decryptValue(String(historyVals[r][0] || "")) || historyVals[r][0] || "").trim().toLowerCase();
    const hHash = String(historyVals[r][1] || "").trim();
    const hStatus = String(backendServices.decryptValue(String(historyVals[r][3] || "")) || historyVals[r][3] || "").trim();
    if (hEmail === cleanEmail && hStatus === "Requested") {
      const rawHTime = historyVals[r][2];
      const decHTime = (rawHTime instanceof Date) ? rawHTime : backendServices.decryptValue(String(rawHTime || "")).trim();
      const hDate = decHTime instanceof Date ? decHTime : (decHTime ? new Date(decHTime) : null);
      if (hDate && !isNaN(hDate.getTime()) && (Date.now() - hDate.getTime()) > otpExpiryMs) {
        forgotSheet.getRange(r + 1, 4).setValue(backendServices.encryptValue("Expired"));
        continue;
      }
      if (hDate && !isNaN(hDate.getTime()) && constantTimeEquals(hHash, expectedOtpSha)) {
        const consume = () => {
          forgotSheet.getRange(r + 1, 4).setValue(backendServices.encryptValue("Used"));
          clearRateLimit_("otp_verify", cleanEmail);
        };
        if (deferConsumption) { clearRateLimit_("otp_verify", cleanEmail); return { ok: true, consume }; }
        consume();
        return { ok: true };
      }
    }
  }
  return { ok: false, message: "Error - Invalid or expired OTP. Please request a new OTP." };
};

/**
* Generates or resends an unexpired 6-digit OTP to targetEmail, storing its SHA-256 hash.
*/
backendServices.issueAndStoreEmailOtp = function issueAndStoreEmailOtp(targetEmail, targetName, purposeText, emailSubject, successMsg, purpose, mailMeta) {
  const cleanEmail = String(targetEmail || "").trim().toLowerCase();
  const otpExpiryMinutes = getDynamicIntConfig("otpExpiryMinutes");
  const otpExpiryMs = otpExpiryMinutes * 60 * 1000;

  const lockResult = withScriptLock(() => {
    let forgotSheet = backendServices.getUsersWorkbook().getSheetByName("OTP History");
    if (!forgotSheet) {
      forgotSheet = backendServices.getUsersWorkbook().insertSheet("OTP History");
      forgotSheet.getRange(1, 1, 1, 4).setValues([["Email", "OTP Hash", "Timestamp", "Status"]]);
      forgotSheet.getRange(1, 1, 1, 4).setFontWeight("bold").setBackground("#f1f5f9");
    }

    const histVals = forgotSheet.getDataRange().getValues();
    for (let r = 1; r < histVals.length; r++) {
      const hEmail = String(backendServices.decryptValue(String(histVals[r][0] || "")) || histVals[r][0] || "").trim().toLowerCase();
      const hStatus = String(backendServices.decryptValue(String(histVals[r][3] || "")) || histVals[r][3] || "").trim();
      const storedHash = String(histVals[r][1] || "").trim();
      if (hEmail === cleanEmail && hStatus === "Requested") {
        const rawHTime = histVals[r][2];
        const decHTime = (rawHTime instanceof Date) ? rawHTime : backendServices.decryptValue(String(rawHTime || "")).trim();
        const hDate = decHTime instanceof Date ? decHTime : (decHTime ? new Date(decHTime) : null);
        const isUnexpired = hDate && !isNaN(hDate.getTime()) && (Date.now() - hDate.getTime()) <= otpExpiryMs;
        if (!isUnexpired || storedHash.startsWith(purpose + ":")) {
          forgotSheet.getRange(r + 1, 4, 1, 1).setValue(backendServices.encryptValue("Expired"));
        }
      }
    }

    const otpToSend = String(100000 + parseInt(Utilities.getUuid().replace(/-/g, "").slice(-8), 16) % 900000);
    const otpSha = backendServices.otpHash(cleanEmail, otpToSend, purpose);
    forgotSheet.insertRowBefore(2);
    forgotSheet.getRange(2, 1, 1, 4).setValues([[backendServices.encryptValue(cleanEmail), otpSha, backendServices.encryptValue(new Date().toISOString()), backendServices.encryptValue("Requested")]]);
    return otpToSend;
  });

  const OTP = lockResult;
  const greetingName = targetName ? `Dear ${escapeHtml(targetName)},` : "Dear,";
  const HTML_BODY = `
      <p style="margin-top:0; font-size:15px; color:#1e293b; font-weight:600;">${greetingName}</p>
      <p style="font-size:14px; color:#475569; line-height:1.6;">
        You have requested a one-time verification code (OTP) to ${purposeText} for ${escapeHtml(getDynamicAppName())}.
      </p>
      <div style="background:#f8fafc; border:1.5px dashed #7953a5; border-radius:10px; padding:20px; text-align:center; margin:22px 0;">
        <div style="font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:1.5px; color:#64748b; margin-bottom:8px;">Your 6-Digit Verification Code</div>
        <div style="font-size:32px; font-weight:800; letter-spacing:8px; color:#4338ca; line-height:1;">${OTP}</div>
        <div style="font-size:11.5px; color:#94a3b8; margin-top:8px;">Valid for ${otpExpiryMinutes} minutes &bull; Please do not share this code with anyone</div>
      </div>
      <p style="font-size:13px; color:#64748b; line-height:1.5;">
        If you did not initiate this request, you can safely ignore this email.
      </p>
  `;

  const sent = backendServices.sendMail(emailSubject, cleanEmail, HTML_BODY, null, null, false, null, { ...mailMeta, directRecipient: true });
  if (!sent) return "Error - Unable to send OTP email. Please try again.";
  return successMsg;
};

/**
* Sends a rate-limited 6-digit email verification OTP for public Sign Up.
*/
function sendSignUpOtp(email, name) {
  const signupError = backendServices.getPublicSignupError(backendServices.getAppDetailsConfig());
  if (signupError) return signupError;
  const cleanEmail = String(email || "").trim().toLowerCase();
  if (!backendServices.isValidMailbox(cleanEmail) || backendServices.isManagedEmailAlias(cleanEmail)) return "Error - Please enter a valid email address first.";
  const otpRate = checkRateLimit_("signup_otp", cleanEmail, 3, 600);
  if (!otpRate.allowed) {
    return "Error - Too many OTP requests. Please wait 10 minutes before requesting another code.";
  }

  const allUsersFull = backendServices.getAllUsersSheetData();
  const cols = getUsersColumnIndices(allUsersFull[0] || []);
  if (allUsersFull.slice(1).some(row => extractCleanEmail(row[cols.sharedInternalEmailCol]) === cleanEmail)) {
    return "Error - An account with this email already exists. Please log in using the Log In option below.";
  }
  const existingRow = allUsersFull.slice(1).find((r) => extractCleanEmail(r[cols.emailCol]) === cleanEmail);
  if (existingRow) {
    if (existingRow[cols.sharedInternalEmailCol]) return "Error - An account with this email already exists. Use Contact Us for help.";
    const existingStatus = String(existingRow[cols.statusCol] || "").toLowerCase().trim();
    if (existingStatus !== "closed" && existingStatus !== "reopen requested" && existingStatus !== "inactive" && existingStatus !== "rejected") {
      return "Error - An account with this email already exists. Please sign in using the Sign in option below.";
    }
  }

  const cleanName = sanitizeSheetInput(String(name || "").split("(")[0].trim());
  return backendServices.issueAndStoreEmailOtp(
    cleanEmail,
    cleanName,
    "verify your email address and complete your registration",
    "Email Verification OTP",
    "Success - A 6-digit verification OTP has been sent to your email.",
    "signup"
  );
}

/**
* Generates a rate-limited 6-digit OTP, emails it, and stores its SHA-256 hash for 10-minute verification.
*/
function handleForgotPIN(userIdentifier) {
  const email = String(userIdentifier || "").trim().toLowerCase();
  if (!backendServices.isValidMailbox(email)) return "Error - Enter your registered email address.";

  const allUsers = backendServices.getAllUsersSheetData();
  const cols = getUsersColumnIndices(allUsers[0] || []);
  const target = allUsers.slice(1).find(row => extractCleanEmail(row[cols.emailCol]) === email);
  if (!target || !backendServices.isActiveAccount(target[cols.statusCol])) return backendServices.inactivePinResetMessage();

  const rate = checkRateLimit_("forgot_pin", email, 3, 600);
  if (!rate.allowed) return "Error - Too many OTP requests. Please wait 10 minutes before requesting another code.";

  const name = String(target[cols.nameCol] || "").split("(")[0].trim();
  return backendServices.issueAndStoreEmailOtp(
    email,
    name,
    "update or reset your security PIN",
    PIN_RESET_SUBJECT,
    "Success - Password reset OTP has been sent to your registered email.",
    "pin_reset"
  );
}

backendServices.isPendingModuleApproval = function isPendingModuleApproval(status) {
  return String(status || "").trim().toLowerCase() === "pending access approval";
};

backendServices.isActiveAccount = function isActiveAccount(status) {
  return String(status ?? "").trim().toLowerCase() === "active";
};

backendServices.inactivePinResetMessage = function inactivePinResetMessage() {
  return "Error - PIN reset is available to active accounts. Use Contact Us for help.";
};

// --- 1.3 HOME, DASHBOARD, MARKET RATES & SUPPORT ---

/**
* Returns cached live Gold prices from ScriptCache and UserCache without caching empty arrays.
*/
function getCachedGoldLivePrice() {
  if (executionCache.liveGoldPrice) return executionCache.liveGoldPrice;
  const sc = CacheService.getScriptCache();
  const uc = CacheService.getUserCache();
  try {
    const cached = sc.get("liveGoldPrice") || uc.get("liveGoldPrice");
    if (cached && cached !== "[]") {
      const parsed = JSON.parse(cached);
      if (Array.isArray(parsed) && parsed.length > 1) return (executionCache.liveGoldPrice = cached);
    }
  } catch (e) {}

  let values = [];
  try {
    const sheet = findLiveBullionSheet(false);
    if (sheet) {
      values = sheet.getDataRange().getValues();
    }
  } catch (e) {}

  const fresh = JSON.stringify(values);
  if (Array.isArray(values) && values.length > 1) {
    executionCache.liveGoldPrice = fresh;
    try {
      if (fresh && fresh.length < 95000) {
        sc.put("liveGoldPrice", fresh, 300);
        uc.put("liveGoldPrice", fresh, 300);
      }
    } catch (e) {}
  }
  return fresh;
}

/**
* Returns cached live Silver prices. Empty data stays empty.
*/
function getCachedSilverLivePrice() {
  if (executionCache.liveSilverPrice) return executionCache.liveSilverPrice;
  const sc = CacheService.getScriptCache();
  const uc = CacheService.getUserCache();
  try {
    const cached = sc.get("liveSilverPrice") || uc.get("liveSilverPrice");
    if (cached && cached !== "[]") {
      const parsed = JSON.parse(cached);
      if (Array.isArray(parsed) && parsed.length > 1) return (executionCache.liveSilverPrice = cached);
    }
  } catch (e) {}

  let values = [];
  let hasSheetData = false;
  try {
    const sheet = findLiveBullionSheet(true);
    if (sheet) {
      values = sheet.getDataRange().getValues();
      hasSheetData = Array.isArray(values) && values.length > 1;
    }
  } catch (e) {}

  const fresh = JSON.stringify(values);
  if (hasSheetData) {
    executionCache.liveSilverPrice = fresh;
    try {
      if (fresh && fresh.length < 95000) {
        sc.put("liveSilverPrice", fresh, 300);
        uc.put("liveSilverPrice", fresh, 300);
      }
    } catch (e) {}
  }
  return fresh;
}

/**
* Returns interest summary aggregated according to the authenticated user's permissions.
*/
function getInterestSummary(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify([]);
  const targetEmail = session.email;
  const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
  const cacheKey = `interestSummary_${session.roleLower}_${targetEmail}`;
  return getOrComputeSummary_(cacheKey, () => backendServices.computeInterestSummary(targetEmail));
}

/**
* Returns current month financial data scoped to the authenticated user's permissions.
*/
function getCurrentMonthData(authToken, refresh = false) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Your session has expired. Sign in again." });

  const month = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyyMM");
  const scope = session.roleLower === "admin" ? "admin" : session.roleLower + "|" + session.email;
  const key = "current_month_" + computeSha256Hex([getSummaryCacheEpoch(), month, scope].join("|"));
  const ready = refresh === true ? null : backendServices.getScriptCacheJson(key);
  if (ready) return JSON.stringify(ready);
  try {
    const overview = backendServices.computeCurrentMonthData(session.email, session.roleLower, month, refresh === true);
    backendServices.putScriptCacheJson(key, overview, SUMMARY_CACHE_TTL_SECONDS);
    return JSON.stringify(overview);
  } catch (error) {
    console.error("Could not refresh the current month overview");
    return JSON.stringify({ error: "Unable to load the current month overview." });
  }

}

/**
* Returns chit summary matrix scoped to the authenticated user's permissions.
*/
function getChitSummary(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ matrix: [], owners: [], totals: {} });
  const targetEmail = session.email;
  const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
  const cacheKey = `chitSummary_${session.roleLower}_${targetEmail}`;
  return getOrComputeSummary_(cacheKey, () => backendServices.computeChitSummary(targetEmail));
}

/**
* Returns consolidated dashboard summary metrics scoped to the authenticated user.
*/
function getSummaryCacheEpochRpc(authToken) {
  if (!requireAuthSession(authToken)) return "";
  return getSummaryCacheEpoch();
}

function getDashboardSummary(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({});
  const targetEmail = session.email;
  const cacheKey = `dashboardSummary_v7_${targetEmail}`;
  return getOrComputeSummary_(cacheKey, () => {
    const summary = backendServices.computeDashboardSummary(targetEmail);
    try {
      const parsed = typeof summary === "string" ? JSON.parse(summary) : Object.assign({}, summary);
      const ceremonialSummary = JSON.parse(backendServices.computeEventSummary(targetEmail));
      parsed.totalCeremonyReceived = Number(ceremonialSummary.totalCeremonyReceived) || 0;
      parsed.totalCeremonyPaid = Number(ceremonialSummary.totalCeremonyPaid) || 0;
      const tasksSummary = JSON.parse(backendServices.computeTasksSummaryForEmail(targetEmail));
      parsed.openTaskCount = Number(tasksSummary.openCount) || 0;
      parsed.overdueTaskCount = Number(tasksSummary.overdueCount) || 0;
      return JSON.stringify(parsed);
    } catch (e) {
      return typeof summary === "string" ? summary : JSON.stringify(summary);
    }
  });
}

/**
* Helper for independent Finance/Chits tile endpoints using cached dashboard summary.
*/
backendServices.getDashboardFinanceChitsCached = function getDashboardFinanceChitsCached(targetEmail) {
  const cacheKey = `dashboardSummary_v7_${targetEmail}`;
  const raw = getOrComputeSummary_(cacheKey, () => backendServices.computeDashboardSummary(targetEmail));
  return typeof raw === "string" ? JSON.parse(raw) : (raw || {});
};

/**
* Independent Home tile endpoints so an error in one tile never affects others.
*/
function getHomePrincipalTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const d = backendServices.getDashboardFinanceChitsCached(session.email);
    return JSON.stringify({ totalPrincipal: Number(d.totalPrincipal) || 0 });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
* Executes getHomeInterestCollectedTile.
*/
function getHomeInterestCollectedTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const d = backendServices.getDashboardFinanceChitsCached(session.email);
    return JSON.stringify({ totalInterestCollected: Number(d.totalInterestCollected) || 0 });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
* Executes getHomePendingInterestTile.
*/
function getHomePendingInterestTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const d = backendServices.getDashboardFinanceChitsCached(session.email);
    const pendingCount = Array.isArray(d.pendingSheets) ? d.pendingSheets.length : (Number(d.pendingCount) || 0);
    return JSON.stringify({
      totalPendingInterestAmount: Number(d.totalPendingInterestAmount) || 0,
      pendingCount: pendingCount
    });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
* Executes getHomeActiveChitsTile.
*/
function getHomeActiveChitsTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const d = backendServices.getDashboardFinanceChitsCached(session.email);
    return JSON.stringify({ activeChitCount: Number(d.activeChitCount) || 0 });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
 * Returns current-month chit due summary and accounts for the Home page Chit Due tile.
 */
function getHomeChitDueTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const d = backendServices.getDashboardFinanceChitsCached(session.email);
    const list = Array.isArray(d.chitDueSheets) ? d.chitDueSheets : [];
    return JSON.stringify({
      totalChitDueAmount: Number(d.totalChitDueAmount) || 0,
      chitDueCount: list.length,
      totalChitPaidAmount: Number(d.totalChitPaidAmount) || 0,
      chitPaidSheets: Array.isArray(d.chitPaidSheets) ? d.chitPaidSheets : [],
      chitDueSheets: list
    });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
* Executes getHomeChitsEndingTile.
*/
function getHomeChitsEndingTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const d = backendServices.getDashboardFinanceChitsCached(session.email);
    return JSON.stringify({
      chitsEndingSooner: Number(d.chitsEndingSooner) || 0,
      chitsEndingThisYear: Number(d.chitsEndingThisYear) || 0
    });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
* Executes getHomeGoldHoldingsTile.
*/
function getHomeGoldHoldingsTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const targetEmail = session.email;
    const cacheKey = `homeGoldTile_${targetEmail}`;
    return getOrComputeSummary_(cacheKey, () => {
      let totalGoldGrams = 0;
      let totalGoldValue = 0;
      const gSheet = backendServices.getGoldSheet();
      const goldValues = gSheet ? gSheet.getDataRange().getValues() : [];
      const goldColumns = backendServices.getGoldTransactionColumns(goldValues[0]);
      goldValues.forEach((row, i) => {
        const decId = backendServices.decryptValue(String(row[0] || ""));
        if (i === 0 || !decId) return;
        const rowOwnerRaw = String(backendServices.decryptValue(String(row[3] || "")) || row[3] || "").trim();
        const emailMatch = rowOwnerRaw.match(/\(([^)]+@[^)]+)\)/);
        let rowOwnerEmail = (emailMatch ? emailMatch[1] : (rowOwnerRaw.includes("@") ? rowOwnerRaw : "")).toLowerCase().trim();
        if (!rowOwnerEmail && rowOwnerRaw) {
          const matchedOwner = backendServices.findUserRowByIdentifier(rowOwnerRaw);
          if (matchedOwner && matchedOwner.row) {
            rowOwnerEmail = extractCleanEmail(matchedOwner.row[matchedOwner.cols.emailCol]) || "";
          }
        }
        if (!canCallerAccessRecord(rowOwnerEmail || rowOwnerRaw, targetEmail)) return;
        const type = String(backendServices.decryptValue(String(row[2] || "")) || row[2] || "").trim();
        const gram = backendServices.readGoldTransactionNumber(row, goldColumns.gram);
        const price = backendServices.readGoldTransactionNumber(row, goldColumns.price);
        if (type === "Buy") {
          totalGoldGrams += gram;
          totalGoldValue += price;
        } else {
          totalGoldGrams -= gram;
          totalGoldValue -= price;
        }
      });
      return JSON.stringify({ totalGoldGrams, totalGoldValue });
    });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
* Executes getHomeEventReceivedTile.
*/
function getHomeEventReceivedTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const ceremonialSummary = JSON.parse(backendServices.computeEventSummary(session.email));
    return JSON.stringify({ totalCeremonyReceived: Number(ceremonialSummary.totalCeremonyReceived) || 0 });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
* Executes getHomeEventPaidTile.
*/
function getHomeEventPaidTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const ceremonialSummary = JSON.parse(backendServices.computeEventSummary(session.email));
    return JSON.stringify({ totalCeremonyPaid: Number(ceremonialSummary.totalCeremonyPaid) || 0 });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
* Executes getHomeOpenTasksTile.
*/
function getHomeOpenTasksTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const tasksSummary = JSON.parse(backendServices.computeTasksSummaryForEmail(session.email));
    return JSON.stringify({ openTaskCount: Number(tasksSummary.openCount) || 0 });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
* Executes getHomeOverdueTasksTile.
*/
function getHomeOverdueTasksTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const tasksSummary = JSON.parse(backendServices.computeTasksSummaryForEmail(session.email));
    return JSON.stringify({ overdueTaskCount: Number(tasksSummary.overdueCount) || 0 });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
* Computes aggregated principal, interest, chit, and gold metrics scoped to targetEmail.
*/
backendServices.isClosedFinanceParty = function isClosedFinanceParty(party) {
  if (!party) return false;
  const pc = backendServices.partyCols(party);
  if (String(party[pc.status] || "").trim().toLowerCase() === "closed" || /^closed\s/i.test(String(party[1] || "").trim())) {
    return true;
  }
  const hasChitMeta = backendServices.partyHasChitDetails(party);
  return !hasChitMeta && String(party[pc.closureApproved] || "").toUpperCase() === "TRUE";
};

backendServices.computeDashboardSummary = function computeDashboardSummary(clientEmail) {
  const targetEmail = extractCleanEmail(
  String(
  clientEmail ||
  backendServices.getLoggedInUserEmail() ||
  PropertiesService.getUserProperties().getProperty("activeUserEmail") ||
  ""
  ).trim()
  );
  const isPrivileged = backendServices.isPrivilegedUserRole(targetEmail);
  const isUser = !isPrivileged;
  const now = new Date();
  const currentMonthIdx = now.getMonth();
  const targetRow = currentMonthIdx + 3;
  const monthsLeftInYear = 11 - currentMonthIdx;
  const usersSheetValues = backendServices.getAllUserNameEmailPairs();

  let totalCurrentBalance = 0;
  let totalInterestCollected = 0;
  let totalPendingInterestAmount = 0;
  let totalChitDueAmount = 0;
  let totalPrincipal = 0;
  let activeChitCount = 0;
  let chitsEndingThisYear = 0;
  let chitsEndingSooner = 0;
  let pendingPrincipalAmount = 0;
  const pendingSheets = [];
  const chitDueSheets = [];
  let dueMatrix, dueColumns;
  const chitPaidSheets = [];
  let totalChitPaidAmount = 0;
  const interestCollectedSheets = [];
  const byOwner = {};

  const monthNames = [
    "january", "february", "march", "april", "may", "june",
    "july", "august", "september", "october", "november", "december"
  ];
  const currentMonthName = monthNames[currentMonthIdx];

  backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows
  .filter((p) => !backendServices.isClosedFinanceParty(p))
  .forEach((p) => {
    const { grid: block } = backendServices.buildVirtualPartyGrid(p);
    const row1 = block[0];

    const ownerEmail = row1[1];
    const cleanOwnerEmail = extractCleanEmail(ownerEmail);
    if (!canCallerAccessRecord(cleanOwnerEmail || ownerEmail, targetEmail)) return;

    const userRow = usersSheetValues.find((row) => row[1] === ownerEmail || extractCleanEmail(row[1]) === cleanOwnerEmail);
    const ownerName = userRow ? userRow[0] : ownerEmail;
    if (!byOwner[ownerName]) {
      byOwner[ownerName] = { currentBalance: 0, interestCollected: 0 };
    }

    let targetRowIndex = currentMonthIdx + 2;
    for (let r = 2; r < block.length && r < 14; r++) {
      const m = String(block[r][0] || "").trim().toLowerCase();
      if (m === currentMonthName || m.includes(currentMonthName) || m.includes(currentMonthName.slice(0, 3))) {
        targetRowIndex = r;
        break;
      }
    }
    const targetRowValues = block[targetRowIndex] || block[block.length - 1];

    const actualInterestColIdx = 6;

    const interestType = row1[9];
    const hasEntryThisMonth = !!targetRowValues[1];
    const chitTermThisMonth = Number(targetRowValues[7]) || 0;

    if (chitTermThisMonth) {
      activeChitCount++;
      const pc = backendServices.partyCols(p);
      const totalTerms = Math.max(1, Number(pc.totalChitTerms >= 0 ? p[pc.totalChitTerms] : 20) || 20);
      if (totalTerms - chitTermThisMonth <= monthsLeftInYear) chitsEndingThisYear++;
      if (totalTerms - chitTermThisMonth <= 3) chitsEndingSooner++;
    }

    if (hasEntryThisMonth) {
      const balance = Number(targetRowValues[10]) || 0;
      const principal = Number(targetRowValues[2]) || 0;
      totalCurrentBalance += balance;
      totalPrincipal += principal;
      byOwner[ownerName].currentBalance += balance;
    }

    const col7Raw = targetRowValues[actualInterestColIdx];
    const cleanNum = (val) => {
      if (val === undefined || val === null || val === "") return 0;
      if (typeof val === "number") return isNaN(val) ? 0 : val;
      const str = String(val).replace(/[^0-9.-]+/g, "");
      const num = Number(str);
      return isNaN(num) ? 0 : num;
    };
    const col7Num = cleanNum(col7Raw);

    const paid = targetRowValues[9];
    if (paid != null && String(paid).trim() !== "") {
      const amount = cleanNum(paid);
      totalChitPaidAmount += amount;
      chitPaidSheets.push({
        sheetName: p[1], owner: ownerName, chitTerm: chitTermThisMonth,
        isAuctionChit: String(p[7] || "").toUpperCase() === "TRUE", amount
      });
    }

    if (chitTermThisMonth > 0 && col7Num >= 0) {
      const chitVal = cleanNum(targetRowValues[8]);
      const chitDueAmt = cleanNum(targetRowValues[9]);
      if (!dueMatrix) {
        dueMatrix = backendServices.buildChitOverviewMatrix().values;
        dueColumns = new Map(dueMatrix[0].map((name, col) => [name, col]));
      }
      const col = dueColumns.get(p[1]);
      const expectedChitAmount = col ? backendServices.estimateChitTerm(dueMatrix, col, chitTermThisMonth, chitVal, block.slice(2, targetRowIndex).map(month => month[9])).currChitAmount : "";
      totalChitDueAmount += cleanNum(expectedChitAmount);
      chitDueSheets.push({
        sheetName: p[1],
        owner: ownerName,
        ownerEmail: ownerEmail,
        phone: String(p[4] || "").replace(/^'/, "").trim(),
        email: String(p[5] || "").trim().toLowerCase(),
        isAuctionChit: String(p[7] || "").toUpperCase() === "TRUE",
        chitTerm: chitTermThisMonth,
        chitValue: chitVal,
        expectedChitAmount,
        chitDue: chitDueAmt
      });
    }
    const hasInterestThisMonth = cleanNum(targetRowValues[2]) > 0;
    const isCol7NonEmpty =
    hasInterestThisMonth &&
    col7Raw !== "" &&
    col7Raw !== null &&
    col7Raw !== undefined &&
    String(col7Raw).trim() !== "";

    if (isCol7NonEmpty) {
      const hasChitInRow = cleanNum(targetRowValues[7]) > 0 || cleanNum(targetRowValues[8]) > 0 || cleanNum(targetRowValues[9]) > 0;
      const chitDueAmt = cleanNum(targetRowValues[9]);
      const interest = hasChitInRow && col7Num !== 0 ? col7Num + chitDueAmt : col7Num;
      totalInterestCollected += interest;
      if (byOwner[ownerName]) {
        byOwner[ownerName].interestCollected += interest;
      }

      interestCollectedSheets.push({
        sheetName: p[1],
        owner: ownerName,
        ownerEmail: ownerEmail,
        interestType: interestType,
        interestAmount: interest,
        principal: (targetRowValues[2] !== "" && targetRowValues[2] !== null && targetRowValues[2] !== undefined) ? cleanNum(targetRowValues[2]) : "",
        rate: targetRowValues[3],
        balance: cleanNum(targetRowValues[10]),
        rowData: targetRowValues,
      });
    } else if (String(interestType || "").trim() !== "" || cleanNum(targetRowValues[2]) > 0 || cleanNum(targetRowValues[4]) > 0) {

      let latestRow = null;
      let latestPrinc = cleanNum(targetRowValues[2]);
      const isYearly = String(interestType || "").trim().toLowerCase() === "yearly";

      if (latestPrinc > 0) {
        latestRow = targetRowValues;
      } else if (isYearly) {

        for (let r = targetRowIndex - 1; r >= 2; r--) {
          const cellPrinc = cleanNum(block[r][2]);
          const cellDate = block[r][1];
          if (
          cellPrinc > 0 ||
          (cellDate && !(cellDate instanceof Date && isNaN(cellDate)))
          ) {
            latestPrinc = cellPrinc > 0 ? cellPrinc : 0;
            latestRow = block[r];
            break;
          }
        }
      }

      if (!latestRow) {
        latestRow = targetRowValues;
      }

      let isDueThisMonth = true;
      if (isYearly) {
        let txDateObj = null;
        const txRaw = targetRowValues[1] || (latestRow && latestRow[1]);
        if (txRaw) {
          const d = new Date(txRaw);
          if (!isNaN(d.getTime())) txDateObj = d;
        }
        if (!txDateObj) {
          for (let r = 2; r < block.length && r < 14; r++) {
            if (block[r][1]) {
              const d = new Date(block[r][1]);
              if (!isNaN(d.getTime())) {
                txDateObj = d;
                break;
              }
            }
          }
        }
        if (txDateObj) {
          isDueThisMonth = (txDateObj.getMonth() === currentMonthIdx);
        } else {
          isDueThisMonth = false;
        }
      }

      if (isDueThisMonth && latestPrinc > 0) {

        let pendingInt = cleanNum(targetRowValues[4]);

        if (pendingInt <= 0 && latestRow) {
          pendingInt = cleanNum(latestRow[4]);
        }

        if (pendingInt <= 0) {
          const rate = cleanNum(targetRowValues[3] || (latestRow && latestRow[3]));
          if (rate > 0) {
            pendingInt = (latestPrinc * rate) / 100;
          }
        }

        totalPendingInterestAmount += pendingInt;
        pendingPrincipalAmount += latestPrinc;

        const pendingRowData = [...(latestRow || targetRowValues)];
        pendingRowData[0] = targetRowValues[0] || (currentMonthName.charAt(0).toUpperCase() + currentMonthName.slice(1));
        pendingRowData[2] = latestPrinc;
        if (pendingInt > 0) {
          pendingRowData[4] = pendingInt;
        }
        pendingRowData[actualInterestColIdx] = "";

        const organizerPhone = (block[17] && block[17][8] !== undefined) ? String(block[17][8]).trim() : "";
        const organizerEmail = (block[18] && block[18][8] !== undefined) ? String(block[18][8]).trim() : "";

        pendingSheets.push({
          sheetName: p[1],
          owner: ownerName,
          ownerEmail: ownerEmail,
          phone: organizerPhone,
          email: organizerEmail,
          interestType: interestType,
          pendingInterest: pendingInt,
          pendingPrincipal: latestPrinc,
          rowData: pendingRowData,
        });
      }
    }
  });

  let totalGoldGrams = 0;
  let totalGoldValue = 0;
  let goldValues = [];
  try {
    const gSheet = backendServices.getGoldSheet();
    if (gSheet) goldValues = gSheet.getDataRange().getValues();
  } catch (eGold) {}
  const goldColumns = backendServices.getGoldTransactionColumns(goldValues[0]);
  goldValues.forEach((row, i) => {
    const decId = backendServices.decryptValue(String(row[0] || ""));
    if (i === 0 || !decId) return;
    const rowOwnerRaw = String(backendServices.decryptValue(String(row[3] || "")) || row[3] || "").trim();
    const emailMatch = rowOwnerRaw.match(/\(([^)]+@[^)]+)\)/);
    let rowOwnerEmail = (emailMatch ? emailMatch[1] : (rowOwnerRaw.includes("@") ? rowOwnerRaw : "")).toLowerCase().trim();
    if (!rowOwnerEmail && rowOwnerRaw) {
      const matchedOwner = backendServices.findUserRowByIdentifier(rowOwnerRaw);
      if (matchedOwner && matchedOwner.row) {
        rowOwnerEmail = extractCleanEmail(matchedOwner.row[matchedOwner.cols.emailCol]) || "";
      }
    }
    if (!canCallerAccessRecord(rowOwnerEmail || rowOwnerRaw, targetEmail)) return;

    const type = String(backendServices.decryptValue(String(row[2] || "")) || row[2] || "").trim();
    const gram = backendServices.readGoldTransactionNumber(row, goldColumns.gram);
    const price = backendServices.readGoldTransactionNumber(row, goldColumns.price);

    if (type === "Buy") {
      totalGoldGrams += gram;
      totalGoldValue += price;
    } else {
      totalGoldGrams -= gram;
      totalGoldValue -= price;
    }
  });

  let totalCeremonyReceived = 0;
  let totalCeremonyPaid = 0;
  try {
    const ceremonialSummary = JSON.parse(getEventSummary(targetEmail));
    totalCeremonyReceived =
    Number(ceremonialSummary.totalCeremonyReceived) || 0;
    totalCeremonyPaid = Number(ceremonialSummary.totalCeremonyPaid) || 0;
  } catch (e) {
  }

  let openTaskCount = 0;
  let overdueTaskCount = 0;
  try {
    const tasksSummary = JSON.parse(getTasksSummary(targetEmail));
    openTaskCount = Number(tasksSummary.openCount) || 0;
    overdueTaskCount = Number(tasksSummary.overdueCount) || 0;
  } catch (e) {
  }

  return JSON.stringify({
    totalCurrentBalance,
    totalInterestCollected,
    totalPendingInterestAmount,
    pendingCount: pendingSheets.length,
    totalChitDueAmount,
    totalChitPaidAmount,
    chitPaidSheets,
    chitDueCount: chitDueSheets.length,
    totalPrincipal,
    activeChitCount,
    chitsEndingThisYear,
    chitsEndingSooner,
    pendingPrincipalAmount,
    totalGoldGrams,
    totalGoldValue,
    totalCeremonyReceived,
    totalCeremonyPaid,
    openTaskCount,
    overdueTaskCount,
    pendingSheets,
    chitDueSheets,
    interestCollectedSheets,
    byOwner,
    ledgerHeaders: backendServices.getFinanceMonthGridHeaders(),
  });
};

/**
* Computes active and pending monthly interest breakdown scoped to targetEmail.
*/
backendServices.computeInterestSummary = function computeInterestSummary(clientEmail) {
  const interestDetails = {};
  const usersSheetValues = backendServices.getAllUserNameEmailPairs();
  const targetEmail = extractCleanEmail(
  String(
  clientEmail ||
  backendServices.getLoggedInUserEmail() ||
  PropertiesService.getUserProperties().getProperty("activeUserEmail") ||
  ""
  ).trim()
  );
  const isPrivileged = backendServices.isPrivilegedUserRole(targetEmail);
  const isUser = !isPrivileged;
  const now = new Date();
  const targetRow = now.getMonth() + 3;

  const targetMonthName = monthNames[date.getMonth()];
  backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows
  .filter((p) => !backendServices.isClosedFinanceParty(p))
  .forEach((p) => {
    const { grid: block } = backendServices.buildVirtualPartyGrid(p);
    const row1 = block[0] || [];
    let targetRowValues = block[targetRow - 1];
    for (let r = 2; r < block.length; r++) {
      if (String(block[r][0] || "").trim().toLowerCase() === targetMonthName) {
        targetRowValues = block[r];
        break;
      }
    }
    if (!targetRowValues) return;
    const row15 = block[14];

    if (!targetRowValues[1]) return;

    const ownerEmail = row1[1];
    const cleanOwnerEmail = extractCleanEmail(ownerEmail);
    if (!canCallerAccessRecord(cleanOwnerEmail || ownerEmail, targetEmail)) return;

    const userRow = usersSheetValues.find((row) => row[1] === ownerEmail || extractCleanEmail(row[1]) === cleanOwnerEmail);
    const ownerName = userRow ? userRow[0] : ownerEmail;
    const organiser = String(p[1] || "").split("-")[0].toLowerCase().trim();
    const interestType = row1[9];

    if (!interestDetails[ownerName]) interestDetails[ownerName] = {};
    if (!interestDetails[ownerName][organiser])
    interestDetails[ownerName][organiser] = {
      principal: 0,
      actualInterestAmount: 0,
      totalActualInterestAmount: 0,
      hasMonthly: false,
      hasYearly: false
    };

    interestDetails[ownerName][organiser].principal += Number(
    targetRowValues[2],
    );

    const isYearlyType = String(interestType || "").trim().toLowerCase().includes("year");
    if (isYearlyType) {
      const yearlyInt = (row15[4] !== "" && !isNaN(Number(row15[4])))
      ? Number(row15[4])
      : (Number(row15[6]) || 0);
      interestDetails[ownerName][organiser].totalActualInterestAmount += yearlyInt;
      interestDetails[ownerName][organiser].hasYearly = true;
    } else {
      const monthlyInt = (targetRowValues[4] !== "" && !isNaN(Number(targetRowValues[4])))
      ? Number(targetRowValues[4])
      : (Number(targetRowValues[6]) || 0);
      interestDetails[ownerName][organiser].actualInterestAmount += monthlyInt;
      interestDetails[ownerName][organiser].hasMonthly = true;
    }
  });

  return JSON.stringify(interestDetails);
};

/**
* Computes current-month transaction summary rows scoped to targetEmail.
*/
backendServices.getScopedCurrentMonthParties = function getScopedCurrentMonthParties(clientEmail, role) {
  const targetEmail = extractCleanEmail(clientEmail);
  const managerScope = role === "manager" ? backendServices.getManagerTeamEmailsSet(targetEmail) : null;
  return backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.filter(party => {
    if (!String(party[1] || "").trim() || backendServices.isClosedFinanceParty(party)) return false;
    if (role === "admin") return true;
    const owner = extractCleanEmail(party[2]);
    return Boolean(targetEmail) && (owner === targetEmail || Boolean(managerScope?.has(owner)));
  });
};

backendServices.computeCurrentMonthData = function computeCurrentMonthData(clientEmail, role, month, refresh = false) {
  const data = [];
  const parties = backendServices.getScopedCurrentMonthParties(clientEmail, role);
  if (!parties.length) return { data, error: null };
  const monthIndex = Number(month.slice(4)) - 1;
  const ledgerScope = role === "admin" ? null : new Set(parties.map(party => String(party[0] || "")));
  const visibleRows = [];
  parties.sort((a, b) => {
    const vA = String(a[2] || "");
    const vB = String(b[2] || "");
    return vA < vB ? -1 : vA > vB ? 1 : 0;
  });

  const rowMeta = [];
  for (const party of parties) {
    const months = backendServices.getPartyLedgerRows(party[0], undefined, ledgerScope, refresh && party === parties[0]);
    if (!months[monthIndex]) continue;
    // The current balance depends on preceding rows and on the next principal.
    const { rows, prevBalIsFormula } = backendServices.recalcPartyLedger(party, months.slice(0, monthIndex + 2));
    const cells = backendServices.toFinanceMonthGridRow(rows[monthIndex]);
    if (cells.slice(1).some(value => value !== "" && value !== null && value !== undefined)) {
      const prevMonthCurBal = monthIndex > 0 ? backendServices.finNumOrBlank(rows[monthIndex - 1] && rows[monthIndex - 1][13]) : "";
      const hasPrevBalFormula = Boolean(prevBalIsFormula && prevBalIsFormula[monthIndex]);
      visibleRows.push({ party, cells, prevMonthCurBal, hasPrevBalFormula });
    }
  }
  if (!visibleRows.length) return { data, rowMeta, error: null };
  const usersMap = new Map(backendServices.getAllUserNameEmailPairs().map(([name, email]) => [extractCleanEmail(email), name]));
  const headers = ["Organiser(Owner)", ...backendServices.getFinanceMonthGridHeaders().slice(1), "Action"];
  data.push(headers);
  rowMeta.push(null);
  let lastOwnerEmail = null;
  visibleRows.forEach(({ party, cells, prevMonthCurBal, hasPrevBalFormula }) => {
    const ownerEmail = party[2];
    if (lastOwnerEmail !== null && lastOwnerEmail !== ownerEmail) {
      data.push(new Array(headers.length).fill(""));
      rowMeta.push(null);
    }
    cells[0] = `${party[1]}(${usersMap.get(extractCleanEmail(ownerEmail)) || ownerEmail})`;
    cells.push("Edit");
    data.push(cells);
    rowMeta.push({ prevMonthCurBal, hasPrevBalFormula });
    lastOwnerEmail = ownerEmail;
  });

  return { data, rowMeta, error: null };
};

/**
* Computes auction chit overview matrix data scoped to targetEmail.
*/
backendServices.computeChitSummary = function computeChitSummary(clientEmail) {
  const ov = backendServices.buildChitOverviewMatrix();
  const values = ov.values;
  const backgrounds = ov.backgrounds;
  if (!values || values.length === 0 || values[0].length === 0) return "[]";

  const targetEmail = extractCleanEmail(
  String(
  clientEmail ||
  backendServices.getLoggedInUserEmail() ||
  PropertiesService.getUserProperties().getProperty("activeUserEmail") ||
  ""
  ).trim()
  );
  const isPrivileged = backendServices.isPrivilegedUserRole(targetEmail);
  const isUser = !isPrivileged;
  const userPairs = backendServices.getAllUserNameEmailPairs();
  const usersMap = new Map();
  const nameToEmailMap = {};
  userPairs.forEach(([name, email]) => {
    const n = String(name || "").trim();
    const e = extractCleanEmail(email);
    if (e) usersMap.set(e, n);
    if (n && e) nameToEmailMap[n.toLowerCase()] = e;
  });

  const chitCols = [];

  for (let j = 1; j < values[0].length; j++) {
    const rawOwner = values[6] && values[6][j] !== undefined ? String(values[6][j]).trim() : "";
    const cleanOwnerEmail = extractCleanEmail(rawOwner) || nameToEmailMap[rawOwner.toLowerCase()] || rawOwner.toLowerCase();
    if (isUser) {
      if (!targetEmail || (cleanOwnerEmail !== targetEmail && rawOwner.toLowerCase() !== targetEmail)) {
        continue;
      }
    }
    const resolvedOwner = String(usersMap.get(cleanOwnerEmail) || usersMap.get(rawOwner) || rawOwner || "UNKNOWN").trim().toUpperCase();
    const chitTitle = String(values[0][j] || "").trim().toUpperCase();
    chitCols.push({
      colIndex: j,
      owner: resolvedOwner,
      title: chitTitle,
    });
  }

  chitCols.sort((a, b) => {
    const cmpOwner = a.owner.localeCompare(b.owner);
    if (cmpOwner !== 0) return cmpOwner;
    const cmpTitle = a.title.localeCompare(b.title);
    if (cmpTitle !== 0) return cmpTitle;
    return a.colIndex - b.colIndex;
  });

  const data = [];
  for (let i = 0; i < values.length; i++) {
    const row = [];

    row.push({
      value: values[i][0],
      background: backgrounds[i][0],
    });

    for (let k = 0; k < chitCols.length; k++) {
      const col = chitCols[k].colIndex;
      let cellVal = values[i][col];
      if (i === 6) {
        cellVal = chitCols[k].owner;
      }
      row.push({
        value: cellVal,
        background: backgrounds[i][col],
        owner: chitCols[k].owner,
        isFirstOfOwner: k === 0 || chitCols[k].owner !== chitCols[k - 1].owner,
        sheetCol: col + 1,
        sheetRow: i + 1,
        isCurrentMonth: (backgrounds[i][col] || "").toLowerCase() === "#ee82ee",
        inSheet: Boolean(ov.inSheet && ov.inSheet[i] && ov.inSheet[i][col]),
      });
    }
    data.push(row);
  }

  return JSON.stringify(data);
};

/**
* Sends authenticated user feedback text to the management group email.
*/
function sendFeedbackEmail(text, authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return "Error - Unauthorized: Valid session required.";
  const userEmail = session.email;
  const userName = session.name || backendServices.getUserNameByEmail(userEmail);
  const mgrs = backendServices.getUserManagers(userEmail);
  const targetMgrs = mgrs.length > 0 ? mgrs : backendServices.getAllActiveManagerEmails();
  const body = `Feedback received from <b>${escapeHtml(userName)}</b>:<br><br><b>App Version:</b> ${escapeHtml(getDynamicAppVersion())}<br><br>${escapeHtml(text)}<br><br><b><i>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</i></b>`;
  if (targetMgrs.length > 0) {
    backendServices.sendMailAsync("Feedback", targetMgrs.join(","), body, userEmail, false, null, { replyToAccount: userEmail });
  }
  return "Success - Thank you for your feedback!";
}

/** Accepts a support request from the signed-in user or the public contact form. */
function sendContactEmail(text, clientName, clientEmail, clientPhone, authToken) {
  const session = requireAuthSession(authToken);
  const userEmail = session?.email || "";
  const submittedEmail = String(clientEmail || "").trim().toLowerCase();
  const senderName = String(clientName || "").trim();
  const message = String(text || "").trim();
  const phone = String(clientPhone || "").trim();
  if (!message || message.length > 4000 || senderName.length > 120 || phone.length > 40) {
    return "Error - Enter a support message of up to 4,000 characters.";
  }
  if (!userEmail && (!senderName || !backendServices.isValidMailbox(submittedEmail))) {
    return "Error - Enter your name and a valid email address.";
  }
  if (isSuspiciousInputPayload(text) || isSuspiciousInputPayload(clientName) || isSuspiciousInputPayload(clientEmail) || isSuspiciousInputPayload(clientPhone)) {
    return "Error - Invalid or disallowed characters detected in your message.";
  }

  const rl = checkRateLimit_("contact_email", userEmail || "anon", 5, 600);
  const addressAllowed = userEmail || checkRateLimit_("public_contact_address", submittedEmail, 3, 600).allowed;
  if (!rl.allowed || !addressAllowed) return "Too many support requests sent. Please wait a few minutes before trying again.";

  const userName = session?.name || (userEmail && backendServices.getUserNameByEmail(userEmail)) || senderName || "User";
  const userMgrs = backendServices.getUserManagers(userEmail || submittedEmail);
  const targetMgrs = userMgrs.length > 0 ? userMgrs : backendServices.getAllActiveManagerEmails();
  if (!targetMgrs.length) return "Error - Contact Us is temporarily unavailable.";
  const dueStr = Utilities.formatDate(new Date(Date.now() + 2 * 24 * 60 * 60 * 1000), "Asia/Kolkata", "yyyy-MM-dd");
  const taskDesc = `Contact Us request from ${userName}: ${message}`;
  if (!userEmail) {
    const queued = backendServices.enqueueAsyncAppDetailNotification({
      type: "publicContact", managers: targetMgrs, email: submittedEmail, name: userName, message, phone, dueDate: dueStr
    });
    if (!queued) return "Error - Unable to send your message. Please try again.";
  } else {
    targetMgrs.forEach(mgrEmail => backendServices.createSystemTask(mgrEmail, taskDesc, dueStr, "System"));
  }
  return "Thank you for reaching out. Your request has been logged for review.";
}

backendServices.processPublicContact = function processPublicContact(task) {
  const assigned = backendServices.getUserManagers(task.email);
  const managers = assigned.length ? assigned : backendServices.getAllActiveManagerEmails();
  if (!managers.length) return false;
  const recipients = managers.join(",");
  const description = `Contact Us request from ${task.name}: ${task.message}`;
  withScriptLock(() => {
    for (const manager of managers) backendServices.createSystemTask(manager, description, task.dueDate, "System", null, false);
  });
  const phone = task.phone ? "<p>Callback number: " + escapeHtml(task.phone) + "</p>" : "";
  const body = "<p>A Contact Us request was submitted by <strong>" + escapeHtml(task.name) +
    "</strong>.</p><p>" + escapeHtml(task.message).replace(/\r?\n/g, "<br>") + "</p>" + phone;
  return backendServices.sendMail("Contact Us", recipients, body, null, task.email, null, null, {
    explicitRecipients: true, managerRecipientsOnly: true, replyToAccount: task.email, threadKey: task.email, unverifiedContent: true
  });
};

// OTP SHEET MANAGEMENT & EXPIRY (10-MINUTE VALIDITY).

/**
* Records authenticated user feedback into the Feedback sheet and emails the management group.
*/
function submitFeedback(rating, category, comments, authToken) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return "Error - Unauthorized: Valid session required.";
    const callerEmail = session.email;
    const callerName = session.name || backendServices.getUserNameByEmail(callerEmail);
    const nowStr = formatDateIST(new Date(), "yyyy-MM-dd HH:mm:ss");
    const numRating = Math.min(5, Math.max(1, Number(rating) || 5));
    const catStr = sanitizeSheetInput(String(category || "General").trim());
    const commStr = sanitizeSheetInput(String(comments || "").trim());

    const emojiMap = {
      1: "😡 Terrible (1/5)",
      2: "🙁 Poor (2/5)",
      3: "😐 Okay (3/5)",
      4: "🙂 Good (4/5)",
      5: "🤩 Excellent! (5/5)"
    };
    const ratingLabel = emojiMap[numRating] || (numRating + "/5");

    const feedbackMailBody = `
      <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; color: #1e293b;">
        <h3 style="color: #0f172a; margin-top: 0; border-bottom: 2px solid #7953a5; padding-bottom: 8px;">New User Feedback Submitted</h3>
        <p style="font-size: 14px; margin-bottom: 8px;"><strong>Submitted By:</strong> ${escapeHtml(callerName || "User")}</p>
        <p style="font-size: 14px; margin-bottom: 8px;"><strong>Submission Time:</strong> ${nowStr}</p>
        <p style="font-size: 14px; margin-bottom: 8px;"><strong>Rating:</strong> <span style="font-size: 15px; font-weight: 700; color: #0284c7;">${ratingLabel}</span></p>
        <p style="font-size: 14px; margin-bottom: 8px;"><strong>Category:</strong> ${escapeHtml(catStr)}</p>
        <p style="font-size: 14px; margin-bottom: 8px;"><strong>App Version:</strong> ${escapeHtml(getDynamicAppVersion())}</p>
        <div style="background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; margin-top: 14px;">
          <strong style="display: block; margin-bottom: 6px; font-size: 13px; color: #475569;">Comments / Suggestions:</strong>
          <p style="margin: 0; font-size: 13.5px; line-height: 1.5; color: #334155; white-space: pre-wrap;">${escapeHtml(commStr || "No comments provided.")}</p>
        </div>
        <p style="margin-top: 16px; font-size: 12px; color: #64748b;">
          <b><i>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</i></b>
        </p>
      </div>
    `;

    try {
      const mgrs = backendServices.getUserManagers(callerEmail);
      const targetMgrs = mgrs.length > 0 ? mgrs : backendServices.getAllActiveManagerEmails();
      if (targetMgrs.length > 0) {
        backendServices.sendMailAsync(
          "Feedback",
          targetMgrs.join(","),
          feedbackMailBody,
          callerEmail,
          false,
          null,
          { replyToAccount: callerEmail }
        );
      }
    } catch (mailErr) {
    }

    return "Success - Thank you for your feedback!";
  } catch (e) {
    return "Error - Failed to submit feedback: " + (e.message || e);
  }
}

// --- 1.4 FINANCE (NORMALIZED SHEETS, LEDGER, CHITS, NON-AUCTION & REPORTS) ---

/**
* Resolves { to, cc, replyTo } for profit/settlement emails from owner active status & manager-view consent.
*/
backendServices.resolveProfitMailRecipients = function resolveProfitMailRecipients(ownerEmail) {
  const allMgrs = backendServices.getAllActiveManagerEmails();
  const cleanOwner = extractCleanEmail(ownerEmail) || String(ownerEmail || "").trim().toLowerCase();
  const found = cleanOwner ? backendServices.findUserRowByIdentifier(cleanOwner) : null;
  const statusVal = found && found.row ? String(found.row[found.cols.statusCol] || "").trim().toLowerCase() : "";
  const isActive = statusVal === "active";
  const userMgrs = backendServices.getUserManagers(cleanOwner);
  const effectiveMgrs = userMgrs.length > 0 ? userMgrs : allMgrs;

  if (isActive && cleanOwner) {
    return {
      to: cleanOwner,
      cc: effectiveMgrs.length > 0 ? effectiveMgrs.join(",") : null,
      replyTo: effectiveMgrs.join(",") || cleanOwner
    };
  }
  return {
    to: effectiveMgrs.join(","),
    cc: null,
    replyTo: effectiveMgrs.join(",")
  };
};

/**
* Executes normalizeOrganiserName_.
*/
backendServices.normalizeOrganiserName = function normalizeOrganiserName(sheetOrOrgName) {
  return String(sheetOrOrgName || "")
    .split("-")[0]
    .replace(/\b(omit|closed)\b/gi, "")
    .trim()
    .toLowerCase();
};

/**
* Reads a chunked JSON payload from ScriptCache.
*/
backendServices.getScriptCacheJson = function getScriptCacheJson(key) {
  try {
    const cache = CacheService.getScriptCache();
    const raw = cache.get(key);
    if (raw) return JSON.parse(raw);
    const countStr = cache.get(key + "_n");
    if (!countStr) return null;
    const count = Number(countStr);
    if (!count || count < 1) return null;
    const chunkKeys = [];
    for (let i = 0; i < count; i++) chunkKeys.push(key + "_" + i);
    const chunks = cache.getAll(chunkKeys);
    let joined = "";
    for (let i = 0; i < count; i++) {
      if (chunks[chunkKeys[i]] === undefined || chunks[chunkKeys[i]] === null) return null;
      joined += chunks[chunkKeys[i]];
    }
    return JSON.parse(joined);
  } catch (e) {
    return null;
  }
};

/**
* Writes JSON in chunks that fit the ScriptCache per-value limit.
*/
backendServices.putScriptCacheJson = function putScriptCacheJson(key, obj, ttlSeconds) {
  try {
    const cache = CacheService.getScriptCache();
    const json = JSON.stringify(obj);
    const ttl = ttlSeconds || 21600;
    const chunkSize = 24000;
    if (json.length <= chunkSize) {
      cache.put(key, json, ttl);
      return true;
    }
    const count = Math.ceil(json.length / chunkSize);
    const batch = {};
    batch[key + "_n"] = String(count);
    for (let i = 0; i < count; i++) {
      batch[key + "_" + i] = json.substring(i * chunkSize, (i + 1) * chunkSize);
    }
    cache.putAll(batch, ttl);
    return true;
  } catch (e) {
    return false;
  }
};

/**
* Executes readDecryptedFinTab_.
*/
backendServices.readDecryptedFinTab = function readDecryptedFinTab(tabName, ledgerScope, refresh = false) {
  if (!executionCache.finTabs) executionCache.finTabs = {};
  if (!refresh && executionCache.finTabs[tabName]) return executionCache.finTabs[tabName];

  let epoch = executionCache.summaryEpoch || "";
  if (!epoch) {
    try {
      epoch = CacheService.getScriptCache().get("summary_cache_epoch") || "0";
      executionCache.summaryEpoch = epoch;
    } catch (e) {
      epoch = "0";
    }
  }
  const cacheKey = "finTab_" + epoch + "_" + tabName;
  const cached = refresh ? null : backendServices.getScriptCacheJson(cacheKey);
  if (cached && Array.isArray(cached.rows)) {
    const cachedRes = {
      headers: cached.headers || FIN_HEADERS[tabName] || [],
      rows: cached.rows,
      get sheet() {
        return backendServices.getSpreadsheet().getSheetByName(tabName);
      }
    };
    executionCache.finTabs[tabName] = cachedRes;
    return cachedRes;
  }

  const ss = backendServices.getSpreadsheet();
  let sheet = ss.getSheetByName(tabName);
  if (!sheet) {
    sheet = ss.insertSheet(tabName);
    const hdr = FIN_HEADERS[tabName] || [];
    if (hdr.length > 0) sheet.getRange(1, 1, 1, hdr.length).setValues([hdr]);
    const emptyRes = { sheet: sheet, headers: hdr, rows: [] };
    executionCache.finTabs[tabName] = emptyRes;
    backendServices.putScriptCacheJson(cacheKey, { headers: hdr, rows: [] }, 21600);
    return emptyRes;
  }

  const raw = sheet.getDataRange().getValues();
  if (!raw || raw.length === 0) {
    const hdr = FIN_HEADERS[tabName] || [];
    const emptyRes = { sheet: sheet, headers: hdr, rows: [] };
    executionCache.finTabs[tabName] = emptyRes;
    backendServices.putScriptCacheJson(cacheKey, { headers: hdr, rows: [] }, 21600);
    return emptyRes;
  }

  const headers = raw[0];
  const rows = [];
  for (const row of raw.slice(1)) {
    const partyId = backendServices.decryptValue(row[0]);
    if (ledgerScope && !ledgerScope.has(String(partyId || ""))) continue;
    rows.push(row.map((cell, index) => index === 0 ? partyId : backendServices.decryptValue(cell)));
  }
  const res = { sheet: sheet, headers: headers, rows: rows };
  if (ledgerScope) return res;
  executionCache.finTabs[tabName] = res;
  backendServices.putScriptCacheJson(cacheKey, { headers: headers, rows: rows }, 21600);
  return res;
};

/**
* Executes writeFinTabRows_.
*/
backendServices.writeFinTabRows = function writeFinTabRows(tabName, plainRows) {
  const { sheet, headers } = backendServices.readDecryptedFinTab(tabName);
  let hdr = (headers && headers.length ? headers : (FIN_HEADERS[tabName] || [])).slice();
  const maxRowLen = plainRows.reduce((m, r) => Math.max(m, Array.isArray(r) ? r.length : 0), hdr.length);
  if (maxRowLen > hdr.length && (tabName === FIN_TABS.CHIT || tabName === FIN_TABS.NON_AUCTION)) {
    const prefixCols = tabName === FIN_TABS.CHIT ? 3 : (String(hdr[0] || "").trim().toLowerCase().replace(/\s+/g, "") === "nonauctionid" ? 3 : 2);
    while (hdr.length < maxRowLen) {
      hdr.push("Term " + (hdr.length - prefixCols + 1));
    }
  }
  const encRows = plainRows.map((r) => {
    const padded = new Array(hdr.length).fill("");
    for (let c = 0; c < hdr.length; c++) {
      const v = r[c];
      padded[c] = (v === null || v === undefined || v === "") ? "" : backendServices.encryptValue(String(v));
    }
    return padded;
  });

  const allValues = [hdr, ...encRows];
  const prevLastRow = sheet.getLastRow();
  sheet.getRange(1, 1, allValues.length, hdr.length).setValues(allValues);
  if (prevLastRow > allValues.length) {
    sheet.getRange(allValues.length + 1, 1, prevLastRow - allValues.length, Math.max(sheet.getLastColumn(), hdr.length)).clearContent();
  }
  backendServices.invalidateFinCache();
};

/**
* Executes finNumOrBlank_.
*/
backendServices.finNumOrBlank = function finNumOrBlank(v) {
  if (v === "" || v === null || v === undefined) return "";
  const n = Number(v);
  return isNaN(n) ? "" : n;
};

/**
* Executes getPartyLedgerRows_.
*/
backendServices.getPartyLedgerRows = function getPartyLedgerRows(partyId, targetYear, ledgerScope, refresh = false) {
  if (ledgerScope && !executionCache.scopedLedgerTabs) executionCache.scopedLedgerTabs = new WeakMap();
  let ledgerTab = ledgerScope && executionCache.scopedLedgerTabs.get(ledgerScope);
  if (!ledgerTab) {
    ledgerTab = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER, ledgerScope, refresh);
    if (ledgerScope) executionCache.scopedLedgerTabs.set(ledgerScope, ledgerTab);
  }
  if (!ledgerTab.byParty) {
    const map = {};
    ledgerTab.rows.forEach((r) => {
      const pid = String(r[0] || "");
      if (!map[pid]) map[pid] = [];
      map[pid].push(r);
    });
    ledgerTab.byParty = map;
  }
  const allForParty = ledgerTab.byParty[String(partyId || "")] || [];
  if (allForParty.length === 0) return [];
  let yrStr = targetYear ? String(targetYear) : "";
  let yrRows = yrStr ? allForParty.filter((r) => String(r[1] || "") === yrStr) : [];
  if (yrRows.length === 0) {
    const years = Array.from(new Set(allForParty.map((r) => String(r[1] || "")).filter(Boolean))).sort();
    yrStr = years[years.length - 1] || String((typeof date !== "undefined" ? date : new Date()).getFullYear());
    yrRows = allForParty.filter((r) => String(r[1] || "") === yrStr);
  }
  const byMonth = {};
  yrRows.forEach((r) => {
    byMonth[String(r[2] || "").trim().toLowerCase()] = r.slice();
  });
  return monthNames.map((mName) => {
    const existing = byMonth[mName.toLowerCase()];
    if (existing) {
      while (existing.length < 14) existing.push("");
      return existing;
    }
    return [partyId, yrStr || String((typeof date !== "undefined" ? date : new Date()).getFullYear()), mName, "", "", "", "", "", "", "", "", "", "", "FALSE"];
  });
};

/**
* Executes recalcPartyLedger_.
*/
backendServices.recalcPartyLedger = function recalcPartyLedger(partyRow, monthRows) {
  const closedDateStr = String(partyRow[10] || "").trim();
  const closedDateObj = closedDateStr ? new Date(closedDateStr) : null;
  const validClosedDate = closedDateObj && !isNaN(closedDateObj.getTime()) ? closedDateObj : null;
  const currYear = (typeof date !== "undefined" ? date : new Date()).getFullYear();
  const prevBalIsFormula = [];

  for (let i = 0; i < monthRows.length; i++) {
    const r = monthRows[i];
    const txStr = String(r[3] || "").trim();
    const principal = backendServices.finNumOrBlank(r[4]);
    const rate = backendServices.finNumOrBlank(r[5]);

    let expInt = "";
    if (principal !== "" && rate !== "") {
      const nextPrincipalBlank = (i === monthRows.length - 1) || (backendServices.finNumOrBlank(monthRows[i + 1][4]) === "");
      const txObj = txStr ? new Date(txStr) : null;
      const validTx = txObj && !isNaN(txObj.getTime()) ? txObj : null;
      if (validClosedDate && nextPrincipalBlank) {
        expInt = Math.trunc(validClosedDate.getDate() * ((principal * (rate / 100)) / 30));
      } else if (validTx && validTx.getFullYear() === currYear && validTx.getMonth() === i) {
        expInt = Math.trunc((31 - validTx.getDate()) * ((principal * (rate / 100)) / 30));
      } else {
        expInt = Math.trunc(principal * (rate / 100));
      }
    }
    r[6] = expInt === "" ? "" : expInt;

    const isManual = String(r[8] || "").toUpperCase() === "TRUE";
    const isPrevEmpty = i > 0 && !monthRows[i - 1][3] && backendServices.finNumOrBlank(monthRows[i - 1][4]) === "";
    if (i > 0 && !isManual && !isPrevEmpty) {
      const prevCur = backendServices.finNumOrBlank(monthRows[i - 1][13]);
      r[7] = prevCur !== "" ? prevCur : "";
      prevBalIsFormula.push(true);
    } else {
      r[7] = backendServices.finNumOrBlank(r[7]);
      prevBalIsFormula.push(false);
    }

    const amtRec = backendServices.finNumOrBlank(r[9]);
    const chitAmt = backendServices.finNumOrBlank(r[12]);
    if (amtRec === "" && chitAmt === "") {
      r[13] = "";
    } else {
      const g = Number(amtRec || 0);
      const j = Number(chitAmt || 0);
      const c = Number(principal || 0);
      const e = Number(expInt || 0);
      const f = Number(r[7] || 0);
      const bal = (c > 0 && g >= c) ? (c + e + f - (g + j)) : (e + f - (g + j));
      r[13] = Math.round(bal * 100) / 100;
    }
  }

  return { rows: monthRows, prevBalIsFormula: prevBalIsFormula };
};

/**
* Executes buildVirtualPartyGrid_.
*/
const FINANCE_MONTH_GRID_HEADERS = [
  "Month", "Transaction Date", "Principal", "Interest", "Actual Interest Amount",
  "Previous Month Balance", "Amount Received", "Chit Term", "Chit Type", "Chit Amount", "Current Balance"
];

backendServices.getFinanceMonthGridHeaders = function getFinanceMonthGridHeaders() {
  try {
    const tab = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER);
    const hdr = Array.isArray(tab && tab.headers) ? tab.headers : [];
    if (hdr.length >= 14) {
      return [...hdr.slice(2, 8), ...hdr.slice(9, 14)].map((h, i) => String(h || FINANCE_MONTH_GRID_HEADERS[i] || "").trim());
    }
  } catch (e) {}
  return FINANCE_MONTH_GRID_HEADERS.slice();
};

backendServices.toFinanceMonthGridRow = function toFinanceMonthGridRow(row) {
  const amounts = [row[4], row[5], row[6], row[7], row[9], row[10], row[11], row[12], row[13]].map(backendServices.finNumOrBlank);
  return [row[2] || "", row[3] || "", ...amounts];
};

backendServices.buildVirtualPartyGrid = function buildVirtualPartyGrid(partyRow, monthRowsOpt) {
  const rawMonths = monthRowsOpt || backendServices.getPartyLedgerRows(partyRow[0]);
  const { rows, prevBalIsFormula } = backendServices.recalcPartyLedger(partyRow, rawMonths);
  const today = typeof date !== "undefined" ? date : new Date();
  const currMonthIdx = today.getMonth();
  const yearLabel = (rawMonths[0] && rawMonths[0][1]) ? String(rawMonths[0][1]) : String(today.getFullYear());
  const baseOrg = String(partyRow[1] || "").replace(/^Closed\s+/i, "").split("-")[0].trim();
  const livingAreaStr = String(partyRow[3] || "").trim();
  const displayHeader = `${baseOrg}${livingAreaStr ? " " + livingAreaStr : ""} - ${yearLabel}`;

  let sumExp = 0, sumRec = 0, sumChit = 0, lastCurBal = "";
  const grid = [
    ["Owner", partyRow[2] || "", displayHeader, "", "", "", "", "Interest amount will be paid", "", partyRow[6] || "", ""],
    backendServices.getFinanceMonthGridHeaders()
  ];

  rows.forEach((r) => {
    const cells = backendServices.toFinanceMonthGridRow(r);
    const exp = cells[4], rec = cells[6], chit = cells[9], cur = cells[10];
    if (exp !== "") sumExp += Number(exp);
    if (rec !== "") sumRec += Number(rec);
    if (chit !== "") sumChit += Number(chit);
    if (cur !== "") lastCurBal = cur;

    grid.push(cells);
  });

  const curRow = rows[currMonthIdx] || [];
  const curPrinc = backendServices.finNumOrBlank(curRow[4]);
  const curRate = backendServices.finNumOrBlank(curRow[5]);
  const proratedToday = (curPrinc !== "" && curRate !== "")
    ? Math.round((today.getDate() * ((Number(curPrinc) * (Number(curRate) / 100)) / 30)) * 1e6) / 1e6
    : "";
  const curExp = backendServices.finNumOrBlank(curRow[6]);
  const curPrev = backendServices.finNumOrBlank(curRow[7]);
  const monthEndDue = (curExp !== "" || curPrev !== "") ? Math.round((Number(curExp || 0) + Number(curPrev || 0)) * 100) / 100 : "";

  const pc = backendServices.partyCols(partyRow);
  const isAucStr = String(partyRow[7] || "").toUpperCase();
  const isAucVal = isAucStr === "TRUE" ? true : (isAucStr === "FALSE" ? false : "");
  const totalTermsVal = pc.totalChitTerms >= 0 ? (backendServices.finNumOrBlank(partyRow[pc.totalChitTerms]) || "") : "";
  const commVal = backendServices.finNumOrBlank(partyRow[pc.commissionPct]);
  const descVal = pc.description >= 0 ? String(partyRow[pc.description] || "") : "";

  grid.push(["Year Calculation", "", "", "", Math.round(sumExp * 100) / 100, "", Math.round(sumRec * 100) / 100, "", "", Math.round(sumChit * 100) / 100, lastCurBal]);
  grid.push(["Amount Outstanding This Month (as of Today)", "", "", proratedToday, "", "", "", "", "", isAucVal, ""]);
  grid.push(["Amount Due at Month-End", "", "", monthEndDue, "", "", "Commission Percentage", "", commVal, totalTermsVal, descVal]);
  grid.push(["", "", "", partyRow[pc.closedDate] || "", String(partyRow[pc.closureApproved] || "").toUpperCase() === "TRUE", "", "Contact Number", "", partyRow[4] || "", "", ""]);
  grid.push(["", "", "", backendServices.isClosedFinanceParty(partyRow), "", "", partyRow[2] || "", "", partyRow[5] || "", livingAreaStr, "", JSON.stringify(prevBalIsFormula)]);

  return { grid: grid, prevBalIsFormula: prevBalIsFormula, calcRows: rows };
};

/**
* Executes buildChitOverviewMatrix_.
*/
backendServices.buildChitOverviewMatrix = function buildChitOverviewMatrix() {
  const chitTab = backendServices.readDecryptedFinTab(FIN_TABS.CHIT);
  const partiesTab = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES);
  const ledgerTab = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER);
  const currMonthName = monthNames[(typeof date !== "undefined" ? date : new Date()).getMonth()].toLowerCase();

  const activePartiesRows = partiesTab.rows.filter((p) => !backendServices.isClosedFinanceParty(p));
  const sortedChitEntries = chitTab.rows
    .filter((r) => String(r[1] || "").trim() !== "")
    .map((cr) => {
      const partyId = String(cr[0] || "");
      const org = String(cr[1] || "");
      const party = partiesTab.rows.find((p) => (partyId && String(p[0] || "") === partyId) || String(p[1] || "").trim().toLowerCase() === org.trim().toLowerCase());
      const owner = party ? String(party[2] || "") : "";
      return { cr, partyId, org, party, owner };
    })
    .filter(({ party }) => !party || !backendServices.isClosedFinanceParty(party))
    .sort((a, b) => {
      const orgCmp = a.org.trim().toLowerCase().localeCompare(b.org.trim().toLowerCase());
      return orgCmp !== 0 ? orgCmp : a.owner.trim().toLowerCase().localeCompare(b.owner.trim().toLowerCase());
    });
  const chitRows = sortedChitEntries.map((e) => e.cr);
  const numChits = chitRows.length;
  const lastFilledTerm = (row, offset) => {
    let last = 0;
    for (let idx = offset; idx < row.length; idx++) {
      if (row[idx] !== "" && row[idx] !== null && row[idx] !== undefined) last = idx - offset + 1;
    }
    return last;
  };
  const maxTerms = Math.max(
    20,
    ...chitRows.map((cr) => lastFilledTerm(cr, 3)),
    ...activePartiesRows.map((p) => {
      const pc = backendServices.partyCols(p);
      return pc.totalChitTerms >= 0 ? (Number(p[pc.totalChitTerms]) || 0) : 0;
    })
  );

  const rowLabels = [
    "Organiser", "Chit Value", "Commission Percentage", "Is this Auction Chit?",
    "Owner Contact Number", "Owner Email", "Owner",
    ...Array.from({ length: maxTerms }, (_, i) => String(i + 1)),
    "Total Chit Amount Paid", "Commission Amount", "Profit"
  ];

  const values = rowLabels.map((lbl) => [lbl]);
  const backgrounds = rowLabels.map(() => ["#ffffff"]);
  const inSheet = rowLabels.map(() => [false]);
  const ledgerByParty = new Map();
  ledgerTab.rows.forEach((lr) => {
    const pid = String(lr[0] || "");
    if (!pid) return;
    if (!ledgerByParty.has(pid)) ledgerByParty.set(pid, []);
    ledgerByParty.get(pid).push(lr);
  });

  const existingChitPartyIds = new Set(sortedChitEntries.map((e) => e.partyId).filter(Boolean));
  const existingChitOrgs = new Set(sortedChitEntries.map((e) => e.org.trim().toLowerCase()).filter(Boolean));
  activePartiesRows.forEach((p) => {
    const pid = String(p[0] || "");
    const org = String(p[1] || "");
    if ((pid && existingChitPartyIds.has(pid)) || (org && existingChitOrgs.has(org.trim().toLowerCase()))) return;
    const pLedger = pid ? (ledgerByParty.get(pid) || []) : [];
    const hasLedgerChit = pLedger.some((lr) => (Number(lr[10]) || 0) > 0 || (Number(lr[11]) || 0) > 0);
    if (!hasLedgerChit && !backendServices.partyHasChitDetails(p, pLedger)) return;
    let synthChitVal = 0;
    const synthRow = [pid, org, 0];
    pLedger.forEach((lr) => {
      const t = Number(lr[10]) || 0;
      const cv = Number(lr[11]) || 0;
      if (cv > 0) synthChitVal = cv;
      if (t >= 1 && t <= 120 && backendServices.finNumOrBlank(lr[12]) !== "") {
        synthRow[3 + (t - 1)] = Number(lr[12]);
      }
    });
    if (!synthChitVal && !hasLedgerChit) return;
    synthRow[2] = synthChitVal;
    sortedChitEntries.push({ cr: synthRow, partyId: pid, org, party: p, owner: String(p[2] || "") });
  });
  sortedChitEntries.sort((a, b) => {
    const orgCmp = a.org.trim().toLowerCase().localeCompare(b.org.trim().toLowerCase());
    return orgCmp !== 0 ? orgCmp : a.owner.trim().toLowerCase().localeCompare(b.owner.trim().toLowerCase());
  });

  sortedChitEntries.forEach(({ cr, partyId, org, party, owner }) => {
    const val = backendServices.finNumOrBlank(cr[2]) || 0;
    const commPct = party ? (backendServices.finNumOrBlank(party[backendServices.partyCols(party).commissionPct]) || 0) : 0;
    const isAuc = party ? (String(party[7] || "").toUpperCase() === "TRUE") : false;
    const contact = party ? String(party[4] || "") : "";
    const email = party ? String(party[5] || "").toLowerCase() : "";

    let currTermNum = -1;
    const visibleTerms = new Set();
    if (partyId && ledgerByParty.has(partyId)) {
      ledgerByParty.get(partyId).forEach((lr) => {
        const t = backendServices.finNumOrBlank(lr[10]);
        if (t !== "" && t >= 1 && t <= 120) {
          visibleTerms.add(Number(t));
          if (String(lr[2] || "").toLowerCase() === currMonthName && Number(t) <= maxTerms) {
            currTermNum = Number(t);
          }
        }
      });
    }

    values[0].push(org); backgrounds[0].push("#ffffff"); inSheet[0].push(false);
    values[1].push(val); backgrounds[1].push("#ffffff"); inSheet[1].push(false);
    values[2].push(commPct); backgrounds[2].push("#ffffff"); inSheet[2].push(false);
    values[3].push(isAuc); backgrounds[3].push("#ffffff"); inSheet[3].push(false);
    values[4].push(contact); backgrounds[4].push("#ffffff"); inSheet[4].push(false);
    values[5].push(email); backgrounds[5].push("#ffffff"); inSheet[5].push(false);
    values[6].push(owner); backgrounds[6].push("#ffffff"); inSheet[6].push(false);

    let sumPaid = 0;
    for (let t = 0; t < maxTerms; t++) {
      const amt = backendServices.finNumOrBlank(cr[3 + t]);
      if (amt !== "") sumPaid += Number(amt);
      values[7 + t].push(amt === "" ? "" : Number(amt));
      backgrounds[7 + t].push((currTermNum === t + 1) ? "#ee82ee" : "#ffffff");
      inSheet[7 + t].push(visibleTerms.has(t + 1));
    }

    const commAmt = Math.round((val * (commPct / 100)) * 100) / 100;
    const profit = Math.round((val - sumPaid - commAmt) * 100) / 100;
    values[7 + maxTerms].push(Math.round(sumPaid * 100) / 100); backgrounds[7 + maxTerms].push("#ffffff"); inSheet[7 + maxTerms].push(false);
    values[8 + maxTerms].push(commAmt); backgrounds[8 + maxTerms].push("#ffffff"); inSheet[8 + maxTerms].push(false);
    values[9 + maxTerms].push(profit); backgrounds[9 + maxTerms].push("#ffffff"); inSheet[9 + maxTerms].push(false);
  });

  return { values: values, backgrounds: backgrounds, chitRows: chitRows, inSheet: inSheet };
};

/**
* Executes buildNonAuctionMatrix_.
*/
backendServices.getNonAuctionMetaMap = function getNonAuctionMetaMap() {
  try {
    const raw = PropertiesService.getScriptProperties().getProperty("nonauc_chit_meta");
    if (!raw) return {};
    const dec = backendServices.decryptValue(raw) || raw;
    const parsed = JSON.parse(dec);
    return (parsed && typeof parsed === "object") ? parsed : {};
  } catch (e) {
    return {};
  }
};

backendServices.saveNonAuctionMetaEntry = function saveNonAuctionMetaEntry(naId, entry, oldNaId) {
  if (!naId) return;
  try {
    const props = PropertiesService.getScriptProperties();
    const map = backendServices.getNonAuctionMetaMap();
    if (oldNaId && oldNaId !== naId && map[oldNaId]) {
      map[naId] = { ...map[oldNaId], ...(entry || {}) };
      delete map[oldNaId];
    } else {
      map[naId] = { ...(map[naId] || {}), ...(entry || {}) };
    }
    props.setProperty("nonauc_chit_meta", backendServices.encryptValue(JSON.stringify(map)));
  } catch (e) {}
};

backendServices.buildNonAuctionMatrix = function buildNonAuctionMatrix(viewer = null) {
  const nonAucMetaMap = backendServices.getNonAuctionMetaMap();
  const nonAucTab = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION);
  const allParties = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows;
  const partiesRows = allParties.filter(p => !backendServices.isClosedFinanceParty(p));
  const ledgerRows = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER).rows;
  const activeCols = nonAucTab.rows.filter((r) => {
    const nc = backendServices.nonAucCols(r, nonAucTab.headers);
    return String(r[nc.organiser] || "").trim() !== "";
  }).sort((a, b) => {
    const nca = backendServices.nonAucCols(a, nonAucTab.headers);
    const ncb = backendServices.nonAucCols(b, nonAucTab.headers);
    const orgCmp = String(a[nca.organiser] || "").trim().toLowerCase().localeCompare(String(b[ncb.organiser] || "").trim().toLowerCase());
    if (orgCmp !== 0) return orgCmp;
    const valCmp = (Number(a[nca.chitValue]) || 0) - (Number(b[ncb.chitValue]) || 0);
    return valCmp !== 0 ? valCmp : String(nca.id >= 0 ? a[nca.id] : "").localeCompare(String(ncb.id >= 0 ? b[ncb.id] : ""));
  });
  const userPairs = backendServices.getAllUserNameEmailPairs();
  const emailToNameMap = {};
  userPairs.forEach((u) => {
    const uName = u[0] ? String(u[0]).split("(")[0].trim() : "";
    const uEmail = u[1] ? (extractCleanEmail(u[1]) || String(u[1]).trim().toLowerCase()) : "";
    if (uEmail && uName) emailToNameMap[uEmail] = uName;
  });

  const lastFilledNaTerm = (row, offset) => {
    let last = 0;
    for (let idx = offset; idx < row.length; idx++) {
      if (row[idx] !== "" && row[idx] !== null && row[idx] !== undefined) last = idx - offset + 1;
    }
    return last;
  };
  const maxTerms = Math.max(
    20,
    ...activeCols.map((cr) => {
      const nc = backendServices.nonAucCols(cr, nonAucTab.headers);
      return lastFilledNaTerm(cr, nc.termOffset);
    }),
    ...partiesRows.map((p) => {
      const pc = backendServices.partyCols(p);
      return pc.totalChitTerms >= 0 ? (Number(p[pc.totalChitTerms]) || 0) : 0;
    })
  );

  const rowLabels = [
    "Organiser", "Chit ID", "Chit Value", "Commission Percentage", "Total Chit Terms", "Contact Number", "Email",
    "Chits Count",
    ...Array.from({ length: maxTerms }, (_, i) => String(i + 1)),
    "Total Chit Amount to be Paid", "Commission Amount", "Profit"
  ];
  const matrix = rowLabels.map((lbl) => [lbl]);

  const partyChitValueMap = new Map();
  const partyHasChitLedger = new Set();
  ledgerRows.forEach((lr) => {
    const pid = String(lr[0] || "");
    if (!pid) return;
    const hasChit = (lr[10] !== "" && lr[10] !== null && lr[10] !== undefined) || (lr[11] !== "" && lr[11] !== null && lr[11] !== undefined);
    if (hasChit) partyHasChitLedger.add(pid);
    if (!partyChitValueMap.has(pid) && lr[11] !== "" && !isNaN(Number(lr[11]))) {
      partyChitValueMap.set(pid, Number(lr[11]));
    }
  });

  activeCols.forEach((cr) => {
    const nc = backendServices.nonAucCols(cr, nonAucTab.headers);
    const naId = nc.id >= 0 ? String(cr[nc.id] || "").trim() : "";
    const orgName = String(cr[nc.organiser] || "").trim();
    const targetOrg = backendServices.normalizeOrganiserName(orgName);
    const val = backendServices.finNumOrBlank(cr[nc.chitValue]) || 0;
    const sameOrgColCount = activeCols.filter((c) => {
      const cnc = backendServices.nonAucCols(c, nonAucTab.headers);
      return backendServices.normalizeOrganiserName(c[cnc.organiser]) === targetOrg;
    }).length;
    const linked = allParties.filter(p => {
      const ppc = backendServices.partyCols(p);
      const pNaId = ppc.nonAuctionId >= 0 ? String(p[ppc.nonAuctionId] || "").trim() : "";
      if (naId && pNaId) return pNaId === naId;
      if (String(p[7] || "").toUpperCase() !== "FALSE" || backendServices.normalizeOrganiserName(p[1]) !== targetOrg) return false;
      const pid = String(p[0] || "");
      if (sameOrgColCount > 1 && val > 0) {
        const pVal = partyChitValueMap.get(pid);
        return pVal === undefined || Number(pVal) === Number(val);
      }
      return true;
    });
    const scoped = viewer && viewer.roleLower !== "admin";
    const activeLinks = linked.filter(p => !backendServices.isClosedFinanceParty(p) &&
      (!scoped || canCallerAccessRecord(p[2], viewer.email)));
    const shared = !linked.length && viewer?.roleLower === "manager";
    if (scoped && !shared && !activeLinks.length) return;
    const nonAucParties = activeLinks.filter(p => partyHasChitLedger.has(String(p[0] || "")));
    const nonAucParty = nonAucParties[0];

    const pc = nonAucParty ? backendServices.partyCols(nonAucParty) : { totalChitTerms: -1, commissionPct: 8 };
    const storedMeta = naId && nonAucMetaMap[naId] ? nonAucMetaMap[naId] : null;
    const piiParty = nonAucParty || activeLinks[0];
    const commPct = nonAucParty && backendServices.finNumOrBlank(nonAucParty[pc.commissionPct]) !== ""
      ? Number(nonAucParty[pc.commissionPct])
      : (storedMeta && storedMeta.commissionPercentage !== undefined && storedMeta.commissionPercentage !== "" ? Number(storedMeta.commissionPercentage) || 0 : 0);
    const idParts = naId ? naId.split("_") : [];
    const idTerms = idParts.length >= 4 ? (Number(idParts[idParts.length - 3]) || 0) : 0;
    const totalTermsVal = (nonAucParty && pc.totalChitTerms >= 0 && nonAucParty[pc.totalChitTerms] !== "")
      ? (Number(nonAucParty[pc.totalChitTerms]) || idTerms || lastFilledNaTerm(cr, nc.termOffset) || 20)
      : (idTerms || lastFilledNaTerm(cr, nc.termOffset) || 20);
    const displayId = naId || `${orgName.replace(/\s+/g, "")}_${totalTermsVal}_${val}_1`;
    const contact = (piiParty && String(piiParty[4] || "").trim())
      ? String(piiParty[4] || "")
      : (storedMeta && storedMeta.contactNumber ? String(storedMeta.contactNumber) : "");
    const email = (piiParty && String(piiParty[5] || "").trim())
      ? String(piiParty[5] || "").toLowerCase()
      : (storedMeta && storedMeta.email ? String(storedMeta.email).toLowerCase() : "");

    const ownerCountMap = {};
    nonAucParties.forEach((p) => {
      const rawOwner = String(p[2] || "").trim();
      const cleanEm = extractCleanEmail(rawOwner) || rawOwner.toLowerCase();
      const ownerLabel = (emailToNameMap[cleanEm] || rawOwner || "Unknown").split("(")[0].trim();
      ownerCountMap[ownerLabel] = (ownerCountMap[ownerLabel] || 0) + 1;
    });
    const countStr = Object.keys(ownerCountMap).sort().map((o) => `${o}(${ownerCountMap[o]})`).join(", ");

    matrix[0].push(orgName);
    matrix[1].push(displayId);
    matrix[2].push(val);
    matrix[3].push(commPct);
    matrix[4].push(totalTermsVal);
    matrix[5].push(contact);
    matrix[6].push(email);
    matrix[7].push(countStr || "");

    let sumPaid = 0;
    for (let t = 0; t < maxTerms; t++) {
      const amt = backendServices.finNumOrBlank(cr[nc.termOffset + t]);
      if (amt !== "") sumPaid += Number(amt);
      matrix[8 + t].push(amt === "" ? "" : Number(amt));
    }
    const commAmt = Math.round((val * (commPct / 100)) * 100) / 100;
    const profit = Math.round((val - sumPaid - commAmt) * 100) / 100;
    matrix[8 + maxTerms].push(Math.round(sumPaid * 100) / 100);
    matrix[9 + maxTerms].push(commAmt);
    matrix[10 + maxTerms].push(profit);
  });

  return matrix;
};

/**
* Returns deduplicated finance organiser contact suggestions permitted for the authenticated user.
*/
function getFinanceContactSuggestions(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify([]);
  const targetEmail = session.email;
  const isManager = session.roleLower === "manager" || session.roleLower === "admin";

  const contactsMap = {};
  const parties = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows;

  parties.forEach((p) => {
    const sName = String(p[1] || "").trim();
    const ownerRaw = String(p[2] || "").trim();
    const cleanOwner = extractCleanEmail(ownerRaw);
    if (!canCallerAccessRecord(ownerRaw, targetEmail)) return;

    const organiserName = sName.split("-")[0].replace(/\b(omit|closed)\b/gi, "").trim();
    const livingArea = String(p[3] || "").trim();
    const phone = String(p[4] || "").replace(/^'/, "").trim();
    const email = String(p[5] || "").trim().toLowerCase();

    if (organiserName) {
      const key = organiserName.toLowerCase();
      if (!contactsMap[key]) {
        contactsMap[key] = {
          name: organiserName,
          livingArea: livingArea,
          contactNumber: phone,
          email: email,
          owner: cleanOwner || ownerRaw
        };
      } else {
        if (!contactsMap[key].livingArea && livingArea) contactsMap[key].livingArea = livingArea;
        if (!contactsMap[key].contactNumber && phone) contactsMap[key].contactNumber = phone;
        if (!contactsMap[key].email && email) contactsMap[key].email = email;
      }
    }
  });

  return JSON.stringify(Object.values(contactsMap));
}

/**
* Aggregates monthly interest and chit records for a given owner for reporting.
*/
backendServices.getDataForReport = function getDataForReport(owner, targetMonthIndex = null) {
  let parties = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.filter((p) => !backendServices.isClosedFinanceParty(p));
  if (owner !== null) {
    parties = parties.filter((p) => String(p[2] || "").toLowerCase().includes(owner));
  }

  let allInterestData = [];
  let totals = {
    totalPrinciple: 0,
    totalActualInterestAmount: 0,
    totalPreviousMonthBalance: 0,
    totalInterestAmountReceived: 0,
    totalChitType: 0,
    totalChitAmount: 0,
    totalChitAmountPaid: 0,
    totalInterestCurrentBalance: 0,
  };

  const effectiveMonthIdx = (targetMonthIndex !== null && targetMonthIndex !== undefined && !isNaN(Number(targetMonthIndex)))
  ? Number(targetMonthIndex)
  : new Date().getMonth();
  const currMonthName = monthNames[effectiveMonthIdx].toLowerCase();

  parties.forEach((p) => {
    const { grid } = backendServices.buildVirtualPartyGrid(p);
    const dataRange = grid.slice(2, 15);
    const row = dataRange.find(
    (r) => String(r[0] || "").toLowerCase() === currMonthName,
    );

    if (row) {
      const currMonthRow = {
        name: sheet.getName().split("-")[0].trim(),
        transactiondate: row[1]
        ? new Date(row[1]).toLocaleDateString("en-US", {
          month: "short",
          day: "2-digit",
          year: "numeric",
        })
        : "",
        principle: row[2],
        interest: row[3],
        actualinterestamount: row[4],
        previousmonthbalance: row[5],
        interestamountreceived: row[6],
        chitmonth: row[7],
        chittype: row[8],
        chitamount: row[9],
        currentbalance: Number(row[10]),
      };

      totals.totalPrinciple += Number(row[2]);
      totals.totalActualInterestAmount += Number(row[4]);
      totals.totalPreviousMonthBalance += Number(row[5]);
      totals.totalInterestAmountReceived += Number(row[6]);
      totals.totalChitType += Number(row[8]);
      totals.totalChitAmount += Number(row[9]);

      if (row[9] != null && row[6] < 0) {
        totals.totalChitAmountPaid += Number(row[6]);
      }
      totals.totalInterestCurrentBalance += Number(row[10]);

      allInterestData.push(currMonthRow);
    }
  });

  return {
    interest: allInterestData,
    totalPrinciple: totals.totalPrinciple,
    totalActualInterestAmount: totals.totalActualInterestAmount,
    totalPreviousMonthBalance: totals.totalPreviousMonthBalance,
    totalInterestAmountReceived: totals.totalInterestAmountReceived,
    totalChitAmountPaid: totals.totalChitAmountPaid
    .toString()
    .replace(/^-+/, ""),
    totalChitType: totals.totalChitType,
    totalChitAmount: totals.totalChitAmount,
    totalInterestCurrentBalance: totals.totalInterestCurrentBalance,
  };
};

/**
* Collects current-month chit metadata across all active finance sheets.
*/
backendServices.getAllChitSheetDetails = function getAllChitSheetDetails(targetMonthIndex = null) {
  const chitSheetDetails = [];
  const effectiveMonthIdx = (targetMonthIndex !== null && targetMonthIndex !== undefined && !isNaN(Number(targetMonthIndex)))
  ? Number(targetMonthIndex)
  : new Date().getMonth();
  const currMonthName = monthNames[effectiveMonthIdx].toLowerCase();

  const parties = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.filter((p) => !backendServices.isClosedFinanceParty(p));
  parties.forEach((p) => {
    const mRows = backendServices.getPartyLedgerRows(p[0]);
    const row = mRows.find((r) => String(r[2] || "").toLowerCase() === currMonthName);
    if (row && (row[10] !== "" || (Number(row[11]) || 0) > 0)) {
      const isAucStr = String(p[7] || "").toUpperCase();
      chitSheetDetails.push({
        partyId: p[0],
        name: p[1],
        whosChitIsThis: p[2] || "",
        chitValue: Number(row[11]) || 0,
        auctionChit: isAucStr === "TRUE" ? true : (isAucStr === "FALSE" ? false : ""),
        commissionPercentage: p[backendServices.partyCols(p).commissionPct] !== "" ? Number(p[backendServices.partyCols(p).commissionPct]) : "",
        contactNumber: String(p[4] || "").replace(/^'/, "").trim(),
        email: String(p[5] || "").trim().toLowerCase(),
      });
    }
  });

  return chitSheetDetails.sort((a, b) =>
  a.name.toUpperCase().localeCompare(b.name.toUpperCase()),
  );
};

/**
* Sends final interest and profit settlement email when a finance sheet closes.
*/
backendServices.sendInterestProfitMail = function sendInterestProfitMail(partyNameOrId) {
  const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map((r) => r.slice());
  const pIdx = partiesRows.findIndex((p) => String(p[0]) === String(partyNameOrId) || String(p[1] || "").toLowerCase() === String(partyNameOrId || "").toLowerCase());
  if (pIdx === -1) return String(partyNameOrId || "");
  const party = partiesRows[pIdx];
  const { grid } = backendServices.buildVirtualPartyGrid(party);
  const monthRows = grid.slice(2, 14);
  const lastNonEmptyRow = monthRows.map((r) => r[1]).reduceRight((i, val, idx) => (i === -1 && val ? idx : i), -1);
  let rangeData;

  if (lastNonEmptyRow !== -1) {
    rangeData = monthRows[lastNonEmptyRow].slice(1, 11);
    const transactionDate = rangeData[0];
    const principal = Number(rangeData[1]);
    const rate = Number(rangeData[2]);
    const totalExpected = Number(rangeData[3]) + Number(rangeData[4]);
    const actualReceived = Number(rangeData[6]) - principal;
    const profitOrLoss = Math.abs(Number(rangeData[9]));
    const totalDays =
    Math.floor(
    Math.abs(date - new Date(transactionDate)) / (1000 * 60 * 60 * 24),
    ) + 2;
    const interestAmount = (
    totalDays *
    ((principal * (rate / 100)) / 30)
    ).toFixed(2);

    let htmlBody = `Dear,<br><br>Please find <b><i>${String(party[1]).replace("Closed ", "")}'s </i></b>interest profit/loss details below.<br><br>`;
    htmlBody += `<b>Transaction Date:</b> ${new Date(transactionDate).toLocaleDateString("en-US", { month: "short", day: "2-digit", year: "numeric" })}<br>`;
    htmlBody += `<b>Principal:</b> ${principal}<br><b>Amount to be received:</b> ${totalExpected}<br><b>Actual Amount received:</b> ${actualReceived}<br>`;
    htmlBody +=
    profitOrLoss > 0
    ? `<span style='color: red'><b>Loss Amount: `
    : `<span style='color: green'><b>Profit Amount: `;
    htmlBody += `${profitOrLoss}</b></span><br><br><b>Imaginary Scenarios (Daywise):</b><br>`;

    htmlBody += `<table style="width: 100%; border-collapse: collapse; font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; font-size: 14px; margin-top: 10px;">
      <thead><tr style="background-color: #f2f2f2;"><th style="padding: 10px; border: 1px solid #ddd; text-align: left;">Title</th><th style="padding: 10px; border: 1px solid #ddd; text-align: left;">Result</th></tr></thead>
      <tbody>
        <tr><td style="padding: 10px; border: 1px solid #ddd;">Total Days</td><td style="padding: 10px; border: 1px solid #ddd;">${totalDays}</td></tr>
        <tr><td style="padding: 10px; border: 1px solid #ddd;">Total Actual Interest Amount</td><td style="padding: 10px; border: 1px solid #ddd;">${interestAmount}</td></tr>
      </tbody></table><br><strong>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</strong>`;

    const email = party[2] || (backendServices.getAllActiveManagerEmails()[0] || "");
    const recip = backendServices.resolveProfitMailRecipients(email);
    if (recip.to) backendServices.sendMail("Interest Earnings Report", recip.to, htmlBody, null, recip.cc, false, null,
      { explicitRecipients: true, replyToAccount: party[2], threadKey: party[0] });
  }

  return party[1];
};

/**
* Retrieves the catalog of available finance sheets matching active filters for the authenticated user.
*/
function getSheetNames(filterObj) {
  const filterData = JSON.parse(filterObj);
  const session = requireAuthSession(filterData);
  if (!session) return JSON.stringify([]);
  const callerEmail = session.email;
  const filterSummary = `${filterData.isChitChecked ? 1 : 0}_${filterData.isInterestChecked ? 1 : 0}_${filterData.isClosedChecked ? 1 : 0}_${filterData.isMyTransactionsChecked ? 1 : 0}_${filterData.sheetName || ""}_${filterData.includeInitialData ? 1 : 0}`;
  const cacheKey = "v" + getSummaryCacheEpoch() + "_sheetNames_" + callerEmail + "_" + computeSha256Hex(filterSummary).slice(0, 24);
  try {
    const cached = filterData.refresh === true ? null : CacheService.getScriptCache().get(cacheKey) || CacheService.getUserCache().get(cacheKey);
    if (cached) return cached;
  } catch (e) {}
  const formatter = new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: "INR",
    minimumFractionDigits: 0,
    maximumFractionDigits: 2,
  });

  const usersData = backendServices.getAllUserNameEmailPairs();
  const userMap = Object.fromEntries(usersData.map(([name, email]) => [email, name]));
  const nameToEmailMap = {};
  const emailToNameMap = {};
  usersData.forEach(([uName, uEmail]) => {
    const cleanE = (extractCleanEmail(uEmail) || String(uEmail || "")).trim().toLowerCase();
    const cleanN = String(uName || "").trim().toLowerCase();
    const pureN = cleanN.split("(")[0].trim();
    if (cleanE) {
      if (cleanN) nameToEmailMap[cleanN] = cleanE;
      if (pureN) nameToEmailMap[pureN] = cleanE;
      emailToNameMap[cleanE] = cleanN;
    }
  });

  const callerEmailClean = String(callerEmail || "").trim().toLowerCase();
  const callerUserRow = usersData.find(([uName, uEmail]) => {
    const e = (extractCleanEmail(uEmail) || String(uEmail || "")).trim().toLowerCase();
    const n = String(uName || "").trim().toLowerCase();
    return (callerEmailClean && e === callerEmailClean) || (callerEmailClean && n === callerEmailClean);
  });
  const callerCleanName = callerUserRow ? String(callerUserRow[0] || "").trim().toLowerCase() : (emailToNameMap[callerEmailClean] || "");
  const callerPureName = callerCleanName.split("(")[0].trim();
  const currMonth = (typeof date !== "undefined" ? date : new Date()).getMonth();

  const { isChitChecked, isInterestChecked, isClosedChecked, isMyTransactionsChecked } = filterData;
  const data = [];
  const noTypeFilters = !isChitChecked && !isInterestChecked && !isClosedChecked && !isMyTransactionsChecked;

  backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.forEach((p) => {
    const name = String(p[1] || "").trim();
    if (!name) return;
    const owner = String(p[2] || "").trim();
    const isClosed = backendServices.isClosedFinanceParty(p);

    const b1Raw = owner.toLowerCase();
    const b1CleanEmail = extractCleanEmail(owner) || "";
    const b1PureName = b1Raw.split("(")[0].trim();
    const resolvedOwnerEmail = (b1CleanEmail && b1CleanEmail.includes("@"))
    ? b1CleanEmail
    : (nameToEmailMap[b1Raw] || nameToEmailMap[b1PureName] || b1CleanEmail || b1Raw);

    const isOwnerMatch = Boolean(
    (callerEmailClean && (resolvedOwnerEmail === callerEmailClean || b1Raw === callerEmailClean || b1CleanEmail === callerEmailClean)) ||
    (callerCleanName && (b1Raw === callerCleanName || b1PureName === callerPureName || (callerPureName && b1PureName.includes(callerPureName)) || (b1PureName && callerPureName && callerPureName.includes(b1PureName))))
    );

    if (!canCallerAccessRecord(resolvedOwnerEmail || b1Raw, callerEmail)) return;
    if (isClosedChecked && !isClosed) return;
    if (!isClosedChecked && isClosed) return;
    if (isMyTransactionsChecked && !isOwnerMatch) return;

    const mRows = backendServices.getPartyLedgerRows(p[0]);
    if (!noTypeFilters && (isInterestChecked || isChitChecked)) {
      const rangeData = isClosed ? mRows : [mRows[currMonth]];
      const interestHasValue = isClosed ? rangeData.some((row) => row && row[4] !== "") : Boolean(rangeData[0] && rangeData[0][4] !== "");
      const chitHasValue = isClosed ? rangeData.some((row) => row && row[9] !== "") : Boolean(rangeData[0] && rangeData[0][9] !== "");
      if (isInterestChecked && !interestHasValue) return;
      if (isChitChecked && !chitHasValue) return;
    }

    const amount = (mRows[currMonth] && mRows[currMonth][4]) || "";
    data.push({
      organiser: name.replace(/closed/gi, "").trim().split(" - ")[0],
      owner: userMap[owner] || owner || "",
      sheetName: name,
      principalAmount: amount ? formatter.format(amount) : amount,
    });
  });

  let payloadObj = data;
  if (filterData.includeInitialData && data.length > 0) {
    const requested = String(filterData.sheetName || "").trim().toLowerCase();
    const firstSheetName = (data.find(item => item.sheetName.toLowerCase() === requested) || data[0]).sheetName;
    let initialSheetData = null;
    try {
      const rawFirst = getSheetData(firstSheetName, filterData.sessionToken, filterData.refresh === true);
      initialSheetData = typeof rawFirst === "string" ? JSON.parse(rawFirst) : rawFirst;
    } catch (eInit) {}
    payloadObj = {
      sheets: data,
      initialSheetName: firstSheetName,
      initialSheetData: initialSheetData
    };
  }
  const resultJson = JSON.stringify(payloadObj);
  try {
    CacheService.getUserCache().put(cacheKey, resultJson, 300);
    CacheService.getScriptCache().put(cacheKey, resultJson, 300);
  } catch (e) {}
  return resultJson;
}

/**
* Returns authorized sheet data for finance, gold, or live bullion endpoints.
*/
function getSheetData(sheetName, authToken, refresh = false) {
  const lower = String(sheetName || "").trim().toLowerCase();

  if (lower === "live gold" || lower === "live gold price") {
    return getCachedGoldLivePrice();
  }
  if (lower === "live silver" || lower === "live silver price") {
    return getCachedSilverLivePrice();
  }

  const session = requireAuthSession(authToken);
  if (!session) return "[]";
  const targetEmail = session.email;
  const isAdmin = session.roleLower === "admin";
  const isPrivileged = isAdmin || session.roleLower === "manager";
  const isUser = !isPrivileged;

  const buildUserMaps = () => {
    const userPairs = backendServices.getAllUserNameEmailPairs();
    const userMap = {};
    const nameToEmailMap = {};
    userPairs.forEach(([name, email]) => {
      const n = String(name || "").trim();
      const e = String(email || "").trim().toLowerCase();
      if (e) userMap[e] = n;
      if (n) {
        userMap[n.toLowerCase()] = n;
        nameToEmailMap[n.toLowerCase()] = e;
      }
    });
    return { userMap, nameToEmailMap };
  };

  if (lower === "gold" || lower === "gold transactions") {
    return getOrComputeSummary_("goldData_v3_" + targetEmail, () => {
      const { userMap, nameToEmailMap } = buildUserMaps();
      let goldSheet = backendServices.getGoldSheet();
      let goldValues = goldSheet ? goldSheet.getDataRange().getValues() : [];
      if (!goldValues || goldValues.length <= 1) {
        executionCache.goldSheet = null;
        executionCache.goldCandidateWorkbooks = null;
        goldSheet = backendServices.getGoldSheet();
        goldValues = goldSheet ? goldSheet.getDataRange().getValues() : [];
      }
      const liveData = JSON.parse(getCachedGoldLivePrice() || "[]");
      const goldColumns = backendServices.getGoldTransactionColumns(goldValues[0]);
      const transactionFields = [0, 1, 2, 3, goldColumns.carat, goldColumns.gram, goldColumns.price, goldColumns.description];

      const filtered = goldValues.reduce((result, rawRow, i) => {
        if (i === 0) {
          result.push(transactionFields.map((index, field) => field === 7 ? "Description" : rawRow[index]));
          return result;
        }

        const row = rawRow.map((cell, cIdx) => {
          if (cell instanceof Date) return cIdx === 1 ? formatDateIST(cell, "MM/dd/yyyy") : cell;
          const s = String(cell !== undefined && cell !== null ? cell : "").trim();
          return s.startsWith("ENC_") ? backendServices.decryptValue(s) : cell;
        });

        const rowOwnerRaw = String(row[3] || "").trim();
        const emailMatch = rowOwnerRaw.match(/\(([^)]+@[^)]+)\)/);
        const rowOwnerEmail = (emailMatch ? emailMatch[1] : (rowOwnerRaw.includes("@") ? rowOwnerRaw : "")).toLowerCase().trim();
        let resolvedName = userMap[rowOwnerEmail] || userMap[rowOwnerRaw.toLowerCase()] || rowOwnerRaw;
        let resolvedEmail = rowOwnerEmail || nameToEmailMap[String(resolvedName || "").toLowerCase()] || "";
        if (!resolvedEmail && rowOwnerRaw) {
          const matchedOwner = backendServices.findUserRowByIdentifier(rowOwnerRaw);
          if (matchedOwner && matchedOwner.row) {
            resolvedName = String(matchedOwner.row[matchedOwner.cols.nameCol] || resolvedName).split("(")[0].trim();
            resolvedEmail = extractCleanEmail(matchedOwner.row[matchedOwner.cols.emailCol]) || resolvedEmail;
          }
        }

        if (!canCallerAccessRecord(resolvedEmail || rowOwnerRaw, targetEmail)) {
          return result;
        }

        row[3] = resolvedEmail ? `${resolvedName} (${resolvedEmail})` : resolvedName;
        result.push(transactionFields.map(index => row[index] ?? ""));

        return result;
      }, []);

      if (filtered.length > 2) {
        const hdr = filtered[0];
        const body = filtered.slice(1).sort((a, b) => {
          const da = new Date(a[1] || 0).getTime() || 0;
          const db = new Date(b[1] || 0).getTime() || 0;
          return db - da;
        });
        return JSON.stringify({ transactions: [hdr, ...body], livePriceData: liveData });
      }

      return JSON.stringify({ transactions: filtered, livePriceData: liveData });
    }, refresh === true);
  }

  if (lower.includes("auction")) {
    return getOrComputeSummary_("auction_v4_" + session.roleLower + "_" + lower + "_" + targetEmail, () => {
      if (lower.includes("non-auction")) {
        return JSON.stringify(backendServices.buildNonAuctionMatrix(session));
      }
      const { nameToEmailMap } = !isAdmin ? buildUserMaps() : { nameToEmailMap: {} };
      const data = backendServices.buildChitOverviewMatrix().values;
      if (isAdmin || !targetEmail || !data || data.length === 0) {
        return JSON.stringify(data);
      }
      const keepCols = [0];
      for (let col = 1; col < data[0].length; col++) {
        const ownerRaw = String((data[6] && data[6][col]) || "").trim();
        const cleanOwner = extractCleanEmail(ownerRaw) || nameToEmailMap[ownerRaw.toLowerCase()] || ownerRaw.toLowerCase();
        if (canCallerAccessRecord(cleanOwner, targetEmail) || canCallerAccessRecord(ownerRaw, targetEmail)) {
          keepCols.push(col);
        }
      }
      const filteredData = data.map((row) => keepCols.map((c) => row[c]));
      return JSON.stringify(filteredData);
    });
  }

  if (SYSTEM_SHEET_NAMES.includes(lower)) {
    return "[]";
  }

  return getOrComputeSummary_("sheetData_" + lower + "_" + targetEmail, () => {
    const party = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.find((p) => String(p[1] || "").trim().toLowerCase() === lower);
    if (!party) return "[]";

    const sheetOwnerRaw = String(party[2] || "").trim().toLowerCase();
    if (!canCallerAccessRecord(sheetOwnerRaw, targetEmail)) {
      return "[]";
    }

    if (refresh === true && !executionCache.finTabs?.[FIN_TABS.LEDGER]) backendServices.readDecryptedFinTab(FIN_TABS.LEDGER, null, true);
    const { grid } = backendServices.buildVirtualPartyGrid(party);
    const { userMap } = buildUserMaps();
    grid[18][6] = grid[0][1];
    grid[0][1] = userMap[grid[0][1]] || grid[0][1];

    return JSON.stringify(grid);
  }, refresh === true);
}

/**
* Updates personal metadata fields on an authorized finance sheet.
*/
function editSheetPersonalDetails(data, name, authToken) {
  const inputData = JSON.parse(data);
  const session = requireAuthSession(authToken || inputData);
  if (!session) return "Error - Unauthorized: Valid session required.";
  const cleanName = String(name || "").trim();
  if (!cleanName || SYSTEM_SHEET_NAMES.includes(cleanName.toLowerCase())) {
    return "Error - Invalid or protected record.";
  }

  return withScriptLock(() => {
    const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map((r) => r.slice());
    const party = partiesRows.find((p) => String(p[1] || "").trim().toLowerCase() === cleanName.toLowerCase());
    if (!party) return "Error - Record not found";
    if (backendServices.isClosedFinanceParty(party)) return "Error - Closed records cannot be edited.";
    const sheetOwnerRaw = String(party[2] || "").trim();
    if (!canCallerAccessRecord(sheetOwnerRaw, session.email)) {
      return "Error - Unauthorized to edit this record.";
    }

    const pc = backendServices.partyCols(party);
    if ("owner" in inputData && session.roleLower === "manager") {
      party[2] = sanitizeSheetInput(inputData.owner);
    }
    if ("interesttype" in inputData) party[6] = sanitizeSheetInput(inputData.interesttype);
    if ("totalchitterms" in inputData && pc.totalChitTerms >= 0) {
      const nextTerms = Number(inputData.totalchitterms);
      if (Number.isFinite(nextTerms) && nextTerms <= 0) return "Error - Total Chit Terms must be greater than 0.";
      party[pc.totalChitTerms] = inputData.totalchitterms === "" ? "" : Math.floor(nextTerms);
      if (String(party[7] || "").toUpperCase() === "FALSE" && pc.nonAuctionId >= 0 && Number.isFinite(nextTerms) && nextTerms > 0) {
        const oldNaId = String(party[pc.nonAuctionId] || "").trim();
        if (oldNaId) {
          backendServices.enqueueAsyncAppDetailNotification({
            type: "syncNonAuctionId",
            oldId: oldNaId,
            organiser: cleanName,
            totalTerms: Math.floor(nextTerms)
          });
        }
      }
    }
    if ("chitcommissionpercentage" in inputData) party[pc.commissionPct] = Number(inputData.chitcommissionpercentage) || 0;
    if ("description" in inputData && pc.description >= 0) {
      party[pc.description] = sanitizeSheetInput(String(inputData.description || "").trim().slice(0, 500));
    }

    const targetOrg = backendServices.normalizeOrganiserName(cleanName);
    const hasLiving = "livingarea" in inputData;
    const hasContact = "contactnumber" in inputData;
    const hasEmail = "email" in inputData;
    const hasComm = "chitcommissionpercentage" in inputData;
    const removeChit = inputData.removechitdetails === true || inputData.removechitdetails === "true";
    const removeInterest = inputData.removeinterestdetails === true || inputData.removeinterestdetails === "true";
    if (String(party[7] || "").toUpperCase() === "FALSE" && !removeChit && (hasContact || hasEmail || hasComm)) {
      return "Error - For Non-Auction Chits, please edit Commission %, Contact Number, and Email in Non-Auction Chit Summary.";
    }
    const cleanLiving = hasLiving ? sanitizeSheetInput(String(inputData.livingarea || "").trim()) : "";
    const cleanContact = hasContact ? String(inputData.contactnumber || "").trim() : "";
    const cleanEmailVal = hasEmail ? sanitizeSheetInput(String(inputData.email || "").trim().toLowerCase()) : "";
    const cleanComm = hasComm ? (Number(inputData.chitcommissionpercentage) || 0) : 0;

    const clearedContactParties = [];
    const nextContactTrimmed = cleanContact.replace(/^'/, "").trim();
    if (hasContact && !nextContactTrimmed) {
      const seenSheetIds = new Set();
      [party, ...(targetOrg ? partiesRows.filter((p) => backendServices.normalizeOrganiserName(p[1]) === targetOrg) : [])].forEach((p) => {
        const pid = String(p[0] || "");
        if (seenSheetIds.has(pid) || backendServices.isClosedFinanceParty(p)) return;
        seenSheetIds.add(pid);
        if (String(p[4] || "").replace(/^'/, "").trim()) {
          clearedContactParties.push({ sheetName: String(p[1] || "").trim(), owner: String(p[2] || "").trim() });
        }
      });
    }

    if (hasLiving) party[3] = cleanLiving;
    if (hasContact) party[4] = cleanContact;
    if (hasEmail) party[5] = cleanEmailVal;
    if (hasComm) party[pc.commissionPct] = cleanComm;

    if (removeChit) {
      party[7] = "";
      if (pc.totalChitTerms >= 0) party[pc.totalChitTerms] = "";
      party[pc.commissionPct] = "";
    }
    if (removeInterest) {
      party[6] = "";
    }

    if ((hasLiving || hasContact || hasEmail || (hasComm && !removeChit && String(party[7] || "").toUpperCase() === "FALSE")) && targetOrg) {
      partiesRows.forEach((p) => {
        if (backendServices.normalizeOrganiserName(p[1]) === targetOrg) {
          const mpc = backendServices.partyCols(p);
          if (hasLiving) p[3] = cleanLiving;
          if (hasContact) p[4] = cleanContact;
          if (hasEmail) p[5] = cleanEmailVal;
          if (hasComm && !removeChit && String(party[7] || "").toUpperCase() === "FALSE" && String(p[7] || "").toUpperCase() === "FALSE") {
            p[mpc.commissionPct] = cleanComm;
          }
        }
      });
    }

    backendServices.writeFinTabRows(FIN_TABS.PARTIES, partiesRows);

    if (removeChit || removeInterest) {
      const partyId = String(party[0] || "");
      const allLedger = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER).rows.map((r) => r.slice());
      const partyMonths = allLedger.filter((r) => String(r[0] || "") === partyId).map((r) => {
        const next = r.slice();
        if (removeChit) { next[10] = ""; next[11] = ""; next[12] = ""; }
        if (removeInterest) { next[3] = ""; next[4] = ""; next[5] = ""; next[6] = ""; next[7] = ""; next[8] = "FALSE"; next[9] = ""; }
        return next;
      });
      const { rows: recalculated } = backendServices.recalcPartyLedger(party, partyMonths);
      const otherLedger = allLedger.filter((r) => String(r[0] || "") !== partyId);
      backendServices.writeFinTabRows(FIN_TABS.LEDGER, [...otherLedger, ...recalculated]);
    }

    if (hasComm || hasContact || hasEmail || removeChit) {
      backendServices.enqueueAsyncAppDetailNotification({ type: "refreshChitOverview" });
    }
    clearedContactParties.forEach((cp) => {
      backendServices.enqueueAsyncAppDetailNotification({
        type: "missingMobileTask",
        sheetName: cp.sheetName,
        owner: cp.owner
      });
    });

    return "Success - Data updated successfully";
  });
}

backendServices.editLedgerMonth = function editLedgerMonth(label) {
  return monthNames.find(m => m.toLowerCase() === String(label || "").trim().toLowerCase()) ||
    monthNames[Number(Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyyMM").slice(4)) - 1];
};

/**
* Applies monthly interest and chit row edits in MonthlyLedger and recalculates balances.
*/
backendServices.applySheetRowEdit = function applySheetRowEdit(partyRow, data) {
  const partyId = String(partyRow[0]);
  const allLedger = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER).rows.map((r) => r.slice());
  const partyMonths = backendServices.getPartyLedgerRows(partyId);
  if (!partyMonths.length) throw new Error("No ledger found for this record.");
  const yearStr = String(partyMonths[0][1]);

  let foundRow = false;
  let chitTerm = data[7];
  let isInterestClosed = false;
  let priorInterestSeries = null;

  const targetMonth = backendServices.editLedgerMonth(data[0]);

  const isOverridden = data[12] === true || data[12] === "true";
  const isRestoreFormula = data[12] === "restore_formula";

  for (let rowIndex = 0; rowIndex < partyMonths.length; rowIndex++) {
    const row = partyMonths[rowIndex];
    const isPrevRowEmpty = rowIndex > 0 && !partyMonths[rowIndex - 1][3] && backendServices.finNumOrBlank(partyMonths[rowIndex - 1][4]) === "";

    if (String(row[2] || "").trim().toLowerCase() === targetMonth.toLowerCase() || foundRow) {
      let txFormatted = "";
      if (data[1]) {
        const d = new Date(Date.parse(data[1]));
        txFormatted = !isNaN(d.getTime()) ? Utilities.formatDate(d, "Asia/Kolkata", "yyyy-MM-dd") : String(data[1]);
      }
      const previous = row.slice(3, 6).map(value => String(value ?? ""));
      if (!foundRow) priorInterestSeries = previous;
      const isEmptyInterest = previous.every(value => !value);
      const belongsToEditedSeries = priorInterestSeries.some(Boolean) && previous.every((value, index) => value === priorInterestSeries[index]);
      const isClearingInterest = priorInterestSeries.some(Boolean) && !txFormatted &&
        (data[2] === "" || data[2] === null || data[2] === undefined) &&
        (data[3] === "" || data[3] === null || data[3] === undefined);
      const updatesInterest = !foundRow || (txFormatted && data[2] !== "" && data[3] !== "") || (isClearingInterest && belongsToEditedSeries);
      if (updatesInterest) {
        row[3] = txFormatted;
        row[4] = data[2] ?? "";
        row[5] = data[3] ?? "";
      }

      if (chitTerm) {
        const pc = backendServices.partyCols(partyRow);
        const totalTerms = Math.max(1, Number(pc.totalChitTerms >= 0 ? partyRow[pc.totalChitTerms] : 20) || 20);
        row[10] = chitTerm++;
        if (chitTerm > totalTerms) chitTerm = 1;
        row[11] = data[8] || "";
        if (!foundRow) row[12] = data[9] ?? "";
      } else {
        row[10] = row[11] = row[12] = "";
      }

      const isJan = rowIndex === 0;
      if (!foundRow) {
        if (isRestoreFormula && !isJan) {
          row[8] = "FALSE";
        } else if (isOverridden) {
          row[8] = "TRUE";
          row[7] = (data[5] !== undefined && data[5] !== "") ? Number(data[5]) : "";
        } else if (isJan || isPrevRowEmpty) {
          row[8] = "TRUE";
          row[7] = (data[5] !== undefined && data[5] !== "") ? Number(data[5]) : "";
        }

        if (data[6] !== undefined && data[6] !== "" && data[6] !== null) {
          row[9] = Number(data[6]);
        } else if (!foundRow && (data[6] === "" || data[6] === null)) {
          row[9] = "";
        }
      } else if (!isJan && !isPrevRowEmpty) {
        row[8] = "FALSE";
      }

      if (!foundRow) {
        const hasPrincipalClosed = row[9] !== "" && row[4] !== "" && Number(row[4]) > 0 && Number(row[9]) >= Number(row[4]);
        isInterestClosed = hasPrincipalClosed;
      } else if (isInterestClosed && (belongsToEditedSeries || (txFormatted && previous[0] === txFormatted))) {
        row[3] = "";
        row[4] = "";
        row[5] = "";
      }

      foundRow = true;
    }
  }

  const { rows: recalculated } = backendServices.recalcPartyLedger(partyRow, partyMonths);
  const otherRows = allLedger.filter((r) => !(String(r[0]) === partyId && String(r[1]) === yearStr));
  backendServices.writeFinTabRows(FIN_TABS.LEDGER, [...otherRows, ...recalculated]);

  const hasAnyChit = recalculated.some((r) =>
    (r[10] !== "" && r[10] !== null && r[10] !== undefined) ||
    (r[11] !== "" && r[11] !== null && r[11] !== undefined) ||
    (r[12] !== "" && r[12] !== null && r[12] !== undefined)
  );
  const hasAnyInterest = recalculated.some((r) =>
    (r[4] !== "" && r[4] !== null && r[4] !== undefined) ||
    (r[5] !== "" && r[5] !== null && r[5] !== undefined)
  );
  const pc = backendServices.partyCols(partyRow);
  const hadChitMeta = String(partyRow[7] || "").trim() !== "" ||
    (pc.totalChitTerms >= 0 && String(partyRow[pc.totalChitTerms] || "").trim() !== "") ||
    String(partyRow[pc.commissionPct] || "").trim() !== "";
  const hadInterestMeta = String(partyRow[6] || "").trim() !== "";
  if ((!hasAnyChit && hadChitMeta) || (!hasAnyInterest && hadInterestMeta)) {
    const allParties = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map((r) => r.slice());
    const pTarget = allParties.find((p) => String(p[0] || "") === partyId);
    if (pTarget) {
      const ppc = backendServices.partyCols(pTarget);
      if (!hasAnyChit) {
        pTarget[7] = "";
        if (ppc.totalChitTerms >= 0) pTarget[ppc.totalChitTerms] = "";
        pTarget[ppc.commissionPct] = "";
      }
      if (!hasAnyInterest) {
        pTarget[6] = "";
      }
      backendServices.writeFinTabRows(FIN_TABS.PARTIES, allParties);
    }
  }

  return isInterestClosed;
};

/**
* Saves edited monthly interest/chit data on an authorized finance party under script lock.
*/
function saveEditedData(sheetName, rowData, authToken, expectedSnapshot = null) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ message: "Error - Unauthorized: Valid session required." });

  const cleanSheetName = String(sheetName || "").trim();
  if (!cleanSheetName || SYSTEM_SHEET_NAMES.includes(cleanSheetName.toLowerCase())) {
    return JSON.stringify({ message: "Error - Invalid or protected record." });
  }

  const data = JSON.parse(rowData);

  try {
    return withScriptLock(() => {
      const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map((r) => r.slice());
      const party = partiesRows.find((p) => String(p[1] || "").trim().toLowerCase() === cleanSheetName.toLowerCase());
      if (!party) {
        return JSON.stringify({ message: "Error - Record '" + cleanSheetName + "' not found" });
      }
      if (!canCallerAccessRecord(String(party[2] || "").trim(), session.email)) {
        return JSON.stringify({ message: "Error - Unauthorized to edit this record." });
      }

      if (backendServices.isClosedFinanceParty(party)) {
        return JSON.stringify({ message: "Error - Closed records cannot be edited." });
      }
      const prev = typeof expectedSnapshot === "string" ? JSON.parse(expectedSnapshot) : expectedSnapshot;
      backendServices.readDecryptedFinTab(FIN_TABS.LEDGER, null, true);
      if (Array.isArray(prev) && prev.length >= 10) {
        const targetMonth = backendServices.editLedgerMonth(data[0]);
        const liveRow = backendServices.getPartyLedgerRows(party[0])[monthNames.indexOf(targetMonth)];
        const live = liveRow && backendServices.toFinanceMonthGridRow(liveRow);
        const normalize = (v, i) => i === 1 ? String(v ?? "").trim() : backendServices.finNumOrBlank(v);
        if (!live || [1, 2, 3, 6, 7, 8, 9].some(i => normalize(live[i], i) !== normalize(prev[i], i))) {
          return JSON.stringify({
            conflict: true,
            message: "The record changed. Your edit was not saved. Refreshing the latest values.",
            sheetData: getSheetData(cleanSheetName, authToken, true)
          });
        }
      }
      const editedTerm = Number(data[7]);
      const editedAmt = (data[9] !== undefined && data[9] !== "" && !isNaN(Number(data[9]))) ? Number(data[9]) : "";
      if (editedTerm >= 1) {
        const pcMax = backendServices.partyCols(party);
        const effectiveMaxTerms = Number(data[14] || (pcMax.totalChitTerms >= 0 ? party[pcMax.totalChitTerms] : 0) || 0);
        if (effectiveMaxTerms > 0 && editedTerm > effectiveMaxTerms) {
          const msg = "Chit Term cannot exceed Total Chit Terms (" + effectiveMaxTerms + ").";
          return JSON.stringify({
            message: "Error - " + msg,
            fieldError: { field: "chitTerm", msg: msg }
          });
        }
      }
      if (String(party[7] || "").toUpperCase() === "FALSE" && editedTerm >= 1 && editedAmt !== "") {
        const targetOrg = backendServices.normalizeOrganiserName(party[1]);
        const targetVal = Number(data[8]) || 0;
        const pcEdit = backendServices.partyCols(party);
        const partyNaId = pcEdit.nonAuctionId >= 0 ? String(party[pcEdit.nonAuctionId] || "").trim() : "";
        const nonAucTab = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION);
        const nonAucRows = nonAucTab.rows;
        const naRow = (partyNaId && nonAucRows.find((r) => {
          const nc = backendServices.nonAucCols(r, nonAucTab.headers);
          return nc.id >= 0 && String(r[nc.id] || "").trim() === partyNaId;
        })) || (() => {
          const orgMatches = nonAucRows.filter((r) => {
            const nc = backendServices.nonAucCols(r, nonAucTab.headers);
            return backendServices.normalizeOrganiserName(r[nc.organiser]) === targetOrg;
          });
          return (orgMatches.length > 1 && targetVal > 0)
            ? (orgMatches.find((r) => {
                const nc = backendServices.nonAucCols(r, nonAucTab.headers);
                return Number(r[nc.chitValue]) === targetVal;
              }) || orgMatches[0])
            : orgMatches[0];
        })();
        if (naRow) {
          const nc = backendServices.nonAucCols(naRow, nonAucTab.headers);
          const expectedAmt = naRow[nc.termOffset + (editedTerm - 1)];
          if (expectedAmt !== "" && expectedAmt !== undefined && expectedAmt !== null && Number(expectedAmt) !== Number(editedAmt)) {
            const msg = "Chit Amount does not match Non-Auction Chit Summary (₹" + expectedAmt + "). Please update it in Non-Auction Chit Summary.";
            return JSON.stringify({
              message: "Error - " + msg,
              fieldError: { field: "chitAmount", msg: msg }
            });
          }
        }
      }

      let partiesDirty = false;
      if (data[2] && data[3] && data[13]) {
        const interestType = sanitizeSheetInput(String(data[13]).trim());
        if (interestType !== party[6]) {
          party[6] = interestType;
          partiesDirty = true;
        }
      }
      if (data[7] && data[8] && String(party[7] || "").trim() === "" && data[14] && data[15] !== undefined && data[15] !== "") {
        const pc = backendServices.partyCols(party);
        const totalTermsNum = Math.max(1, Math.floor(Number(data[14]) || 20));
        const commPctNum = Number(data[15]) || 0;
        const isAucStr = (data[16] === false || String(data[16] || "").trim().toLowerCase() === "false" || String(data[16] || "").trim().toLowerCase() === "no") ? "FALSE" : "TRUE";
        party[7] = isAucStr;
        if (pc.totalChitTerms >= 0) party[pc.totalChitTerms] = totalTermsNum;
        party[pc.commissionPct] = commPctNum;
        if (isAucStr === "FALSE" && pc.nonAuctionId >= 0) {
          const reqNaId = String(data[17] || "").trim();
          const naTab = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION);
          const naRows = naTab.rows.map((r) => r.slice());
          if (reqNaId === "__NEW__") {
            const orgName = backendServices.normalizeOrganiserName(party[1]) || String(party[1] || "").split("-")[0].trim();
            const newNaId = backendServices.generateNonAuctionId(orgName, totalTermsNum, Number(data[8]) || 0, naRows, naTab.headers);
            const termAmounts = Array.isArray(data[18]) ? data[18] : [];
            const termCells = [];
            for (let t = 0; t < Math.max(20, totalTermsNum); t++) {
              const tv = termAmounts[t];
              termCells.push(tv !== "" && tv !== null && tv !== undefined && !isNaN(Number(tv)) ? Number(tv) : "");
            }
            naRows.push([newNaId, orgName, Number(data[8]) || 0, ...termCells]);
            backendServices.writeFinTabRows(FIN_TABS.NON_AUCTION, naRows);
            backendServices.saveNonAuctionMetaEntry(newNaId, {
              commissionPercentage: commPctNum,
              contactNumber: String(party[4] || "").trim(),
              email: String(party[5] || "").trim().toLowerCase()
            });
            party[pc.nonAuctionId] = newNaId;
            if ((data[9] === "" || data[9] === undefined || data[9] === null) && termCells[editedTerm - 1] !== "") {
              data[9] = termCells[editedTerm - 1];
            }
          } else if (reqNaId) {
            party[pc.nonAuctionId] = reqNaId;
          }
        }
        partiesDirty = true;
      }
      if (partiesDirty) {
        backendServices.writeFinTabRows(FIN_TABS.PARTIES, partiesRows);
      }
      const isInterestClosed = backendServices.applySheetRowEdit(party, data);
      if (isInterestClosed) backendServices.sendMailToCloseSheets(party[1]);

      const ownerClean = extractCleanEmail(party[2]) || String(party[2] || "").trim().toLowerCase();
      if (editedTerm >= 1 || partiesDirty || (Array.isArray(prev) && Number(prev[7]) >= 1)) {
        backendServices.refreshChitOverview(ownerClean ? new Set([ownerClean]) : null);
      }

      return JSON.stringify({
        message: "Success - Data saved successfully",
        sheetData: getSheetData(cleanSheetName, authToken, true),
      });
    });
  } catch (e) {
    return JSON.stringify({
      message: "Error - Error occurred while saving data: " + e,
    });
  }
}

/**
* Updates auction chit overview values for privileged administrators/managers.
*/
function updateChitSummary(data) {
  try {
    const payload = JSON.parse(data);
    const session = requireAuthSession(payload, { requirePrivileged: true });
    if (!session) return "Error - Unauthorized: Manager session required.";

    return withScriptLock(() => {
      const col = Number(payload.sheetCol);
      if (!col || col < 2) return "Error - Invalid column index";

      const ov = backendServices.buildChitOverviewMatrix();
      const targetOvRow = ov.chitRows && ov.chitRows[col - 2] ? ov.chitRows[col - 2] : null;
      const chitRows = backendServices.readDecryptedFinTab(FIN_TABS.CHIT).rows.map((r) => r.slice());
      let chitIdx = col - 2;
      if (targetOvRow) {
        const targetPid = String(targetOvRow[0] || "").trim();
        const targetName = String(targetOvRow[1] || "").trim().toLowerCase();
        const matchedIdx = chitRows.findIndex((r) => (targetPid && String(r[0] || "").trim() === targetPid) || (targetName && String(r[1] || "").trim().toLowerCase() === targetName));
        if (matchedIdx >= 0) chitIdx = matchedIdx;
      }
      if (chitIdx < 0 || chitIdx >= chitRows.length) return "Error - Invalid column index";
      while (chitRows[chitIdx].length < 23) chitRows[chitIdx].push("");

      const partyId = String(chitRows[chitIdx][0] || "").trim();
      const sheetName = String(chitRows[chitIdx][1] || "").trim();
      const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.filter((p) => !backendServices.isClosedFinanceParty(p));
      const party = partiesRows.find((p) => (partyId && String(p[0] || "") === partyId) || String(p[1] || "").trim().toLowerCase() === sheetName.toLowerCase());
      const isNonAuctionParty = Boolean(party && String(party[7] || "").toUpperCase() === "FALSE");
      let nonAucTab = null;
      let nonAucRows = null;
      let naRow = null;
      if (isNonAuctionParty) {
        const ppc = backendServices.partyCols(party);
        const pNaId = ppc.nonAuctionId >= 0 ? String(party[ppc.nonAuctionId] || "").trim() : "";
        const targetOrg = backendServices.normalizeOrganiserName(party[1]);
        nonAucTab = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION);
        nonAucRows = nonAucTab.rows.map((r) => r.slice());
        naRow = (pNaId && nonAucRows.find((r) => {
          const nc = backendServices.nonAucCols(r, nonAucTab.headers);
          return nc.id >= 0 && String(r[nc.id] || "").trim() === pNaId;
        })) || nonAucRows.find((r) => {
          const nc = backendServices.nonAucCols(r, nonAucTab.headers);
          return backendServices.normalizeOrganiserName(r[nc.organiser]) === targetOrg;
        });
      }
      const updatedTerms = new Map();
      let nonAucMismatchError = "";
      if (Array.isArray(payload.cellUpdates)) {
        payload.cellUpdates.forEach((u) => {
          if (nonAucMismatchError) return;
          const r = Number(u.row);
          if (r >= 8 && r <= 27) {
            const bg = String((ov.backgrounds[r - 1] && ov.backgrounds[r - 1][col - 1]) || "").toLowerCase();
            if (bg === "#ee82ee") return;
            const term = r - 7;
            const val = Number(u.value) || 0;
            if (isNonAuctionParty && naRow) {
              const nc = backendServices.nonAucCols(naRow, nonAucTab.headers);
              const rawExpected = naRow[nc.termOffset + (term - 1)];
              if (rawExpected !== "" && rawExpected !== null && rawExpected !== undefined && !isNaN(Number(rawExpected)) && Number(val) !== Number(rawExpected)) {
                nonAucMismatchError = "Error - Non-Auction Chit Term " + term + " must match the Non-Auction schedule amount (" + Number(rawExpected) + "). Edit the Non-Auction Chit schedule instead.";
                return;
              }
            }
            chitRows[chitIdx][3 + (term - 1)] = val;
            updatedTerms.set(term, val);
          }
        });
      }
      if (nonAucMismatchError) return nonAucMismatchError;

      backendServices.writeFinTabRows(FIN_TABS.CHIT, chitRows);

      if (updatedTerms.size > 0 && isNonAuctionParty && naRow) {
          const nc = backendServices.nonAucCols(naRow, nonAucTab.headers);
          while (naRow.length < nc.termOffset + 20) naRow.push("");
          updatedTerms.forEach((val, term) => {
            naRow[nc.termOffset + (term - 1)] = val;
          });
          backendServices.writeFinTabRows(FIN_TABS.NON_AUCTION, nonAucRows);
      }

      return "Success - Chit summary updated successfully";
    });
  } catch (e) {
    return "Error - Failed to update chit summary: " + e;
  }
}

/**
* Creates a new finance sheet from template and registers optional chit overview terms.
*/
function createNewSheet(inputData) {
  const newSheetData = JSON.parse(inputData);
  const session = requireAuthSession(newSheetData);
  if (!session) return "Error - Unauthorized: Valid session required.";

  const organiserName = sanitizeSheetInput(String(newSheetData.buyer_OrganiserDetails.name || "").trim());
  if (!organiserName || SYSTEM_SHEET_NAMES.includes(organiserName.toLowerCase())) {
    return "Error - Invalid organiser or record name.";
  }
  const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
  const ownerName = isPrivileged ? sanitizeSheetInput(newSheetData.owner || session.email) : session.email;
  const transactionDate = new Date(newSheetData.date);

  try {
    return withScriptLock(() => {
      const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map((r) => r.slice());
      const targetOrg = backendServices.normalizeOrganiserName(organiserName);
      const matchingParties = partiesRows.filter(
        (p) => backendServices.normalizeOrganiserName(p[1]) === targetOrg
      );

      const sheetSuffix = matchingParties.length ? ` - ${matchingParties.length + 1}` : " - 1";
      const newSheetName = organiserName.charAt(0).toUpperCase() + organiserName.slice(1) + sheetSuffix;

      let resolvedLiving = sanitizeSheetInput(String(newSheetData.buyer_OrganiserDetails?.livingarea || "").trim());
      let resolvedContact = String(newSheetData.buyer_OrganiserDetails?.contactnumber || "").trim();
      let resolvedEmail = sanitizeSheetInput(String(newSheetData.buyer_OrganiserDetails?.email || "").trim().toLowerCase());

      if (matchingParties.length > 0) {
        if (resolvedLiving) {
          matchingParties.forEach((mp) => { mp[3] = resolvedLiving; });
        } else {
          const existing = matchingParties.find((mp) => String(mp[3] || "").trim() !== "");
          if (existing) resolvedLiving = String(existing[3]).trim();
        }
        if (resolvedContact) {
          matchingParties.forEach((mp) => { mp[4] = resolvedContact; });
        } else {
          const existing = matchingParties.find((mp) => String(mp[4] || "").trim() !== "");
          if (existing) resolvedContact = String(existing[4]).trim();
        }
        if (resolvedEmail) {
          matchingParties.forEach((mp) => { mp[5] = resolvedEmail; });
        } else {
          const existing = matchingParties.find((mp) => String(mp[5] || "").trim() !== "");
          if (existing) resolvedEmail = String(existing[5]).trim().toLowerCase();
        }
      }

      const maxNum = partiesRows.reduce((m, p) => {
        const n = parseInt(String(p[0] || "").replace(/\D+/g, ""), 10);
        return isNaN(n) ? m : Math.max(m, n);
      }, 0);
      const newPartyId = "P" + String(maxNum + 1).padStart(3, "0");

      const yearNum = transactionDate.getFullYear();
      const livingArea = resolvedLiving;
      const interestType = ("interestDetails" in newSheetData) ? sanitizeSheetInput(newSheetData.interestDetails.interesttype || "") : "";
      const isAuctionStr = ("chitDetails" in newSheetData)
        ? (!newSheetData.chitDetails.hasOwnProperty("chitTermAmount") ? "TRUE" : "FALSE")
        : "";
      const totalTerms = ("chitDetails" in newSheetData) ? (Number(newSheetData.chitDetails.chitduration) || 0) : "";
      if ("chitDetails" in newSheetData && (!Number.isFinite(totalTerms) || totalTerms <= 0)) {
        return "Error - Total Chit Terms must be greater than 0.";
      }
      const commPct = ("chitDetails" in newSheetData) ? (Number(newSheetData.chitDetails.chitcommissionpercentage) || 0) : "";
      const descriptionVal = sanitizeSheetInput(String(newSheetData.buyer_OrganiserDetails?.description || newSheetData.description || "").trim().slice(0, 500));

      let nonAuctionIdVal = "";
      if ("chitDetails" in newSheetData && "chitTermAmount" in newSheetData.chitDetails) {
        const nonAucTab = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION);
        const nonAucRows = nonAucTab.rows.map((r) => r.slice());
        const chitValues = newSheetData.chitDetails.chitTermAmount || [];
        const termCount = Math.max(20, totalTerms || 0, chitValues.length);
        const paddedTerms = Array.from({ length: termCount }, (_, idx) => chitValues[idx] !== undefined ? chitValues[idx] : "");
        const requestedNaId = String(newSheetData.chitDetails.nonAuctionId || "").trim();
        let existingIdx = -1;
        if (requestedNaId && requestedNaId !== "__NEW__") {
          existingIdx = nonAucRows.findIndex((r) => {
            const nc = backendServices.nonAucCols(r, nonAucTab.headers);
            return nc.id >= 0 && String(r[nc.id] || "").trim() === requestedNaId;
          });
        }
        if (existingIdx !== -1) {
          const nc = backendServices.nonAucCols(nonAucRows[existingIdx], nonAucTab.headers);
          nonAuctionIdVal = nc.id >= 0 ? String(nonAucRows[existingIdx][nc.id] || "").trim() : requestedNaId;
        } else {
          nonAuctionIdVal = backendServices.generateNonAuctionId(organiserName, totalTerms || termCount, newSheetData.chitDetails.chittype, nonAucRows, nonAucTab.headers);
          nonAucRows.unshift([
            nonAuctionIdVal,
            organiserName,
            newSheetData.chitDetails.chittype,
            ...paddedTerms
          ]);
          backendServices.writeFinTabRows(FIN_TABS.NON_AUCTION, nonAucRows);
        }
      }

      const newPartyRow = [
        newPartyId,
        newSheetName,
        ownerName,
        livingArea,
        resolvedContact,
        resolvedEmail,
        interestType,
        isAuctionStr,
        totalTerms,
        commPct,
        descriptionVal,
        "Active",
        "",
        "FALSE",
        nonAuctionIdVal
      ];
      partiesRows.push(newPartyRow);
      partiesRows.sort((a, b) => String(a[1] || "").localeCompare(String(b[1] || "")));
      backendServices.writeFinTabRows(FIN_TABS.PARTIES, partiesRows);

      const startMonthIdx = transactionDate.getMonth();
      const txFormatted = Utilities.formatDate(transactionDate, tz, "yyyy-MM-dd");
      let chitTerm = 1;
      let prevBalSet = false;
      const newLedgerRows = [];

      for (let i = 0; i < 12; i++) {
        let tx = "", princ = "", rate = "", prevBal = "", cTerm = "", cType = "", isManual = "FALSE";
        if (i >= startMonthIdx) {
          if ("interestDetails" in newSheetData) {
            tx = txFormatted;
            princ = newSheetData.interestDetails.principal;
            rate = newSheetData.interestDetails.interest;
            if (newSheetData.interestDetails.previousbalance && !prevBalSet) {
              prevBal = newSheetData.interestDetails.previousbalance;
              isManual = "TRUE";
              prevBalSet = true;
            }
          }
          if ("chitDetails" in newSheetData) {
            if (chitTerm > newSheetData.chitDetails.chitduration) chitTerm = 1;
            cTerm = chitTerm++;
            cType = newSheetData.chitDetails.chittype;
          }
        }
        newLedgerRows.push([
          newPartyId, String(yearNum), monthNames[i], tx, princ, rate, "", prevBal, isManual, "", cTerm, cType, "", ""
        ]);
      }

      const { rows: calcLedger } = backendServices.recalcPartyLedger(newPartyRow, newLedgerRows);
      const existingLedger = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER).rows.map((r) => r.slice());
      backendServices.writeFinTabRows(FIN_TABS.LEDGER, [...existingLedger, ...calcLedger]);

      if ("chitDetails" in newSheetData) {
        backendServices.enqueueAsyncAppDetailNotification({ type: "refreshChitOverview" });
      }
      if (!String(resolvedContact || "").replace(/^'/, "").trim()) {
        backendServices.enqueueAsyncAppDetailNotification({
          type: "missingMobileTask",
          sheetName: newSheetName,
          owner: ownerName
        });
      }

      return {
        message: "Success - Data inserted successfully",
        sheetName: newSheetName,
      };
    });
  } catch (e) {
    return "Error - The following error occurred when saving the data: " + e;
  }
}

/**
* Deletes an empty Non-Auction Chit Summary column (where Chits Count is empty) for privileged administrators/managers.
*/
function deleteNonAuctionChitColumn(organiser, chitValue, authToken, nonAuctionId) {
  const session = requireAuthSession(authToken);
  if (!session) return "Error - Unauthorized";
  if (session.roleLower !== "admin" && session.roleLower !== "manager") {
    return "Error - Unauthorized. Only Managers can delete Non-Auction Chit columns.";
  }
  const cleanOrg = backendServices.normalizeOrganiserName(organiser);
  const targetVal = Number(chitValue) || 0;
  const targetNaId = String(nonAuctionId || "").trim();
  if (!cleanOrg && !targetNaId) return "Error - Invalid organiser.";

  const lock = LockService.getScriptLock();
  lock.waitLock(30000);
  try {
    const matrix = backendServices.buildNonAuctionMatrix();
    const orgRow = matrix[0] || [];
    const idRow = matrix[1] || [];
    const valRow = matrix[2] || [];
    const countRow = matrix[7] || [];
    const matchCol = orgRow.findIndex((orgCell, idx) => {
      if (idx <= 0) return false;
      if (targetNaId && String(idRow[idx] || "").trim() === targetNaId) return true;
      return !targetNaId && backendServices.normalizeOrganiserName(orgCell) === cleanOrg && (Number(valRow[idx]) || 0) === targetVal;
    });
    if (matchCol !== -1 && String(countRow[matchCol] ?? "").trim() !== "") {
      return "Error - Cannot delete a Non-Auction Chit column that has active chits.";
    }

    const nonAucTab = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION);
    const nonAucRows = nonAucTab.rows;
    const retained = nonAucRows.filter((r) => {
      const nc = backendServices.nonAucCols(r, nonAucTab.headers);
      if (targetNaId && nc.id >= 0 && String(r[nc.id] || "").trim()) {
        return String(r[nc.id] || "").trim() !== targetNaId;
      }
      return !(backendServices.normalizeOrganiserName(r[nc.organiser]) === cleanOrg && (backendServices.finNumOrBlank(r[nc.chitValue]) || 0) === targetVal);
    });
    if (retained.length === nonAucRows.length) {
      return "Error - Matching Non-Auction Chit column not found.";
    }
    backendServices.writeFinTabRows(FIN_TABS.NON_AUCTION, retained);
    invalidateSummaryCache_();
    return "Success - Non-Auction Chit column deleted successfully.";
  } catch (e) {
    return "Error - Failed to delete Non-Auction Chit column: " + (e.message || e);
  } finally {
    lock.releaseLock();
  }
}

/**
* Updates non-auction chit overview monthly terms for privileged administrators/managers.
*/
function updateNonAuctionChit(data) {
  try {
    const payload = JSON.parse(data);
    const session = requireAuthSession(payload);
    if (!session) return "Error - Unauthorized: Valid session required.";

    return withScriptLock(() => {
      const col = Number(payload.sheetCol);
      if (!col || col < 2) return "Error - Invalid column index";

      const nonAucTab = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION);
      const nonAucRows = nonAucTab.rows.map((r) => r.slice());
      const suppliedNaId = String(payload.nonAuctionId || "").trim();
      const suppliedOrganiser = String(payload.organiser || "").trim().toLowerCase();
      let rowIdx = -1;
      if (suppliedNaId) {
        rowIdx = nonAucRows.findIndex((row) => {
          const nc = backendServices.nonAucCols(row, nonAucTab.headers);
          return nc.id >= 0 && String(row[nc.id] || "").trim() === suppliedNaId;
        });
      }
      if (rowIdx === -1 && suppliedOrganiser) {
        const matches = nonAucRows.map((row, index) => ({ row, index })).filter(item => {
          const nc = backendServices.nonAucCols(item.row, nonAucTab.headers);
          return String(item.row[nc.organiser] || "").trim().toLowerCase() === suppliedOrganiser && Number(item.row[nc.chitValue]) === Number(payload.originalChitValue);
        });
        rowIdx = matches.length === 1 ? matches[0].index : -1;
      } else if (rowIdx === -1 && !suppliedOrganiser && session.roleLower === "admin") {
        rowIdx = col - 2;
      }
      if (rowIdx < 0 || rowIdx >= nonAucRows.length) return "Error - This chit changed. Refresh the overview before editing.";
      const targetRow = nonAucRows[rowIdx];
      const nc = backendServices.nonAucCols(targetRow, nonAucTab.headers);
      while (targetRow.length < nc.termOffset + 20) targetRow.push("");

      const targetNaId = nc.id >= 0 ? String(targetRow[nc.id] || "").trim() : "";
      const organiserName = String(targetRow[nc.organiser] || "").trim();
      const targetOrg = backendServices.normalizeOrganiserName(organiserName);
      const currentChitVal = Number(targetRow[nc.chitValue]) || 0;
      const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map(r => r.slice());
      const allLedgerSnapshot = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER).rows;
      const sameOrgColCount = nonAucRows.filter(r => {
        const rnc = backendServices.nonAucCols(r, nonAucTab.headers);
        return backendServices.normalizeOrganiserName(r[rnc.organiser]) === targetOrg;
      }).length;
      const partyChitValMap = new Map();
      allLedgerSnapshot.forEach(lr => {
        const pid = String(lr[0] || "");
        if (pid && !partyChitValMap.has(pid) && lr[11] !== "" && Number.isFinite(Number(lr[11]))) partyChitValMap.set(pid, Number(lr[11]));
      });
      const matchesChit = party => {
        if (String(party[7] || "").toUpperCase() !== "FALSE") return false;
        const ppc = backendServices.partyCols(party);
        const pNaId = ppc.nonAuctionId >= 0 ? String(party[ppc.nonAuctionId] || "").trim() : "";
        if (targetNaId && pNaId) return pNaId === targetNaId;
        const value = partyChitValMap.get(String(party[0] || ""));
        return sameOrgColCount <= 1 || currentChitVal <= 0 || value === undefined || value === currentChitVal;
      };
      const writesSharedContact = "contactNumber" in payload || "email" in payload;
      const linkedParties = partiesRows.filter(p => backendServices.normalizeOrganiserName(p[1]) === targetOrg && (writesSharedContact || matchesChit(p)));
      const isPriv = session.roleLower === "admin" || session.roleLower === "manager";
      if (session.roleLower !== "admin" && (!targetOrg || (!isPriv && !linkedParties.length) || linkedParties.some(p => !canCallerAccessRecord(p[2], session.email)))) {
        return "Error - This chit is shared with records outside your access.";
      }
      const hasChitValue = "chitValue" in payload && payload.chitValue !== undefined;
      if (hasChitValue) {
        targetRow[nc.chitValue] = Number(payload.chitValue) || 0;
      }

      const hasTotalTerms = "totalChitTerms" in payload && payload.totalChitTerms !== undefined;
      const nextTotalTerms = hasTotalTerms ? Math.floor(Number(payload.totalChitTerms)) : 0;
      if (hasTotalTerms && (!Number.isFinite(nextTotalTerms) || nextTotalTerms <= 0)) {
        return "Error - Total Chit Terms must be greater than 0.";
      }

      const updatedTerms = new Map();
      if (Array.isArray(payload.cellUpdates)) {
        payload.cellUpdates.forEach((u) => {
          const term = Number(u.term) > 0 ? Number(u.term) : (Number(u.row) - 7);
          if (term >= 1) {
            const val = Number(u.value) || 0;
            while (targetRow.length < nc.termOffset + term) targetRow.push("");
            targetRow[nc.termOffset + (term - 1)] = val;
            updatedTerms.set(term, val);
          }
        });
      }

      const hasComm = "commissionPercentage" in payload && payload.commissionPercentage !== undefined;
      const hasContact = "contactNumber" in payload && payload.contactNumber !== undefined;
      const hasEmail = "email" in payload && payload.email !== undefined;
      let partiesChanged = false;
      const matchingNonAuctionParties = [];

      if (targetOrg) {
        partiesRows.forEach((p) => {
          if (backendServices.normalizeOrganiserName(p[1]) !== targetOrg) return;
          if (!backendServices.isClosedFinanceParty(p) && matchesChit(p)) matchingNonAuctionParties.push(p);
        });
      }

      let prevTotalTerms = Number(payload.prevTotalTerms) || 0;
      if (!prevTotalTerms && matchingNonAuctionParties.length > 0) {
        const sp = matchingNonAuctionParties[0];
        const spc = backendServices.partyCols(sp);
        if (spc.totalChitTerms >= 0 && Number(sp[spc.totalChitTerms]) > 0) prevTotalTerms = Number(sp[spc.totalChitTerms]);
      }
      if (!prevTotalTerms) {
        for (let idx = nc.termOffset; idx < targetRow.length; idx++) {
          if (targetRow[idx] !== "" && targetRow[idx] !== null && targetRow[idx] !== undefined) prevTotalTerms = idx - nc.termOffset + 1;
        }
        if (!prevTotalTerms) prevTotalTerms = 20;
      }

      const monthOrderMap = new Map(monthNames.map((m, idx) => [m.toLowerCase(), idx]));
      let allLedger = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER).rows.map((r) => r.slice());
      if (hasTotalTerms && matchingNonAuctionParties.length > 0) {
        if (nextTotalTerms < prevTotalTerms) {
          const badSheets = [];
          const badTerms = new Set();
          matchingNonAuctionParties.forEach((p) => {
            const pid = String(p[0]);
            const pRows = allLedger.filter((lr) => String(lr[0]) === pid);
            let hasBad = false;
            pRows.forEach((lr) => {
              const t = Number(lr[10]);
              const amt = lr[12];
              if (t > nextTotalTerms && amt !== "" && amt !== null && amt !== undefined && Number(amt) > 0) {
                hasBad = true;
                badTerms.add(t);
              }
            });
            if (hasBad) badSheets.push(String(p[1] || pid));
          });
          if (badSheets.length > 0) {
            return `Error - Total Chit Terms: Remove chit amount for term(s) ${[...badTerms].sort((a, b) => a - b).join(", ")} in ${badSheets.join(", ")} before decreasing Total Chit Terms.`;
          }
        } else if (nextTotalTerms > prevTotalTerms) {
          const badSheets = [];
          const badTerms = new Set();
          matchingNonAuctionParties.forEach((p) => {
            const pid = String(p[0]);
            const pRows = allLedger.filter((lr) => String(lr[0]) === pid).sort((a, b) => {
              return (monthOrderMap.get(String(a[2] || "").trim().toLowerCase()) ?? 99) - (monthOrderMap.get(String(b[2] || "").trim().toLowerCase()) ?? 99);
            });
            let sawPrevMax = false;
            let hasBad = false;
            pRows.forEach((lr) => {
              const t = Number(lr[10]);
              if (t === prevTotalTerms) sawPrevMax = true;
              else if (sawPrevMax && t >= 1 && t <= (nextTotalTerms - prevTotalTerms)) {
                const amt = lr[12];
                if (amt !== "" && amt !== null && amt !== undefined && Number(amt) > 0) {
                  hasBad = true;
                  badTerms.add(t);
                }
              }
            });
            if (hasBad) badSheets.push(String(p[1] || pid));
          });
          if (badSheets.length > 0) {
            return `Error - Total Chit Terms: Remove chit amount for wrapped term(s) ${[...badTerms].sort((a, b) => a - b).join(", ")} in ${badSheets.join(", ")} before increasing Total Chit Terms.`;
          }
        }
      }

      if (hasTotalTerms) {
        for (let idx = nc.termOffset + nextTotalTerms; idx < targetRow.length; idx++) {
          targetRow[idx] = "";
        }
      }

      const metaPatch = {};
      if (hasComm) metaPatch.commissionPercentage = Number(payload.commissionPercentage) || 0;
      if (hasContact) metaPatch.contactNumber = String(payload.contactNumber || "").trim();
      if (hasEmail) metaPatch.email = sanitizeSheetInput(String(payload.email || "").trim().toLowerCase());
      const prevNaIdForMeta = nc.id >= 0 ? String(targetRow[nc.id] || "").trim() : "";
      const prevMetaContact = prevNaIdForMeta ? String(backendServices.getNonAuctionMetaMap()?.[prevNaIdForMeta]?.contactNumber || "").replace(/^'/, "").trim() : "";
      const clearedNaContactTasks = [];
      const nextNaContactTrimmed = hasContact ? String(payload.contactNumber || "").replace(/^'/, "").trim() : "";

      if (targetOrg) {
        let matchedAnyOrgParty = false;
        partiesRows.forEach((p) => {
          if (backendServices.normalizeOrganiserName(p[1]) !== targetOrg) return;
          matchedAnyOrgParty = true;
          if (hasContact) {
            const prevPContact = String(p[4] || "").replace(/^'/, "").trim();
            if (prevPContact && !nextNaContactTrimmed && !backendServices.isClosedFinanceParty(p)) {
              clearedNaContactTasks.push({ sheetName: String(p[1] || "").trim(), owner: String(p[2] || "").trim() });
            }
            p[4] = String(payload.contactNumber || "").trim();
            partiesChanged = true;
          }
          if (hasEmail) { p[5] = sanitizeSheetInput(String(payload.email || "").trim().toLowerCase()); partiesChanged = true; }
          if (matchesChit(p)) {
            const ppc = backendServices.partyCols(p);
            if (hasComm) { p[ppc.commissionPct] = Number(payload.commissionPercentage) || 0; partiesChanged = true; }
            if (hasTotalTerms && ppc.totalChitTerms >= 0) { p[ppc.totalChitTerms] = nextTotalTerms; partiesChanged = true; }
          }
        });
        if (hasContact && !matchedAnyOrgParty && prevMetaContact && !nextNaContactTrimmed) {
          clearedNaContactTasks.push({ sheetName: `${organiserName} (Non-Auction Chit Overview)`, owner: session.email });
        }
      }

      if ((hasChitValue || hasTotalTerms) && nc.id >= 0) {
        const oldNaId = String(targetRow[nc.id] || "").trim();
        const effVal = Number(targetRow[nc.chitValue]) || 0;
        const sampleP = matchingNonAuctionParties[0];
        const samplePc = sampleP ? backendServices.partyCols(sampleP) : null;
        const effTerms = hasTotalTerms
          ? nextTotalTerms
          : ((sampleP && samplePc && samplePc.totalChitTerms >= 0 && Number(sampleP[samplePc.totalChitTerms]) > 0)
            ? Number(sampleP[samplePc.totalChitTerms])
            : Math.max(1, targetRow.length - nc.termOffset));
        const otherRows = nonAucRows.filter((_, idx) => idx !== rowIdx);
        const newNaId = backendServices.generateNonAuctionId(organiserName, effTerms, effVal, otherRows, nonAucTab.headers);
        targetRow[nc.id] = newNaId;
        backendServices.enqueueAsyncAppDetailNotification({
          type: "syncNonAuctionId",
          oldId: oldNaId,
          newId: newNaId,
          organiser: organiserName,
          totalTerms: effTerms,
          chitValue: effVal
        });
      }

      const finalNaIdForMeta = nc.id >= 0 ? String(targetRow[nc.id] || "").trim() : "";
      if (finalNaIdForMeta && (finalNaIdForMeta !== prevNaIdForMeta || Object.keys(metaPatch).length > 0)) {
        backendServices.saveNonAuctionMetaEntry(finalNaIdForMeta, metaPatch, prevNaIdForMeta);
      }

      backendServices.writeFinTabRows(FIN_TABS.NON_AUCTION, nonAucRows);
      if (partiesChanged) backendServices.writeFinTabRows(FIN_TABS.PARTIES, partiesRows);
      clearedNaContactTasks.forEach((cp) => {
        backendServices.enqueueAsyncAppDetailNotification({
          type: "missingMobileTask",
          sheetName: cp.sheetName,
          owner: cp.owner
        });
      });

      if ((hasChitValue || hasTotalTerms || updatedTerms.size > 0) && matchingNonAuctionParties.length > 0) {
        const currMonthIdx = new Date().getMonth();
        const currMonthName = monthNames[currMonthIdx].toLowerCase();
        const currTermByParty = new Map();
        const visibleTermsByParty = new Map();
        const ledgerAmtByPartyTerm = new Map();

        if (hasChitValue || updatedTerms.size > 0 || hasTotalTerms) {
          let anyLedgerChanged = false;
          matchingNonAuctionParties.forEach((p) => {
            const pid = String(p[0]);
            const partyLedger = allLedger.filter((lr) => String(lr[0]) === pid).sort((a, b) => {
              return (monthOrderMap.get(String(a[2] || "").trim().toLowerCase()) ?? 99) - (monthOrderMap.get(String(b[2] || "").trim().toLowerCase()) ?? 99);
            });
            let pChanged = false;
            let sawPrevMax = false;
            let nextWrappedTerm = prevTotalTerms + 1;
            const visSet = new Set();
            const termAmtMap = new Map();

            partyLedger.forEach((lr) => {
              const rowMonthIdx = monthOrderMap.get(String(lr[2] || "").trim().toLowerCase());
              if (hasChitValue) {
                lr[11] = Number(payload.chitValue) || 0;
                pChanged = true;
              }
              let term = Number(lr[10]);
              if (hasTotalTerms) {
                if (nextTotalTerms < prevTotalTerms && term > nextTotalTerms && nextTotalTerms > 0) {
                  term = ((term - 1) % nextTotalTerms) + 1;
                  lr[10] = term;
                  const termCell = targetRow[nc.termOffset + (term - 1)];
                  if (termCell !== "" && termCell !== undefined && termCell !== null && rowMonthIdx !== undefined && rowMonthIdx <= currMonthIdx) {
                    if (rowMonthIdx < currMonthIdx || (lr[12] !== "" && lr[12] !== null && lr[12] !== undefined)) {
                      lr[12] = Number(termCell) || 0;
                    }
                  }
                  pChanged = true;
                } else if (nextTotalTerms > prevTotalTerms) {
                  if (term === prevTotalTerms) sawPrevMax = true;
                  else if (sawPrevMax && term >= 1 && nextWrappedTerm <= nextTotalTerms) {
                    term = nextWrappedTerm++;
                    lr[10] = term;
                    const termCell = targetRow[nc.termOffset + (term - 1)];
                    if (termCell !== "" && termCell !== undefined && termCell !== null && rowMonthIdx !== undefined && rowMonthIdx <= currMonthIdx) {
                      if (rowMonthIdx < currMonthIdx || (lr[12] !== "" && lr[12] !== null && lr[12] !== undefined)) {
                        lr[12] = Number(termCell) || 0;
                      }
                    }
                    pChanged = true;
                  }
                }
              }
              if (term >= 1) {
                visSet.add(term);
                if (String(lr[2] || "").trim().toLowerCase() === currMonthName) currTermByParty.set(pid, term);
              }
              if (updatedTerms.has(term) && rowMonthIdx !== undefined) {
                const nextAmt = Number(updatedTerms.get(term));
                if (rowMonthIdx < currMonthIdx) {
                  if (lr[12] !== nextAmt) {
                    lr[12] = nextAmt;
                    pChanged = true;
                  }
                } else if (rowMonthIdx === currMonthIdx) {
                  const hasFilled = lr[12] !== "" && lr[12] !== null && lr[12] !== undefined;
                  if (hasFilled && Number(lr[12]) !== nextAmt) {
                    lr[12] = nextAmt;
                    pChanged = true;
                  }
                }
              }
              if (term >= 1) {
                termAmtMap.set(term, lr[12]);
              }
            });
            visibleTermsByParty.set(pid, visSet);
            ledgerAmtByPartyTerm.set(pid, termAmtMap);
            if (pChanged) {
              const { rows: recalcRows } = backendServices.recalcPartyLedger(p, partyLedger);
              allLedger = [...allLedger.filter((lr) => String(lr[0]) !== pid), ...recalcRows];
              anyLedgerChanged = true;
            }
          });
          if (anyLedgerChanged) backendServices.writeFinTabRows(FIN_TABS.LEDGER, allLedger);
        }

        backendServices.enqueueAsyncAppDetailNotification({
          type: "syncChitSummaryFromNonAuction",
          parties: matchingNonAuctionParties.map((p) => ({ id: String(p[0]), name: String(p[1] || "") })),
          chitValue: hasChitValue ? (Number(payload.chitValue) || 0) : undefined,
          hasChitValue,
          hasTotalTerms,
          nextTotalTerms: hasTotalTerms ? nextTotalTerms : undefined,
          updatedTerms: Array.from(updatedTerms.entries()).map(([term, value]) => ({ term, value })),
          currTermByParty: Array.from(currTermByParty.entries()),
          visibleTermsByParty: Array.from(visibleTermsByParty.entries()).map(([pid, s]) => [pid, Array.from(s)]),
          ledgerAmtByPartyTerm: Array.from(ledgerAmtByPartyTerm.entries()).map(([pid, m]) => [pid, Array.from(m.entries())])
        });

        backendServices.enqueueAsyncAppDetailNotification({
          type: "nonAuctionUpdateEmail",
          organiser: organiserName,
          chitValue: Number(targetRow[nc.chitValue]) || 0,
          updatedTerms: Array.from(updatedTerms.entries()).map(([term, value]) => ({ term, value })),
          hasChitValue,
          hasComm,
          commissionPercentage: hasComm ? Number(payload.commissionPercentage) : undefined,
          hasTotalTerms,
          totalTerms: hasTotalTerms ? nextTotalTerms : undefined,
          actorEmail: session.email,
          partyOwners: matchingNonAuctionParties.map((p) => ({
            partyName: String(p[1] || organiserName),
            ownerEmail: extractCleanEmail(p[2]) || String(p[2] || "").trim().toLowerCase()
          }))
        });
      }

      return "Success - Non-auction chit updated successfully";
    });
  } catch (e) {
    return "Error - Failed to update non-auction chit: " + e;
  }
}

/**
* Adds a new Non-Auction Chit column/scheme directly from Non-Auction Chit Overview.
*/
function addNonAuctionChit(data) {
  try {
    const payload = JSON.parse(data);
    const session = requireAuthSession(payload, { requirePrivileged: true });
    if (!session) return "Error - Unauthorized: Manager session required.";

    const organiserName = sanitizeSheetInput(String(payload.organiser || "").trim());
    if (!organiserName || SYSTEM_SHEET_NAMES.includes(organiserName.toLowerCase())) {
      return "Error - Please enter a valid organiser name.";
    }
    const chitValue = Number(payload.chitValue);
    if (!Number.isFinite(chitValue) || chitValue < 10000) {
      return "Error - Chit value must be at least 10,000.";
    }
    const totalTerms = Math.floor(Number(payload.totalChitTerms));
    if (!Number.isFinite(totalTerms) || totalTerms < 1) {
      return "Error - Total Chit Terms must be greater than 0.";
    }

    return withScriptLock(() => {
      const nonAucTab = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION);
      const nonAucRows = nonAucTab.rows.map((r) => r.slice());
      const nonAuctionId = backendServices.generateNonAuctionId(organiserName, totalTerms, chitValue, nonAucRows, nonAucTab.headers);
      const terms = Array.isArray(payload.terms) ? payload.terms.slice(0, totalTerms).map((v) => Number(v) || 0) : [];
      while (terms.length < totalTerms) terms.push("");

      const newRow = [nonAuctionId, organiserName, chitValue, ...terms];
      nonAucRows.push(newRow);
      backendServices.writeFinTabRows(FIN_TABS.NON_AUCTION, nonAucRows);

      const hasComm = "commissionPercentage" in payload && payload.commissionPercentage !== undefined && payload.commissionPercentage !== "";
      const hasContact = "contactNumber" in payload && String(payload.contactNumber || "").trim() !== "";
      const hasEmail = "email" in payload && String(payload.email || "").trim() !== "";
      backendServices.saveNonAuctionMetaEntry(nonAuctionId, {
        ...(hasComm ? { commissionPercentage: Number(payload.commissionPercentage) || 0 } : {}),
        ...(hasContact ? { contactNumber: String(payload.contactNumber || "").trim() } : {}),
        ...(hasEmail ? { email: sanitizeSheetInput(String(payload.email || "").trim().toLowerCase()) } : {})
      });
      if (hasContact || hasEmail) {
        const targetOrg = backendServices.normalizeOrganiserName(organiserName);
        const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map((r) => r.slice());
        let pChanged = false;
        partiesRows.forEach((p) => {
          if (backendServices.normalizeOrganiserName(p[1]) === targetOrg) {
            if (hasContact) { p[4] = String(payload.contactNumber || "").trim(); pChanged = true; }
            if (hasEmail) { p[5] = sanitizeSheetInput(String(payload.email || "").trim().toLowerCase()); pChanged = true; }
          }
        });
        if (pChanged) backendServices.writeFinTabRows(FIN_TABS.PARTIES, partiesRows);
      } else {
        const targetOrg = backendServices.normalizeOrganiserName(organiserName);
        const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.filter((p) => !backendServices.isClosedFinanceParty(p));
        const matchingParties = partiesRows.filter((p) => backendServices.normalizeOrganiserName(p[1]) === targetOrg);
        if (matchingParties.length === 0) {
          backendServices.enqueueAsyncAppDetailNotification({
            type: "missingMobileTask",
            sheetName: `${organiserName} (Non-Auction Chit Overview)`,
            owner: session.email
          });
        }
      }

      return "Success - Non-auction chit added successfully";
    });
  } catch (e) {
    return "Error - Failed to add non-auction chit: " + e;
  }
}

/**
* Returns existing Non-Auction Chit schemes matching organiser and chit value for selection in New Finance.
*/
function getNonAuctionSchemes(columnName, value, totalTerms, authToken) {
  let resolvedToken = authToken;
  let resolvedTerms = Number(totalTerms) || 0;
  if (typeof totalTerms === "string" && authToken === undefined) {
    resolvedToken = totalTerms;
    resolvedTerms = 0;
  }
  if (!requireAuthSession(resolvedToken)) return JSON.stringify([]);
  const data = backendServices.buildNonAuctionMatrix();
  const targetOrg = backendServices.normalizeOrganiserName(columnName);
  const targetVal = Number(value) || 0;
  const schemes = [];
  const totalCols = (data[0] || []).length;
  for (let col = 1; col < totalCols; col++) {
    if (backendServices.normalizeOrganiserName(data[0][col]) === targetOrg &&
        (targetVal <= 0 || Number(data[2][col]) === targetVal) &&
        (resolvedTerms <= 0 || Number(data[4][col]) === resolvedTerms)) {
      schemes.push({
        nonAuctionId: String(data[1][col] || ""),
        organiser: String(data[0][col] || ""),
        chitValue: Number(data[2][col]) || 0,
        commissionPct: Number(data[3][col]) || 0,
        totalTerms: Number(data[4][col]) || 20,
        terms: data.slice(8, -3).map(row => row[col])
      });
    }
  }
  return JSON.stringify(schemes);
}

/**
* Returns non-auction chit term amounts matching columnName and chit value (or nonAuctionId).
*/
function getChitTermAmount(columnName, value, authToken, nonAuctionId) {
  if (!requireAuthSession(authToken)) return JSON.stringify("Error - Unauthorized");
  return backendServices.readChitTermAmount(columnName, value, nonAuctionId);
}

backendServices.estimateChitTerm = function estimateChitTerm(matrix, column, term, value, history = []) {
  const amount = v => v == null || String(v).trim() === "" || !Number.isFinite(Number(v)) ? "" : Number(v);
  const termNumber = Number(term);
  const previousTerm = gap => termNumber > gap ? amount(matrix[7 + termNumber - gap - 1]?.[column]) : "";
  if (matrix[3][column]) {
    const estimate = (base, gap) => ({
      lastChitAmount: gap === 1 ? base : "",
      currChitAmount: Math.round((base + 250 * gap) * 100) / 100
    });
    for (let gap = 1; gap <= history.length; gap++) {
      const base = amount(history[history.length - gap]);
      if (base !== "") return estimate(base, gap);
    }
    for (let gap = 1; gap < termNumber && gap <= matrix.length - 7; gap++) {
      const base = previousTerm(gap);
      if (base !== "") return estimate(base, gap);
    }
    return { lastChitAmount: "", currChitAmount: "" };
  }
  const organiser = matrix[0][column].toLowerCase().split("-")[0].trim();
  const terms = JSON.parse(backendServices.readChitTermAmount(organiser, value));
  return { lastChitAmount: previousTerm(1), currChitAmount: Array.isArray(terms) ? terms[term - 1] ?? "" : "" };
};

backendServices.readChitTermAmount = function readChitTermAmount(columnName, value, nonAuctionId) {
  const data = backendServices.buildNonAuctionMatrix();
  const headerRows = data.slice(0, 8);
  let colIndex = -1;
  const targetNaId = String(nonAuctionId || "").trim();

  for (let col = 1; col < headerRows[0].length; col++) {
    if (targetNaId && String(headerRows[1][col] || "").trim() === targetNaId) {
      colIndex = col;
      break;
    }
    if (
      !targetNaId &&
      headerRows[0][col].toString().toLowerCase().trim() == String(columnName || "").toLowerCase().trim() &&
      Number(headerRows[2][col]) == Number(value)
    ) {
      colIndex = col;
      break;
    }
  }

  if (colIndex === -1) return JSON.stringify("Error - No match found");
  return JSON.stringify(data.slice(8, -3).map((row) => row[colIndex]));
};

/**
* Marks a finance party as closed on closedDate and triggers profit summary email.
*/
function approveSheet(closedDate, sheetName, authToken) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return JSON.stringify("Error - Unauthorized: Valid session required.");
    const cleanSheetName = String(sheetName || "").trim();
    if (!cleanSheetName || SYSTEM_SHEET_NAMES.includes(cleanSheetName.toLowerCase())) {
      return JSON.stringify("Error - Invalid or protected record.");
    }

    return withScriptLock(() => {
      const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map((r) => r.slice());
      const party = partiesRows.find((p) => String(p[1] || "").trim().toLowerCase() === cleanSheetName.toLowerCase());
      if (!party) return JSON.stringify("Error - Record not found.");
      if (!canCallerAccessRecord(String(party[2] || "").trim(), session.email)) {
        return JSON.stringify("Error - Unauthorized to close this record.");
      }

      const pc = backendServices.partyCols(party);
      if (!party[pc.closedDate] || String(party[pc.closureApproved]).toUpperCase() === "TRUE") {
        return JSON.stringify({ message: "Error - No pending closure to approve." });
      }
      const dateObj = new Date(closedDate);
      if (!closedDate || !Number.isFinite(dateObj.getTime()) || isFutureDateStringIST(closedDate)) {
        return JSON.stringify({ message: "Error - Enter a valid closure date." });
      }
      const partyMonths = backendServices.getPartyLedgerRows(party[0]);
      let lastIntMonthIdx = -1;
      let ledgerYear = Number((partyMonths[0] && partyMonths[0][1]) || new Date().getFullYear());
      partyMonths.forEach((lr) => {
        const mIdx = monthNames.findIndex((m) => m.toLowerCase() === String(lr[2] || "").trim().toLowerCase());
        const hasInt = (lr[3] !== "" && lr[3] !== null && lr[3] !== undefined) ||
          (lr[4] !== "" && lr[4] !== null && lr[4] !== undefined) ||
          (lr[5] !== "" && lr[5] !== null && lr[5] !== undefined);
        if (mIdx >= 0 && hasInt && mIdx > lastIntMonthIdx) lastIntMonthIdx = mIdx;
      });
      if (lastIntMonthIdx >= 0 && Number.isFinite(ledgerYear)) {
        const lastDay = new Date(ledgerYear, lastIntMonthIdx + 1, 0).getDate();
        const maxAllowedIso = `${ledgerYear}-${String(lastIntMonthIdx + 1).padStart(2, "0")}-${String(lastDay).padStart(2, "0")}`;
        const pickedIso = /^\d{4}-\d{2}-\d{2}$/.test(String(closedDate).trim())
          ? String(closedDate).trim()
          : Utilities.formatDate(dateObj, "Asia/Kolkata", "yyyy-MM-dd");
        if (pickedIso > maxAllowedIso) {
          return JSON.stringify({
            message: `Error - Interest closure date cannot be after ${monthNames[lastIntMonthIdx]} ${ledgerYear} because there are no interest details after that month.`
          });
        }
      }
      const formattedDate = new Intl.DateTimeFormat("en-US", {
        month: "short",
        day: "numeric",
        year: "numeric",
      }).format(dateObj);

      const hasChit = backendServices.partyHasChitDetails(party, backendServices.getPartyLedgerRows(party[0]));
      party[pc.closedDate] = formattedDate;
      party[pc.closureApproved] = "TRUE";
      if (!hasChit) {
        party[pc.status] = "Closed";
        if (!/^closed /i.test(party[1])) party[1] = "Closed " + party[1];
      }
      backendServices.writeFinTabRows(FIN_TABS.PARTIES, partiesRows);
      backendServices.enqueueAsyncAppDetailNotification({ type: "financeClosureReport", partyId: party[0] });

      return JSON.stringify({ message: "Success - Approve successful", sheetName: party[1], interestOnlyApproved: hasChit });
    });
  } catch (e) {
    return JSON.stringify("Error - The following error occurred when approving the record: " + e);
  }
}

/**
* Returns active chit details scoped to the authenticated session user.
*/
function getAllActiveChitsDetails(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify([]);
  const targetEmail = session.email;
  const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
  const cacheKey = !isPrivileged ? `allActiveChitsDetails_${targetEmail}` : "allActiveChitsDetails";
  return getOrComputeSummary_(cacheKey, () => backendServices.computeAllActiveChitsDetails(targetEmail));
}

/**
* Computes active chit metadata and ending dates scoped to targetEmail.
*/
backendServices.computeAllActiveChitsDetails = function computeAllActiveChitsDetails(clientEmail) {
  const targetEmail = String(
  clientEmail ||
  backendServices.getLoggedInUserEmail() ||
  PropertiesService.getUserProperties().getProperty("activeUserEmail") ||
  ""
  ).trim().toLowerCase();
  const isPrivileged = backendServices.isPrivilegedUserRole(targetEmail);
  const isUser = !isPrivileged;
  const targetRow = date.getMonth() + 3;
  const usersSheetValues = backendServices.getAllUserNameEmailPairs();
  const activeChits = [];

  const ovRows = backendServices.readDecryptedFinTab(FIN_TABS.CHIT).rows;
  const targetMonthName = monthNames[date.getMonth()];
  backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows
  .filter((p) => !backendServices.isClosedFinanceParty(p))
  .forEach((p) => {
    const { grid: block } = backendServices.buildVirtualPartyGrid(p);
    const row1 = block[0] || [];
    let targetRowValues = block[targetRow - 1];
    for (let r = 2; r < block.length; r++) {
      if (String(block[r][0] || "").trim().toLowerCase() === targetMonthName) {
        targetRowValues = block[r];
        break;
      }
    }
    if (!targetRowValues) return;

    const ownerEmail = row1[1];
    if (isUser && ownerEmail !== targetEmail) return;

    const chitTermThisMonth = Number(targetRowValues[7]) || 0;
    if (chitTermThisMonth > 0) {
      const pc = backendServices.partyCols(p);
      const totalTerms = Math.max(1, Number(pc.totalChitTerms >= 0 ? p[pc.totalChitTerms] : 20) || 20);
      const remainingTerms = totalTerms - chitTermThisMonth;
      const userRow = usersSheetValues.find((row) => row[1] === ownerEmail);
      const ownerName = userRow ? userRow[0] : ownerEmail;

      let chitValue = 0;
      const row2 = block[1] || [];
      if (row2[8] !== "" && !isNaN(Number(row2[8]))) {
        chitValue = Number(row2[8]);
      } else if (row2[9] !== "" && !isNaN(Number(row2[9]))) {
        chitValue = Number(row2[9]);
      } else if (targetRowValues[8] !== "" && !isNaN(Number(targetRowValues[8]))) {
        chitValue = Number(targetRowValues[8]);
      } else {
        const ovMatch = ovRows.find((r) => String(r[1] || "").toLowerCase().trim() === String(p[1] || "").toLowerCase().trim());
        if (ovMatch && ovMatch[2]) chitValue = Number(ovMatch[2]) || 0;
      }

      const endDate = new Date(
      date.getFullYear(),
      date.getMonth() + remainingTerms,
      1,
      );
      const endingMonthYear = endDate.toLocaleDateString("en-US", {
        month: "long",
        year: "numeric",
      });
      const endsThisYear = endDate.getFullYear() <= date.getFullYear();
      const endsSooner = remainingTerms <= 3;

      activeChits.push({
        chitName: p[1],
        owner: ownerName,
        chitValue: chitValue,
        endingMonthYear: endingMonthYear,
        currentTerm: chitTermThisMonth,
        totalTerms: totalTerms,
        remainingTerms: remainingTerms,
        endsThisYear: endsThisYear,
        endsSooner: endsSooner,
        endYear: endDate.getFullYear(),
      });
    }
  });

  return JSON.stringify(activeChits);
};

/**
* Deletes an authorized finance sheet permanently and sends an audit snapshot to management group.
*/
function deleteFinanceSheet(sheetName, authToken) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return "Error - Unauthorized: Valid session required.";
    if (!sheetName || typeof sheetName !== "string") {
      return "Error - Invalid record name provided.";
    }
    const cleanSheetName = sheetName.trim();
    const cleanLower = cleanSheetName.toLowerCase();
    if (SYSTEM_SHEET_NAMES.includes(cleanLower) || ["parties", "monthlyledger", "chitoverview", "nonauctionchits"].includes(cleanLower)) {
      return "Error - Protected or system record cannot be deleted.";
    }

    return withScriptLock(() => {
      const partiesRows = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map((r) => r.slice());
      const pIdx = partiesRows.findIndex((p) => String(p[1] || "").trim().toLowerCase() === cleanLower);
      if (pIdx === -1) {
        return "Error - Sheet '" + cleanSheetName + "' not found.";
      }
      const party = partiesRows[pIdx];
      const ownerRaw = String(party[2] || "").trim();
      if (!canCallerAccessRecord(ownerRaw, session.email)) {
        return "Error - Unauthorized: You do not have permission to delete this record.";
      }

      let tableHtml = "";
      let textFormulaBackup = "";
      let rowCount = 0;
      let colCount = 0;

      try {
        const { grid } = backendServices.buildVirtualPartyGrid(party);
        const displayValues = grid;
        rowCount = displayValues.length;
        colCount = rowCount > 0 ? displayValues[0].length : 0;

        if (rowCount > 0 && colCount > 0) {
          let headerRowHtml = '<th style="padding: 6px 8px; background: #e2e8f0; border: 1px solid #cbd5e1; font-size: 11px; color: #475569; text-align: center; width: 36px;">#</th>';
          for (let c = 0; c < colCount; c++) {
            headerRowHtml += `<th style="padding: 6px 8px; background: #f1f5f9; border: 1px solid #cbd5e1; font-size: 11.5px; color: #334155; font-weight: 700; text-align: center;">${getColumnLetter(c + 1)}</th>`;
          }

          let bodyRowsHtml = "";
          const textFormulaLines = [];

          for (let r = 0; r < rowCount; r++) {
            const rowNum = r + 1;
            let rowCellsHtml = `<td style="padding: 6px 8px; background: #f8fafc; border: 1px solid #cbd5e1; font-size: 11px; color: #64748b; font-weight: 700; text-align: center;">${rowNum}</td>`;
            const rowParts = [];

            for (let c = 0; c < colCount; c++) {
              const rawVal = displayValues[r][c];
              const val = (rawVal !== null && rawVal !== undefined && rawVal !== "") ? String(rawVal) : "";
              const cellCoord = `${getColumnLetter(c + 1)}${rowNum}`;
              const cellContentHtml = val
                ? `<span style="font-size: 11.5px; color: #0f172a;">${escapeHtml(val)}</span>`
                : `<span style="color: #cbd5e1;">-</span>`;
              if (val) rowParts.push(`${cellCoord}: ${val}`);

              const bg = (r % 2 === 0) ? "#ffffff" : "#fcfcfd";
              rowCellsHtml += `<td style="padding: 5px 8px; background: ${bg}; border: 1px solid #e2e8f0; vertical-align: top; word-break: break-word;">${cellContentHtml}</td>`;
            }

            bodyRowsHtml += `<tr>${rowCellsHtml}</tr>`;
            if (rowParts.length > 0) {
              textFormulaLines.push(`Row ${rowNum}: ` + rowParts.join(" | "));
            }
          }

          tableHtml = `
            <div style="margin-top: 18px; margin-bottom: 20px;">
              <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px;">
                <h3 style="margin: 0; font-size: 14px; font-weight: 700; color: #0f172a;">Complete Sheet Data</h3>
              </div>
              <div style="overflow-x: auto; -webkit-overflow-scrolling: touch; border: 1px solid #cbd5e1; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.06); max-width: 100%;">
                <table style="width: 100%; border-collapse: collapse; font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; min-width: 500px;">
                  <thead><tr>${headerRowHtml}</tr></thead>
                  <tbody>${bodyRowsHtml}</tbody>
                </table>
              </div>
            </div>
          `;
        }
      } catch (readErr) {
        tableHtml = `<p style="color: #ef4444; font-size: 13px;">(Could not read sheet data before deletion: ${escapeHtml(readErr.message)})</p>`;
      }

      const partyId = String(party[0]);
      partiesRows.splice(pIdx, 1);
      backendServices.writeFinTabRows(FIN_TABS.PARTIES, partiesRows);

      const remainingLedger = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER).rows.filter((lr) => String(lr[0]) !== partyId);
      backendServices.writeFinTabRows(FIN_TABS.LEDGER, remainingLedger);

      if (String(party[7] || "").toUpperCase() === "FALSE") {
        const ppc = backendServices.partyCols(party);
        const delNaId = ppc.nonAuctionId >= 0 ? String(party[ppc.nonAuctionId] || "").trim() : "";
        const delOrg = backendServices.normalizeOrganiserName(party[1]);
        const stillUsed = partiesRows.some((op) => {
          if (String(op[7] || "").toUpperCase() !== "FALSE") return false;
          const opc = backendServices.partyCols(op);
          const opNaId = opc.nonAuctionId >= 0 ? String(op[opc.nonAuctionId] || "").trim() : "";
          return delNaId ? (opNaId === delNaId) : (backendServices.normalizeOrganiserName(op[1]) === delOrg);
        });
        if (!stillUsed) {
          const naTab = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION);
          const retainedNa = naTab.rows.filter((nr) => {
            const nc = backendServices.nonAucCols(nr, naTab.headers);
            if (delNaId && nc.id >= 0 && String(nr[nc.id] || "").trim()) {
              return String(nr[nc.id] || "").trim() !== delNaId;
            }
            return backendServices.normalizeOrganiserName(nr[nc.organiser]) !== delOrg;
          });
          if (retainedNa.length !== naTab.rows.length) {
            backendServices.writeFinTabRows(FIN_TABS.NON_AUCTION, retainedNa);
          }
        }
      }

      const remainingChit = backendServices.readDecryptedFinTab(FIN_TABS.CHIT).rows.filter((cr) => String(cr[0]) !== partyId && String(cr[1] || "").trim().toLowerCase() !== cleanLower);
      backendServices.writeFinTabRows(FIN_TABS.CHIT, remainingChit);

      const senderEmail = session.email;
      const senderName = session.name || backendServices.getUserNameByEmail(senderEmail) || "User";
      const formattedDate = formatDateIST(new Date(), "MMM d, yyyy h:mm a");

      const emailSubject = "Finance Sheet Deleted Alert";
      const emailBody = `
        <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; color: #1e293b;">
          <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 16px; border-bottom: 2px solid #ef4444; padding-bottom: 12px;">
            <h2 style="margin: 0; color: #ef4444; font-size: 18px; font-weight: 700;">Finance Sheet Deleted &bull; Complete Audit Backup</h2>
          </div>
          <p style="font-size: 14px; color: #334155; line-height: 1.6; margin: 0 0 14px 0;">
            A finance sheet has been permanently deleted from the ${escapeHtml(getDynamicAppName())} workbook. A complete snapshot of all sheet data and formulas has been archived below for your security and auditing records.
          </p>
          <div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 18px; margin: 16px 0;">
            <table style="width: 100%; border-collapse: collapse; font-size: 13.5px;">
              <tr>
                <td style="padding: 5px 0; color: #64748b; font-weight: 600; width: 140px;">Deleted Sheet:</td>
                <td style="padding: 5px 0; color: #0f172a; font-weight: 700;">${escapeHtml(cleanSheetName)}</td>
              </tr>
              <tr>
                <td style="padding: 5px 0; color: #64748b; font-weight: 600;">Deleted By:</td>
                <td style="padding: 5px 0; color: #0f172a; font-weight: 600;">${escapeHtml(String(senderName || "User").split("(")[0].trim())}</td>
              </tr>
              <tr>
                <td style="padding: 5px 0; color: #64748b; font-weight: 600;">Timestamp:</td>
                <td style="padding: 5px 0; color: #0f172a;">${formattedDate}</td>
              </tr>
            </table>
          </div>
          ${tableHtml}
        </div>
      `;

      try {
        const ownerIdentifier = String(party[2] || "").trim() || senderEmail;
        const recip = backendServices.resolveProfitMailRecipients(ownerIdentifier);
        if (recip && recip.to) {
          backendServices.sendMailAsync(emailSubject, recip.to, emailBody, recip.cc, recip.cc ? null : false, recip.replyTo, { explicitRecipients: true, replyToAccount: ownerIdentifier });
        }
      } catch (mailErr) {}

      return "Success - Record '" + cleanSheetName + "' was deleted successfully.";
    });
  } catch (err) {
    return "Error - Failed to delete record: " + (err.message || err);
  }
}

// --- 1.5 GOLD & CEREMONIAL EVENTS ---

/**
* Collects candidate spreadsheets that may hold live Gold/Silver prices or Gold Transactions.
*/
function getGoldCandidateWorkbooks() {
  const out = [];
  const seenIds = {};
  const addWb = (wb) => {
    if (!wb) return;
    try {
      const id = wb.getId ? wb.getId() : wb.getUrl();
      if (id && !seenIds[id]) {
        seenIds[id] = true;
        out.push(wb);
      }
    } catch (e) {}
  };
  const tryOpenUrl = (u) => {
    if (!u || !String(u).trim() || String(u).includes("PASTE_")) return;
    try { addWb(SpreadsheetApp.openByUrl(String(u).trim())); } catch (e) {}
  };

  try {
    tryOpenUrl(backendServices.getDynamicGoldTransactionsSpreadsheetUrl());
    tryOpenUrl(backendServices.getDynamicGoldSpreadsheetUrl());
    const props = PropertiesService.getScriptProperties();
    ["GOLD_TRANSACTIONS_SPREADSHEET_URL", "GOLD_SPREADSHEET_URL", "LIVE_GOLD_SPREADSHEET_URL"].forEach((k) => {
      tryOpenUrl(props.getProperty(k));
    });
  } catch (eCfg) {}

  try { addWb(SpreadsheetApp.getActiveSpreadsheet()); } catch (eAct) {}
  try { addWb(backendServices.getSpreadsheet()); } catch (eFin) {}
  try { addWb(backendServices.getUsersWorkbook()); } catch (eUsr) {}

  const driveGoldWb = openWorkbookViaCacheOrDrive(
  "wb_url_gold",
  ["FTH - Gold, Silver & GMP", "FTH - Gold & Silver", "FTH - Gold", "FM - Gold & Silver", "FM - Gold", "Gold & Silver", "Gold"],
  null
  );
  addWb(driveGoldWb);

  if (out.length === 0) {
    try {
      const files = DriveApp.searchFiles("mimeType = 'application/vnd.google-apps.spreadsheet' and trashed = false and (title contains 'Gold' or title contains 'Bullion' or title contains 'Silver')");
      let checked = 0;
      while (files.hasNext() && checked < 10) {
        checked++;
        try { addWb(SpreadsheetApp.open(files.next())); } catch (eOpen) {}
      }
    } catch (eDrive) {}
  }
  return out;
}

/**
* Returns the Gold, Silver, and GMP tracking spreadsheet.
*/
backendServices.getGoldWorkbook = function getGoldWorkbook() {
  if (executionCache.goldWorkbook) return executionCache.goldWorkbook;
  try {
    const goldUrl = backendServices.getDynamicGoldSpreadsheetUrl() || backendServices.getDynamicGoldTransactionsSpreadsheetUrl() || PropertiesService.getScriptProperties().getProperty("GOLD_SPREADSHEET_URL");
    if (goldUrl && String(goldUrl).trim()) return (executionCache.goldWorkbook = SpreadsheetApp.openByUrl(String(goldUrl).trim()));
  } catch (e) {}
  const driveGoldWb = openWorkbookViaCacheOrDrive("wb_url_gold", ["FTH - Gold, Silver & GMP", "FTH - Gold & Silver", "FTH - Gold", "FM - Gold & Silver", "FM - Gold"], null);
  if (driveGoldWb) return (executionCache.goldWorkbook = driveGoldWb);
  throw new Error("Unable to open Gold & Silver workbook");
};

/**
* Returns the Gold Transactions sheet prioritizing the App Details / App Data workbook first.
*/
backendServices.getGoldSheet = function getGoldSheet() {
  if (executionCache.goldSheet) return executionCache.goldSheet;
  try {
    const cachedLoc = CacheService.getScriptCache().get("gold_sheet_loc");
    if (cachedLoc) {
      const parsed = JSON.parse(cachedLoc);
      if (parsed && parsed.url && parsed.sheetName) {
        const wb = SpreadsheetApp.openByUrl(parsed.url);
        const sh = wb ? wb.getSheetByName(parsed.sheetName) : null;
        if (sh && sh.getLastRow() > 1) return (executionCache.goldSheet = sh);
      }
    }
  } catch (eCache) {}
  const configuredGoldName = getConfiguredAppSheetName("gold", "Gold");
  const goldCandidates = [configuredGoldName, "Gold", "Transactions"];
  const workbooks = [];
  const seenUrls = new Set();
  const pushWb = (wb) => {
    if (!wb) return;
    let u = "";
    try { u = wb.getUrl() || ""; } catch (e) {}
    if (u && seenUrls.has(u)) return;
    if (u) seenUrls.add(u);
    workbooks.push(wb);
  };
  try { pushWb(backendServices.getAppDetailsWorkbook()); } catch (e0) {}
  try { pushWb(backendServices.getBaseAppDataWorkbook()); } catch (e1) {}
  try { pushWb(backendServices.getUsersWorkbook()); } catch (e2) {}
  try { getGoldCandidateWorkbooks().forEach(pushWb); } catch (e3) {}
  let emptyMatch = null;
  const cacheGoldLoc = (wb, sh) => {
    try {
      if (wb && sh) CacheService.getScriptCache().put("gold_sheet_loc", JSON.stringify({ url: wb.getUrl(), sheetName: sh.getName() }), 3600);
    } catch (ePut) {}
  };

  for (let w = 0; w < workbooks.length; w++) {
    const wb = workbooks[w];
    const matched = findSheetByNames(wb, goldCandidates);
    if (matched && isGoldTransactionsCandidateSheet(matched)) {
      if (matched.getLastRow() > 1) {
        cacheGoldLoc(wb, matched);
        return (executionCache.goldSheet = matched);
      }
      if (!emptyMatch) emptyMatch = matched;
    }
    const sheets = (wb && wb.getSheets) ? (wb.getSheets() || []) : [];
    for (let s = 0; s < sheets.length; s++) {
      const sh = sheets[s];
      const n = String(sh.getName() || "").toLowerCase();
      if ((n.includes("gold") || n.includes("trans")) && isGoldTransactionsCandidateSheet(sh)) {
        if (sh.getLastRow() > 1) {
          cacheGoldLoc(wb, sh);
          return (executionCache.goldSheet = sh);
        }
        if (!emptyMatch) emptyMatch = sh;
      }
    }
  }

  executionCache.goldSheet = emptyMatch;
  return emptyMatch;
};

const CEREMONIAL_SHEET_NAME = "Transactions";

/**
* Returns the workbook hosting encrypted ceremonial contribution records.
*/
backendServices.getEventWorkbook = function getEventWorkbook() {
  if (executionCache.ceremonialWorkbook) return executionCache.ceremonialWorkbook;
  try {
    const url = String(backendServices.getDynamicAppDataSpreadsheetUrl() || "").trim();
    if (url && !url.includes("PASTE_")) {
      return (executionCache.ceremonialWorkbook = SpreadsheetApp.openByUrl(url));
    }
  } catch (e) {}
  const driveCeremonyWb = openWorkbookViaCacheOrDrive("wb_url_ceremony", ["FTH - Event", "FTH - Events", "FM - Event", "FTH - Ceremony", "FTH - Ceremonial", "FM - Ceremony"], null);
  if (driveCeremonyWb) return (executionCache.ceremonialWorkbook = driveCeremonyWb);
  return (executionCache.ceremonialWorkbook = backendServices.getBaseAppDataWorkbook());
};

/**
* Returns or initializes the Ceremonial Contributions sheet.
*/
backendServices.getEventSheet = function getEventSheet(createIfMissing = true) {
  if (executionCache.ceremonialSheet) return executionCache.ceremonialSheet;

  const workbook = backendServices.getEventWorkbook();
  const configuredEventName = getConfiguredAppSheetName("ceremony", "Event");
  let sheet = workbook.getSheetByName(configuredEventName) || workbook.getSheetByName("Event") || workbook.getSheetByName("Events");
  if (!createIfMissing) return sheet;
  if (!sheet) sheet = workbook.insertSheet(configuredEventName);

  if (sheet.getLastRow() === 0) {
    sheet.getRange(1, 1, 1, 7).setValues([
      [
        "UniqueId",
        "Date",
        "Email",
        "Type",
        "To Whom",
        "Description",
        "Amount",
      ],
    ]);
  }

  executionCache.ceremonialSheet = sheet;
  return sheet;
};

/**
* Resolves dynamic column indices for the Ceremonial Contributions sheet.
*/
function getEventColumnMap(sheet) {
  let lastCol = Math.max(sheet.getLastColumn(), 8);
  let headerRow = sheet.getRange(1, 1, 1, lastCol).getValues()[0];
  const headerMap = {};
  headerRow.forEach((h, idx) => {
    if (h) {
      headerMap[String(h).trim().toLowerCase().replace(/[^a-z0-9]/g, "")] = idx;
    }
  });

  if (
  headerMap["eventname"] === undefined &&
  headerMap["event"] === undefined &&
  headerMap["ceremonyname"] === undefined &&
  headerMap["ceremony"] === undefined &&
  headerMap["occasion"] === undefined
  ) {
    const col4Lower = String(headerRow[3] || "").toLowerCase();
    if (headerRow[3] && !col4Lower.includes("event") && !col4Lower.includes("ceremon")) {
      sheet.insertColumnBefore(4);
      sheet.getRange(1, 4).setValue("Event Name");
    } else if (headerRow.length < 4 || !headerRow[3]) {
      sheet.getRange(1, 4).setValue("Event Name");
    }
    lastCol = Math.max(sheet.getLastColumn(), 8);
    headerRow = sheet.getRange(1, 1, 1, lastCol).getValues()[0];
    headerRow.forEach((h, idx) => {
      if (h) {
        headerMap[String(h).trim().toLowerCase().replace(/[^a-z0-9]/g, "")] = idx;
      }
    });
  }

  const findCol = (aliases, fallback) => {
    for (const a of aliases) {
      const key = a.toLowerCase().replace(/[^a-z0-9]/g, "");
      if (headerMap[key] !== undefined) return headerMap[key];
    }
    return fallback;
  };

  const idCol = findCol(["uniqueid", "id", "uuid"], 0);
  const dateCol = findCol(["date", "transactiondate", "entrydate"], 1);
  const emailCol = findCol(["email", "user", "owner", "createdby"], 2);
  const ceremonyNameCol = findCol(
  ["eventname", "event", "ceremonyname", "ceremony", "occasion", "ceremonialname"],
  3,
  );
  const typeCol = findCol(
  ["type", "lendorborrow", "lendborrow", "lend", "borrow", "category", "transactiontype"],
  4,
  );
  const toWhomCol = findCol(
  ["towhom", "to whom", "name", "person", "recipient", "receivedfrom", "paidto"],
  5,
  );
  const descCol = findCol(
  ["description", "desc", "notes", "note", "purpose", "details"],
  6,
  );
  const amountCol = findCol(["amount", "amt", "value", "rupees", "price"], 7);

  return { idCol, dateCol, emailCol, ceremonyNameCol, typeCol, toWhomCol, descCol, amountCol, maxCol: Math.max(sheet.getLastColumn(), 8) };
}

/**
* Normalizes ceremonial transaction type strings into 'Received' or 'Paid'.
*/
function normalizeEventType(val) {
  const str = String(val || "").trim().toLowerCase();
  if (
  str === "borrow" ||
  str === "received" ||
  str === "receive" ||
  str === "sell" ||
  str === "in" ||
  str === "borrowed"
  ) {
    return "Received";
  }
  if (
  str === "lend" ||
  str === "paid" ||
  str === "pay" ||
  str === "buy" ||
  str === "out" ||
  str === "lent"
  ) {
    return "Paid";
  }
  return val ? String(val).trim() : "Received";
}

/**
* Collects unique decrypted values for a ceremonial field across all ceremonial sheets for targetEmail.
*/
backendServices.computeEventUniqueOptions = function computeEventUniqueOptions(targetEmail, fieldType) {
  const cleanEmail = extractCleanEmail(targetEmail);
  if (!cleanEmail) return JSON.stringify([]);
  return getOrComputeSummary_("eventOpts_" + fieldType + "_" + cleanEmail, () => {
    const names = new Set();
    const isToWhom = fieldType === "toWhom";

    try {
      const contributions = JSON.parse(backendServices.computeEventContributions(cleanEmail));
      (contributions || []).forEach((row) => {
        const val = String((isToWhom ? row.toWhom : row.ceremonyName) || "").trim();
        if (val && val !== "-" && val.toLowerCase() !== "null" && val.toLowerCase() !== "undefined") {
          names.add(val);
        }
      });
    } catch (err) {}

  try {
    const workbook = backendServices.getEventWorkbook();
    if (workbook) {
      const primarySheet = backendServices.getEventSheet();
      const sheetsToCheck = [primarySheet];
      workbook.getSheets().forEach((s) => {
        if (s.getId() !== primarySheet.getId() && s.getLastRow() >= 2) {
          sheetsToCheck.push(s);
        }
      });

      for (const sheet of sheetsToCheck) {
        const lastRow = sheet.getLastRow();
        if (lastRow < 2) continue;

        const colMap = getEventColumnMap(sheet);
        const emailIdx = colMap.emailCol >= 0 ? colMap.emailCol : 2;
        const targetIdx = isToWhom ? (colMap.toWhomCol >= 0 ? colMap.toWhomCol : 5) : (colMap.ceremonyNameCol >= 0 ? colMap.ceremonyNameCol : 3);
        const maxCol = Math.max(sheet.getLastColumn(), 8);
        const values = sheet.getRange(2, 1, lastRow - 1, maxCol).getValues();

        values.forEach((row) => {
          const rawCol3 = (row[2] !== undefined && row[2] !== null) ? String(row[2]).trim() : "";
          const emailCol3 = extractCleanEmail(backendServices.decryptValue(rawCol3).trim()) || extractCleanEmail(rawCol3);
          const rawColMap = (row[emailIdx] !== undefined && row[emailIdx] !== null) ? String(row[emailIdx]).trim() : "";
          const emailColMap = extractCleanEmail(backendServices.decryptValue(rawColMap).trim()) || extractCleanEmail(rawColMap);
          const rowEmail = emailCol3 || emailColMap;
          if (!rowEmail || rowEmail.toLowerCase() !== cleanEmail.toLowerCase()) return;

          const rawField = String(
          (row[targetIdx] !== undefined && String(row[targetIdx]).trim() !== "")
          ? row[targetIdx]
          : (isToWhom ? (row[5] || row[4] || "") : (row[3] || ""))
          ).trim();
          if (!rawField) return;

          const decVal = backendServices.decryptValue(rawField).trim() || (isToWhom ? "" : rawField);
          if (decVal && decVal !== "-" && decVal.toLowerCase() !== "null" && decVal.toLowerCase() !== "undefined") {
            names.add(decVal);
          }
        });
      }
    }
  } catch (err) {}

  return JSON.stringify(Array.from(names).sort((a, b) => a.localeCompare(b)));
  });
};

/**
* Returns unique recipient ("To Whom") names from ceremonial contributions for the authenticated user.
*/
function getEventToWhomOptions(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify([]);
  return backendServices.computeEventToWhomOptions(session.email);
}

/**
* Computes unique ceremonial recipient names for a given user email.
*/
backendServices.computeEventToWhomOptions = function computeEventToWhomOptions(targetEmail) {
  return backendServices.computeEventUniqueOptions(targetEmail, "toWhom");
};

/**
* Returns unique ceremony names from ceremonial contributions for the authenticated user.
*/
function getEventNameOptions(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify([]);
  return backendServices.computeEventNameOptions(session.email);
}

/**
* Computes unique ceremony names for a given user email.
*/
backendServices.computeEventNameOptions = function computeEventNameOptions(targetEmail) {
  return backendServices.computeEventUniqueOptions(targetEmail, "ceremonyName");
};

/**
* Returns ceremonial contributions strictly scoped to the authenticated session user (supports server-side pagination).
*/
function getEventContributions(authToken, options) {
  const session = requireAuthSession(authToken);
  if (!session) return options ? JSON.stringify({ rows: [], page: 1, pageSize: 10, totalCount: 0, totalPages: 0 }) : JSON.stringify([]);
  const fullJson = getOrComputeSummary_("ceremonialList_" + session.email, () => backendServices.computeEventContributions(session.email), options?.refresh === true);
  if (options && typeof options === "object" && options.page) {
    const allRows = JSON.parse(fullJson || "[]");
    const pageSize = Math.max(1, Math.min(50, Number(options.pageSize) || 10));
    const totalCount = Array.isArray(allRows) ? allRows.length : 0;
    const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
    const page = Math.max(1, Math.min(totalPages, Number(options.page) || 1));
    const startIdx = (page - 1) * pageSize;
    return JSON.stringify({
      rows: Array.isArray(allRows) ? allRows.slice(startIdx, startIdx + pageSize) : [],
      page,
      pageSize,
      totalCount,
      totalPages
    });
  }
  return fullJson;
}

/**
* Computes decrypted ceremonial contribution rows for the specified user email.
*/
backendServices.computeEventContributions = function computeEventContributions(targetEmail) {
  const sheet = backendServices.getEventSheet();
  const lastRow = sheet.getLastRow();
  if (lastRow < 2) return JSON.stringify([]);

  const colMap = getEventColumnMap(sheet);
  const maxCol = Math.max(sheet.getLastColumn(), 8);
  const values = sheet.getRange(2, 1, lastRow - 1, maxCol).getValues();
  const myEmail = extractCleanEmail(targetEmail);
  if (!myEmail) return JSON.stringify([]);

  const myRows = [];
  values.forEach((row, i) => {
    const uniqueId = String(row[colMap.idCol] || `row_${i + 2}`).trim();
    const rawDateVal = row[colMap.dateCol];
    const dateVal = (rawDateVal instanceof Date) ? rawDateVal : backendServices.decryptValue(String(rawDateVal || "")).trim();

    const rawCol3 = (row[2] !== undefined && row[2] !== null) ? String(row[2]).trim() : "";
    const emailCol3 = extractCleanEmail(backendServices.decryptValue(rawCol3).trim()) || extractCleanEmail(rawCol3);

    const rawColMap = (colMap && colMap.emailCol >= 0 && row[colMap.emailCol] !== undefined && row[colMap.emailCol] !== null) ? String(row[colMap.emailCol]).trim() : "";
    const emailColMap = extractCleanEmail(backendServices.decryptValue(rawColMap).trim()) || extractCleanEmail(rawColMap);

    const rowEmail = emailCol3 || emailColMap;
    if (!rowEmail || rowEmail.toLowerCase() !== myEmail.toLowerCase()) return;

    const rawToWhom = colMap.toWhomCol >= 0 ? String(row[colMap.toWhomCol] || row[5] || row[4] || "").trim() : "";
    const toWhomVal = backendServices.decryptValue(rawToWhom).trim();

    const rawAmount = colMap.amountCol >= 0 ? String(row[colMap.amountCol] || "").trim() : "";
    const decAmount = backendServices.decryptValue(rawAmount);
    const amountNum = Number(String(decAmount).replace(/[^0-9.-]+/g, "")) || 0;
    if (!toWhomVal && !amountNum && !dateVal) return;

    const rawCeremonyName = colMap.ceremonyNameCol >= 0 ? String(row[colMap.ceremonyNameCol] || row[3] || "").trim() : "";
    const ceremonyNameVal = backendServices.decryptValue(rawCeremonyName).trim();

    const rawType = colMap.typeCol >= 0 ? String(row[colMap.typeCol] || "").trim() : "";
    const decType = backendServices.decryptValue(rawType).trim();
    const normType = normalizeEventType(decType);
    const rawDesc = colMap.descCol >= 0 ? String(row[colMap.descCol] || "").trim() : "";
    const descVal = backendServices.decryptValue(rawDesc).trim();

    myRows.push({
      uniqueId,
      date: dateVal,
      ceremonyName: ceremonyNameVal,
      type: normType,
      rawType: decType || "Lend",
      toWhom: toWhomVal,
      description: descVal,
      amount: amountNum,
      userEmail: rowEmail,
    });
  });

  return JSON.stringify(myRows);
};

/**
* Computes ceremonial received/paid totals for a given user email.
*/
backendServices.computeEventSummary = function computeEventSummary(targetEmail) {
  const cleanEmail = extractCleanEmail(targetEmail);
  if (!cleanEmail) {
    return JSON.stringify({ totalCeremonyReceived: 0, totalCeremonyPaid: 0, rows: [] });
  }
  const contributionsJson = backendServices.computeEventContributions(cleanEmail);
  let rows = [];
  try {
    rows = JSON.parse(contributionsJson);
  } catch (e) {
    rows = [];
  }

  let totalCeremonyReceived = 0;
  let totalCeremonyPaid = 0;
  rows.forEach((row) => {
    const amt = Number(row.amount) || 0;
    if (row.type === "Received") totalCeremonyReceived += amt;
    else totalCeremonyPaid += amt;
  });

  return JSON.stringify({ totalCeremonyReceived, totalCeremonyPaid, rows });
};

/**
* Returns ceremonial summary totals strictly for the authenticated session user.
*/
function getEventSummary(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ totalCeremonyReceived: 0, totalCeremonyPaid: 0, rows: [] });
  return backendServices.computeEventSummary(session.email);
}

/**
* Saves a new encrypted ceremonial contribution scoped to the authenticated session user.
*/
function saveEventContribution(data) {
  const input = JSON.parse(data);
  const session = requireAuthSession(input);
  if (!session) return "Error - Unauthorized: Valid session required.";

  if (!Number.isFinite(Number(input.amount)) || Number(input.amount) < 0) return "Error - Enter a non-negative ceremony amount.";

  return withScriptLock(() => {
    const sheet = backendServices.getEventSheet();
    const colMap = getEventColumnMap(sheet);
    const uniqueId = Utilities.getUuid();
    const myEmail = session.email;
    const parsedDate = input.date ? new Date(Date.parse(input.date)) : new Date();

    const lastCol = Math.max(sheet.getLastColumn(), 8);
    const newRow = new Array(lastCol).fill("");

    const encCeremonyName = backendServices.encryptValue(sanitizeSheetInput(input.ceremonyName || input.ceremony || ""));
    const encToWhom = backendServices.encryptValue(sanitizeSheetInput(input.toWhom || ""));
    const encType = backendServices.encryptValue(sanitizeSheetInput(input.type || "Lend"));
    const encDesc = backendServices.encryptValue(sanitizeSheetInput(input.description || ""));
    const encAmount = backendServices.encryptValue(String(Number(input.amount) || 0));
    const encEmail = backendServices.encryptValue(myEmail);

    if (colMap.idCol >= 0) newRow[colMap.idCol] = uniqueId;
    if (colMap.dateCol >= 0) newRow[colMap.dateCol] = backendServices.encryptValue(Utilities.formatDate(parsedDate, "Asia/Kolkata", "yyyy-MM-dd"));
    if (colMap.emailCol >= 0) newRow[colMap.emailCol] = encEmail;
    newRow[2] = encEmail;
    if (colMap.ceremonyNameCol >= 0) newRow[colMap.ceremonyNameCol] = encCeremonyName;
    if (colMap.typeCol >= 0) newRow[colMap.typeCol] = encType;
    if (colMap.toWhomCol >= 0) newRow[colMap.toWhomCol] = encToWhom;
    if (colMap.descCol >= 0) newRow[colMap.descCol] = encDesc;
    if (colMap.amountCol >= 0) newRow[colMap.amountCol] = encAmount;

    sheet.insertRowBefore(2);
    sheet.getRange(2, 1, 1, newRow.length).setValues([newRow]);
    invalidateSummaryCache_();
    return "Success - Contribution added";
  });
}

/**
* Updates an existing ceremonial contribution owned by the authenticated session user.
*/
function updateEventContribution(data) {
  const input = JSON.parse(data);
  const session = requireAuthSession(input);
  if (!session) return "Error - Unauthorized: Valid session required.";

  if (!Number.isFinite(Number(input.amount)) || Number(input.amount) < 0) return "Error - Enter a non-negative ceremony amount.";

  return withScriptLock(() => {
    const sheet = backendServices.getEventSheet();
    const lastRow = sheet.getLastRow();
    if (lastRow < 2) return "Error - Contribution not found";

    const colMap = getEventColumnMap(sheet);
    const maxCol = Math.max(sheet.getLastColumn(), 8);
    const values = sheet.getRange(2, 1, lastRow - 1, maxCol).getValues();
    const myEmail = session.email;

    let rowIndex = -1;
    if (String(input.uniqueId).startsWith("row_")) {
      rowIndex = parseInt(input.uniqueId.replace("row_", ""), 10) - 2;
    } else {
      rowIndex = values.findIndex(
      (row, idx) => String(row[colMap.idCol] || `row_${idx + 2}`).trim() === input.uniqueId
      );
    }

    if (rowIndex < 0 || rowIndex >= values.length) return "Error - Contribution not found";

    const sheetRow = values[rowIndex];
    const rawEmail = String(
    (sheetRow[2] !== undefined && String(sheetRow[2]).trim() !== "")
    ? sheetRow[2]
    : (colMap.emailCol >= 0 ? sheetRow[colMap.emailCol] : "")
    ).trim();
    const rowEmail = extractCleanEmail(backendServices.decryptValue(rawEmail));
    if (!rowEmail || rowEmail !== myEmail) {
      return "Error - Not authorized to edit this entry";
    }

    const updatedRow = [...sheetRow];
    while (updatedRow.length < maxCol) updatedRow.push("");

    if (colMap.idCol >= 0) updatedRow[colMap.idCol] = input.uniqueId;
    if (colMap.dateCol >= 0 && input.date) updatedRow[colMap.dateCol] = backendServices.encryptValue(Utilities.formatDate(new Date(Date.parse(input.date)), "Asia/Kolkata", "yyyy-MM-dd"));
    if (colMap.ceremonyNameCol >= 0 && ("ceremonyName" in input || "ceremony" in input)) {
      updatedRow[colMap.ceremonyNameCol] = backendServices.encryptValue(sanitizeSheetInput(input.ceremonyName || input.ceremony || ""));
    }
    if (colMap.toWhomCol >= 0 && "toWhom" in input) updatedRow[colMap.toWhomCol] = backendServices.encryptValue(sanitizeSheetInput(input.toWhom || ""));
    if (colMap.typeCol >= 0 && "type" in input) updatedRow[colMap.typeCol] = backendServices.encryptValue(sanitizeSheetInput(input.type || "Lend"));
    if (colMap.descCol >= 0 && "description" in input) updatedRow[colMap.descCol] = backendServices.encryptValue(sanitizeSheetInput(input.description || ""));
    if (colMap.amountCol >= 0 && "amount" in input) updatedRow[colMap.amountCol] = backendServices.encryptValue(String(Number(input.amount) || 0));
    if (colMap.emailCol >= 0) updatedRow[colMap.emailCol] = backendServices.encryptValue(rowEmail);
    updatedRow[2] = backendServices.encryptValue(rowEmail);

    sheet.getRange(rowIndex + 2, 1, 1, updatedRow.length).setValues([updatedRow]);
    invalidateSummaryCache_();
    return "Success - Contribution updated";
  });
}

/**
* Deletes a ceremonial contribution owned by the authenticated session user.
*/
function deleteEventContribution(uniqueId, authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return "Error - Unauthorized: Valid session required.";
  try {
    return withScriptLock(() => {
      const sheet = backendServices.getEventSheet();
      const lastRow = sheet.getLastRow();
      if (lastRow < 2) return "Error - Contribution not found";

      const colMap = getEventColumnMap(sheet);
      const maxCol = Math.max(sheet.getLastColumn(), 8);
      const values = sheet.getRange(2, 1, lastRow - 1, maxCol).getValues();
      const myEmail = session.email;

      let rowIndex = -1;
      const targetIdStr = String(uniqueId || "").trim();
      if (targetIdStr.startsWith("row_")) {
        rowIndex = parseInt(targetIdStr.replace("row_", ""), 10) - 2;
      } else {
        rowIndex = values.findIndex(
        (row, idx) => String(row[colMap.idCol] || `row_${idx + 2}`).trim() === targetIdStr
        );
      }

      if (rowIndex < 0 || rowIndex >= values.length) return "Error - Contribution not found";

      const rawEmail = String(
      (values[rowIndex][2] !== undefined && String(values[rowIndex][2]).trim() !== "")
      ? values[rowIndex][2]
      : (colMap.emailCol >= 0 ? values[rowIndex][colMap.emailCol] : "")
      ).trim();
      const rowEmail = extractCleanEmail(backendServices.decryptValue(rawEmail));
      if (!rowEmail || rowEmail !== myEmail) {
        return "Error - Not authorized to delete this entry";
      }

      const frozenRows = sheet.getFrozenRows() || 1;
      if (sheet.getMaxRows() <= frozenRows + 1) {
        sheet.insertRowAfter(sheet.getMaxRows());
      }
      sheet.deleteRow(rowIndex + 2);
      invalidateSummaryCache_();
      return "Success - Contribution deleted";
    });
  } catch (e) {
    return "Error - Failed to delete contribution: " + e;
  }
}

/**
* Resolves physical Gold columns for the seven-column and Description layouts.
*/
backendServices.getGoldTransactionColumns = function getGoldTransactionColumns(headers = []) {
  const description = headers.findIndex(header => String(header || "").trim().toLowerCase() === "description");
  const offset = description === 4 ? 1 : 0;
  return { description, carat: 4 + offset, gram: 5 + offset, price: 6 + offset };
};

backendServices.readGoldTransactionNumber = function readGoldTransactionNumber(row, column) {
  const value = String(row[column] ?? "");
  return Number(String(backendServices.decryptValue(value) || value).replace(/[^0-9.-]+/g, "")) || 0;
};

backendServices.buildGoldTransactionRow = function buildGoldTransactionRow(sheet, headers, previousRow, id, date, owner, data) {
  let columns = backendServices.getGoldTransactionColumns(headers);
  const rawDescription = String(data.golddescription || "").trim();
  if (rawDescription.length > 500) throw new Error("Keep the description to 500 characters or fewer.");
  const description = sanitizeSheetInput(rawDescription);
  const row = previousRow.slice();
  if (columns.description < 0 && description) {
    sheet.insertColumnAfter(4);
    sheet.getRange(1, 5).setValue("Description");
    row.splice(4, 0, "");
    columns = backendServices.getGoldTransactionColumns(["", "", "", "", "Description"]);
  }
  row[0] = backendServices.encryptValue(id);
  row[1] = backendServices.encryptValue(date);
  row[2] = backendServices.encryptValue(sanitizeSheetInput(data.type));
  row[3] = backendServices.encryptValue(sanitizeSheetInput(owner));
  row[columns.carat] = backendServices.encryptValue(sanitizeSheetInput(data.carat));
  row[columns.gram] = backendServices.encryptValue(String(Number(data.gram) || 0));
  row[columns.price] = backendServices.encryptValue(String(Number(data.price) || 0));
  if (columns.description >= 0 && data.golddescription !== undefined) {
    row[columns.description] = description ? backendServices.encryptValue(description) : "";
  }
  return row;
};

/** Saves a gold transaction in the authorized ledger. */
function submitGoldData(data) {
  const newSheetData = JSON.parse(data);
  const session = requireAuthSession(newSheetData);
  if (!session) return "Error - Unauthorized: Valid session required.";

  try {
    return withScriptLock(() => {
      const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
      const ownerVal = isPrivileged ? sanitizeSheetInput(newSheetData.goldowner || session.email) : session.email;
      const goldSheet = backendServices.getGoldSheet();
      const headers = goldSheet.getRange(1, 1, 1, Math.max(goldSheet.getLastColumn(), 7)).getValues()[0];
      const formattedDate = Utilities.formatDate(new Date(newSheetData.golddate), tz, "MMM dd, yyyy");
      const uniqueId = Utilities.getUuid();

      const row = backendServices.buildGoldTransactionRow(goldSheet, headers, headers.map(() => ""), uniqueId, formattedDate, ownerVal, newSheetData);
      goldSheet.insertRowBefore(2);
      goldSheet.getRange(2, 1, 1, row.length).setValues([row]);

      invalidateSummaryCache_();
      return "Success - Data inserted successfully";
    });
  } catch (e) {
    return "Error - The following error occurred when saving the data: " + e;
  }
}

/**
* Deletes a gold transaction by uniqueId after verifying caller access.
*/
function deleteTransaction(uniqueId, authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return "Error - Unauthorized: Valid session required.";

  return withScriptLock(() => {
    const data = backendServices.getGoldSheet().getDataRange().getValues();
    const rowIndex = data.findIndex((row, idx) => idx > 0 && String(backendServices.decryptValue(String(row[0] || "")) || row[0]) === String(uniqueId));
    if (rowIndex === -1) return "Error - Transaction not found";

    const rowOwnerRaw = String(backendServices.decryptValue(String(data[rowIndex][3] || "")) || data[rowIndex][3] || "").trim();
    if (!canCallerAccessRecord(rowOwnerRaw, session.email)) {
      return "Error - Unauthorized to delete this transaction.";
    }

    backendServices.getGoldSheet().deleteRow(rowIndex + 1);
    invalidateSummaryCache_();
    return "Success - Deleted transaction successfully";
  });
}

/**
* Updates an existing gold transaction after verifying caller ownership or privileged access.
*/
function updateGoldTransaction(data) {
  try {
    const editData = JSON.parse(data);
    const session = requireAuthSession(editData);
    if (!session) return "Error - Unauthorized: Valid session required.";

    const uniqueId = editData.golduniqueid;
    if (!uniqueId) return "Error - Transaction ID is missing";

    return withScriptLock(() => {
      const goldSheet = backendServices.getGoldSheet();
      const sheetValues = goldSheet.getDataRange().getValues();
      const rowIndex = sheetValues.findIndex((row, idx) => idx > 0 && String(backendServices.decryptValue(String(row[0] || "")) || row[0]) === String(uniqueId));
      if (rowIndex === -1) return "Error - Transaction not found";

      const existingOwnerRaw = String(backendServices.decryptValue(String(sheetValues[rowIndex][3] || "")) || sheetValues[rowIndex][3] || "").trim();
      if (!canCallerAccessRecord(existingOwnerRaw, session.email)) {
        return "Error - Unauthorized to update this transaction.";
      }

      const formattedDate = Utilities.formatDate(new Date(editData.golddate), tz, "MMM dd, yyyy");
      const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
      let ownerEmail = isPrivileged ? String(editData.goldowner || "").trim() : session.email;
      const emailMatch = ownerEmail.match(/\(([^)]+@[^)]+)\)/);
      if (emailMatch) {
        ownerEmail = emailMatch[1].trim();
      } else if (isPrivileged) {
        const userPairs = backendServices.getAllUserNameEmailPairs();
        const matchedUser = userPairs.find(([name]) => String(name).trim().toLowerCase() === ownerEmail.toLowerCase());
        if (matchedUser) ownerEmail = matchedUser[1];
      }

      const updatedRow = backendServices.buildGoldTransactionRow(goldSheet, sheetValues[0], sheetValues[rowIndex], uniqueId, formattedDate, ownerEmail, editData);

      goldSheet.getRange(rowIndex + 1, 1, 1, updatedRow.length).setValues([updatedRow]);

      invalidateSummaryCache_();
      return "Success - Gold transaction updated successfully";
    });
  } catch (e) {
    return "Error - Failed to update gold transaction: " + e;
  }
}

// --- 1.6 TASKS (PLAN MY DAY) ---

/**
* Finds a Live Gold or Live Silver price sheet across candidate Gold workbooks.
*/
function findLiveBullionSheet(isSilver) {
  const workbooks = getGoldCandidateWorkbooks();
  const candidates = isSilver
  ? ["Live Silver Price", "Live Price - Silver", "Live Silver", "Silver Price", "Live Silver Rates", "Silver"]
  : ["Live Gold Price", "Live Gold", "Live Price", "Gold Price", "Live Gold Rates", "Gold Rate"];
  const targetToken = isSilver ? "silver" : "gold";

  for (let i = 0; i < workbooks.length; i++) {
    const wb = workbooks[i];
    const exact = findSheetByNames(wb, candidates);
    if (exact && exact.getLastRow() > 0) return exact;
  }
  for (let i = 0; i < workbooks.length; i++) {
    const sheets = (workbooks[i] && workbooks[i].getSheets) ? (workbooks[i].getSheets() || []) : [];
    const fuzzy = sheets.find((s) => {
      const n = String(s.getName() || "").toLowerCase();
      if (!n.includes(targetToken)) return false;
      if (n.includes("trans") || n.includes("purchase") || n.includes("ledger") || n.includes("gmp")) return false;
      return isSilver ? s.getLastRow() > 0 : (n.includes("live") || n.includes("price") || n.includes("rate")) && s.getLastRow() > 0;
    });
    if (fuzzy) return fuzzy;
  }
  return null;
}

/**
* Checks whether a sheet row 1 looks like Gold Transactions (not Live Price, Silver, GMP, or Ceremony).
*/
function isGoldTransactionsCandidateSheet(sheet) {
  if (!sheet) return false;
  const n = String(sheet.getName() || "").toLowerCase();
  if (n.includes("live") || n.includes("price") || n.includes("silver") || n.includes("gmp") || n.includes("ceremon") || n.includes("task") || n.includes("user") || n.includes("chit") || n.includes("app detail")) {
    return false;
  }
  if (sheet.getLastRow() <= 0) return n.includes("gold");
  const hdr = sheet.getRange(1, 1, 1, Math.min(8, Math.max(1, sheet.getLastColumn()))).getValues()[0].join("|").toLowerCase();
  if (hdr.includes("ceremon") || hdr.includes("to whom")) return false;
  return n.includes("gold") || hdr.includes("carat") || hdr.includes("gram") || hdr.includes("jewel") || hdr.includes("type");
}

// ============================================================================
// SECTION 2: SCHEDULED & AUTOMATED TRIGGER METHODS (ALPHABETICAL ORDER)
// ============================================================================

/**
* TASKS MANAGEMENT SYSTEM. Returns the workbook hosting the Plan My Day Tasks sheet.
*/
backendServices.getTasksWorkbook = function getTasksWorkbook() {
  if (executionCache.tasksWorkbook) return executionCache.tasksWorkbook;
  let url = "";
  try { url = String(backendServices.getDynamicAppDataSpreadsheetUrl() || "").trim(); } catch (e) {}
  if (url) return (executionCache.tasksWorkbook = SpreadsheetApp.openByUrl(url));
  const driveTasksWb = openWorkbookViaCacheOrDrive("wb_url_tasks", ["FTH - Tasks", "FM - Tasks"], null);
  if (driveTasksWb) return (executionCache.tasksWorkbook = driveTasksWb);
  return (executionCache.tasksWorkbook = backendServices.getBaseAppDataWorkbook());
};

function inspectDataSources_() {
  const settings = backendServices.findAppDetailsSheet(backendServices.getAppDetailsWorkbook());
  if (!settings) throw new Error("App Details sheet not found.");
  executionCache.appDetailsSheet = settings;
  backendServices.getAppDetailsConfig(true);
  const describe = sheet => sheet ? {
    workbook: sheet.getParent().getName(), tab: sheet.getName(),
    link: sheet.getParent().getUrl().split("#")[0] + "#gid=" + sheet.getSheetId(),
    rowsBelowHeader: Math.max(0, sheet.getLastRow() - 1)
  } : null;
  const result = {appDetails: describe(settings), planMyDay: describe(backendServices.getTasksSheet(false))};
  console.log(JSON.stringify(result));
  return result;
}

/**
* Returns or initializes the Plan My Day Tasks sheet.
*/
backendServices.getTasksSheet = function getTasksSheet(createIfMissing = true) {
  if (executionCache.tasksSheet) return executionCache.tasksSheet;
  const wb = backendServices.getTasksWorkbook();
  const configuredTasksName = getConfiguredAppSheetName("tasks", "Plan My Day");
  let sheet = wb.getSheetByName(configuredTasksName) || wb.getSheetByName("Plan My Day") || wb.getSheetByName("Tasks") || wb.getSheetByName("PlanMyDay");
  if (!sheet) {
    sheet = wb.getSheets().find(candidate => {
      if (!/\b(?:plan|tasks?)\b/i.test(candidate.getName()) || !candidate.getLastColumn()) return false;
      const cols = getTaskSheetColumnIndices(candidate.getRange(1, 1, 1, candidate.getLastColumn()).getValues()[0]);
      return cols.idxAssignee >= 0 && cols.idxDesc >= 0 && cols.idxStatus >= 0;
    });
  }
  if (!createIfMissing) return sheet;
  if (!sheet) sheet = wb.insertSheet(configuredTasksName);
  if (sheet.getLastRow() === 0) {
    sheet.appendRow(["Task ID", "Assignee", "Description", "Priority", "Status", "Due Date", "Created Date", "Created By", "Recurrence"]);
    sheet.getRange(1, 1, 1, 9).setFontWeight("bold").setBackground("#f1f5f9");
  }
  executionCache.tasksSheet = sheet;
  return executionCache.tasksSheet;
};

/**
* Decrypts a Plan My Day sheet cell, formatting legacy Date objects cleanly when dateFormat is provided.
*/
function decryptTaskField_(val, dateFormat = null) {
  if (val instanceof Date && !isNaN(val.getTime())) {
    return dateFormat ? Utilities.formatDate(val, "Asia/Kolkata", dateFormat) : String(val);
  }
  const s = String(val !== undefined && val !== null ? val : "").trim();
  if (!s) return "";
  return String(backendServices.decryptValue(s) || "").trim();
}

/**
* Normalizes task priority from rawPriority or adjacent columns to High/Normal.
*/
backendServices.normalizeTaskPriority = function normalizeTaskPriority(rawPriority, row) {
  let decPriority = decryptTaskField_(rawPriority);
  if (!/^(high|normal)$/i.test(decPriority) && Array.isArray(row)) {
    const fallbackCandidates = [row[4], row[5], row[3]].map(v => decryptTaskField_(v));
    const matchedPri = fallbackCandidates.find(v => /^(high|normal)$/i.test(v));
    decPriority = matchedPri || "Normal";
  }
  return /^high$/i.test(decPriority) ? "High" : "Normal";
};

/**
* Resolves header-based column indices for the Tasks sheet across 9-col and 10-col layouts.
*/
function getTaskSheetColumnIndices(rawHeaders) {
  const headers = (rawHeaders || []).map((h) => String(h || "").trim().toLowerCase());
  return {
    headers,
    isHeaderRecAtD: String((rawHeaders && rawHeaders[3]) || "").toLowerCase().includes("recur"),
    idxTaskId: headers.findIndex((h) => h.includes("task id") || h.includes("unique id") || h === "id"),
    idxAssignee: headers.findIndex((h) => h.includes("assignee") || h.includes("assigned to")),
    idxDesc: headers.findIndex((h) => h.includes("desc") || h === "task"),
    idxRec: headers.findIndex((h) => h.includes("recur")),
    idxCal: headers.findIndex((h) => h.includes("calendar") || h.includes("invite") || h.includes("event")),
    idxPriority: headers.findIndex((h) => h.includes("prior")),
    idxStatus: headers.findIndex((h) => h.includes("status")),
    idxDueDate: headers.findIndex((h) => h.includes("due")),
    idxCreatedDate: headers.findIndex((h) => h.includes("created date") || h.includes("created on")),
    idxCreatedBy: headers.findIndex((h) => h.includes("created by") || h.includes("assigned by"))
  };
}

/**
* Retrieves tasks list for the authenticated user, or all tasks if Admin (supports server-side pagination).
*/
function getTasks(authToken, options) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return options ? JSON.stringify({ rows: [], page: 1, pageSize: 10, totalCount: 0, totalPages: 0 }) : JSON.stringify([]);
    const targetEmail = session.email;
    const cleanTarget = extractCleanEmail(targetEmail);
    const fullJson = (() => {
      const sheet = backendServices.getTasksSheet(false);
      if (!sheet) return "[]";
      const rows = sheet.getDataRange().getValues();
      if (rows.length <= 1) return JSON.stringify([]);

      const dataRows = rows.slice(1);

      const rawHeaders = rows[0] || [];
      const headers = rawHeaders.map((h) => String(h || "").trim().toLowerCase());
      const isHeaderRecAtD = String(rawHeaders[3] || "").toLowerCase().includes("recur");

      const idxTaskId = headers.findIndex((h) => h.includes("task id") || h.includes("unique id") || h === "id");
      const idxAssignee = headers.findIndex((h) => h.includes("assignee") || h.includes("assigned to"));
      const idxDesc = headers.findIndex((h) => h.includes("desc") || h === "task");
      const idxRec = headers.findIndex((h) => h.includes("recur"));
      const idxCal = headers.findIndex((h) => h.includes("calendar") || h.includes("invite") || h.includes("event"));
      const idxPriority = headers.findIndex((h) => h.includes("prior"));
      const idxStatus = headers.findIndex((h) => h.includes("status"));
      const idxDueDate = headers.findIndex((h) => h.includes("due"));
      const idxCreatedDate = headers.findIndex((h) => h.includes("created date") || h.includes("created on"));
      const idxCreatedBy = headers.findIndex((h) => h.includes("created by") || h.includes("assigned by"));
      const getTaskCreator = (row, hasTaskId, hasRecurrence) => {
        const columns = idxCreatedBy >= 0 ? [idxCreatedBy] : [];
        columns.push(...(hasTaskId && hasRecurrence ? [9, 8, 7] : hasTaskId ? [8, 7] : [8, 7, 6]));
        return columns.map(index => row[index]).find(value => String(value ?? "").trim()) || "";
      };

      const userTasks = dataRows
      .filter((r) => {
        if (!r || !r.some(cell => String(cell || "").trim() !== "")) return false;
        const isCol1Id = String(r[0] || "").startsWith("TSK-");
        const isRecAtD = isCol1Id && (
        isHeaderRecAtD ||
        idxRec === 3 ||
        String(r[3] || "").toLowerCase().match(/^(none|daily|weekly|monthly|yearly|every)/i) ||
        String(r[4] || "").toLowerCase().match(/^(normal|high)/i)
        );

        const rawAssignee = idxAssignee !== -1 ? r[idxAssignee] : (isCol1Id ? r[1] : r[0]);
        const rawCreatedBy = getTaskCreator(r, isCol1Id, isRecAtD);
        const rawDesc = idxDesc !== -1 ? r[idxDesc] : (isCol1Id ? r[2] : r[1]);

        const assignee = backendServices.decryptValue(rawAssignee).trim().toLowerCase();
        const createdBy = backendServices.decryptValue(rawCreatedBy).trim().toLowerCase();
        const decDesc = backendServices.decryptValue(rawDesc).trim();
        if (!decDesc && !assignee && !String(r[0] || "").startsWith("TSK-")) return false;
        if (targetEmail) {
          const cleanAssignee = extractCleanEmail(assignee);
          const cleanCreatedBy = extractCleanEmail(createdBy);

          if (cleanTarget) {
            if (cleanCreatedBy === cleanTarget) return true;
            return cleanAssignee === cleanTarget;
          }
          return assignee === targetEmail || createdBy === targetEmail;
        }
        return true;
      })
      .map((r) => {
        const isCol1Id = String(r[0] || "").startsWith("TSK-");
        const isRecAtD = isCol1Id && (
        isHeaderRecAtD ||
        idxRec === 3 ||
        String(r[3] || "").toLowerCase().match(/^(none|daily|weekly|monthly|yearly|every)/i) ||
        String(r[4] || "").toLowerCase().match(/^(normal|high)/i)
        );

        let rawDueDate = idxDueDate !== -1 ? r[idxDueDate] : (isCol1Id ? (isRecAtD ? (r[7] !== undefined ? r[7] : r[6]) : r[5]) : r[4]);
        let rawCreatedDate = idxCreatedDate !== -1 ? r[idxCreatedDate] : (isCol1Id ? (isRecAtD ? (r[8] !== undefined ? r[8] : r[7]) : r[6]) : r[5]);

        let dueDate = decryptTaskField_(rawDueDate, "yyyy-MM-dd");
        if (String(dueDate || "").trim().toLowerCase() === "normal" || String(dueDate || "").trim().toLowerCase() === "high") {
          dueDate = "";
        }
        const createdDate = decryptTaskField_(rawCreatedDate, "yyyy-MM-dd HH:mm");

        const rawAssignee = idxAssignee !== -1 ? r[idxAssignee] : (isCol1Id ? r[1] : r[0]);
        const rawCreatedBy = getTaskCreator(r, isCol1Id, isRecAtD);
        const rawDesc = idxDesc !== -1 ? r[idxDesc] : (isCol1Id ? r[2] : r[1]);
        const rawRec = idxRec !== -1 ? r[idxRec] : (isCol1Id ? (isRecAtD ? r[3] : r[8]) : r[2]);
        const rawCal = idxCal !== -1 ? r[idxCal] : (isCol1Id ? r[9] : r[4]);
        const rawPriority = idxPriority !== -1 ? r[idxPriority] : (isCol1Id ? (isRecAtD ? (r[5] !== undefined ? r[5] : r[4]) : r[3]) : r[3]);
        const rawStatus = idxStatus !== -1 ? r[idxStatus] : (isCol1Id ? (isRecAtD ? (r[6] !== undefined ? r[6] : r[5]) : r[4]) : r[5]);
        const rawTaskId = (idxTaskId !== -1 && String(r[idxTaskId] || "").trim()) ? String(r[idxTaskId]) : (isCol1Id ? String(r[0] || "") : "");

        const decAssignee = backendServices.decryptValue(rawAssignee);
        const decCreatedBy = backendServices.decryptValue(rawCreatedBy);

        let cleanRec = decryptTaskField_(rawRec) || "None";
        if (!/^(Daily|Weekly|Monthly|Yearly|Every)/i.test(cleanRec)) cleanRec = "None";

        const decPriority = backendServices.normalizeTaskPriority(rawPriority, r);
        const decStatus = decryptTaskField_(rawStatus) || "Open";
        const decCal = decryptTaskField_(rawCal) || (isCol1Id ? decryptTaskField_(r[9]) : decryptTaskField_(r[8]));

        return {
          assignee: decAssignee || (isCol1Id ? backendServices.decryptValue(r[1]) : backendServices.decryptValue(r[0])),
          assigneeName: backendServices.getUserNameByEmail(decAssignee),
          description: backendServices.decryptValue(rawDesc),
          recurrence: cleanRec,
          priority: decPriority,
          status: decStatus,
          dueDate: dueDate || "",
          createdDate: createdDate || "",

          createdBy: decCreatedBy,
          createdByName: /^system$/i.test(decCreatedBy) ? "System" : backendServices.getUserNameByEmail(decCreatedBy),
          taskId: rawTaskId,

          calendarEventId: decCal
        };
      });

      return JSON.stringify(userTasks);
    })();
    if (options && typeof options === "object" && options.page) {
      const allTasks = JSON.parse(fullJson || "[]");
      const pageSize = Math.max(1, Math.min(50, Number(options.pageSize) || 10));
      const totalCount = Array.isArray(allTasks) ? allTasks.length : 0;
      const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
      const page = Math.max(1, Math.min(totalPages, Number(options.page) || 1));
      const startIdx = (page - 1) * pageSize;
      return JSON.stringify({
        rows: Array.isArray(allTasks) ? allTasks.slice(startIdx, startIdx + pageSize) : [],
        page,
        pageSize,
        totalCount,
        totalPages
      });
    }
    return fullJson;
  } catch (e) {
    throw new Error("Could not load Plan My Day tasks. Please refresh and try again.");
  }
}

/**
* Returns task summary metrics for the authenticated session user.
*/
function getTasksSummary(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) {
    return JSON.stringify({ openCount: 0, overdueCount: 0, dueTodayCount: 0, assignedByMeCount: 0, tasks: [] });
  }
  return backendServices.computeTasksSummaryForEmail(session.email);
}

/**
* Computes task summary counts and list for a verified user email.
*/
backendServices.computeTasksSummaryForEmail = function computeTasksSummaryForEmail(targetEmailInput) {
  try {
    const targetEmail = extractCleanEmail(targetEmailInput);
    if (!targetEmail) {
      return JSON.stringify({ openCount: 0, overdueCount: 0, dueTodayCount: 0, assignedByMeCount: 0, tasks: [] });
    }
    const isAdmin = false;
    const sheet = backendServices.getTasksSheet(false);
    const rows = sheet ? sheet.getDataRange().getValues() : [];
    if (rows.length <= 1) {
      return JSON.stringify({ openCount: 0, overdueCount: 0, dueTodayCount: 0, assignedByMeCount: 0, tasks: [] });
    }

    const rawHeaders = rows[0] || [];
    const headers = rawHeaders.map((h) => String(h || "").trim().toLowerCase());
    const isHeaderRecAtD = String(rawHeaders[3] || "").toLowerCase().includes("recur");

    const idxTaskId = headers.findIndex((h) => h.includes("task id") || h === "id");
    const idxAssignee = headers.findIndex((h) => h.includes("assignee") || h.includes("assigned to"));
    const idxDesc = headers.findIndex((h) => h.includes("desc") || h === "task");
    const idxRec = headers.findIndex((h) => h.includes("recur"));
    const idxPriority = headers.findIndex((h) => h.includes("prior"));
    const idxStatus = headers.findIndex((h) => h.includes("status"));
    const idxDueDate = headers.findIndex((h) => h.includes("due"));
    const idxCreatedDate = headers.findIndex((h) => h.includes("created date") || h.includes("created on"));
    const idxCreatedBy = headers.findIndex((h) => h.includes("created by") || h.includes("assigned by"));

    const dataRows = rows.slice(1);
    const todayStr = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");

    let openCount = 0;
    let overdueCount = 0;
    let dueTodayCount = 0;
    let assignedByMeCount = 0;
    const userTasks = [];

    dataRows.forEach((r) => {

      if (!r || !r.some(cell => String(cell || "").trim() !== "")) return;
      const isCol1Id = String(r[0] || "").startsWith("TSK-");
      const isRecAtD = isCol1Id && (
      isHeaderRecAtD ||
      idxRec === 3 ||
      String(r[3] || "").toLowerCase().match(/^(none|daily|weekly|monthly|yearly|every)/i) ||
      String(r[4] || "").toLowerCase().match(/^(normal|high)/i)
      );

      const rawAssignee = idxAssignee !== -1 ? r[idxAssignee] : (isCol1Id ? r[1] : r[0]);
      let rawCreatedBy = "";
      if (idxCreatedBy !== -1 && r[idxCreatedBy] !== undefined && String(r[idxCreatedBy]).trim() !== "") {
        rawCreatedBy = r[idxCreatedBy];
      } else if (isCol1Id) {
        if (isRecAtD) {
          rawCreatedBy = (r[9] !== undefined && String(r[9]).trim() !== "") ? r[9] : ((r[8] !== undefined && String(r[8]).trim() !== "") ? r[8] : r[7]);
        } else {
          rawCreatedBy = (r[8] !== undefined && String(r[8]).trim() !== "") ? r[8] : r[7];
        }
      } else {
        rawCreatedBy = (r[8] !== undefined && String(r[8]).trim() !== "") ? r[8] : ((r[7] !== undefined && String(r[7]).trim() !== "") ? r[7] : r[6]);
      }
      const rawDesc = idxDesc !== -1 ? r[idxDesc] : (isCol1Id ? r[2] : r[1]);
      const rawRec = idxRec !== -1 ? r[idxRec] : (isCol1Id ? (isRecAtD ? r[3] : r[8]) : r[2]);
      const rawPriority = idxPriority !== -1 ? r[idxPriority] : (isCol1Id ? (isRecAtD ? (r[5] !== undefined ? r[5] : r[4]) : r[3]) : r[3]);
      const rawStatus = idxStatus !== -1 ? r[idxStatus] : (isCol1Id ? (isRecAtD ? (r[6] !== undefined ? r[6] : r[5]) : r[4]) : r[5]);
      const rawDueDate = idxDueDate !== -1 ? r[idxDueDate] : (isCol1Id ? (isRecAtD ? (r[7] !== undefined ? r[7] : r[6]) : r[5]) : r[6]);
      const rawCreatedDate = idxCreatedDate !== -1 ? r[idxCreatedDate] : (isCol1Id ? (isRecAtD ? (r[8] !== undefined ? r[8] : r[7]) : r[6]) : r[7]);
      const rawTaskId = (idxTaskId !== -1 && String(r[idxTaskId] || "").trim()) ? String(r[idxTaskId]) : (isCol1Id ? String(r[0] || "") : "");

      const decAssignee = backendServices.decryptValue(rawAssignee).trim().toLowerCase();
      const decCreatedBy = backendServices.decryptValue(rawCreatedBy).trim().toLowerCase();
      const decDesc = backendServices.decryptValue(rawDesc).trim();

      if (!decDesc && !decAssignee && !String(r[0] || "").startsWith("TSK-")) return;
      const assignee = decAssignee;
      const createdBy = decCreatedBy;

      const cleanAssignee = extractCleanEmail(decAssignee);
      const cleanCreatedBy = extractCleanEmail(decCreatedBy);
      const cleanTarget = extractCleanEmail(targetEmail);

      const targetName = backendServices.getUserNameByEmail(targetEmail).trim().toLowerCase();
      const isAssignedToMe = Boolean(targetEmail && assignee === targetEmail);
      const isTrulyAssignedToMe = isAssignedToMe || Boolean(cleanTarget && cleanAssignee === cleanTarget) || Boolean(targetName && (assignee === targetName || decAssignee.includes(targetName)));
      const isAssignedByMe = Boolean(targetEmail && createdBy === targetEmail);
      const isTrulyAssignedByMe = isAssignedByMe || Boolean(cleanTarget && cleanCreatedBy === cleanTarget) || Boolean(targetName && (createdBy === targetName || decCreatedBy.includes(targetName)));

      const decStatusStr = decryptTaskField_(rawStatus) || "Open";
      const status = decStatusStr.toLowerCase();
      const isOpen = !["closed", "completed", "hold"].includes(status);

      if ((isAssignedByMe || isTrulyAssignedByMe) && isOpen) {
        assignedByMeCount++;
      }

      if (targetEmail && !isAdmin && !(isAssignedToMe || isTrulyAssignedToMe || isAssignedByMe || isTrulyAssignedByMe)) return;

      const dueDate = decryptTaskField_(rawDueDate, "yyyy-MM-dd");
      const createdDate = decryptTaskField_(rawCreatedDate, "yyyy-MM-dd HH:mm");

      if (isOpen && (isAssignedToMe || isTrulyAssignedToMe)) {
        openCount++;
        if (dueDate) {
          if (dueDate < todayStr) overdueCount++;
          else if (dueDate === todayStr) dueTodayCount++;
        }
      }

      userTasks.push({
        assignee: decAssignee || (isCol1Id ? backendServices.decryptValue(r[1]) : backendServices.decryptValue(r[0])),
        assigneeName: backendServices.getUserNameByEmail(decAssignee),
        description: backendServices.decryptValue(rawDesc),
        recurrence: decryptTaskField_(rawRec) || "None",
        priority: decryptTaskField_(rawPriority) || "Normal",
        status: decStatusStr,
        dueDate: dueDate,
        createdDate: createdDate,
        createdBy: decCreatedBy || (isCol1Id ? backendServices.decryptValue(isRecAtD ? r[8] : r[7]) : backendServices.decryptValue(r[6])),
        createdByName: /^system$/i.test(decCreatedBy) ? "System" : backendServices.getUserNameByEmail(decCreatedBy),
        taskId: rawTaskId
      });
    });

    return JSON.stringify({
      openCount,
      overdueCount,
      dueTodayCount,
      assignedByMeCount,
      tasks: userTasks
    });
  } catch (e) {
    throw new Error("Could not load Plan My Day counts.");
  }
};

/**
* Synchronizes task operations with Google Calendar using CalendarApp.
*/
backendServices.syncTaskWithCalendar = function syncTaskWithCalendar(taskData, action) {
  try {
    if (typeof CalendarApp === "undefined") {
      if (action === "HOLD") throw new Error("Calendar unavailable");
      return null;
    }

    const cal = CalendarApp.getDefaultCalendar();
    if (!cal) {
      if (action === "HOLD") throw new Error("Calendar unavailable");
      return null;
    }

    const taskId = String(taskData.taskId || "").trim();
    const description = String(taskData.description || "").trim();
    const priority = String(taskData.priority || "Normal").trim();
    const status = String(taskData.status || "Open").trim();
    const dueDateStr = String(taskData.dueDate || "").trim();
    const assignee = String(taskData.assignee || "").trim();
    const creator = String(taskData.createdBy || "").trim();
    const recurrence = String(taskData.recurrence || "None").trim();
    let eventId = String(taskData.calendarEventId || "").trim();

    if (action === "HOLD") {
      const matchingEvents = findCalendarEventByTaskId(cal, taskId, dueDateStr, true);
      if (eventId && eventId.toLowerCase() !== "yes") {
        const linkedEvent = cal.getEventById(eventId);
        if (linkedEvent) matchingEvents.push(linkedEvent);
      }
      const eventsById = new Map(matchingEvents.map(event => [event.getId(), event]));
      for (const event of eventsById.values()) {
        if (event.isRecurringEvent()) event.getEventSeries().deleteEventSeries();
        else event.deleteEvent();
      }
      return null;
    }

    const assigneeName = backendServices.getUserNameByEmail(assignee);
    const creatorName = backendServices.getUserNameByEmail(creator);

    const eventDesc = [
      "Task ID: " + taskId,
      "Description: " + backendServices.redactEmailAddresses(description),
      "Priority: " + priority,
      "Status: " + status,
      "Assignee: " + (assigneeName || "Portal user"),
      "Assigned By: " + (creatorName || "System"),
      "Recurrence: " + recurrence,
      "Managed by: " + getDynamicAppTitle()
    ].join("\n");

    const eventTitle = (status.toLowerCase() === "closed" ? "[COMPLETED] " : "[Task] ") + backendServices.redactEmailAddresses(description) + (priority.toLowerCase() === "high" ? " [HIGH]" : "");

    if (action === "DELETE") {
      let event = null;
      if (eventId) {
        try { event = cal.getEventById(eventId); } catch (e) {}
      }
      if (!event && taskId) {
        event = findCalendarEventByTaskId(cal, taskId, dueDateStr);
      }
      if (event) {
        event.deleteEvent();
      }
      return null;
    }

    if (action === "STATUS_CHANGE") {
      let event = null;
      if (eventId) {
        try { event = cal.getEventById(eventId); } catch (e) {}
      }
      if (!event && taskId) {
        event = findCalendarEventByTaskId(cal, taskId, dueDateStr);
      }
      if (event) {
        event.setTitle(eventTitle);
        event.setDescription(eventDesc);
        return event.getId();
      }
      if (!event && status.toLowerCase() !== "closed" && dueDateStr) {
        return backendServices.syncTaskWithCalendar(taskData, "CREATE");
      }
      return null;
    }

    if (action === "UPDATE") {
      let event = null;
      if (eventId && !eventId.includes("Yes") && !eventId.includes("No") && !eventId.includes("Normal") && !eventId.includes("High")) {
        try { event = cal.getEventById(eventId); } catch (e) {}
      }
      if (!event && taskId) {
        event = findCalendarEventByTaskId(cal, taskId, dueDateStr);
      }
      if (event) {
        try {
          event.deleteEvent();
        } catch (delErr) {}
        return backendServices.syncTaskWithCalendar(taskData, "CREATE");
      } else if (dueDateStr) {
        return backendServices.syncTaskWithCalendar(taskData, "CREATE");
      }
      return null;
    }

    if (action === "CREATE") {
      if (!dueDateStr) return null;
      const dParts = dueDateStr.split("-");
      if (dParts.length !== 3) return null;
      const dObj = new Date(Number(dParts[0]), Number(dParts[1]) - 1, Number(dParts[2]));
      if (isNaN(dObj.getTime())) return null;

      const calOptions = { description: eventDesc, sendInvites: false };
      let event = null;
      if (recurrence && recurrence !== "None" && typeof CalendarApp !== "undefined" && CalendarApp.newRecurrence) {
        try {
          const recRule = CalendarApp.newRecurrence();
          const recLower = recurrence.toLowerCase();
          if (recLower.includes("daily")) {
            recRule.addDailyRule();
          } else if (recLower.includes("day")) {
            const numDays = parseInt(recurrence.replace(/[^0-9]/g, ""), 10) || 2;
            recRule.addDailyRule().interval(numDays);
          } else if (recLower.includes("week")) {
            recRule.addWeeklyRule();
          } else if (recLower.includes("month")) {
            recRule.addMonthlyRule();
          }
          event = cal.createAllDayEventSeries(eventTitle, dObj, recRule, calOptions);
        } catch (seriesErr) {
          event = cal.createAllDayEvent(eventTitle, dObj, calOptions);
        }
      } else {
        event = cal.createAllDayEvent(eventTitle, dObj, calOptions);
      }
      try {
        if (event && event.setTag) event.setTag("taskId", taskId);
      } catch (te) {}
      return event ? event.getId() : null;
    }

    return null;
  } catch (err) {
    if (action === "HOLD") throw new Error("Could not remove the linked calendar event. Please try again.");
    return null;
  }
};

/**
* Searches for an existing calendar event matching taskId in tags or description.
*/
function findCalendarEventByTaskId(cal, taskId, dueDateStr, allMatches = false) {
  try {
    if (!cal || !taskId) return null;
    let startDate = new Date();
    startDate.setDate(startDate.getDate() - 120);
    let endDate = new Date();
    endDate.setDate(endDate.getDate() + 365);

    if (dueDateStr) {
      let d = null;
      if (dueDateStr instanceof Date && !isNaN(dueDateStr.getTime())) {
        d = dueDateStr;
      } else {
        const p = String(dueDateStr).split("-");
        if (p.length === 3) {
          d = new Date(Number(p[0]), Number(p[1]) - 1, Number(p[2]));
        } else {
          const parsed = new Date(dueDateStr);
          if (!isNaN(parsed.getTime())) d = parsed;
        }
      }
      if (d && !isNaN(d.getTime())) {
        startDate = new Date(d.getTime() - 60 * 86400000);
        endDate = new Date(d.getTime() + 60 * 86400000);
      }
    }

    const events = cal.getEvents(startDate, endDate);
    const matches = [];
    for (let i = 0; i < events.length; i++) {
      const ev = events[i];
      let tagged = false;
      try {
        tagged = ev.getTag("taskId") === taskId;
      } catch (e) {}
      const desc = ev.getDescription() || "";
      if (tagged || desc.split(/\r?\n/).includes("Task ID: " + taskId) ||
          (!allMatches && (desc.includes(taskId) || (ev.getTitle() || "").includes(taskId)))) {
        if (!allMatches) return ev;
        matches.push(ev);
      }
    }
    return allMatches ? matches : null;
  } catch (err) {
    if (allMatches) throw err;
    return null;
  }
}

/**
* Creates a new task in the Tasks spreadsheet, loops assigned by user in CC, and syncs calendar.
*/
backendServices.isInvalidNewTaskDueDate = function isInvalidNewTaskDueDate(value) {
  if (!value) return false;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return true;
  const day = new Date(value + "T00:00:00Z");
  return !Number.isFinite(day.getTime()) || day.toISOString().slice(0, 10) !== value || value < formatDateIST(new Date(), "yyyy-MM-dd");
};

function createTask(taskDataJson) {
  try {
    let payload;
    try {
      payload = typeof taskDataJson === "object" ? taskDataJson : JSON.parse(taskDataJson);
    } catch (e) {
      return "Error - Invalid task data payload.";
    }

    const session = requireAuthSession(payload);
    if (!session) {
      return "Error - Unauthorized: Must be logged in to create tasks.";
    }
    const creatorEmail = session.email;
    const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";

    let assignee = String(payload.assignee || "").trim().toLowerCase();
    const description = sanitizeSheetInput(String(payload.description || "").trim());
    const priority = sanitizeSheetInput(String(payload.priority || "Normal").trim());
    const dueDate = String(payload.dueDate || "").trim();

    if (!isPrivileged) {
      assignee = creatorEmail;
    }

    if (!assignee) return "Error - Assignee email is required.";
    if (!description) return "Error - Task description is required.";
    if (backendServices.isInvalidNewTaskDueDate(dueDate)) return "Error - Select a due date of today or later.";

    return withScriptLock(() => {
      const sheet = backendServices.getTasksSheet();
      const taskId = "TSK-" + formatDateIST(new Date(), "yyyyMMdd") + "-" + Math.floor(1000 + Math.random() * 9000);
      const nowStr = formatDateIST(new Date(), "yyyy-MM-dd HH:mm:ss");
      const recurrence = sanitizeSheetInput(String(payload.recurrence || "None").trim());
      const sendInvite = !!payload.sendCalendarInvite;
      let calEventId = "";
      if (sendInvite && dueDate) {
        try {
          calEventId = backendServices.syncTaskWithCalendar({
            taskId: taskId,
            description: description,
            priority: priority,
            status: "Open",
            dueDate: dueDate,
            assignee: assignee,
            createdBy: creatorEmail,
            recurrence: recurrence
          }, "CREATE") || "";
        } catch (calErr) {}
      }

      const rawHeaders = sheet.getRange(1, 1, 1, Math.max(1, sheet.getLastColumn())).getValues()[0] || [];
      const taskHeaders = rawHeaders.map(h => String(h || "").trim().toLowerCase());
      const taskColumns = getTaskSheetColumnIndices(rawHeaders);
      if (sendInvite && taskColumns.idxTaskId >= 0 && taskColumns.idxCal < 0) {
        taskColumns.idxCal = rawHeaders.length;
        sheet.getRange(1, rawHeaders.length + 1).setValue("Calendar");
      }
      const hasTaskIdCol = taskHeaders.some(h => h.includes("task id") || h.includes("unique id") || h === "id");
      const hasCalCol = taskHeaders.some(h => h.includes("calendar") || h.includes("invite") || h.includes("event"));
      const calValue = sendInvite ? (calEventId || "Yes") : "No";

      let newTaskRow = [];
      const encAssignee = backendServices.encryptValue(assignee);
      const encDesc = backendServices.encryptValue(description);
      const encRec = backendServices.encryptValue(recurrence);
      const encCal = backendServices.encryptValue(calValue);
      const encPriority = backendServices.encryptValue(priority);
      const encStatus = backendServices.encryptValue("Open");
      const encDue = dueDate ? backendServices.encryptValue(dueDate) : "";
      const encCreated = backendServices.encryptValue(nowStr);
      const encCreator = backendServices.encryptValue(creatorEmail);
      if ([taskColumns.idxTaskId, taskColumns.idxAssignee, taskColumns.idxDesc, taskColumns.idxPriority, taskColumns.idxStatus, taskColumns.idxDueDate, taskColumns.idxCreatedBy].every(index => index >= 0)) {
        newTaskRow = new Array(Math.max(taskHeaders.length, taskColumns.idxCal + 1)).fill("");
        [
          [taskColumns.idxTaskId, taskId], [taskColumns.idxAssignee, encAssignee], [taskColumns.idxDesc, encDesc],
          [taskColumns.idxPriority, encPriority], [taskColumns.idxStatus, encStatus], [taskColumns.idxDueDate, encDue],
          [taskColumns.idxCreatedBy, encCreator], [taskColumns.idxCreatedDate, encCreated], [taskColumns.idxCal, encCal],
          [taskColumns.idxRec, encRec]
        ].forEach(([index, value]) => { if (index >= 0) newTaskRow[index] = value; });
      } else if (hasTaskIdCol) {
        if (hasCalCol || taskHeaders.length >= 10) {
          newTaskRow = [taskId, encAssignee, encDesc, encRec, encCal, encPriority, encStatus, encDue, encCreated, encCreator];
        } else {
          newTaskRow = String(taskHeaders[3] || "").includes("recur")
            ? [taskId, encAssignee, encDesc, encRec, encPriority, encStatus, encDue, encCreated, encCreator]
            : [taskId, encAssignee, encDesc, encPriority, encStatus, encDue, encCreated, encCreator, encRec];
        }
      } else {
        newTaskRow = [encAssignee, encDesc, encRec, encCal, encPriority, encStatus, encDue, encCreated, encCreator];
      }

      sheet.insertRowBefore(2);
      sheet.getRange(2, 1, 1, newTaskRow.length).setValues([newTaskRow]);
      invalidateSummaryCache_();

      const body = `
        <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">New Task Assigned to You</div>
        <p>A new task has been assigned to you by <b>${escapeHtml(backendServices.getUserNameByEmail(creatorEmail))}</b> in Plan My Day:</p>
        <table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13.5px;">
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Description</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(String(description || "").length > 120 ? String(description || "").slice(0, 120).trim() + "..." : String(description || ""))}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Priority</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(priority)}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Due Date</td><td style="padding: 8px; border: 1px solid #e2e8f0; color: #ef4444; font-weight: bold;">${escapeHtml(dueDate || "No deadline")}</td></tr>
        </table>
        <div style="margin: 20px 0; text-align: center;">
          <a href="${escapeHtml(getDynamicPortalUrl())}" style="background-color: #7953a5; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">View in Portal</a>
        </div>
        <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
      `;

      let icsSpec = null;
      if (sendInvite) {
        try {
          const icsContent = backendServices.buildTaskCalendarIcs(taskId, description, dueDate, priority);
          if (icsContent) icsSpec = { content: icsContent, filename: "task-" + taskId + ".ics" };
        } catch (icsErr) {}
      }

      const ccCreator = extractCleanEmail(assignee) !== creatorEmail ? creatorEmail : null;
      const options = { taskCreator: creatorEmail };
      const queued = backendServices.sendMailAsync(PLAN_MY_DAY_TASK_SUBJECT, assignee, body, ccCreator, false, creatorEmail, options, icsSpec);
      if (!queued) return "Success - Task created, but the assignment email could not be queued.";

      return "Success - Task created successfully";
    });
  } catch (e) {
    return "Error - Failed to create task: " + (e.message || e);
  }
}

/**
* Updates task progress, or holds and resumes a task for its creator.
*/
function updateTaskStatus(taskId, newStatus, authToken) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return "Error - Unauthorized: Valid session required.";
    return withScriptLock(() => backendServices.updateTaskStatus(taskId, newStatus, session));
  } catch (e) {
    return "Error - Could not update the task. Please try again.";
  }
}

backendServices.updateTaskStatus = function updateTaskStatus(taskId, newStatus, session) {
  try {
    const callerEmail = session.email;
    const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
    const cleanTaskId = String(taskId || "").trim();
    const cleanStatus = sanitizeSheetInput(String(newStatus || "Closed").trim());

    if (!cleanTaskId) return "Error - Task ID is required.";

    const sheet = backendServices.getTasksSheet();
    const allRows = sheet.getDataRange().getValues();
    const rowIndex = allRows.findIndex((r, i) => i > 0 && (String(r[0] || "").trim() === cleanTaskId || String(r[7] || "").trim() === cleanTaskId));

    if (rowIndex === -1) return "Error - Task not found.";

    const rowNum = rowIndex + 1;
    const isCol1Id = String(allRows[rowIndex][0] || "").startsWith("TSK-");
    const taskAssignee = backendServices.decryptValue(isCol1Id ? allRows[rowIndex][1] : allRows[rowIndex][0]).trim().toLowerCase();

    const taskHeaders = (allRows[0] || []).map(h => String(h || "").trim().toLowerCase());
    const isHeaderRecAtD = String(taskHeaders[3] || "").includes("recur");
    const idxStatusHeader = taskHeaders.findIndex(h => h.includes("status"));
    const idxRec = taskHeaders.findIndex(h => h.includes("recur"));
    const idxPriority = taskHeaders.findIndex(h => h.includes("prior"));
    const idxDueDate = taskHeaders.findIndex(h => h.includes("due"));
    const idxCreatedBy = taskHeaders.findIndex(h => h.includes("created by") || h.includes("assigned by"));
    const idxCal = taskHeaders.findIndex(h => h.includes("calendar") || h.includes("invite") || h.includes("event"));

    const isRecAtD = isCol1Id && (
    isHeaderRecAtD ||
    String(decryptTaskField_(allRows[rowIndex][3]) || "").toLowerCase().match(/^(none|daily|weekly|monthly|yearly|every)/i) ||
    String(decryptTaskField_(allRows[rowIndex][4]) || "").toLowerCase().match(/^(normal|high)/i)
    );

    const statusCol = idxStatusHeader !== -1 ? (idxStatusHeader + 1) : (isCol1Id ? (isRecAtD ? (taskHeaders.length >= 10 ? 7 : 6) : 5) : 4);
    const taskRecurrence = decryptTaskField_(idxRec !== -1 ? allRows[rowIndex][idxRec] : (isCol1Id ? (isRecAtD ? allRows[rowIndex][3] : allRows[rowIndex][8]) : allRows[rowIndex][7])) || "None";
    const taskPriority = decryptTaskField_(idxPriority !== -1 ? allRows[rowIndex][idxPriority] : (isCol1Id ? (isRecAtD ? (allRows[rowIndex][5] !== undefined ? allRows[rowIndex][5] : allRows[rowIndex][4]) : allRows[rowIndex][3]) : allRows[rowIndex][2])) || "Normal";
    const taskDueDate = decryptTaskField_(idxDueDate !== -1 ? allRows[rowIndex][idxDueDate] : (isCol1Id ? (isRecAtD ? (allRows[rowIndex][7] !== undefined ? allRows[rowIndex][7] : allRows[rowIndex][6]) : allRows[rowIndex][5]) : allRows[rowIndex][4]), "yyyy-MM-dd");
    const rawCreator = idxCreatedBy !== -1 ? allRows[rowIndex][idxCreatedBy] : (isCol1Id ? (isRecAtD ? (allRows[rowIndex][9] !== undefined ? allRows[rowIndex][9] : allRows[rowIndex][8]) : allRows[rowIndex][7]) : allRows[rowIndex][6]);
    const taskCreator = backendServices.decryptValue(rawCreator);
    const existingCalId = decryptTaskField_(idxCal >= 0 ? allRows[rowIndex][idxCal] : (taskHeaders.length ? "" : (isCol1Id ? allRows[rowIndex][9] : allRows[rowIndex][8])));
    const status = decryptTaskField_(allRows[rowIndex][statusCol - 1]).toLowerCase();
    const nextStatus = cleanStatus.toLowerCase();
    const isCreator = extractCleanEmail(taskCreator) === callerEmail;

    if (nextStatus === "hold") {
      if (!isCreator) return "Error - Only the person who created the task can put it on hold.";
      if (["closed", "completed"].includes(status)) return "Error - Reopen the task before putting it on hold.";
      if (status === "hold") return "Success - This task is already on hold.";
      if (existingCalId && existingCalId.toLowerCase() !== "no") {
        backendServices.syncTaskWithCalendar({ taskId: cleanTaskId, dueDate: taskDueDate, calendarEventId: existingCalId }, "HOLD");
      }
      const row = allRows[rowIndex].slice();
      row[statusCol - 1] = backendServices.encryptValue("Hold");
      const dueColumn = idxDueDate >= 0 ? idxDueDate : (isCol1Id ? (isRecAtD ? (taskHeaders.length >= 10 ? 7 : 6) : 5) : 4);
      const repeatColumn = idxRec >= 0 ? idxRec : (isCol1Id ? (isRecAtD ? 3 : 8) : 2);
      for (const column of [dueColumn, repeatColumn, idxCal]) {
        if (column >= 0 && column < row.length && column !== statusCol - 1) row[column] = "";
      }
      sheet.getRange(rowNum, 1, 1, row.length).setValues([row]);
      try {
        const rawDesc = backendServices.decryptValue(isCol1Id ? allRows[rowIndex][2] : allRows[rowIndex][1]);
        const updatedByName = backendServices.getUserNameByEmail(callerEmail) || "User";
        const creatorMailbox = backendServices.mailboxes(taskCreator)[0] || "";
        const ccFinal = creatorMailbox && creatorMailbox !== extractCleanEmail(taskAssignee) ? creatorMailbox : null;
        const holdBody = `
          <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Task Put On Hold</div>
          <p>The following task has been put <b>On Hold</b> by <b>${escapeHtml(updatedByName)}</b> in Plan My Day:</p>
          <table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13.5px;">
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Description</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(rawDesc || "Task update")}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Priority</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(taskPriority)}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Status</td><td style="padding: 8px; border: 1px solid #e2e8f0; color: #f59e0b; font-weight: bold;">Hold</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Assignee</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(backendServices.getUserNameByEmail(taskAssignee) || taskAssignee)}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Assigned By</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(backendServices.getUserNameByEmail(taskCreator) || taskCreator)}</td></tr>
          </table>
          <div style="margin: 20px 0; text-align: center;">
            <a href="${escapeHtml(getDynamicPortalUrl())}" style="background-color: #7953a5; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">View in Portal</a>
          </div>
          <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        `;
        if (taskAssignee && taskAssignee.includes("@")) {
          backendServices.sendMailAsync(PLAN_MY_DAY_TASK_SUBJECT, taskAssignee, holdBody, ccFinal, false, creatorMailbox || taskAssignee, { taskCreator: creatorMailbox });
        }
      } catch (holdMailErr) {}
      invalidateSummaryCache_();
      return "Success - Task put on hold.";
    }

    if (["closed", "completed"].includes(status) && nextStatus === "open" && !isCreator) {
      return "Error - Only the person who assigned the task can reopen it.";
    }
    if (status === "hold" ? (!isCreator || nextStatus !== "open") : (taskAssignee !== callerEmail && !isPrivileged && !(isCreator && nextStatus === "open"))) {
      return "Error - You cannot change this task’s status.";
    }
    sheet.getRange(rowNum, statusCol).setValue(backendServices.encryptValue(cleanStatus));

    try {
      if (existingCalId && existingCalId !== "No") backendServices.syncTaskWithCalendar({
        taskId: cleanTaskId,
        description: backendServices.decryptValue(isCol1Id ? allRows[rowIndex][2] : allRows[rowIndex][1]),
        priority: taskPriority,
        status: cleanStatus,
        dueDate: taskDueDate,
        assignee: taskAssignee,
        createdBy: taskCreator,
        recurrence: taskRecurrence,
        calendarEventId: existingCalId
      }, "STATUS_CHANGE");
    } catch (calErr) {
    }

    let nextMsg = "";
    if (cleanStatus.toLowerCase() === "closed") {
      const recurrence = taskRecurrence;
      if (recurrence && recurrence.toLowerCase() !== "none") {
        try {
          const currentDueDate = taskDueDate;
          let baseDate = new Date();
          if (currentDueDate) {
            const parsedD = new Date(currentDueDate);
            if (!isNaN(parsedD.getTime())) baseDate = parsedD;
          }
          let nextDate = new Date(baseDate);
          const today = new Date();
          today.setHours(0, 0, 0, 0);
          let shouldSchedule = true;

          const customMatch = recurrence.match(/Every\s+(\d+)\s+([A-Za-z]+)(?:\s+until\s+([\d-]+))?/i);
          // Calculates the next due date for a recurring task schedule.
          function advanceRecurringDate() {
            if (customMatch) {
              const interval = parseInt(customMatch[1], 10) || 1;
              const unit = customMatch[2].toLowerCase();
              if (unit.startsWith("day")) {
                nextDate.setDate(nextDate.getDate() + interval);
              } else if (unit.startsWith("week")) {
                nextDate.setDate(nextDate.getDate() + (interval * 7));
              } else if (unit.startsWith("month")) {
                nextDate.setMonth(nextDate.getMonth() + interval);
              } else if (unit.startsWith("year")) {
                nextDate.setFullYear(nextDate.getFullYear() + interval);
              }
            } else {
              const rLower = recurrence.toLowerCase();
              if (rLower === "daily") {
                nextDate.setDate(nextDate.getDate() + 1);
              } else if (rLower === "weekly") {
                nextDate.setDate(nextDate.getDate() + 7);
              } else if (rLower === "monthly") {
                nextDate.setMonth(nextDate.getMonth() + 1);
              } else if (rLower === "yearly") {
                nextDate.setFullYear(nextDate.getFullYear() + 1);
              }
            }
          }

          advanceRecurringDate();

          while (nextDate < today) {
            advanceRecurringDate();
          }

          if (customMatch && customMatch[3]) {
            const endD = new Date(customMatch[3]);
            if (!isNaN(endD.getTime()) && nextDate > endD) {
              shouldSchedule = false;
            }
          }
          const nextDueDateStr = Utilities.formatDate(nextDate, "Asia/Kolkata", "yyyy-MM-dd");
          const nextTaskId = "TSK-" + Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyyMMdd") + "-" + Math.floor(1000 + Math.random() * 9000);
          const nowStr = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd HH:mm:ss");

          const encryptedAssignee = isCol1Id ? allRows[rowIndex][1] : allRows[rowIndex][0];
          const encryptedDesc = isCol1Id ? allRows[rowIndex][2] : allRows[rowIndex][1];
          const creatorToStore = taskCreator ? backendServices.encryptValue(taskCreator) : (isCol1Id ? (isRecAtD ? allRows[rowIndex][8] : allRows[rowIndex][7]) : allRows[rowIndex][6]);

          sheet.insertRowBefore(2);
          if (taskHeaders.length >= 10 || idxCal !== -1) {
            sheet.getRange(2, 1, 1, 10).setValues([[
                nextTaskId,
                encryptedAssignee,
                encryptedDesc,
                backendServices.encryptValue(recurrence),
                backendServices.encryptValue(existingCalId ? (existingCalId === "Yes" ? "Yes" : existingCalId) : "No"),
                backendServices.encryptValue(taskPriority),
                backendServices.encryptValue("Open"),
                backendServices.encryptValue(nextDueDateStr),
                backendServices.encryptValue(nowStr),
                creatorToStore
            ]]);
          } else {
            sheet.getRange(2, 1, 1, 9).setValues([[
                nextTaskId,
                encryptedAssignee,
                encryptedDesc,
                backendServices.encryptValue(recurrence),
                backendServices.encryptValue(taskPriority),
                backendServices.encryptValue("Open"),
                backendServices.encryptValue(nextDueDateStr),
                backendServices.encryptValue(nowStr),
                creatorToStore
            ]]);
          }
          nextMsg = " Next recurring task scheduled for " + nextDueDateStr + ".";
        } catch (recErr) {
        }
      }
    }

    try {
      const lowerStatus = cleanStatus.toLowerCase();
      if (lowerStatus === "closed" || lowerStatus === "open") {
        const isClosed = lowerStatus === "closed";
        const rawDesc = backendServices.decryptValue(isCol1Id ? allRows[rowIndex][2] : allRows[rowIndex][1]);
        const shortDesc = rawDesc ? rawDesc.substring(0, 50).trim() : "Task Update";

        const taskSubject = PLAN_MY_DAY_TASK_SUBJECT;
        const updatedByName = backendServices.getUserNameByEmail(callerEmail) || "User";
        const statusTitle = isClosed ? "Task Marked as Completed / Closed" : "Task Reopened";
        const statusBadgeColor = isClosed ? "#10b981" : "#7953a5";
        const statusBadgeText = isClosed ? "Closed" : "Open";

        const notifBody = `
          <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">${statusTitle}</div>
          <p>The following task has been ${isClosed ? "marked as <b>Closed</b>" : "reopened (status: <b>Open</b>)"} by <b>${updatedByName}</b> in Plan My Day:</p>
          <table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13.5px;">
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Description</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${rawDesc || "Task update"}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Priority</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${taskPriority}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Status</td><td style="padding: 8px; border: 1px solid #e2e8f0; color: ${statusBadgeColor}; font-weight: bold;">${statusBadgeText}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Assignee</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${backendServices.getUserNameByEmail(taskAssignee) || taskAssignee}</td></tr>
            ${taskDueDate ? `<tr><td>Due Date</td><td>${escapeHtml(taskDueDate)}</td></tr>` : ""}
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Assigned By</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${backendServices.getUserNameByEmail(taskCreator) || taskCreator}</td></tr>
          </table>
          <div style="margin: 20px 0; text-align: center;">
            <a href="${getDynamicPortalUrl()}" style="background-color: #7953a5; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">View in Portal</a>
          </div>
          <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        `;

        if (taskAssignee && taskAssignee.includes("@")) {
          const creatorMailbox = backendServices.mailboxes(taskCreator)[0];
          const ccFinal = creatorMailbox !== extractCleanEmail(taskAssignee) ? creatorMailbox : null;
          backendServices.sendMailAsync(taskSubject, taskAssignee, notifBody, ccFinal, false, creatorMailbox || taskAssignee, { taskCreator: creatorMailbox });
        }
      }
    } catch (mailNotifErr) {
    }

    invalidateSummaryCache_();
    return "Success - Task status updated to " + cleanStatus + "." + nextMsg;
  } catch (e) {
    return "Error - Failed to update task: " + (e.message || e);
  }
};

/**
* Edits an open task for its creator while preserving its original assignee.
*/
function editTask(taskId, taskDataJson, authToken) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return "Error - Unauthorized: Valid session required.";
    return withScriptLock(() => backendServices.editTask(taskId, taskDataJson, session));
  } catch (e) {
    return "Error - Could not save the task. Please try again.";
  }
}

backendServices.editTask = function editTask(taskId, taskDataJson, session) {
  try {
    const callerEmail = session.email;

    const cleanTaskId = String(taskId || "").trim();
    if (!cleanTaskId) return "Error - Task ID is required.";

    let payload;
    try {
      payload = typeof taskDataJson === "object" ? taskDataJson : JSON.parse(taskDataJson);
    } catch (e) {
      return "Error - Invalid task data payload.";
    }

    const sheet = backendServices.getTasksSheet();
    const allRows = sheet.getDataRange().getValues();
    const rowIndex = allRows.findIndex((r, i) => i > 0 && (String(r[0] || "").trim() === cleanTaskId || String(r[7] || "").trim() === cleanTaskId));

    if (rowIndex === -1) return "Error - Task not found.";

    const rowNum = rowIndex + 1;
    const isCol1Id = String(allRows[rowIndex][0] || "").startsWith("TSK-");
    const taskHeaders = (allRows[0] || []).map(h => String(h || "").trim().toLowerCase());

    const idxStatusHeader = taskHeaders.findIndex(h => h.includes("status"));
    const rawExistingStatus = idxStatusHeader !== -1 ? allRows[rowIndex][idxStatusHeader] : (isCol1Id ? allRows[rowIndex][4] : allRows[rowIndex][3]);
    if ([rawExistingStatus, payload.status].some(value => decryptTaskField_(value).toLowerCase() === "hold")) {
      return "Error - Use the task’s Mark on Hold or Resume action to change its hold status.";
    }
    if (decryptTaskField_(rawExistingStatus).toLowerCase() === "closed") {
      return "Error - Closed tasks cannot be edited or deleted.";
    }

    const idxAssigneeHeader = taskHeaders.findIndex(h => h.includes("assignee") || h.includes("assigned to"));
    const rawOldAssignee = idxAssigneeHeader !== -1 ? allRows[rowIndex][idxAssigneeHeader] : (isCol1Id ? allRows[rowIndex][1] : allRows[rowIndex][0]);
    const oldAssignee = backendServices.decryptValue(rawOldAssignee).trim().toLowerCase();
    const creatorIndex = taskHeaders.findIndex(h => h.includes("created by") || h.includes("assigned by"));
    const creatorEmail = extractCleanEmail(decryptTaskField_(allRows[rowIndex][creatorIndex >= 0 ? creatorIndex : (isCol1Id ? 7 : 6)]));
    if (creatorEmail !== callerEmail) return "Error - Only the task creator can edit task details.";

    const idxDescHeader = taskHeaders.findIndex(h => h.includes("desc") || h === "task");
    const rawOldDesc = idxDescHeader !== -1 ? allRows[rowIndex][idxDescHeader] : (isCol1Id ? allRows[rowIndex][2] : allRows[rowIndex][1]);

    const requestedAssignee = extractCleanEmail(payload.assignee);
    if (requestedAssignee && requestedAssignee !== oldAssignee) return "Error - Task assignee cannot be changed after creation.";
    const newAssignee = requestedAssignee ? backendServices.encryptValue(requestedAssignee) : rawOldAssignee;
    const newDesc = payload.description ? backendServices.encryptValue(sanitizeSheetInput(String(payload.description).trim())) : rawOldDesc;
    const hasCalColHeader = taskHeaders.some(h => h.includes("calendar") || h.includes("invite") || h.includes("event"));
    const idxPriorityHeader = taskHeaders.findIndex(h => h.includes("priority"));
    const defaultPriorityIdx = isCol1Id ? ((hasCalColHeader || taskHeaders.length >= 10) ? 5 : 3) : 3;
    const defaultStatusIdx = isCol1Id ? ((hasCalColHeader || taskHeaders.length >= 10) ? 6 : 4) : 5;
    const defaultDueIdx = isCol1Id ? ((hasCalColHeader || taskHeaders.length >= 10) ? 7 : 5) : 6;
    const newPriority = payload.priority ? String(payload.priority).trim() : (decryptTaskField_(allRows[rowIndex][idxPriorityHeader !== -1 ? idxPriorityHeader : defaultPriorityIdx]) || "Normal");
    const newStatus = payload.status ? String(payload.status).trim() : (decryptTaskField_(allRows[rowIndex][idxStatusHeader !== -1 ? idxStatusHeader : defaultStatusIdx]) || "Open");
    const idxDueHeader = taskHeaders.findIndex(h => h.includes("due"));
    const oldDueDate = decryptTaskField_(allRows[rowIndex][idxDueHeader !== -1 ? idxDueHeader : defaultDueIdx], "yyyy-MM-dd");
    const newDueDate = payload.dueDate === undefined ? oldDueDate : String(payload.dueDate || "").trim();
    if (newDueDate !== oldDueDate && backendServices.isInvalidNewTaskDueDate(newDueDate)) return "Error - Select a due date of today or later.";

    const finalNewAssignee = backendServices.decryptValue(newAssignee).trim().toLowerCase();
    const finalDesc = backendServices.decryptValue(newDesc).trim();

    const idxRecHeader = taskHeaders.findIndex(h => h.includes("recur"));
    const newRecurrence = payload.recurrence ? String(payload.recurrence).trim() : (decryptTaskField_(idxRecHeader !== -1 ? allRows[rowIndex][idxRecHeader] : (isCol1Id ? allRows[rowIndex][3] : allRows[rowIndex][7])) || "None");
    const idxCalCol = taskHeaders.findIndex(h => h.includes("calendar") || h.includes("invite") || h.includes("event"));
    const existingEventId = decryptTaskField_(idxCalCol >= 0 ? allRows[rowIndex][idxCalCol] : (taskHeaders.length ? "" : (isCol1Id ? allRows[rowIndex][9] : allRows[rowIndex][8])));

    const sendInvite = Boolean(payload.sendCalendarInvite && newDueDate);
    const wasAttached = Boolean(existingEventId && existingEventId !== "No");
    let updatedEventId = "";
    if (sendInvite || wasAttached) {
      updatedEventId = backendServices.syncTaskWithCalendar({
        taskId: cleanTaskId,
        description: finalDesc,
        priority: newPriority,
        status: newStatus,
        dueDate: sendInvite ? newDueDate : oldDueDate,
        assignee: finalNewAssignee,
        createdBy: creatorEmail,
        recurrence: newRecurrence,
        calendarEventId: existingEventId
      }, sendInvite ? (wasAttached ? "UPDATE" : "CREATE") : "DELETE") || "";
    }

    const isRecAtD = isCol1Id && (
    String(allRows[0] && allRows[0][3] || "").toLowerCase().includes("recur") ||
    String(allRows[rowIndex][3] || "").toLowerCase().match(/^(none|daily|weekly|monthly|yearly|every)/i) ||
    String(allRows[rowIndex][4] || "").toLowerCase().match(/^(normal|high)/i)
    );

    const hasCalCol = taskHeaders.some(h => h.includes("calendar") || h.includes("invite") || h.includes("event"));

    const encRec = backendServices.encryptValue(newRecurrence);
    const encCal = backendServices.encryptValue(updatedEventId || (sendInvite ? "Yes" : "No"));
    const encPriority = backendServices.encryptValue(newPriority);
    const encStatus = backendServices.encryptValue(newStatus);
    const encDue = newDueDate ? backendServices.encryptValue(newDueDate) : "";

    const columns = getTaskSheetColumnIndices(allRows[0]);
    if ([columns.idxAssignee, columns.idxDesc, columns.idxPriority, columns.idxStatus, columns.idxDueDate, columns.idxCreatedBy].every(index => index >= 0)) {
      const row = allRows[rowIndex].slice();
      row[columns.idxAssignee] = newAssignee;
      row[columns.idxDesc] = newDesc;
      row[columns.idxPriority] = encPriority;
      row[columns.idxStatus] = encStatus;
      row[columns.idxDueDate] = encDue;
      if (columns.idxRec >= 0) row[columns.idxRec] = encRec;
      if (columns.idxCal >= 0) row[columns.idxCal] = encCal;
      else if (sendInvite) {
        sheet.getRange(1, row.length + 1).setValue("Calendar");
        row.push(encCal);
      }
      sheet.getRange(rowNum, 1, 1, row.length).setValues([row]);
    } else if (isCol1Id) {
      if (hasCalCol || taskHeaders.length >= 10) {
        const createdVal = decryptTaskField_(allRows[rowIndex][8], "yyyy-MM-dd HH:mm:ss");
        sheet.getRange(rowNum, 2, 1, 9).setValues([[
            newAssignee,
            newDesc,
            encRec,
            encCal,
            encPriority,
            encStatus,
            encDue,
            createdVal ? backendServices.encryptValue(createdVal) : "",
            allRows[rowIndex][9]
        ]]);
      } else if (isRecAtD) {
        const createdVal = decryptTaskField_(allRows[rowIndex][7], "yyyy-MM-dd HH:mm:ss");
        sheet.getRange(rowNum, 2, 1, 9).setValues([[
            newAssignee,
            newDesc,
            encRec,
            encPriority,
            encStatus,
            encDue,
            createdVal ? backendServices.encryptValue(createdVal) : "",
            allRows[rowIndex][8],
            encCal
        ]]);
      } else {
        const createdVal = decryptTaskField_(allRows[rowIndex][6], "yyyy-MM-dd HH:mm:ss");
        sheet.getRange(rowNum, 2, 1, 9).setValues([[
            newAssignee,
            newDesc,
            encPriority,
            encStatus,
            encDue,
            createdVal ? backendServices.encryptValue(createdVal) : "",
            allRows[rowIndex][7],
            encRec,
            encCal
        ]]);
      }
    } else {
      sheet.getRange(rowNum, 1, 1, 7).setValues([[
          newAssignee,
          newDesc,
          encRec,
          encPriority,
          encCal,
          encStatus,
          encDue
      ]]);
    }

    let icsSpec = null;
    if (sendInvite && newDueDate) {
      try {
        const icsContent = backendServices.buildTaskCalendarIcs(cleanTaskId, finalDesc, newDueDate, newPriority, 1);
        if (icsContent) icsSpec = { content: icsContent, filename: "task-" + cleanTaskId + ".ics" };
      } catch (icsErr) {
      }
    }

    try {
      const truncateDesc = (str, maxLen = 120) => {
        const s = String(str || "").trim();
        return s.length > maxLen ? s.slice(0, maxLen).trim() + "..." : s;
      };
      const shortDesc = escapeHtml(truncateDesc(finalDesc, 120));
      const taskSubject = PLAN_MY_DAY_TASK_SUBJECT;
      const editorName = backendServices.getUserNameByEmail(callerEmail) || "Manager";

        const updateBody = `
          <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Task Details Updated</div>
          <p>The details of your task "<b>${finalDesc}</b>" have been updated by <b>${editorName}</b> in Plan My Day:</p>
          <table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13.5px;">
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Description</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${shortDesc}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Priority</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${newPriority}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Due Date</td><td style="padding: 8px; border: 1px solid #e2e8f0; color: #ef4444; font-weight: bold;">${newDueDate || "No deadline"}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Status</td><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold;">${newStatus}</td></tr>
          </table>
          <div style="margin: 20px 0; text-align: center;">
            <a href="${getDynamicPortalUrl()}" style="background-color: #7953a5; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">View in Portal</a>
          </div>
          <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        `;
        if (finalNewAssignee && finalNewAssignee.includes("@")) {
          const ccFinal = creatorEmail !== finalNewAssignee ? creatorEmail : null;
          backendServices.sendMailAsync(taskSubject, finalNewAssignee, updateBody, ccFinal, false, finalNewAssignee, { taskCreator: creatorEmail }, icsSpec);
        }
    } catch (mailErr) {
    }

    invalidateSummaryCache_();
    return "Success - Task updated successfully (" + cleanTaskId + ")";
  } catch (e) {
    return "Error - Failed to edit task: " + (e.message || e);
  }
};

/**
* Permanently removes a task from the Tasks spreadsheet and notifies the assignee via email.
*/
function deleteTask(taskId, authToken) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return "Error - Unauthorized: Valid session required.";
    const callerEmail = session.email;
    const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
    const cleanTaskId = String(taskId || "").trim();
    if (!cleanTaskId) return "Error - Task ID is required.";

    return withScriptLock(() => {
      const sheet = backendServices.getTasksSheet();
      const allRows = sheet.getDataRange().getValues();
      const rowIndex = allRows.findIndex((r, i) => i > 0 && (String(r[0] || "").trim() === cleanTaskId || String(r[7] || "").trim() === cleanTaskId));

      if (rowIndex === -1) return "Error - Task not found.";

      const isCol1Id = String(allRows[rowIndex][0] || "").startsWith("TSK-");
      const headers = (allRows[0] || []).map(h => String(h || "").trim().toLowerCase());

      const idxCreatedBy = headers.findIndex(h => h.includes("created by") || h.includes("assigned by"));
      const rawCreator = idxCreatedBy !== -1 ? allRows[rowIndex][idxCreatedBy] : (isCol1Id ? (allRows[rowIndex][9] !== undefined ? allRows[rowIndex][9] : allRows[rowIndex][7]) : allRows[rowIndex][6]);
      const creatorEmail = backendServices.decryptValue(rawCreator).trim().toLowerCase();

      if (!isPrivileged && creatorEmail !== callerEmail.toLowerCase()) {
        return "Error - Unauthorized: You can only delete tasks that you created.";
      }

      const idxAssignee = headers.findIndex(h => h.includes("assignee") || h.includes("assigned to"));
      const rawAssignee = idxAssignee !== -1 ? allRows[rowIndex][idxAssignee] : (isCol1Id ? allRows[rowIndex][1] : allRows[rowIndex][0]);
      const taskAssignee = backendServices.decryptValue(rawAssignee).trim().toLowerCase();
      const idxDesc = headers.findIndex(h => h.includes("desc") || h === "task");
      const rawDesc = backendServices.decryptValue(idxDesc !== -1 ? allRows[rowIndex][idxDesc] : (isCol1Id ? allRows[rowIndex][2] : allRows[rowIndex][1]));

      const columns = getTaskSheetColumnIndices(headers);
      const dueDate = decryptTaskField_(allRows[rowIndex][columns.idxDueDate >= 0 ? columns.idxDueDate : (isCol1Id ? 5 : 4)], "yyyy-MM-dd");
      const existingDeleteCalId = columns.idxCal >= 0 ? decryptTaskField_(allRows[rowIndex][columns.idxCal]) : "";
      try {
        if (existingDeleteCalId && existingDeleteCalId !== "No") backendServices.syncTaskWithCalendar({
          taskId: cleanTaskId,
          dueDate,
          calendarEventId: existingDeleteCalId
        }, "DELETE");
      } catch (calErr) {}

      const frozenRows = sheet.getFrozenRows() || 1;
      if (sheet.getMaxRows() <= frozenRows + 1) {
        sheet.insertRowAfter(sheet.getMaxRows());
      }
      sheet.deleteRow(rowIndex + 1);
      invalidateSummaryCache_();

      try {
        if (taskAssignee && taskAssignee.includes("@")) {
          const taskSubject = PLAN_MY_DAY_TASK_SUBJECT;
          const deleterName = backendServices.getUserNameByEmail(callerEmail) || "Manager";
          const deleteBody = `
            <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Task Deleted</div>
            <p>The task "<b>${escapeHtml(rawDesc || "Task")}</b>" previously assigned to you has been deleted by <b>${escapeHtml(deleterName)}</b> in Plan My Day.</p>
            ${dueDate ? `<p><strong>Due date:</strong> ${escapeHtml(dueDate)}</p>` : ""}
            <div style="margin: 20px 0; text-align: center;">
              <a href="${escapeHtml(getDynamicPortalUrl())}" style="background-color: #7953a5; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">View in Portal</a>
            </div>
            <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
          `;
          const ccUser = creatorEmail && creatorEmail !== taskAssignee ? creatorEmail : null;
          backendServices.sendMailAsync(taskSubject, taskAssignee, deleteBody, ccUser, null, taskAssignee, { taskCreator: creatorEmail });
        }
      } catch (delMailErr) {}

      return "Success - Task deleted successfully";
    });
  } catch (e) {
    return "Error - Failed to delete task: " + (e.message || e);
  }
}

// --- 1.7 APP DETAILS, MAINTENANCE & MANUAL TRIGGER RUNNER ---

/**
* Parses appsList config (JSON array/object or legacy CSV) into [{ name, price, free }].
*/
function parseAppsListConfig(rawAppsList) {
  const raw = String(rawAppsList === undefined || rawAppsList === null ? "" : rawAppsList).trim();
  if (!raw) return [];
  const inferTabId = (name, idx) => {
    const low = String(name || "").trim().toLowerCase();
    if (low === "plan my day" || low === "tasks") return "tasks";
    if (low === "finance" || low === "interestandchit") return "interestandchit";
    if (low === "gold") return "gold";
    if (low === "event" || low === "ceremony") return "ceremony";
    return ["tasks", "interestandchit", "gold", "ceremony"][idx] || "";
  };
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.map((item, idx) => {
        if (typeof item === "string") {
          const nm = item.trim();
          return nm ? { name: nm, price: 0, free: true, tabId: inferTabId(nm, idx) } : null;
        }
        const name = String((item && (item.name || item.app || item.key)) || "").trim();
        const isFree = Boolean(item && item.free);
        const price = isFree ? 0 : Math.max(0, Number(item && item.price) || 0);
        const tabId = String((item && item.tabId) || "").trim() || inferTabId(name, idx);
        return name ? { name, price, free: isFree, tabId } : null;
      }).filter(Boolean);
    }
    if (parsed && typeof parsed === "object") {
      return Object.keys(parsed).map((k, idx) => {
        const val = parsed[k];
        if (val && typeof val === "object") {
          const isFree = Boolean(val.free);
          const tabId = String(val.tabId || "").trim() || inferTabId(k, idx);
          return { name: k.trim(), price: isFree ? 0 : Math.max(0, Number(val.price) || 0), free: isFree, tabId };
        }
        const p = Math.max(0, Number(val) || 0);
        return { name: k.trim(), price: p, free: p === 0, tabId: inferTabId(k, idx) };
      });
    }
  } catch (e) {}
  return raw.split(",").map((s) => s.trim()).filter(Boolean).map((name, idx) => ({ name, price: 0, free: true, tabId: inferTabId(name, idx) }));
}

/**
* Executes getConfiguredAppSheetName.
*/
function getConfiguredAppSheetName(tabId, fallbackName) {
  try {
    const cfg = backendServices.getAppDetailsConfig();
    const list = parseAppsListConfig(cfg && cfg.appsList);
    const match = list.find((a) => a.tabId === tabId);
    if (match && match.name) return match.name;
  } catch (e) {}
  return fallbackName;
}

/**
* Executes syncAppCoreSheetsOnAppsListChange.
*/
backendServices.syncAppCoreSheetsOnAppsListChange = function syncAppCoreSheetsOnAppsListChange(oldRawAppsList, newRawAppsList) {
  let coreWb = null;
  try { coreWb = backendServices.getBaseAppDataWorkbook(); } catch (e) {}
  if (!coreWb) return;

  const oldList = parseAppsListConfig(oldRawAppsList);
  const newList = parseAppsListConfig(newRawAppsList);
  const oldByTab = {};
  oldList.forEach((item) => { if (item.tabId) oldByTab[item.tabId] = item; });
  const defaultSheetNames = { tasks: ["Plan My Day", "Tasks"], gold: ["Gold"], ceremony: ["Event", "Events"] };

  newList.forEach((item) => {
    const name = String(item.name || "").trim();
    if (!name || item.tabId === "interestandchit" || name.toLowerCase() === "finance") return;

    const oldItem = item.tabId ? oldByTab[item.tabId] : null;
    if (oldItem && oldItem.name && oldItem.name !== name) {
      const candidates = [oldItem.name].concat(defaultSheetNames[item.tabId] || []);
      const existing = findSheetByNames(coreWb, candidates);
      if (existing && !coreWb.getSheetByName(name)) {
        existing.setName(name);
        return;
      }
    }
    if (!coreWb.getSheetByName(name)) {
      const fallbackCandidates = defaultSheetNames[item.tabId] || [];
      const fallbackSheet = findSheetByNames(coreWb, fallbackCandidates);
      if (fallbackSheet && item.tabId && !oldItem) {
        fallbackSheet.setName(name);
      } else if (!fallbackSheet) {
        coreWb.insertSheet(name);
      }
    }
  });

  executionCache.tasksSheet = null;
  executionCache.goldSheet = null;
  executionCache.ceremonialSheet = null;
  try { CacheService.getScriptCache().removeAll(["tasks_sheet_loc_v2", "gold_sheet_loc"]); } catch (e) {}
};

/**
* Immediately enables Under Maintenance in App Details, emails group mail, and assigns a manager investigation task.
*/
backendServices.triggerEmergencyMaintenanceLock = function triggerEmergencyMaintenanceLock(reason, actorEmail, source, offendingPayload) {
  try {
    const now = new Date();
    const end = new Date(now.getFullYear(), now.getMonth() + 1, now.getDate(), now.getHours(), now.getMinutes());
    const fmt = (d) => Utilities.formatDate(d, "Asia/Kolkata", "yyyy-MM-dd HH:mm");
    const maintStr = `${fmt(now)} to ${fmt(end)}`;
    try {
      const sheet = backendServices.getAppDetailsSheet();
      if (sheet) {
        const vals = sheet.getDataRange().getValues();
        const cols = getAppDetailsColumnIndexes_(vals);
        let foundRow = -1;
        for (let i = 1; i < vals.length; i++) {
          const decK = String(backendServices.decryptValue(String(vals[i][cols.keyIdx] || "")) || vals[i][cols.keyIdx] || "").trim();
          if (decK.toLowerCase() === "appscheduledmaintanencedate") {
            foundRow = i + 1;
            break;
          }
        }
        if (foundRow !== -1) sheet.getRange(foundRow, cols.valIdx + 1).setValue(maintStr);
        else if (cols.colCount >= 3) sheet.appendRow(["appScheduledMaintanenceDate", "", maintStr]);
        else sheet.appendRow(["appScheduledMaintanenceDate", maintStr]);
      }
      executionCache.appDetailsConfig = null;
      try { CacheService.getScriptCache().remove("app_details_config_v4"); } catch (cErr) {}
    } catch (mErr) {}

    const actorDisplay = actorEmail ? (backendServices.getUserNameByEmail(actorEmail) || String(actorEmail).split("@")[0]) : "Unknown / Unauthenticated";
    const safeActor = escapeHtml(actorDisplay);
    const safeSource = escapeHtml(source || "Unknown Endpoint");
    const safeReason = escapeHtml(reason || "Suspicious activity detected");
    const safePayload = escapeHtml(String(offendingPayload || "").slice(0, 300));
    const ts = Utilities.formatDate(now, "Asia/Kolkata", "dd MMM yyyy, hh:mm:ss a");

    const alertHtml = `
      <div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif;">
        <div style="background: #dc2626; color: #ffffff; padding: 14px 16px; font-weight: 800; font-size: 16px; border-radius: 8px 8px 0 0;">SECURITY ALERT: Malicious Activity Detected — App Locked</div>
        <div style="padding: 14px 0; color: #1e293b; font-size: 13.5px; line-height: 1.6;">
          <p>The application has automatically entered <b>Under Maintenance</b> mode (<code>${escapeHtml(maintStr)}</code>) to block further access.</p>
          <table style="width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 13px;">
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Timestamp</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(ts)}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Endpoint / Source</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${safeSource}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Actor / Session</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${safeActor}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Reason</td><td style="padding: 8px; border: 1px solid #e2e8f0; color: #b91c1c; font-weight: 700;">${safeReason}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Payload Snippet</td><td style="padding: 8px; border: 1px solid #e2e8f0; word-break: break-all;">${safePayload || "-"}</td></tr>
          </table>
        </div>
      </div>
    `;
    const allMgrs = backendServices.getAllActiveManagerEmails();
    if (allMgrs.length > 0) {
      const mgrTarget = allMgrs.join(",");
      backendServices.sendMail("⚠ [SECURITY ALERT] Malicious Activity Detected", mgrTarget, alertHtml, null, null, false, mgrTarget, { replyToAllManagers: true, managerRecipientsOnly: true });
    }

    try {
      const taskDesc = `SECURITY INVESTIGATION: ${reason} at ${source} by ${actorDisplay} (${ts}). Payload: ${String(offendingPayload || "").slice(0, 120)}`;
      backendServices.appendSystemTasks(allMgrs, taskDesc, Utilities.formatDate(now, "Asia/Kolkata", "yyyy-MM-dd"), "System", null, true);
    } catch (tErr) {
      console.error("Could not create emergency investigation tasks.");
    }
  } catch (e) {}
};

/**
* Loads and caches key-value application settings including maintenance window state.
*/
backendServices.getAppDetailsConfig = function getAppDetailsConfig(refresh) {
  if (!refresh && executionCache.appDetailsConfig) return executionCache.appDetailsConfig;
  const cacheKey = "app_details_config_v4";
  try {
    const cached = !refresh && CacheService.getScriptCache().get(cacheKey);
    if (cached) {
      const parsed = JSON.parse(cached);
      if (parsed && typeof parsed === "object" && Object.keys(parsed).length > 2 &&
          Object.values(parsed).some((val) => typeof val === "string" && val.trim() !== "")) {
        executionCache.appDetailsConfig = parsed;
        return parsed;
      }
    }
  } catch (e) {}

  const config = {};
  let hasSheetEntries = false;
  try {
    const sheet = backendServices.getAppDetailsSheet();
    if (sheet) {
      const vals = sheet.getDataRange().getValues();
      if (vals && vals.length > 1) {
        const cols = getAppDetailsColumnIndexes_(vals);
        for (let i = 1; i < vals.length; i++) {
          const k = String(backendServices.decryptValue(String(vals[i][cols.keyIdx] || "")) || vals[i][cols.keyIdx] || "").trim();
          const rawV = vals[i][cols.valIdx] !== undefined && vals[i][cols.valIdx] !== null ? vals[i][cols.valIdx] : "";
          const v = String(backendServices.decryptValue(String(rawV)) || rawV).trim();
          if (k) {
            config[k] = v;
            if (/^app[ _-]?version$/i.test(k)) {
              config.appVersion = typeof rawV === "number"
                ? sheet.getRange(i + 1, cols.valIdx + 1).getDisplayValue().trim() : v;
            }
            hasSheetEntries = true;
          }
        }
      }
    }
    const maintWindow = parseMaintenanceWindow(config.appScheduledMaintanenceDate);
    config.isUnderMaintenance = Boolean(maintWindow.isUnderMaintenance);
    config.maintenanceStart = maintWindow.startStr;
    config.maintenanceEnd = maintWindow.endStr;
    config.maintStartTs = maintWindow.startDate ? maintWindow.startDate.getTime() : 0;
    config.maintEndTs = maintWindow.endDate ? maintWindow.endDate.getTime() : 0;

    if (hasSheetEntries) {
      try {
        CacheService.getScriptCache().put(cacheKey, JSON.stringify(config), 300);
      } catch (cErr) {}
    }
  } catch (err) {}

  if (refresh && !hasSheetEntries) return backendServices.getAppDetailsConfig();
  executionCache.appDetailsConfig = config;
  return config;
};

/**
* Returns cached App Details config without opening spreadsheets or Drive.
*/
backendServices.getCachedAppDetailsConfigOnly = function getCachedAppDetailsConfigOnly() {
  if (executionCache.appDetailsConfig && Object.keys(executionCache.appDetailsConfig).length > 2) {
    return executionCache.appDetailsConfig;
  }
  try {
    const cached = CacheService.getScriptCache().get("app_details_config_v4");
    if (cached) {
      const parsed = JSON.parse(cached);
      if (parsed && typeof parsed === "object" && Object.keys(parsed).length > 2 &&
          Object.values(parsed).some((val) => typeof val === "string" && val.trim() !== "")) {
        executionCache.appDetailsConfig = parsed;
        return parsed;
      }
    }
  } catch (e) {}
  return null;
};

backendServices.getAppLogoDriveId = function getAppLogoDriveId(rawUrl) {
  const url = String(rawUrl || "").trim();
  if (/^https:\/\/drive\.google\.com\//i.test(url)) {
    const file = url.match(/^https:\/\/drive\.google\.com\/file\/d\/([\w-]+)(?=[/?#]|$)/i);
    const query = url.match(/^https:\/\/drive\.google\.com\/(?:open|uc|thumbnail)\?[^#]*?\bid=([\w-]+)(?=[&#]|$)/i);
    const id = (file || query)?.[1];
    return id || "";
  }
  return "";
};

backendServices.normalizeAppLogoUrl = function normalizeAppLogoUrl(value) {
  const id = backendServices.getAppLogoDriveId(value);
  if (id) return "https://drive.google.com/thumbnail?id=" + id + "&sz=w256&ext=.png";
  const url = String(value || "").trim();
  return /^https:\/\/(?:lh[3-6]\.googleusercontent\.com|www\.gstatic\.com)\/[^\s<>"'\\]+$/i.test(url) ? url : "";
};

backendServices.setPortalFavicon = function setPortalFavicon(output, url) {
  if (url) {
    try { output.setFaviconUrl(url); } catch (error) {}
  }
  return output;
};

/**
* Embeds a configured Drive image when it fits in the public configuration.
*/
backendServices.getAppLogoData = function getAppLogoData(value) {
  const id = backendServices.getAppLogoDriveId(value);
  if (!id) return "";
  const key = "inline_app_logo_" + id;
  try {
    const cache = CacheService.getScriptCache();
    const cached = cache.get(key);
    if (cached !== null && cached !== undefined) return cached === "-" ? "" : cached;
    const file = DriveApp.getFileById(id);
    const maxBytes = 65536;
    const mime = /^(?:image\/(?:png|jpeg|webp|gif))$/;
    const blob = file.getSize() <= maxBytes && mime.test(file.getMimeType()) ? file.getBlob() : file.getThumbnail();
    const bytes = blob?.getBytes();
    const type = blob?.getContentType();
    const image = bytes?.length > 0 && bytes.length <= maxBytes && mime.test(type)
      ? "data:" + type + ";base64," + Utilities.base64Encode(bytes) : "";
    try { cache.put(key, image || "-", 600); } catch (cacheError) {}
    return image;
  } catch (error) {
    return "";
  }
};

/**
* Builds the sanitized public application configuration object safe for client hydration.
*/
backendServices.getPublicSignupError = function getPublicSignupError(config) {
  const value = getAppConfigValue(config, ["allowSignup"]).toLowerCase();
  if (value === "yes") return "";
  if (value === "no") return "Error - Public signup is disabled.";
  return "Error - Signup is currently unavailable.";
};

const liveBullionScheduleKey = "liveGolld&SilverMarketHours";
const marketWeekdays = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

backendServices.parseMarketHours = function parseMarketHours(value) {
  let config;
  try { config = typeof value === "string" ? JSON.parse(value) : value; }
  catch (error) { return null; }
  if (!config?.weekly_schedule || typeof config.weekly_schedule !== "object" ||
      Object.keys(config.weekly_schedule).length !== marketWeekdays.length) return null;
  const weekly_schedule = {};
  const clock = /^(?:[01]\d|2[0-3]):[0-5]\d$/;
  for (const day of marketWeekdays) {
    const inactive = config.weekly_schedule[day]?.inactive_windows;
    if (!Array.isArray(inactive) || inactive.some(window => !clock.test(window?.start) ||
        !clock.test(window?.end) || window.start > window.end)) return null;
    const windows = inactive.map(({ start, end }) => ({ start, end })).sort((a, b) => a.start.localeCompare(b.start));
    if (windows.some((window, index) => index > 0 && window.start <= windows[index - 1].end)) return null;
    weekly_schedule[day] = { inactive_windows: windows };
  }
  return { weekly_schedule };
};

backendServices.hasActiveMarketMinutes = function hasActiveMarketMinutes(windows) {
  const minute = time => Number(time.slice(0, 2)) * 60 + Number(time.slice(3));
  return windows.reduce((total, window) => total + minute(window.end) - minute(window.start) + 1, 0) < 1440;
};

function buildPublicAppConfig(appDetails) {
  const cfg = (appDetails && typeof appDetails === "object") ? appDetails : {};
  const maintWindow = (cfg.isUnderMaintenance !== undefined)
  ? { isUnderMaintenance: Boolean(cfg.isUnderMaintenance), startStr: cfg.maintenanceStart || "", endStr: cfg.maintenanceEnd || "" }
  : parseMaintenanceWindow(cfg.appScheduledMaintanenceDate);
  const getCfgCI = (k) => {
    if (cfg[k] !== undefined && cfg[k] !== null) return cfg[k];
    const target = String(k).toLowerCase();
    const match = Object.keys(cfg).find((key) => String(key || "").trim().toLowerCase() === target);
    return match ? cfg[match] : "";
  };
  const dynamicAppName = (cfg.appName !== undefined && cfg.appName !== null) ? String(cfg.appName).trim() : "";
  const dynamicAppVersion = (cfg.appVersion !== undefined && cfg.appVersion !== null) ? String(cfg.appVersion).trim() : "";
  const dynamicAppTitle = dynamicAppVersion ? (dynamicAppName + " (" + dynamicAppVersion + ")") : dynamicAppName;
  const signupSetting = getAppConfigValue(cfg, ["allowSignup"]).toLowerCase();
  let leadershipTeam = [];
  const rawTeam = getCfgCI("leadershipTeam");
  if (rawTeam) {
    try {
      const parsedTeam = JSON.parse(rawTeam);
      if (Array.isArray(parsedTeam)) {
        leadershipTeam = parsedTeam
          .filter((item) => item && (item.name || item.role))
          .map((item) => ({ role: String(item.role || "").trim(), name: String(item.name || "").trim() }))
          .filter((item) => item.name);
      }
    } catch (e) {}
  }
  return {
    appName: dynamicAppName,
    appVersion: dynamicAppVersion,
    appTitle: dynamicAppTitle,
    allowSignup: signupSetting === "yes" ? "Yes" : (signupSetting === "no" ? "No" : ""),
    appLogoUrl: backendServices.getAppLogoData(getCfgCI("appLogoUrl")) || backendServices.normalizeAppLogoUrl(getCfgCI("appLogoUrl")),
    appScheduledMaintanenceDate: cfg.appScheduledMaintanenceDate || "",
    isUnderMaintenance: Boolean(maintWindow.isUnderMaintenance),
    maintenanceStart: maintWindow.startStr,
    maintenanceEnd: maintWindow.endStr,
    appsList: JSON.stringify(parseAppsListConfig(cfg.appsList).map(app => ({
      name: app.name,
      price: app.price,
      free: app.free,
      tabId: /^[a-z][a-z0-9_-]{0,39}$/i.test(app.tabId) ? app.tabId : ""
    }))),
    emailAccessOptions: backendServices.getConfiguredEmailAccess(cfg),
    [liveBullionScheduleKey]: backendServices.parseMarketHours(getCfgCI(liveBullionScheduleKey)),
    appProdUrl: /^https:\/\/[^\s<>]+$/i.test(getCfgCI("appProdUrl")) ? getCfgCI("appProdUrl") : "",
    billingEnforcementDay: getCfgCI("billingEnforcementDay"),
    leadershipTeam: leadershipTeam,
    inactivityTimeoutMinutes: getCfgCI("inactivityTimeoutMinutes"),
    sessionWarningCountdownSeconds: getCfgCI("sessionWarningCountdownSeconds"),
    closedTasksRetentionDays: getCfgCI("closedTasksRetentionDays"),
    otpHistoryRetentionDays: getCfgCI("otpHistoryRetentionDays"),
    otpExpiryMinutes: getCfgCI("otpExpiryMinutes"),
    inactiveWarnDay1: getCfgCI("inactiveWarnDay1"),
    inactiveWarnDay2: getCfgCI("inactiveWarnDay2"),
    inactiveDeactivateDays: getCfgCI("inactiveDeactivateDays"),
    goldMilestoneStep: getCfgCI("goldMilestoneStep"),
    principalMilestoneStep: getCfgCI("principalMilestoneStep"),
    pinExpiryDays: getCfgCI("pinExpiryDays")
  };
}

/**
* Reads a required App Details setting (case-insensitive key match) and throws if missing or empty (no fallback).
*/
backendServices.getRequiredAppDetail = function getRequiredAppDetail(key) {
  const cfg = backendServices.getAppDetailsConfig();
  let val = "";
  if (cfg && typeof cfg === "object") {
    if (cfg[key] !== undefined && cfg[key] !== null) {
      val = String(cfg[key]).trim();
    } else {
      const target = String(key || "").trim().toLowerCase();
      const matchedKey = Object.keys(cfg).find((k) => String(k || "").trim().toLowerCase() === target);
      if (matchedKey && cfg[matchedKey] !== undefined && cfg[matchedKey] !== null) {
        val = String(cfg[matchedKey]).trim();
      }
    }
  }
  if (!val) {
    throw new Error("Missing required App Details configuration key: " + key);
  }
  return val;
};

/**
* Reads a required positive integer setting from App Details config and throws if missing or invalid.
*/
function getDynamicIntConfig(key, minVal = 1) {
  const raw = backendServices.getRequiredAppDetail(key);
  const parsed = /^\d+$/.test(raw) ? Number(raw) : NaN;
  if (!Number.isSafeInteger(parsed) || parsed < minVal) {
    throw new Error("Invalid integer value for App Details key '" + key + "': " + raw);
  }
  return parsed;
}

/**
* Returns the configured application display name directly from App Details (throws if missing).
*/
function getDynamicAppName() {
  return backendServices.getRequiredAppDetail("appName");
}

/**
* Returns the configured application version label directly from App Details config.
*/
function getDynamicAppVersion() {
  const cfg = backendServices.getAppDetailsConfig();
  return (cfg && cfg.appVersion !== undefined && cfg.appVersion !== null) ? String(cfg.appVersion).trim() : "";
}

/**
* Returns the active production portal URL directly from App Details (throws if missing).
*/
function getDynamicPortalUrl() {
  return backendServices.getRequiredAppDetail("appProdUrl");
}

/** Reads private birthday customization from App Details. */
backendServices.getVipBirthdaySettings = function getVipBirthdaySettings() {
  const config = backendServices.getAppDetailsConfig();
  return {
    email: extractCleanEmail(getAppConfigValue(config, ["vipBirthdayEmail"])),
    date: getAppConfigValue(config, ["vipBirthdayDate"]),
    name: getAppConfigValue(config, ["vipBirthdayName"]),
    subject: getAppConfigValue(config, ["vipBirthdaySubject"]),
    message: getAppConfigValue(config, ["vipBirthdayMessage"])
  };
};

/**
* Returns the configured spreadsheet URL for application operational data and Users sheet (throws if missing).
*/
backendServices.getDynamicAppDataSpreadsheetUrl = function getDynamicAppDataSpreadsheetUrl() {
  return backendServices.getRequiredAppDetail("appDataAndOtherContributionsSpreadsheetUrl");
};

/**
* Resolves an App Details setting by exact key or case-insensitive normalized key alias.
*/
function getAppConfigValue(cfg, aliases) {
  if (!cfg || !Array.isArray(aliases)) return "";
  for (let i = 0; i < aliases.length; i++) {
    const k = aliases[i];
    if (cfg[k] !== undefined && cfg[k] !== null && String(cfg[k]).trim() !== "") {
      return String(cfg[k]).trim();
    }
  }
  const normalizeCfgKey = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  const normalizedTargets = aliases.map(normalizeCfgKey).filter(Boolean);
  const cfgKeys = Object.keys(cfg);
  for (let t = 0; t < normalizedTargets.length; t++) {
    const target = normalizedTargets[t];
    for (let j = 0; j < cfgKeys.length; j++) {
      const ck = cfgKeys[j];
      if (normalizeCfgKey(ck) === target) {
        const val = cfg[ck];
        if (val !== undefined && val !== null && String(val).trim() !== "") {
          return String(val).trim();
        }
      }
    }
  }
  return "";
}

/**
* Returns the configured spreadsheet URL for Gold, Silver, and GMP data (throws if missing).
*/
backendServices.getDynamicGoldSpreadsheetUrl = function getDynamicGoldSpreadsheetUrl() {
  return backendServices.getRequiredAppDetail("liveGoldSilverGMPSpreadsheetUrl");
};

/**
* Returns the configured spreadsheet URL for Gold Transactions (checks optional goldSpreadsheetUrl, else requires liveGoldSilverGMPSpreadsheetUrl).
*/
backendServices.getDynamicGoldTransactionsSpreadsheetUrl = function getDynamicGoldTransactionsSpreadsheetUrl() {
  const cfg = backendServices.getAppDetailsConfig();
  const specific = cfg && (cfg.goldTransactionsSpreadsheetUrl || cfg.goldSpreadsheetUrl);
  if (specific && String(specific).trim()) return String(specific).trim();
  return backendServices.getRequiredAppDetail("liveGoldSilverGMPSpreadsheetUrl");
};

/**
* Returns the configured maximum number of active Manager accounts allowed (throws if missing or invalid).
*/
function getDynamicMaxActiveManagers() {
  return getDynamicIntConfig("maxActiveManagers");
}

/**
* Returns the combined application title and optional version string from App Details.
*/
function getDynamicAppTitle() {
  const name = getDynamicAppName();
  const ver = getDynamicAppVersion();
  return ver ? `${name} (${ver})` : name;
}

/**
* Clears cached App Details configuration and only clears workbook discovery when URL keys change.
*/
function clearAppDetailsCache_(clearUrlDiscovery = false) {
  try {
    executionCache.appDetailsConfig = null;
    executionCache.allUsersSheetData = null;
    executionCache.liveGoldPrice = null;
    executionCache.liveSilverPrice = null;
    if (clearUrlDiscovery) {
      executionCache.appDetailsWorkbook = null;
      executionCache.appDetailsSheet = null;
      executionCache.usersWorkbook = null;
      executionCache.usersSheet = null;
      executionCache.goldWorkbook = null;
      executionCache.goldSheet = null;
      executionCache.goldCandidateWorkbooks = null;
      executionCache.liveGoldPrice = null;
      executionCache.liveSilverPrice = null;
      try { PropertiesService.getScriptProperties().deleteProperty("AUTO_DISCOVERED_USERS_SPREADSHEET_URL"); } catch (pErr) {}
      try { PropertiesService.getScriptProperties().deleteProperty("AUTO_DISCOVERED_APP_DETAILS_SPREADSHEET_URL"); } catch (pErr2) {}
    }
    const sc = CacheService.getScriptCache();
    const keysToRemove = ["app_details_config_v4", "app_details_config_v3", "app_details_config"];
    if (clearUrlDiscovery) {
      keysToRemove.push("wb_url_finance", "wb_url_gold", "wb_url_ceremony", "wb_url_tasks", "wb_url_base", "liveGoldPrice", "liveSilverPrice");
    }
    sc.removeAll(keysToRemove);
    invalidateSummaryCache_();
  } catch (e) {}
}

/**
* Returns App Details configuration key-value rows for Admin/Manager portal users (supports server-side pagination).
*/
function getAppDetailsData(authToken, options) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return options ? { success: false, message: "Sign in as a manager to view App Details." } : [];
  const allRows = (() => {
    let sheet = backendServices.getAppDetailsSheet();
    let vals = sheet ? sheet.getDataRange().getValues() : [];
    if (!vals || vals.length <= 1) {
      executionCache.appDetailsWorkbook = null;
      executionCache.appDetailsSheet = null;
      sheet = backendServices.getAppDetailsSheet();
      vals = sheet ? sheet.getDataRange().getValues() : [];
    }
    if (!vals || vals.length <= 1) return [];
    return buildAppDetailsRowsFromValues_(vals);
  })();
  if (options && typeof options === "object" && options.page) {
    const pageSize = Math.max(1, Math.min(50, Number(options.pageSize) || 10));
    const sorted = (Array.isArray(allRows) ? allRows.slice() : []).sort((a, b) => String((a && a.key) || "").localeCompare(String((b && b.key) || "")));
    const totalCount = sorted.length;
    const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
    const page = Math.max(1, Math.min(totalPages, Number(options.page) || 1));
    const startIdx = (page - 1) * pageSize;
    return {
      rows: sorted.slice(startIdx, startIdx + pageSize),
      page,
      pageSize,
      totalCount,
      totalPages
    };
  }
  return allRows;
}

/**
* Emails the management group when an App Details configuration key is created, updated, or deleted.
*/
backendServices.appSettingEmailValue = function appSettingEmailValue(key, raw) {
  const clean = value => {
    const text = String(value ?? "").trim();
    return /[@\r\n]|https?:|www\.|[{}<>]/i.test(text) ? "" : text.slice(0, 150);
  };
  const name = String(key || "").trim().toLowerCase();
  if (raw === null || raw === undefined || String(raw).trim() === "") return "(Empty)";
  if (name === "allowsignup") return /^(yes|no)$/i.test(String(raw).trim()) ? clean(raw) : String(raw).trim();
  if (name === "appslist" || name === "emaillist") {
    let entries;
    if (name === "appslist") {
      entries = parseAppsListConfig(raw);
    } else {
      try {
        const parsed = JSON.parse(raw);
        if (!Array.isArray(parsed)) return String(raw).trim();
        entries = parsed.map(entry => ({ name: entry?.role, price: entry?.name }));
      } catch (err) { return String(raw).trim(); }
    }
    return entries.map(entry => {
      const label = clean(entry.name);
      const cents = backendServices.billCents(entry.price);
      if (!label || (!entry.free && cents === null)) return "";
      return label + " (" + (entry.free ? "Free" : "₹" + (cents / 100).toFixed(2) + " per day") + ")";
    }).filter(Boolean).join(", ") || "(Empty)";
  }
  if (name === "leadershipteam") {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        const formatted = parsed
          .map(entry => [String(entry?.role || "").trim(), String(entry?.name || "").trim()].filter(Boolean).join(": "))
          .filter(Boolean)
          .join(", ");
        if (formatted) return formatted.slice(0, 500);
      }
    } catch (err) {}
  }
  return String(raw).trim().slice(0, 500);
};

backendServices.notifyAppDetailChange = function notifyAppDetailChange(action, key, oldValue, newValue, callerEmailInput) {
  try {
    const allMgrs = backendServices.getAllActiveManagerEmails();
    const mgrTarget = (allMgrs || []).join(",");

    const callerEmail = extractCleanEmail(callerEmailInput);
    const callerName = backendServices.getUserNameByEmail(callerEmail) || (callerEmail ? callerEmail.split("@")[0] : "Manager");
    const performedByDisplay = callerName;
    const timestampStr = formatDateIST(new Date(), "dd MMMM yyyy, hh:mm:ss a");

    let actionColor = "#3b82f6";
    let actionBadge = "Updated";
    let actionIcon = "&#9998;";
    if (action === "CREATED") {
      actionColor = "#10b981";
      actionBadge = "Created";
      actionIcon = "&#10133;";
    } else if (action === "DELETED") {
      actionColor = "#ef4444";
      actionBadge = "Deleted";
      actionIcon = "&#128465;";
    }

    let changeDetailsHtml = "";
    const previousValue = backendServices.appSettingEmailValue(key, oldValue);
    const nextValue = backendServices.appSettingEmailValue(key, newValue);
    if (action === "CREATED") {
      changeDetailsHtml = '<tr>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #475569; width: 35%;">New Value</td>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; color: #0f172a; word-break: break-all; font-size: 13px;">' + escapeHtml(nextValue) + '</td>' +
      '</tr>';
    } else if (action === "UPDATED") {
      changeDetailsHtml = '<tr>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #475569; width: 35%;">Previous Value</td>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; color: #64748b; word-break: break-all; font-size: 13px; text-decoration: line-through;">' + escapeHtml(previousValue) + '</td>' +
      '</tr>' +
      '<tr>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #475569; width: 35%;">New Value</td>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; color: #0f172a; word-break: break-all; font-size: 13px; font-weight: 700;">' + escapeHtml(nextValue) + '</td>' +
      '</tr>';
    } else if (action === "DELETED") {
      changeDetailsHtml = '<tr>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #475569; width: 35%;">Deleted Value</td>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; color: #ef4444; word-break: break-all; font-size: 13px; text-decoration: line-through;">' + escapeHtml(previousValue) + '</td>' +
      '</tr>';
    }

    const bodyHtml = '<div style="font-family: Plus Jakarta Sans, Segoe UI, Arial, sans-serif; max-width: 560px; color: #1e293b; margin: 0 auto;">' +
    '<p style="font-size: 14px; line-height: 1.6; color: #334155; margin: 0 0 16px 0;">' +
    'An application configuration setting in <strong>App Details</strong> has been <strong>' + actionBadge.toLowerCase() + '</strong> by <strong>' + escapeHtml(performedByDisplay) + '</strong>:' +
    '</p>' +
    '<div style="width:100%; max-width:100%; overflow-x:auto; -webkit-overflow-scrolling:touch; margin-bottom:12px;">' +
    '<table style="border-collapse: collapse; width: 100%; font-size: 13px; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.05);">' +
    '<tr style="background: #f8fafc;">' +
    '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #475569; width: 35%;">Configuration Key</td>' +
    '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 800; color: #0f172a; font-size: 13.5px;">' + escapeHtml(key) + '</td>' +
    '</tr>' +
    changeDetailsHtml +
    '<tr style="background: #f8fafc;">' +
    '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #475569;">Modified By</td>' +
    '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; color: #334155; font-size: 13px;">' + escapeHtml(performedByDisplay) + '</td>' +
    '</tr>' +
    '</table>' +
    '</div>' +
    '</div>';

    backendServices.sendMail("App Configuration Updates", callerEmail || mgrTarget, bodyHtml, null, backendServices.getNotificationManagers(callerEmail).join(","), false, null, { replyToAccount: callerEmail });
  } catch (err) {}
};

/**
* Queues App Details email + audit log notifications to run asynchronously via a 1s time-based trigger.
*/
const ASYNC_JOB_PREFIX = "async_job_";
const ASYNC_QUEUE_HANDLER = "flushAsyncNotificationQueue";

backendServices.scheduleAsyncNotificationQueue = function scheduleAsyncNotificationQueue(delayMs = 1000) {
  const scheduled = ScriptApp.getProjectTriggers().some(trigger => trigger.getHandlerFunction() === ASYNC_QUEUE_HANDLER);
  if (!scheduled) ScriptApp.newTrigger(ASYNC_QUEUE_HANDLER).timeBased().after(delayMs).create();
};

backendServices.enqueueAsyncAppDetailNotification = function enqueueAsyncAppDetailNotification(taskPayload) {
  if (qaOutbox) {
    qaOutbox.jobs.push(taskPayload);
    return true;
  }
  try {
    return withScriptLock(() => {
      const props = PropertiesService.getScriptProperties();
      if (taskPayload && taskPayload.type === "refreshChitOverview") {
        const allProps = props.getProperties();
        const prefixKeys = Object.keys(allProps).filter((k) => k.startsWith(ASYNC_JOB_PREFIX) && !/_\d+$/.test(k));
        for (const pk of prefixKeys) {
          const count = Number(allProps[pk]) || 0;
          let rawJson = "";
          for (let i = 0; i < count; i++) rawJson += String(allProps[pk + "_" + i] || "");
          try {
            if (JSON.parse(rawJson).type === taskPayload.type) return true;
          } catch (pErr) {}
        }
      }
      const key = ASYNC_JOB_PREFIX + Date.now() + "_" + Utilities.getUuid();
      // Keep each property below the Apps Script per-value size limit.
      const chunks = JSON.stringify(taskPayload).match(/[\s\S]{1,1800}/gu);
      const values = { [key]: String(chunks.length) };
      chunks.forEach((chunk, index) => { values[key + "_" + index] = chunk; });
      props.setProperties(values);
      try {
        if (!notificationWorkerRunning) backendServices.scheduleAsyncNotificationQueue();
      } catch (err) {
        // The caller may deliver inline when scheduling fails. Remove this copy before releasing the lock.
        Object.keys(values).forEach(property => props.deleteProperty(property));
        throw err;
      }
      return true;
    });
  } catch (err) {
    console.error("Could not enqueue background work: " + String(taskPayload.type || "unknown"));
    return false;
  }
};

/**
* Broadcasts changes to daily app and email rates under the shared pricing subject.
*/
backendServices.notifyActiveUsersOnPricingChange = function notifyActiveUsersOnPricingChange(oldRaw, newRaw, actorEmail, setting) {
  try {
    const price = amount => amount === 0 ? "Free" : "₹" + amount.toLocaleString("en-IN") + " per day";
    if (setting === "emaillist") {
      const previous = new Map(backendServices.getEmailAccessOptions(oldRaw).map(option => [option.key, option.price]));
      const rates = backendServices.getEmailAccessOptions(newRaw).filter(option => previous.has(option.key) && previous.get(option.key) !== option.price);
      if (!rates.length) return;
      const changes = rates.map(({ key, name, price: current }) =>
        `<li><strong>${escapeHtml(name)}</strong> changed from ${price(previous.get(key))} to ${price(current)}.</li>`);
      return backendServices.sendPricingUpdate(actorEmail, "Email subscription pricing", changes);
    }
    const oldList = parseAppsListConfig(oldRaw);
    const newList = parseAppsListConfig(newRaw);
    const oldByTab = {};
    const oldByName = {};
    oldList.forEach((it) => {
      if (it.tabId) oldByTab[it.tabId] = it;
      if (it.name) oldByName[it.name.toLowerCase()] = it;
    });

    const changeLines = [];

    newList.forEach((it) => {
      const oldIt = (it.tabId && oldByTab[it.tabId]) || oldByName[it.name.toLowerCase()];
      if (!oldIt) return;
      const oldName = oldIt.name;
      const newName = it.name;
      const oldFree = Boolean(oldIt.free || oldIt.price <= 0);
      const newFree = Boolean(it.free || it.price <= 0);
      const oldPrice = oldFree ? 0 : (Number(oldIt.price) || 0);
      const newPrice = newFree ? 0 : (Number(it.price) || 0);

      if (oldName !== newName) {
        changeLines.push(`<li><b>Tab Renamed:</b> <b>${escapeHtml(oldName)}</b> is now <b>${escapeHtml(newName)}</b>. The old name will no longer be used anywhere.</li>`);
      }
      if (newPrice !== oldPrice) {
        changeLines.push(`<li><strong>${escapeHtml(newName)}</strong> changed from ${price(oldPrice)} to ${price(newPrice)}.</li>`);
      }
    });

    if (changeLines.length) return backendServices.sendPricingUpdate(actorEmail, "App access and pricing", changeLines);
  } catch (e) {}
};

backendServices.sendPricingUpdate = function sendPricingUpdate(actorEmail, heading, changes) {
  const body = `<p><strong>${escapeHtml(heading)}</strong> has changed in ${escapeHtml(getDynamicAppTitle())}.</p>` +
    `<ul>${changes.join("")}</ul><p>Review your selections under Current Access in your account.</p>`;
  return backendServices.sendMemberBroadcast("Portal Access & Pricing Update", body, actorEmail, backendServices.getAllActiveUserEmails());
};

/**
* Creates or updates an App Details configuration setting strictly after verifying Admin session.
*/
function saveAppDetail(key, value, authToken, description) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return { success: false, message: "Unauthorized: Manager session required." };
  if (checkAndBlockMaliciousInput({ key, value, description }, "saveAppDetail", session.email)) {
    return { success: false, message: "Security alert triggered. Request blocked." };
  }
  if (!key || !String(key).trim()) return { success: false, message: "Key name cannot be empty." };
  const cleanKey = sanitizeSheetInput(String(key).trim());
  let cleanVal = sanitizeSheetInput(String(value !== undefined && value !== null ? value : "").trim());
  const hasDescArg = description !== undefined;
  const cleanDesc = hasDescArg ? sanitizeSheetInput(String(description !== null ? description : "").trim()) : "";
  const isBullionSchedule = cleanKey.toLowerCase() === liveBullionScheduleKey.toLowerCase();
  let marketSchedule;
  if (isBullionSchedule) {
    marketSchedule = backendServices.parseMarketHours(cleanVal);
    if (!marketSchedule) return { success: false, message: "Enter non-overlapping inactive windows for each day." };
    cleanVal = JSON.stringify({ currency: JSON.parse(cleanVal).currency, ...marketSchedule });
  }
  if (cleanKey.toLowerCase() === "allowsignup" && !/^(yes|no)$/i.test(cleanVal)) {
    return { success: false, message: "Set allowSignup to Yes or No." };
  }
  if (cleanKey.toLowerCase() === "vipbirthdaydate" && cleanVal && !/^(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/.test(cleanVal)) {
    return { success: false, message: "Enter vipBirthdayDate in MM-DD format." };
  }
  if (cleanKey.toLowerCase() === "applogourl" && cleanVal && !backendServices.normalizeAppLogoUrl(cleanVal)) {
    return { success: false, message: "Use a Google Drive link or a supported Google-hosted image for the app logo." };
  }

  return withScriptLock(() => {
    const sheet = backendServices.getAppDetailsSheet();
    let vals = sheet.getDataRange().getValues();
    const cols = getAppDetailsColumnIndexes_(vals);
    let foundRow = -1;
    let oldVal = "";
    let oldDesc = "";
    let actualKeyName = cleanKey;

    const duplicateRowsToDelete = [];
    for (let i = 1; i < vals.length; i++) {
      const decK = String(backendServices.decryptValue(String(vals[i][cols.keyIdx] || "")) || vals[i][cols.keyIdx] || "").trim();
      if (decK.toLowerCase() === cleanKey.toLowerCase()) {
        if (foundRow === -1) {
          foundRow = i + 1;
          actualKeyName = decK || cleanKey;
          const rawOldV = vals[i][cols.valIdx] !== undefined && vals[i][cols.valIdx] !== null ? vals[i][cols.valIdx] : "";
          oldVal = String(backendServices.decryptValue(String(rawOldV)) || rawOldV).trim();
          if (cols.descIdx >= 0) {
            const rawOldD = vals[i][cols.descIdx] !== undefined && vals[i][cols.descIdx] !== null ? vals[i][cols.descIdx] : "";
            oldDesc = String(backendServices.decryptValue(String(rawOldD)) || rawOldD).trim();
          }
        } else {
          duplicateRowsToDelete.push(i + 1);
        }
      }
    }

    const isCreate = (foundRow === -1);
    const nextDesc = hasDescArg ? cleanDesc : oldDesc;
    const encKey = backendServices.encryptValue(actualKeyName);
    const encDesc = nextDesc ? backendServices.encryptValue(nextDesc) : "";
    const encVal = cleanVal ? backendServices.encryptValue(cleanVal) : "";
    const rowWidth = Math.max(cols.colCount, cols.keyIdx + 1, cols.valIdx + 1, cols.descIdx + 1);
    const rowArr = new Array(rowWidth).fill("");
    rowArr[cols.keyIdx] = encKey;
    rowArr[cols.valIdx] = encVal;
    if (cols.descIdx >= 0) rowArr[cols.descIdx] = encDesc;
    if (!isCreate) {
      sheet.getRange(foundRow, 1, 1, rowWidth).setValues([rowArr]);
      for (let dIdx = duplicateRowsToDelete.length - 1; dIdx >= 0; dIdx--) {
        const dupRow = duplicateRowsToDelete[dIdx];
        sheet.deleteRow(dupRow);
      }
    } else {
      sheet.appendRow(rowArr);
    }

    if (typeof SpreadsheetApp !== "undefined" && SpreadsheetApp.flush) SpreadsheetApp.flush();
    vals = sheet.getDataRange().getValues();
    const persisted = vals.slice(1).find(row => row[cols.keyIdx] === encKey);
    if (!persisted || persisted[cols.valIdx] !== encVal || (cols.descIdx >= 0 && persisted[cols.descIdx] !== encDesc)) {
      clearAppDetailsCache_();
      return { success: false, message: "Could not verify this setting in App Details. Refresh before retrying." };
    }
    const isUrlKey = cleanKey.toLowerCase().includes("url");
    clearAppDetailsCache_(isUrlKey);
    const warmedCfg = {};
    for (let i = 1; i < vals.length; i++) {
      const k = String(backendServices.decryptValue(String(vals[i][cols.keyIdx] || "")) || vals[i][cols.keyIdx] || "").trim();
      const rawV = vals[i][cols.valIdx] !== undefined && vals[i][cols.valIdx] !== null ? vals[i][cols.valIdx] : "";
      const v = String(backendServices.decryptValue(String(rawV)) || rawV).trim();
      if (k) warmedCfg[k] = v;
    }
    warmedCfg[actualKeyName] = cleanVal;
    executionCache.appDetailsConfig = warmedCfg;
    const updatedRows = buildAppDetailsRowsFromValues_(vals);

    if (isCreate || oldVal !== cleanVal || oldDesc !== nextDesc) {
      if (actualKeyName.toLowerCase() === "appscheduledmaintanencedate" && oldVal !== cleanVal) {
        backendServices.onMaintenanceChange(oldVal, cleanVal, session.email);
      }
      if (actualKeyName.toLowerCase() === "appslist") {
        try { backendServices.syncAppCoreSheetsOnAppsListChange(oldVal, cleanVal); } catch (syncErr) {}
      }
      backendServices.enqueueAsyncAppDetailNotification({
        type: "appDetailChange",
        action: isCreate ? "CREATED" : "UPDATED",
        key: actualKeyName,
        oldVal: oldVal,
        newVal: cleanVal,
        actorEmail: session.email,
        auditEvent: isCreate ? "APP_DETAIL_CREATED" : "APP_DETAIL_UPDATED",
        auditSeverity: "INFO",
        auditSource: "saveAppDetail",
        auditDetails: `Key: ${actualKeyName}`,
        auditAction: "App Details updated"
      });
    }

    return {
      success: true,
      message: "App detail '" + actualKeyName + "' " + (isCreate ? "created" : "updated") + " successfully.",
      appDetails: updatedRows,
      ...(cleanKey.toLowerCase() === "emaillist" ? { emailAccessOptions: backendServices.getConfiguredEmailAccess(warmedCfg) } : {}),
      ...(isBullionSchedule ? { [liveBullionScheduleKey]: marketSchedule } : {}),
      ...(cleanKey.toLowerCase() === "allowsignup" ? { allowSignup: cleanVal } : {})
    };
  });
}

/**
* Deletes an App Details configuration row for privileged administrators/managers.
*/
function deleteAppDetail(key, authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return { success: false, message: "Unauthorized: Manager session required." };
  const cleanKey = sanitizeSheetInput(String(key || "").trim());
  if (!cleanKey) return { success: false, message: "Key name cannot be empty." };

  return withScriptLock(() => {
    const sheet = backendServices.getAppDetailsSheet();
    const vals = sheet.getDataRange().getValues();
    const cols = getAppDetailsColumnIndexes_(vals);
    let foundRow = -1;
    let deletedKeyName = cleanKey;

    for (let i = 1; i < vals.length; i++) {
      const decK = String(backendServices.decryptValue(String(vals[i][cols.keyIdx] || "")) || vals[i][cols.keyIdx] || "").trim();
      if (decK.toLowerCase() === cleanKey.toLowerCase()) {
        foundRow = i + 1;
        deletedKeyName = decK || cleanKey;
        break;
      }
    }
    if (foundRow === -1) return { success: false, message: "Setting '" + cleanKey + "' was not found." };

    const removed = vals[foundRow - 1][cols.valIdx];
    sheet.deleteRow(foundRow);
    if (deletedKeyName.toLowerCase() === "appscheduledmaintanencedate" && removed) {
      backendServices.onMaintenanceChange(backendServices.decryptValue(removed) || removed, "", session.email);
    }
    if (typeof SpreadsheetApp !== "undefined" && SpreadsheetApp.flush) SpreadsheetApp.flush();
    const isUrlKey = cleanKey.toLowerCase().includes("url");
    clearAppDetailsCache_(isUrlKey);
    invalidateSummaryCache_();
    const updatedRows = buildAppDetailsRowsFromValues_(sheet.getDataRange().getValues());

    return {
      success: true,
      message: "App detail '" + deletedKeyName + "' deleted successfully.",
      appDetails: updatedRows
    };
  });
}

/**
* Cancels an active maintenance schedule and queues user restoration email notifications.
*/
function cancelScheduledMaintenance(authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return { success: false, message: "Unauthorized: Manager session required." };
  const saveRes = saveAppDetail("appScheduledMaintanenceDate", "", authToken);
  if (!saveRes || !saveRes.success) return saveRes;
  return {
    success: true,
    message: "Scheduled maintenance cancelled successfully.",
    appDetails: saveRes && saveRes.appDetails ? saveRes.appDetails : undefined
  };
}

/**
* Executes a privileged manual trigger job after verifying an Admin or Manager session.
*/
backendServices.getUserDirectoryContext = function getUserDirectoryContext(requesterEmail, allowPendingAccess = false) {
  const email = extractCleanEmail(requesterEmail);
  if (!email) return null;
  const rows = backendServices.getAllUsersSheetData();
  const cols = getUsersColumnIndices(rows[0]);
  const users = rows.slice(1);
  const requester = users.find(row => extractCleanEmail(row[cols.emailCol]) === email &&
    !row[cols.sharedInternalEmailCol] && (backendServices.isActiveAccount(row[cols.statusCol]) ||
      (allowPendingAccess && backendServices.isPendingModuleApproval(row[cols.statusCol]))));
  if (!requester) return null;
  const role = String(requester[cols.roleCol] || "").trim().toLowerCase();
  if (role !== "admin" && role !== "manager") return null;
  return { users, cols, teamOnly: role === "manager", requesterId: String(requester[cols.uuidCol] || ""),
    active: backendServices.isActiveAccount(requester[cols.statusCol]) };
};

backendServices.collectUserDirectoryReport = function collectUserDirectoryReport(directory, requesterEmail) {
  const { users, cols, teamOnly } = directory;
  return users.flatMap((row, index) => {
    const email = extractCleanEmail(row[cols.emailCol]);
    if (!backendServices.isValidMailbox(email) ||
      (teamOnly && email !== requesterEmail && !backendServices.parseUserManagers(row[cols.managersCol]).includes(requesterEmail))) return [];
    const lastLogin = row[cols.lastLoginCol];
    const displayedEmail = extractCleanEmail(row[cols.sharedInternalEmailCol]) || email;
    return [[row[cols.nameCol], displayedEmail, row[cols.statusCol], row[cols.roleCol],
      lastLogin instanceof Date ? formatDateIST(lastLogin, "dd MMM yyyy, h:mm a") : backendServices.stripMailTimezoneLabel(lastLogin), index + 2]];
  });
};

function getUserDirectoryReportCount(authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  const directory = session && backendServices.getUserDirectoryContext(session.email, true);
  if (!directory) return null;
  const count = directory.users.filter(row => backendServices.isValidMailbox(extractCleanEmail(row[directory.cols.emailCol]))).length;
  return { count, teamOnly: directory.teamOnly, canRequest: directory.active && Boolean(directory.requesterId) };
}

function requestUserDirectoryReport(authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  const directory = session && backendServices.getUserDirectoryContext(session.email);
  if (!directory) return "You do not have access to this report.";
  if (!directory.requesterId) return "Your account could not be verified for this report.";
  const queued = backendServices.enqueueAsyncAppDetailNotification({
    type: "userDirectoryReport", requesterEmail: session.email, requesterId: directory.requesterId, teamOnly: directory.teamOnly
  });
  return queued ? "Your directory report will arrive by email." : "Could not request the report. Please try again.";
}

backendServices.sendUserDirectoryReport = function sendUserDirectoryReport(task) {
  const requesterEmail = extractCleanEmail(task.requesterEmail);
  if (!backendServices.isValidMailbox(requesterEmail) || !task.requesterId) return;
  const directory = backendServices.getUserDirectoryContext(requesterEmail);
  if (!directory || task.requesterId !== directory.requesterId || task.teamOnly !== directory.teamOnly) return;
  const heading = ["Name", "Email", "Status", "Role", "Last logged in", "Sheet row"];
  const formatCell = value => {
    const text = String(value ?? "");
    const safe = /^[\t\r\n]|^\s*[=+@\-]/.test(text.normalize("NFKC")) ? "'" + text : text;
    return '"' + safe.replace(/"/g, '""') + '"';
  };
  const csv = [heading, ...backendServices.collectUserDirectoryReport(directory, requesterEmail)]
    .map(row => row.map(formatCell).join(",")).join("\r\n");
  const attachment = Utilities.newBlob(csv, "text/csv", "user-directory.csv");
  return backendServices.sendMail("User Directory Report", requesterEmail, "<p>Your requested user directory is attached.</p>",
    attachment, null, null, null,
    { directRecipient: true, replyToAccount: requesterEmail,
      replyToManagers: backendServices.getNotificationManagers(requesterEmail).join(","),
      threadKey: directory.teamOnly ? "user-directory-team" : "user-directory-app" });
};