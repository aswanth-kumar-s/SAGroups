// ============================================================================
// SECTION 0: GLOBAL CONFIGURATION & CONSTANTS
// ============================================================================

let _cache = {};

const SESSION_TTL_SECONDS = 21600;

const SYSTEM_SHEET_NAMES = ["users", "app details", "gold", "event", "transactions", "tasks", "forgot password history", "feedback"];

// --- 1.1 CORE INFRASTRUCTURE, SECURITY, CRYPTO, CACHE & SESSION AUTH ---

// ============================================================================
// SECTION 1: WEB APP METHODS (GROUPED BY FUNCTIONALITY)
// ============================================================================

/**
* Returns or initializes the per-deployment HMAC secret stored in ScriptProperties.
*/
function getHmacSecret() {
  if (_cache.hmacSecret) return _cache.hmacSecret;
  const props = PropertiesService.getScriptProperties();
  let secret = props.getProperty("APP_HMAC_SECRET_V1");
  if (!secret) {
    secret = Utilities.getUuid().replace(/-/g, "") + Utilities.getUuid().replace(/-/g, "");
    props.setProperty("APP_HMAC_SECRET_V1", secret);
  }
  return (_cache.hmacSecret = secret);
}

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
function withScriptLock(fn) {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(15000)) {
    throw new Error("System is busy processing another request. Please try again.");
  }
  try {
    return fn();
  } finally {
    try { lock.releaseLock(); } catch (e) {}
  }
}

/**
* Enforces sliding-window rate limits in ScriptCache and returns whether request is allowed.
*/
function checkRateLimit(bucket, key, maxAttempts, windowSeconds) {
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
function clearRateLimit(bucket, key) {
  try {
    const cleanKey = "rl_" + bucket + "_" + computeSha256Hex(String(key || "").toLowerCase().trim()).slice(0, 32);
    CacheService.getScriptCache().remove(cleanKey);
  } catch (e) {}
}

/**
* Issues an HMAC-signed session token and registers it in ScriptCache.
*/
function createAuthSession(email, role, name) {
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
  const sig = computeHmacSha256Hex(payloadB64, getHmacSecret());
  try {
    CacheService.getScriptCache().put("sess_" + jti, cleanEmail, SESSION_TTL_SECONDS);
  } catch (e) {}
  return payloadB64 + "." + sig;
}

/**
* Verifies an HMAC-signed session token against revocation state and live Users directory.
*/
function verifyAuthSession(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.trim().split(".");
  if (parts.length !== 2) return null;
  const [payloadB64, sig] = parts;
  if (!payloadB64 || !sig) return null;

  const expectedSig = computeHmacSha256Hex(payloadB64, getHmacSecret());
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
  try {
    const cache = CacheService.getScriptCache();
    if (cache.get("revoked_" + payload.jti)) return null;
  } catch (e) {}

  const cleanEmail = extractCleanEmail(payload.e);
  if (!cleanEmail) return null;

  const allUsersFull = getAllUsersSheetData();
  if (!allUsersFull || allUsersFull.length <= 1) return null;
  const cols = getUsersColumnIndices(allUsersFull[0] || []);
  const allUsers = allUsersFull.slice(1);
  const userRow = allUsers.find(
  (r) => extractCleanEmail(r[cols.emailCol]) === cleanEmail && String(r[cols.statusCol] || "").trim().toLowerCase() === "active"
  );
  if (!userRow) return null;

  const liveRole = String(userRow[cols.roleCol] || "User").trim();
  return {
    email: cleanEmail,
    role: liveRole,
    roleLower: liveRole.toLowerCase(),
    name: String(userRow[cols.nameCol] || "").trim(),
    jti: payload.jti,
  };
}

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
  const session = verifyAuthSession(token);
  if (!session) return null;
  if (options.requireAdmin && session.roleLower !== "admin") return null;
  if (options.requirePrivileged && session.roleLower !== "admin" && session.roleLower !== "manager") return null;
  return session;
}

/**
* Revokes an active session token in ScriptCache and clears UserProperties session state.
*/
function revokeAuthSession(token) {
  try {
    if (token && typeof token === "string" && token.includes(".")) {
      const payloadB64 = token.trim().split(".")[0];
      const payload = JSON.parse(Utilities.newBlob(Utilities.base64DecodeWebSafe(payloadB64)).getDataAsString());
      if (payload && payload.jti) {
        const cache = CacheService.getScriptCache();
        cache.put("revoked_" + payload.jti, "1", SESSION_TTL_SECONDS);
        cache.remove("sess_" + payload.jti);
      }
    }
  } catch (e) {}
  try {
    const userProps = PropertiesService.getUserProperties();
    userProps.deleteProperty("activeUserEmail");
    userProps.deleteProperty("userRole");
    userProps.deleteProperty("userRoleIsUser");
  } catch (e) {}
}

/**
* Creates a short-lived HMAC-signed action token for email approvals or closed account reopens.
*/
function signActionToken(purpose, subject, ttlSeconds = 3600) {
  const exp = Date.now() + ttlSeconds * 1000;
  const cleanSubj = String(subject || "").trim().toLowerCase();
  const sig = computeHmacSha256Hex(`${purpose}|${cleanSubj}|${exp}`, getHmacSecret());
  return `${exp}.${sig}`;
}

/**
* Validates a short-lived HMAC-signed action token against purpose, subject, and expiration.
*/
function verifyActionToken(purpose, subject, tokenStr) {
  if (!tokenStr || typeof tokenStr !== "string") return false;
  const parts = tokenStr.trim().split(".");
  if (parts.length !== 2) return false;
  const exp = Number(parts[0]);
  const sig = parts[1];
  if (!exp || Date.now() > exp || !sig) return false;
  const cleanSubj = String(subject || "").trim().toLowerCase();
  const expectedSig = computeHmacSha256Hex(`${purpose}|${cleanSubj}|${exp}`, getHmacSecret());
  return constantTimeEquals(sig, expectedSig);
}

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
function parseUserManagers_(rawVal) {
  if (!rawVal) return [];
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
}

/**
* Returns the active Manager emails assigned to a user.
*/
function getUserManagers(emailOrName) {
  if (!emailOrName) return [];
  try {
    const found = findUserRowByIdentifier(emailOrName);
    if (!found || !found.row) return [];
    const mCol = found.cols.managersCol !== undefined ? found.cols.managersCol : found.cols.managerViewCol;
    const assigned = parseUserManagers_(found.row[mCol]);
    if (assigned.length === 0) return [];
    const activeMgrSet = new Set(getAllActiveManagerEmails_());
    return assigned.filter((em) => activeMgrSet.has(em));
  } catch (e) {
    return [];
  }
}

/**
* Returns a Set of lowercase emails belonging to the given manager's team (including the manager itself).
*/
function getManagerTeamEmailsSet_(managerEmail) {
  const cleanMgr = (extractCleanEmail(managerEmail) || String(managerEmail || "")).trim().toLowerCase();
  if (!cleanMgr) return new Set();
  const allUsers = getAllUsersSheetData();
  if (!allUsers || allUsers.length <= 1) return new Set([cleanMgr]);
  const cols = getUsersColumnIndices(allUsers[0] || []);
  const mCol = cols.managersCol !== undefined ? cols.managersCol : cols.managerViewCol;
  const members = allUsers.slice(1)
    .filter((r) => parseUserManagers_(r[mCol]).includes(cleanMgr))
    .map((r) => (extractCleanEmail(r[cols.emailCol]) || String(r[cols.emailCol] || "")).trim().toLowerCase())
    .filter(Boolean);
  return new Set([cleanMgr, ...members]);
}

/**
* Removes an inactivated or demoted manager's email from all other users' Managers lists.
*/
function removeManagerFromAllUsers_(managerEmail) {
  const cleanMgr = (extractCleanEmail(managerEmail) || String(managerEmail || "")).trim().toLowerCase();
  if (!cleanMgr) return;
  try {
    const usersSheet = getUsersSheet();
    const allUsers = decryptUsersMatrix(usersSheet.getDataRange().getValues());
    if (!allUsers || allUsers.length <= 1) return;
    const cols = getUsersColumnIndices(allUsers[0] || []);
    const mCol = cols.managersCol !== undefined ? cols.managersCol : cols.managerViewCol;
    let changed = false;
    for (let i = 1; i < allUsers.length; i++) {
      const existing = parseUserManagers_(allUsers[i][mCol]);
      if (existing.includes(cleanMgr)) {
        const filtered = existing.filter((em) => em !== cleanMgr);
        const val = filtered.join(", ");
        usersSheet.getRange(i + 1, mCol + 1).setValue(val ? encryptValue(val) : "");
        changed = true;
      }
    }
    if (changed) {
      _cache.allUsersSheetData = null;
      invalidateSummaryCache();
    }
  } catch (e) {}
}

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
    const rl = checkRateLimit("runtime_err", cleanSource + "|" + cleanErr.slice(0, 60), 3, 300);
    if (!rl.allowed) return;
    const mgrs = getAllActiveManagerEmails_();
    if (mgrs.length === 0) return;
    const mgrTarget = mgrs.join(",");
    const appTitle = getDynamicAppTitle();
    const ts = Utilities.formatDate(new Date(), "Asia/Kolkata", "dd MMM yyyy, hh:mm:ss a");
    const body = `
      <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; max-width: 600px; margin: 0 auto; padding: 20px;">
        <h3 style="margin-top: 0; color: #dc2626;">Runtime Error Alert - ${escapeHtml(appTitle)}</h3>
        <table style="width: 100%; border-collapse: collapse; font-size: 13.5px; margin: 14px 0;">
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: 700; width: 32%;">Time</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(ts)}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: 700;">Actor</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(cleanActor)}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: 700;">Request / Source</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(cleanReq)}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: 700; color: #dc2626;">Error</td><td style="padding: 8px; border: 1px solid #e2e8f0; color: #dc2626;">${escapeHtml(cleanErr)}</td></tr>
        </table>
      </div>
    `;
    sendMail("System Error Alert", mgrTarget, body, null, null, false, mgrTarget, { noManagerCc: true });
  } catch (mailErr) {}
}

/**
* Client-callable endpoint to log and email runtime/load errors to the group.
*/
function logAndNotifyClientError(source, errorMsg, requestDetails, authToken) {
  const session = authToken ? verifyAuthSession(authToken) : null;
  const actor = session ? session.email : "Unauthenticated / Client";
  const rl = checkRateLimit("client_err", actor, 10, 300);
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
  triggerEmergencyMaintenanceLock(`Malicious input detected in ${hit.field}`, actorEmail || "Unknown", source, hit.value);
  return true;
}

/**
* Checks whether a manager is permitted to view data for the given owner (via assigned Managers list).
*/
function canManagerViewUserData(ownerEmailOrName, managerEmail) {
  if (!ownerEmailOrName) return false;
  const cleanMgr = extractCleanEmail(managerEmail) || String(managerEmail || "").trim().toLowerCase();
  const role = getUserRole(cleanMgr);
  if (role === "admin") return true;
  if (role !== "manager") return false;
  try {
    const ownerClean = extractCleanEmail(ownerEmailOrName) || String(ownerEmailOrName).trim().toLowerCase();
    if (ownerClean && cleanMgr && ownerClean === cleanMgr) return true;
    const mgrs = getUserManagers(ownerEmailOrName);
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
  : getActiveOrLoggedInEmail(callerEmail);
  if (!cleanCaller) return false;
  const role = getUserRole(cleanCaller);
  if (role === "admin") return true;
  const cleanTarget = extractCleanEmail(ownerEmailOrName) || String(ownerEmailOrName).trim().toLowerCase();
  const cleanName = String(ownerEmailOrName).split("(")[0].trim().toLowerCase();
  const callerName = getUserNameByEmail(cleanCaller).split("(")[0].trim().toLowerCase();
  const isSelf = (cleanTarget && cleanTarget === cleanCaller) ||
  (cleanName && callerName && (cleanName === callerName || callerName.startsWith(cleanName + " ") || cleanName.startsWith(callerName + " ")));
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
        const matchedSheet = findSheetByNames(wb, reqList);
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
  "Config",
  "Settings"
];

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
        const sheet = findSheetByNames(wb, APP_DETAILS_SHEET_CANDIDATES);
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
* Returns the workbook containing the populated App Details configuration sheet (Users workbook prioritized).
*/
function getAppDetailsWorkbook() {
  if (_cache.appDetailsWorkbook) return _cache.appDetailsWorkbook;
  let emptyFallbackWb = null;
  try {
    const uWb = _cache.usersWorkbook || (_cache.usersSheet && _cache.usersSheet.getParent ? _cache.usersSheet.getParent() : null);
    if (uWb) {
      const uAd = findSheetByNames(uWb, APP_DETAILS_SHEET_CANDIDATES);
      if (uAd && uAd.getLastRow() > 1) return (_cache.appDetailsWorkbook = uWb);
      if (uAd && !emptyFallbackWb) emptyFallbackWb = uWb;
    }
  } catch (uErr) {}
  try {
    const props = PropertiesService.getScriptProperties();
    const fastKeys = [
      "APP_DETAILS_SPREADSHEET_URL",
      "AUTO_DISCOVERED_APP_DETAILS_SPREADSHEET_URL"
    ];
    for (let i = 0; i < fastKeys.length; i++) {
      const u = props.getProperty(fastKeys[i]);
      if (!u || !String(u).trim()) continue;
      try {
        const wb = SpreadsheetApp.openByUrl(String(u).trim());
        const ad = findSheetByNames(wb, APP_DETAILS_SHEET_CANDIDATES);
        if (ad && ad.getLastRow() > 1) return (_cache.appDetailsWorkbook = wb);
        if (ad && !emptyFallbackWb) emptyFallbackWb = wb;
      } catch (eFast) {}
    }
  } catch (eFastWrap) {}
  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    if (active) {
      const ad = findSheetByNames(active, APP_DETAILS_SHEET_CANDIDATES);
      if (ad) {
        if (ad.getLastRow() > 1) return (_cache.appDetailsWorkbook = active);
        emptyFallbackWb = active;
      }
    }
  } catch (e) {}

  try {
    const props = PropertiesService.getScriptProperties();
    const urlKeys = [
      "AUTO_DISCOVERED_APP_DETAILS_URL",
      "BASE_APP_DATA_SPREADSHEET_URL",
      "APP_DATA_SPREADSHEET_URL",
      "USERS_SPREADSHEET_URL"
    ];
    for (let i = 0; i < urlKeys.length; i++) {
      const u = props.getProperty(urlKeys[i]);
      if (!u || !String(u).trim()) continue;
      try {
        const wb = SpreadsheetApp.openByUrl(String(u).trim());
        const ad = findSheetByNames(wb, APP_DETAILS_SHEET_CANDIDATES);
        if (ad) {
          if (ad.getLastRow() > 1) return (_cache.appDetailsWorkbook = wb);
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
  if (populated) return (_cache.appDetailsWorkbook = saveAppDetailsUrl(populated));

  const discovered = discoverPopulatedAppDetailsWorkbookInDrive();
  if (discovered) {
    const dAd = findSheetByNames(discovered, APP_DETAILS_SHEET_CANDIDATES);
    if (dAd && dAd.getLastRow() > 1) return (_cache.appDetailsWorkbook = saveAppDetailsUrl(discovered));
    if (!emptyFallbackWb) emptyFallbackWb = discovered;
  }

  const byName = openWorkbookByNames(baseCandidates, APP_DETAILS_SHEET_CANDIDATES, false);
  if (byName) return (_cache.appDetailsWorkbook = saveAppDetailsUrl(byName));
  if (emptyFallbackWb) return (_cache.appDetailsWorkbook = saveAppDetailsUrl(emptyFallbackWb));
  return (_cache.appDetailsWorkbook = getBaseAppDataWorkbook());
}

/**
* Returns the base application spreadsheet containing Users and App Details.
*/
function getBaseAppDataWorkbook() {
  if (_cache.baseAppDataWorkbook) return _cache.baseAppDataWorkbook;
  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    if (active) {
      const ad = findSheetByNames(active, APP_DETAILS_SHEET_CANDIDATES);
      const us = findSheetByNames(active, USERS_SHEET_CANDIDATES);
      if ((ad && ad.getLastRow() > 1) || (us && us.getLastRow() > 1)) {
        return (_cache.baseAppDataWorkbook = active);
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
      return (_cache.baseAppDataWorkbook = SpreadsheetApp.openByUrl(String(propUrl).trim()));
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
  if (populatedAppDetails) return (_cache.baseAppDataWorkbook = saveBaseWbUrl(populatedAppDetails));
  const byAppDetails = openWorkbookByNames(baseCandidates, APP_DETAILS_SHEET_CANDIDATES, false);
  if (byAppDetails) return (_cache.baseAppDataWorkbook = saveBaseWbUrl(byAppDetails));
  const byUsers = openWorkbookByNames(["FTH - Users", "FM - Users", "FTH - App Data", "Users"], USERS_SHEET_CANDIDATES, true);
  if (byUsers) return (_cache.baseAppDataWorkbook = saveBaseWbUrl(byUsers));
  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    if (active) return (_cache.baseAppDataWorkbook = active);
  } catch (e3) {}
  throw new Error("Unable to access base application spreadsheet. Bind script or set BASE_APP_DATA_SPREADSHEET_URL in Script Properties.");
}

/**
* Returns or creates the App Details configuration sheet from the populated App Details workbook.
*/
function getAppDetailsSheet() {
  if (_cache.appDetailsSheet) return _cache.appDetailsSheet;
  const wb = getAppDetailsWorkbook();
  let sheet = findSheetByNames(wb, APP_DETAILS_SHEET_CANDIDATES);
  if (!sheet && wb) {
    sheet = wb.insertSheet("App Details");
    sheet.getRange(1, 1, 1, 2).setValues([["Key", "Value"]]);
    sheet.getRange(1, 1, 1, 2).setFontWeight("bold").setBackground("#f1f5f9");
  }
  if (wb) {
    try {
      const props = PropertiesService.getScriptProperties();
      if (!props.getProperty("AUTO_DISCOVERED_APP_DETAILS_URL") && wb.getUrl) {
        props.setProperty("AUTO_DISCOVERED_APP_DETAILS_URL", wb.getUrl());
      }
    } catch (pErr) {}
  }
  _cache.appDetailsSheet = sheet;
  return sheet;
}

/**
* Returns the primary finance workbook spreadsheet with cached Drive lookup fallback.
*/
function getSpreadsheet() {
  if (_cache.spreadsheet) return _cache.spreadsheet;
  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    if (active) return (_cache.spreadsheet = active);
  } catch (e) {}
  const byName = openWorkbookViaCacheOrDrive("wb_url_finance", ["FTH - Finance", "FM - Finance"], null);
  if (byName) return (_cache.spreadsheet = byName);
  return (
  _cache.spreadsheet ||
  (_cache.spreadsheet = SpreadsheetApp.getActiveSpreadsheet())
  );
}

/**
* Executes invalidateFinCache_.
*/
function invalidateFinCache_() {
  _cache.finTabs = {};
  _cache.workbook = null;
  invalidateSummaryCache();
}

/**
* Returns the workbook hosting Users and operational data sheets.
*/
function getUsersWorkbook() {
  if (_cache.usersWorkbook) return _cache.usersWorkbook;
  let emptyFallbackWb = null;
  const urlCandidates = [];
  try {
    const cfg = _cache.appDetailsConfig || getCachedAppDetailsConfigOnly();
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
        if (sheet.getLastRow() > 1) return (_cache.usersWorkbook = wb);
        if (!emptyFallbackWb) emptyFallbackWb = wb;
      }
    } catch (eUrl) {}
  }

  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    const activeUsers = findSheetByNames(active, USERS_SHEET_CANDIDATES);
    if (activeUsers) {
      if (activeUsers.getLastRow() > 1) return (_cache.usersWorkbook = active);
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
  if (driveUsersWb) return (_cache.usersWorkbook = driveUsersWb);

  try {
    const cachedUrl = PropertiesService.getScriptProperties().getProperty("AUTO_DISCOVERED_USERS_SPREADSHEET_URL");
    if (cachedUrl && String(cachedUrl).trim()) {
      const cachedWb = SpreadsheetApp.openByUrl(String(cachedUrl).trim());
      const cachedSheet = findSheetByNames(cachedWb, USERS_SHEET_CANDIDATES);
      if (cachedSheet && cachedSheet.getLastRow() > 1) return (_cache.usersWorkbook = cachedWb);
    }
  } catch (eCached) {}

  const discoveredWb = discoverPopulatedUsersWorkbookInDrive();
  if (discoveredWb) {
    const dSheet = findSheetByNames(discoveredWb, USERS_SHEET_CANDIDATES);
    if (dSheet && dSheet.getLastRow() > 1) return (_cache.usersWorkbook = discoveredWb);
    if (!emptyFallbackWb) emptyFallbackWb = discoveredWb;
  }

  try {
    const baseWb = getBaseAppDataWorkbook();
    if (baseWb && findSheetByNames(baseWb, USERS_SHEET_CANDIDATES)) return (_cache.usersWorkbook = baseWb);
  } catch (eBase) {}

  if (emptyFallbackWb) return (_cache.usersWorkbook = emptyFallbackWb);
  return (_cache.usersWorkbook = getBaseAppDataWorkbook());
}

/**
* Extracts a lowercase email address from raw or encrypted strings or 'Name (email)' format.
*/
function extractCleanEmail(str) {
  if (!str) return "";
  let rawStr = String(str).trim();
  if (rawStr.startsWith("ENC_") && typeof decryptValue === "function") {
    rawStr = String(decryptValue(rawStr) || rawStr).trim();
  }
  const s = rawStr.toLowerCase();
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
  <title>${titleText}</title>
  <style>
    :root {
      color-scheme: light dark;
      supported-color-schemes: light dark;
    }
    @media (prefers-color-scheme: dark) {
      .email-title { color: #ffffff !important; }
      .email-subtitle { color: #93c5fd !important; }
      .email-footer-note { color: #cbd5e1 !important; }
    }
    .email-body-cell th, .email-body-cell td { text-align: left !important; }
    @media only screen and (max-width: 640px) {
      .email-outer-wrap { padding: 8px 4px !important; }
      .email-card-cell { padding: 14px 12px !important; }
      .email-body-cell { padding: 14px 12px !important; font-size: 13px !important; }
      .email-body-cell table { width: 100% !important; max-width: 100% !important; font-size: 11px !important; }
      .email-body-cell th, .email-body-cell td { padding: 6px 4px !important; word-break: break-word !important; }
    }
  </style>
</head>
<body style="margin:0; padding:0; background-color:#f1f5f9; font-family:-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; -webkit-font-smoothing:antialiased; color:#1e293b;">
  <table role="presentation" width="100%" border="0" cellspacing="0" cellpadding="0" class="email-outer-wrap" style="background-color:#f1f5f9; padding:24px 8px;">
    <tr>
      <td align="center">
        <!-- Main Card Container -->
        <table role="presentation" width="100%" border="0" cellspacing="0" cellpadding="0" style="max-width:600px; width:100%; background-color:#ffffff; border-radius:12px; overflow:visible; border:1px solid #e2e8f0; box-shadow:0 4px 6px -1px rgba(0,0,0,0.06);">
          <!-- Header -->
          <tr>
            <td class="email-card-cell" style="background:#7c3aed; background:linear-gradient(135deg, #4c1d95 0%, #6d28d9 50%, #7c3aed 100%); padding:22px 28px; text-align:left; border-bottom: 2px solid #6366f1;">
              <table role="presentation" width="100%" border="0" cellspacing="0" cellpadding="0">
                <tr>
                  <td>
                    <div class="email-title" style="color:#ffffff !important; font-size:18px; font-weight:700; letter-spacing:-0.02em;">${getDynamicAppName()}</div>
                    <div class="email-subtitle" style="color:#c7d2fe !important; font-size:12.5px; font-weight:600; margin-top:3px;">${getDynamicAppVersion()} &bull; Automated Operations &amp; Finance System</div>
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
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Footer -->
          <tr>
            <td style="background-color:#f8fafc; padding:18px 28px; border-top:1px solid #e2e8f0; text-align:center;">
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
function getAllActiveManagerEmails_() {
  try {
    const allUsers = getAllUsersSheetData();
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
}

/**
* Routes email recipients using Manager-based rules (no group email):
* - Active user: To = user, CC = user's managers, Reply-To = user's managers (fallback all managers)
* - Inactive user: To = user's managers (fallback all managers), CC = none, Reply-To = managers
*/
function resolveGroupConsentForMail(emailAddress, ccEmail, bccEmail, replyToEmail, mailMeta, subjectStr) {
  const allMgrs = getAllActiveManagerEmails_();
  const subj = String(subjectStr || "").trim().toLowerCase();
  const isTaskMail = /\btask\b|\bplan my day\b|\[tsk-/i.test(subj) && !subj.includes("birthday");
  const isCeremonyMail = /\bceremon|\bevent\b/i.test(subj);

  const expandList = (listStr, forToField) => {
    if (!listStr) return { emails: [], userManagers: [] };
    const out = [];
    const seen = new Set();
    const collectedMgrs = [];
    const mgrSeen = new Set();

    String(listStr)
      .split(",")
      .map((s) => s.trim())
      .forEach((s) => {
        if (!s) return;
        const clean = extractCleanEmail(s) || s.toLowerCase();
        const found = findUserRowByIdentifier(clean);
        if (!found || !found.row) {
          if (!seen.has(clean)) { seen.add(clean); out.push(s); }
          return;
        }
        const st = String(found.row[found.cols.statusCol] || "").trim().toLowerCase();
        const mgrs = getUserManagers(clean);
        mgrs.forEach((m) => { if (m && !mgrSeen.has(m)) { mgrSeen.add(m); collectedMgrs.push(m); } });

        if (st === "active" || (mailMeta && mailMeta.allowInactiveRecipient === true)) {
          if (!seen.has(clean)) { seen.add(clean); out.push(clean); }
        } else if (forToField) {
          const fallbackMgrs = mgrs.length > 0 ? mgrs : allMgrs;
          fallbackMgrs.forEach((m) => {
            if (m && !seen.has(m)) { seen.add(m); out.push(m); }
          });
        }
      });

    return { emails: out, userManagers: collectedMgrs };
  };

  const toRes = expandList(emailAddress, true);
  const ccRes = expandList(ccEmail, false);
  const bccRes = expandList(bccEmail, false);

  let finalToList = toRes.emails.slice();
  let finalCcList = ccRes.emails.slice();
  const finalBccList = bccRes.emails.slice();

  if (isTaskMail) {
    const cleanReply = replyToEmail ? String(replyToEmail).trim() : (finalCcList[0] || finalToList[0] || "");
    return {
      suppressGroup: true,
      to: finalToList.join(","),
      cc: finalCcList.join(","),
      bcc: "",
      replyTo: cleanReply,
      cleanGroup: ""
    };
  }

  if (isCeremonyMail) {
    const cleanReply = replyToEmail ? String(replyToEmail).trim() : (finalToList[0] || "");
    return {
      suppressGroup: true,
      to: finalToList.join(","),
      cc: "",
      bcc: "",
      replyTo: cleanReply,
      cleanGroup: ""
    };
  }

  const isAuthOnly = subj.includes("otp") || subj.includes("verification") || subj.includes("reset pin") || subj.includes("reset password") || subj.includes("forgot") || subj.includes("set pin");
  if (!isAuthOnly && !(mailMeta && mailMeta.noManagerCc)) {
    const toSet = new Set(finalToList.map((e) => extractCleanEmail(e) || e.toLowerCase()));
    const ccSet = new Set(finalCcList.map((e) => extractCleanEmail(e) || e.toLowerCase()));
    toRes.userManagers.forEach((m) => {
      if (m && !toSet.has(m) && !ccSet.has(m)) {
        ccSet.add(m);
        finalCcList.push(m);
      }
    });
  }

  if (finalToList.length === 0 && finalCcList.length === 0 && finalBccList.length === 0 && allMgrs.length > 0) {
    finalToList = allMgrs.slice();
  }

  const mgrReplyList = toRes.userManagers.length > 0 ? toRes.userManagers : allMgrs;
  let cleanReply = replyToEmail ? String(replyToEmail).trim() : "";
  if (!cleanReply) {
    cleanReply = isAuthOnly ? (finalToList[0] || "") : (mgrReplyList.join(",") || finalToList[0] || "");
  }

  const toSetFinal = new Set(finalToList.map((e) => extractCleanEmail(e) || e.toLowerCase()));
  finalCcList = finalCcList.filter((e) => !toSetFinal.has(extractCleanEmail(e) || e.toLowerCase()));
  const ccSetFinal = new Set(finalCcList.map((e) => extractCleanEmail(e) || e.toLowerCase()));
  const cleanBccList = finalBccList.filter((e) => {
    const em = extractCleanEmail(e) || e.toLowerCase();
    return !toSetFinal.has(em) && !ccSetFinal.has(em);
  });

  return {
    suppressGroup: true,
    to: finalToList.join(","),
    cc: finalCcList.join(","),
    bcc: cleanBccList.join(","),
    replyTo: cleanReply,
    cleanGroup: ""
  };
}

/**
* Resolves a clean, professional sender display name from the email subject.
*/
function getEmailSenderDisplayName(subject) {
  const s = String(subject || "").trim().toLowerCase();
  if (s.includes("maintenance") || s.includes("app configuration") || s.includes("pricing")) return "System Administration";
  if (s.includes("otp") || s.includes("verification") || s.includes("password") || s.includes("pin") || s.includes("security") || s.includes("runtime error")) return "Account Security";
  if (s.includes("birthday")) return "Celebrations";
  if (s.includes("account") || s.includes("welcome") || s.includes("reopen")) return "Account Services";
  if (s.includes("gold") || s.includes("silver") || s.includes("gmp") || s.includes("ipo")) return "Market Updates";
  if (s.includes("feedback") || s.includes("contact us")) return "Support";
  if (/\btask\b|\bplan my day\b|\bceremon|\bevent\b|\[tsk-/i.test(s)) return "Plan My Day";
  return "Finance";
}

/**
* Dispatches HTML formatted emails with context-aware sender display names.
*/
function sendMail(
subject,
emailAddress,
body,
attachment = null,
ccEmail = null,
bccEmail = null,
replyToParam = null,
mailMeta = null,
) {
  try {
    const consentCheck = resolveGroupConsentForMail(emailAddress, ccEmail, (bccEmail === false ? "" : bccEmail), replyToParam, mailMeta, subject);
    const cleanSubj = String(subject || "").trim();
    const cleanTo = consentCheck.to;
    ccEmail = consentCheck.cc || null;
    bccEmail = consentCheck.bcc || null;
    if (!cleanTo && !ccEmail && (!bccEmail || bccEmail === false)) return false;
    const cleanSubjLower = cleanSubj.toLowerCase();
    const isThreadable = Boolean(cleanSubj);

    if (isThreadable) {
      try {
        let threads = null;
        let threadMatchKey = cleanSubjLower;
        const firstTo = cleanTo ? String(cleanTo).split(",")[0].trim() : "";
        const firstCc = ccEmail ? String(ccEmail).split(",")[0].trim() : "";
        const recipientFilter = firstTo ? (" to:" + firstTo) : (firstCc ? (" cc:" + firstCc) : "");
        if (cleanSubjLower.includes("plan my day briefing")) {
          threadMatchKey = "plan my day briefing";
          threads = GmailApp.search(`subject:"Daily Plan My Day Briefing"${recipientFilter}`, 0, 5);
        } else if (cleanSubjLower.includes("scheduled maintenance")) {
          threadMatchKey = "scheduled maintenance";
          threads = GmailApp.search('subject:"Scheduled Maintenance"' + recipientFilter, 0, 5);
          if (!threads || threads.length === 0) {
            threads = GmailApp.search('subject:"Scheduled Maintenance"', 0, 5);
          }
        } else if (cleanSubjLower.includes("app configuration")) {
          threadMatchKey = "app configuration";
          threads = GmailApp.search('subject:"App Configuration Updates"' + recipientFilter, 0, 5);
        } else if (cleanSubjLower.includes("security alert")) {
          threadMatchKey = "security alert";
          threads = GmailApp.search(`subject:"SECURITY ALERT"${recipientFilter}`, 0, 5);
        } else if (cleanSubjLower.includes("happy birthday")) {
          threadMatchKey = "happy birthday";
          threads = GmailApp.search('subject:"Happy Birthday"' + recipientFilter, 0, 5);
        } else if (cleanSubj.match(/\[(TSK-[0-9]+)\]/i)) {
          const tId = cleanSubj.match(/\[(TSK-[0-9]+)\]/i)[1];
          threadMatchKey = tId.toLowerCase();
          threads = GmailApp.search(`subject:"${tId}"${recipientFilter}`, 0, 5);
        } else {
          const safeSubjQuery = cleanSubj.replace(/"/g, "");
          threads = GmailApp.search(`subject:"${safeSubjQuery}"${recipientFilter}`, 0, 5);
        }
        if (threads && threads.length > 0) {
          let matchedThread = threads.find((t) => {
            const firstSubj = String((t.getMessages()[0] && t.getMessages()[0].getSubject()) || "").toLowerCase();
            return firstSubj.includes(threadMatchKey);
          });

          if (matchedThread) {
            const msgs = matchedThread.getMessages();
            if (msgs && msgs.length > 0) {
              replyMail(msgs, cleanTo, body, attachment, ccEmail, mailMeta, bccEmail, replyToParam);
              return true;
            }
          }
        }
      } catch (threadErr) {
      }
    }

    const htmlContent = wrapModernEmailTemplate(subject, body);

    const cleanSubjectLower = cleanSubj.toLowerCase();
    const isNonTaskSystemDomain =
    cleanSubjectLower.includes("maintenance") ||
    cleanSubjectLower.includes("app configuration") ||
    cleanSubjectLower.includes("security") ||
    cleanSubjectLower.includes("otp") ||
    cleanSubjectLower.includes("verification") ||
    cleanSubjectLower.includes("password") ||
    cleanSubjectLower.includes("pin") ||
    cleanSubjectLower.includes("gold") ||
    cleanSubjectLower.includes("silver") ||
    cleanSubjectLower.includes("gmp") ||
    cleanSubjectLower.includes("ipo") ||
    cleanSubjectLower.includes("birthday") ||
    cleanSubjectLower.includes("feedback") ||
    cleanSubjectLower.includes("contact us");
    const isTaskOrCeremony =
    !isNonTaskSystemDomain &&
    (/\btask\b|\bplan my day\b|\bceremon|\bevent\b|\[tsk-/i.test(cleanSubjectLower));

    const isSensitiveOrUserSpecific =
    cleanSubjectLower.includes("otp") ||
    cleanSubjectLower.includes("verification") ||
    cleanSubjectLower.includes("password") ||
    cleanSubjectLower.includes("pin") ||
    cleanSubjectLower.includes("security") ||
    cleanSubjectLower.includes("account") ||
    cleanSubjectLower.includes("welcome") ||
    cleanSubjectLower.includes("user created") ||
    cleanSubjectLower.includes("awaiting access") ||
    cleanSubjectLower.includes("approval") ||
    cleanSubjectLower.includes("reopen") ||
    cleanSubjectLower.includes("feedback") ||
    bccEmail === false ||
    bccEmail === "";

    const toStr = cleanTo.toLowerCase();
    const ccStr = String(ccEmail || "").toLowerCase();
    let finalBcc = (bccEmail && bccEmail !== false) ? String(bccEmail).trim() : "";

    let replyToEmail = consentCheck.replyTo || (replyToParam && String(replyToParam).trim()) || cleanTo || (ccEmail ? String(ccEmail).split(",")[0].trim() : "");

    const isTaskRelated = isTaskOrCeremony || cleanSubjectLower.includes("task") || cleanSubjectLower.includes("plan my day");
    const senderDisplayName = getEmailSenderDisplayName(cleanSubj);

    const mailOptions = {
      name: senderDisplayName,
      htmlBody: htmlContent,
    };
    if (replyToEmail) mailOptions.replyTo = replyToEmail;
    if (ccEmail && String(ccEmail).trim()) mailOptions.cc = String(ccEmail).trim();
    if (finalBcc && String(finalBcc).trim()) mailOptions.bcc = String(finalBcc).trim();
    if (attachment) {
      if (Array.isArray(attachment) && attachment.length > 0) {
        mailOptions.attachments = attachment;
      } else if (!Array.isArray(attachment)) {
        mailOptions.attachments = [attachment];
      }
    }

    const mailAppPayload = {
      subject: cleanSubj,
      body: "This device is not supported to view this mail. Please use an HTML supported client.",
      htmlBody: htmlContent,
      name: senderDisplayName,
      replyTo: mailOptions.replyTo,
      cc: mailOptions.cc,
      bcc: mailOptions.bcc,
      attachments: mailOptions.attachments,
    };
    if (cleanTo) mailAppPayload.to = cleanTo;

    if (cleanTo) {
      try {
        GmailApp.sendEmail(
        cleanTo,
        cleanSubj,
        "This device is not supported to view this mail. Please use an HTML supported client.",
        mailOptions,
        );
        return true;
      } catch (gmailErr) {}
    }
    try {
      MailApp.sendEmail(mailAppPayload);
      return true;
    } catch (mailAppErr) {
      return false;
    }
  } catch (e) {
    return false;
  }
}

/**
* Replies to an existing Gmail thread with styled HTML content and optional attachments.
*/
function replyMail(emails, emailAddress, body, attachment = null, ccEmail = null, mailMeta = null, bccEmail = null, replyToParam = null) {
  try {
    const lastMsg = emails && emails.length > 0 ? emails[emails.length - 1] : null;
    const threadSubj = String((lastMsg && lastMsg.getSubject()) || "").toLowerCase();
    const consentCheck = resolveGroupConsentForMail(emailAddress, ccEmail, (bccEmail === false ? "" : bccEmail), replyToParam || "", mailMeta, threadSubj);
    if (!consentCheck.to && !consentCheck.cc && !consentCheck.bcc) return;
    emailAddress = consentCheck.to;
    ccEmail = consentCheck.cc || null;

    const htmlContent = wrapModernEmailTemplate(null, body);
    const isNonTaskThreadDomain =
    threadSubj.includes("maintenance") ||
    threadSubj.includes("app configuration") ||
    threadSubj.includes("security") ||
    threadSubj.includes("otp") ||
    threadSubj.includes("verification") ||
    threadSubj.includes("password") ||
    threadSubj.includes("pin") ||
    threadSubj.includes("gold") ||
    threadSubj.includes("silver") ||
    threadSubj.includes("gmp") ||
    threadSubj.includes("ipo") ||
    threadSubj.includes("birthday") ||
    threadSubj.includes("feedback") ||
    threadSubj.includes("contact us");
    const isTaskOrCeremony =
    !isNonTaskThreadDomain &&
    (/\btask\b|\bplan my day\b|\bceremon|\bevent\b|\[tsk-/i.test(threadSubj));

    const finalBcc = (consentCheck.bcc && bccEmail !== false) ? String(consentCheck.bcc).trim() : undefined;
    const senderDisplayName = getEmailSenderDisplayName(threadSubj);

    const defaultReplyTarget = consentCheck.replyTo
      || (replyToParam && String(replyToParam).trim())
      || emailAddress
      || (ccEmail ? String(ccEmail).split(",")[0].trim() : "");
    const replyOptions = {
      name: senderDisplayName,
      htmlBody: htmlContent,
      replyTo: defaultReplyTarget,
    };
    if (ccEmail && String(ccEmail).trim()) replyOptions.cc = String(ccEmail).trim();
    if (finalBcc && String(finalBcc).trim()) replyOptions.bcc = String(finalBcc).trim();
    if (attachment) {
      if (Array.isArray(attachment) && attachment.length > 0) {
        replyOptions.attachments = attachment;
      } else if (!Array.isArray(attachment)) {
        replyOptions.attachments = [attachment];
      }
    }

    const plainFallback = "This device is not supported to view this mail. Please use an HTML supported client.";
    const origSubject = String((lastMsg && typeof lastMsg.getSubject === "function" && lastMsg.getSubject()) || "Notification").trim();
    const replySubject = /^re:/i.test(origSubject) ? origSubject : ("Re: " + origSubject);

    const parseEmailSet = (str) => new Set(
      String(str || "").split(",").map((s) => extractCleanEmail(s)).filter(Boolean)
    );

    const desiredToSet = parseEmailSet(emailAddress);
    const lastFromEmail = extractCleanEmail(lastMsg && typeof lastMsg.getFrom === "function" ? lastMsg.getFrom() : "");
    const lastReplyToEmail = extractCleanEmail(lastMsg && typeof lastMsg.getReplyTo === "function" ? lastMsg.getReplyTo() : "");

    const isExactDirectReplyMatch = Boolean(
      lastMsg &&
      desiredToSet.size === 1 &&
      (lastReplyToEmail ? desiredToSet.has(lastReplyToEmail) : (lastFromEmail && desiredToSet.has(lastFromEmail)))
    );

    if (isExactDirectReplyMatch) {
      try {
        lastMsg.reply(plainFallback, replyOptions);
        return;
      } catch (rErr) {}
    }

    const replyMailPayload = {
      subject: replySubject,
      body: plainFallback,
      htmlBody: replyOptions.htmlBody,
      name: replyOptions.name,
      replyTo: replyOptions.replyTo,
      cc: replyOptions.cc,
      bcc: replyOptions.bcc,
      attachments: replyOptions.attachments
    };
    if (emailAddress) replyMailPayload.to = emailAddress;

    if (emailAddress) {
      try {
        GmailApp.sendEmail(emailAddress, replySubject, plainFallback, replyOptions);
        return;
      } catch (gmailSendErr) {}
    }
    MailApp.sendEmail(replyMailPayload);
  } catch (e) {
  }
}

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
function isLastDayOfMonth_(d) {
  const dt = d || new Date();
  const y = Number(Utilities.formatDate(dt, "Asia/Kolkata", "yyyy"));
  const m = Number(Utilities.formatDate(dt, "Asia/Kolkata", "M"));
  const day = Number(Utilities.formatDate(dt, "Asia/Kolkata", "d"));
  return day === new Date(y, m, 0).getDate();
}

/**
* Resolves task assignees for a user: returns [userEmail] if active with Plan My Day access, else active managers.
*/
function resolveTaskAssigneesForUser_(ownerEmailOrName) {
  const cleanOwner = extractCleanEmail(ownerEmailOrName) || String(ownerEmailOrName || "").trim().toLowerCase();
  const found = cleanOwner ? findUserRowByIdentifier(cleanOwner) : null;
  if (found && found.row) {
    const st = String(found.row[found.cols.statusCol] || "").trim().toLowerCase();
    const mods = normalizePortalModules(found.row[found.cols.moduleAccessCol]);
    const email = extractCleanEmail(found.row[found.cols.emailCol]) || cleanOwner;
    if (st === "active" && mods.includes("Plan My Day") && email) {
      return [email];
    }
    const mgrs = getUserManagers(email || cleanOwner);
    if (mgrs.length > 0) return mgrs;
  }
  return getAllActiveManagerEmails_();
}

/**
* Creates a task in Plan My Day (with optional dedupe prefix) and sends a Plan My Day notification email.
*/
function createSystemTask_(assigneeEmail, desc, dueDateStr, createdByEmail, dedupeContains) {
  const cleanAssignee = extractCleanEmail(assigneeEmail) || String(assigneeEmail || "").trim().toLowerCase();
  if (!cleanAssignee || !desc) return false;
  try {
    const tasksSheet = getTasksSheet();
    if (!tasksSheet) return false;
    const allTaskRows = tasksSheet.getDataRange().getValues();
    const taskHeaders = (allTaskRows[0] || []).map((h) => String(h || "").trim().toLowerCase());
    if (dedupeContains) {
      const dLow = String(dedupeContains).toLowerCase();
      const exists = allTaskRows.slice(1).some((row) => {
        const rAss = decryptValue(row[1]).toLowerCase();
        const rDesc = decryptValue(row[2]).toLowerCase();
        const rStat = decryptTaskField(row[6] || row[4]).toLowerCase();
        return rAss === cleanAssignee && rDesc.includes(dLow) && rStat !== "closed";
      });
      if (exists) return false;
    }

    const hasTaskIdCol = taskHeaders.some((h) => h.includes("task id") || h.includes("unique id") || h === "id");
    const hasCalCol = taskHeaders.some((h) => h.includes("calendar") || h.includes("invite") || h.includes("event"));
    const nowStr = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd HH:mm:ss");
    const dueStr = dueDateStr || Utilities.formatDate(new Date(Date.now() + 2 * 24 * 60 * 60 * 1000), "Asia/Kolkata", "yyyy-MM-dd");
    const creator = extractCleanEmail(createdByEmail) || String(createdByEmail || "System").trim();
    const taskId = "TSK-" + Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyyMMdd") + "-" + Math.floor(1000 + Math.random() * 9000);
    let newRow = [];
    if (hasTaskIdCol) {
      if (hasCalCol || taskHeaders.length >= 10) {
        newRow = [taskId, encryptValue(cleanAssignee), encryptValue(desc), encryptValue("None"), encryptValue("No"), encryptValue("High"), encryptValue("Open"), encryptValue(dueStr), encryptValue(nowStr), encryptValue(creator)];
      } else {
        newRow = [taskId, encryptValue(cleanAssignee), encryptValue(desc), encryptValue("None"), encryptValue("High"), encryptValue("Open"), encryptValue(dueStr), encryptValue(nowStr), encryptValue(creator)];
      }
    } else {
      newRow = [encryptValue(cleanAssignee), encryptValue(desc), encryptValue("None"), encryptValue("No"), encryptValue("High"), encryptValue("Open"), encryptValue(dueStr), encryptValue(nowStr), encryptValue(creator)];
    }
    tasksSheet.appendRow(newRow);
    invalidateSummaryCache();

    const todayStrTask = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
    const cleanCreatorEmail = extractCleanEmail(creator);
    const ccSet = new Set();
    if (cleanCreatorEmail && cleanCreatorEmail.includes("@") && cleanCreatorEmail !== cleanAssignee) {
      ccSet.add(cleanCreatorEmail);
    }
    if (dueStr && dueStr <= todayStrTask) {
      getUserManagers(cleanAssignee).forEach((m) => {
        if (m && m !== cleanAssignee) ccSet.add(m);
      });
    }
    const ccCreator = ccSet.size > 0 ? Array.from(ccSet).join(",") : null;
    const assigneeDisplay = getUserNameByEmail(cleanAssignee) || cleanAssignee.split("@")[0];
    const creatorDisplay = cleanCreatorEmail ? (getUserNameByEmail(cleanCreatorEmail) || cleanCreatorEmail.split("@")[0]) : "System";
    const taskBody = `
      <div style="font-size:15px; font-weight:600; color:#1e293b; margin-bottom:12px;">New Task Assigned</div>
      <p>A new task has been assigned to <b>${escapeHtml(assigneeDisplay)}</b> in Plan My Day:</p>
      <table style="width:100%; border-collapse:collapse; margin:16px 0; font-size:13.5px;">
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Description</td><td style="padding:8px; border:1px solid #e2e8f0;">${escapeHtml(desc)}</td></tr>
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Priority</td><td style="padding:8px; border:1px solid #e2e8f0;">High</td></tr>
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Status</td><td style="padding:8px; border:1px solid #e2e8f0; color:#6366f1; font-weight:bold;">Open</td></tr>
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Due Date</td><td style="padding:8px; border:1px solid #e2e8f0;">${escapeHtml(dueStr)}</td></tr>
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Assignee</td><td style="padding:8px; border:1px solid #e2e8f0;">${escapeHtml(assigneeDisplay)}</td></tr>
        <tr><td style="padding:8px; border:1px solid #e2e8f0; font-weight:bold; background:#f8fafc;">Assigned By</td><td style="padding:8px; border:1px solid #e2e8f0;">${escapeHtml(creatorDisplay)}</td></tr>
      </table>
      <div style="margin:20px 0; text-align:center;">
        <a href="${escapeHtml(getDynamicPortalUrl())}" style="background-color:#6366f1; color:#ffffff; padding:10px 20px; text-decoration:none; border-radius:6px; font-weight:600; display:inline-block;">View in Portal</a>
      </div>
      <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
    `;
    let icsSpec = null;
    try {
      const icsContent = buildTaskCalendarIcs(taskId, desc, dueStr, cleanAssignee, cleanCreatorEmail || cleanAssignee, "High", "Open");
      if (icsContent) icsSpec = { content: icsContent, filename: `${taskId}.ics` };
    } catch (icsErr) {}
    sendMailAsync_("[Plan My Day] Task Notification", cleanAssignee, taskBody, ccCreator, false, cleanCreatorEmail || cleanAssignee, { noManagerCc: true }, icsSpec);
    return true;
  } catch (e) {
    return false;
  }
}

/**
* Creates a Plan My Day approval task when a finance party's principal is fully settled.
*/
function sendMailToCloseSheets(partyNameOrId) {
  const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.map((r) => r.slice());
  const pIdx = partiesRows.findIndex((p) => String(p[0]) === String(partyNameOrId) || String(p[1] || "").toLowerCase() === String(partyNameOrId || "").toLowerCase());
  if (pIdx === -1) return;
  const party = partiesRows[pIdx];
  if (String(party[11] || "").toUpperCase() === "TRUE") return;

  const name = party[1];
  party[10] = new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
  }).format(date);
  writeFinTabRows_(FIN_TABS.PARTIES, partiesRows);

  const assignees = resolveTaskAssigneesForUser_(party[2]);
  const todayDue = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
  const desc = `Review & approve closed transaction: ${name} (auto-filled closing date today, update if necessary)`;
  assignees.forEach((em) => {
    createSystemTask_(em, desc, todayDue, "System", `approve closed transaction: ${name}`);
  });
}

/**
* Executes sendThreadedBillingEmail_.
*/
function sendThreadedBillingEmail_(subject, toEmail, bodyHtml, ccEmail, attachment = null, replyToEmail = null) {
  const safeSubj = String(subject || "").replace(/"/g, '\\"');
  const threads = GmailApp.search(`subject:"${safeSubj}" to:${toEmail}`, 0, 1);
  if (threads && threads.length > 0) {
    replyMail(threads[0].getMessages(), toEmail, bodyHtml, attachment, ccEmail, { consentTargetEmail: toEmail }, false, replyToEmail);
  } else {
    sendMail(subject, toEmail, bodyHtml, attachment, ccEmail, false, replyToEmail, { consentTargetEmail: toEmail });
  }
}

/**
* Queues an email dispatch to run asynchronously via the 1-second background trigger.
*/
function sendMailAsync_(subject, toEmail, bodyHtml, ccEmail = null, bccEmail = false, replyToEmail = null, options = null, icsSpec = null) {
  enqueueAsyncAppDetailNotification({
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
}

/**
* Queues a threaded billing/account email dispatch to run asynchronously.
*/
function sendThreadedBillingEmailAsync_(subject, toEmail, bodyHtml, ccEmail = null, replyToEmail = null) {
  enqueueAsyncAppDetailNotification({
    type: "sendMail",
    threadedBilling: true,
    subject: subject,
    toEmail: toEmail,
    bodyHtml: bodyHtml,
    ccEmail: ccEmail || null,
    replyToEmail: replyToEmail || null
  });
}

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
function getEncryptKey_() {
  if (_cache.encryptKey) return _cache.encryptKey;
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
  _cache.encryptKey = key;
  _cache.encryptKeyCodes = key.split("").map((c) => c.charCodeAt(0));
  return key;
}

/**
* Ensures an encryption key property exists in ScriptProperties.
*/
function ensureEncryptKey() {
  getEncryptKey_();
}

/**
* Obfuscates sensitive text values with the script encryption key for sheet storage.
*/
function encryptValue(val) {
  if (val === null || val === undefined || val === "") return "";
  const str = String(val);
  if (str.startsWith("ENC_")) return str;
  const key = getEncryptKey_();
  const keyCodes = _cache.encryptKeyCodes;
  const keyLen = keyCodes.length;
  const bytes = new Array(str.length);
  for (let i = 0; i < str.length; i++) {
    bytes[i] = (str.charCodeAt(i) ^ keyCodes[i % keyLen]) & 0xFF;
  }
  return "ENC_" + Utilities.base64Encode(bytes);
}

/**
* Decodes obfuscated sheet values back to plaintext while preserving dates.
*/
function decryptValue(val) {
  if (val === null || val === undefined) return "";
  if (val instanceof Date) {
    return Utilities.formatDate(val, "Asia/Kolkata", "yyyy-MM-dd");
  }
  const str = String(val).trim();
  if (!str) return "";
  if (/^\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}/.test(str)) {
    return str;
  }
  getEncryptKey_();
  const keyCodes = _cache.encryptKeyCodes;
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
}

const SUMMARY_CACHE_TTL_SECONDS = 1800;

/**
* Returns the current shared summary cache epoch token stored in ScriptCache.
*/
function getSummaryCacheEpoch() {
  if (typeof _cache !== "undefined" && _cache && _cache.summaryEpoch) return _cache.summaryEpoch;
  try {
    const val = CacheService.getScriptCache().get("summary_cache_epoch");
    if (val) {
      if (typeof _cache !== "undefined" && _cache) _cache.summaryEpoch = val;
      return val;
    }
  } catch (e) {}
  return "1";
}

/**
* Returns a cached summary JSON payload or computes and caches a fresh result.
*/
function getOrComputeSummary(cacheKey, computeFn) {
  const rawEpochKey = "v" + getSummaryCacheEpoch() + "_" + cacheKey;
  const fullKey = rawEpochKey.length > 220 ? ("h_" + computeSha256Hex(rawEpochKey)) : rawEpochKey;
  if (typeof _cache !== "undefined" && _cache && _cache[fullKey]) {
    return _cache[fullKey];
  }
  const sc = CacheService.getScriptCache();
  const uc = CacheService.getUserCache();
  try {
    const cached = sc.get(fullKey) || uc.get(fullKey);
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
        if (typeof _cache !== "undefined" && _cache) _cache[fullKey] = val;
        return val;
      }
    }
  } catch (e) {}

  const result = computeFn();
  try {
    const isEmptyResult = (result === null || result === undefined || result === "[]" || (Array.isArray(result) && result.length === 0));
    if (!isEmptyResult) {
      if (typeof _cache !== "undefined" && _cache) _cache[fullKey] = result;
      const serialized = (typeof result === "string") ? result : JSON.stringify({ __wrappedJson: true, data: result });
      if (serialized && serialized.length < 95000) {
        sc.put(fullKey, serialized, SUMMARY_CACHE_TTL_SECONDS);
        uc.put(fullKey, serialized, SUMMARY_CACHE_TTL_SECONDS);
      }
    }
  } catch (e) {}
  return result;
}

/**
* Clears execution, ScriptCache, and UserCache summary keys by bumping the cache epoch after mutations.
*/
function invalidateSummaryCache() {
  try {
    const nextEpoch = String(Date.now());
    try {
      CacheService.getScriptCache().put("summary_cache_epoch", nextEpoch, 21600);
    } catch (scErr) {}
    if (typeof _cache !== "undefined" && _cache) {
      const preserveConfig = _cache.appDetailsConfig;
      const preserveSpreadsheet = _cache.masterSpreadsheet;
      const preserveUsersData = _cache.usersSheetData;
      const preserveFinWb = _cache.spreadsheet;
      const preserveGoldWb = _cache.goldWorkbook;
      const preserveCerWb = _cache.ceremonialWorkbook;
      const preserveTasksWb = _cache.tasksWorkbook;
      const preserveUsersWb = _cache.usersWorkbook;
      _cache = {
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
    getLoggedInUserEmail() ||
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
      keys.push("dashboardSummary_" + userEmail);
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
function getWorkbook() {
  return _cache.workbook || (_cache.workbook = getSpreadsheet().getSheets());
}

const FIN_TABS = {
  PARTIES: "Parties",
  LEDGER: "MonthlyLedger",
  CHIT: "ChitOverview",
  NON_AUCTION: "NonAuctionChits"
};

const FIN_HEADERS = {
  Parties: [
    "PartyId", "SheetName", "OwnerEmail", "LivingArea",
    "ContactNumber", "Email", "InterestType", "IsAuctionChit", "CommissionPct",
    "Status", "ClosedDate", "ClosureApproved"
  ],
  MonthlyLedger: [
    "PartyId", "Year", "Month", "TransactionDate", "Principal", "InterestRate",
    "ExpectedInterest", "PreviousMonthBalance", "AmountReceived",
    "ChitTerm", "ChitType", "ChitAmount", "CurrentBalance", "PrevBalManualOverride"
  ],
  ChitOverview: [
    "PartyId", "SheetName", "ChitValue",
    ...Array.from({ length: 20 }, (_, i) => `Term${i + 1}`)
  ],
  NonAuctionChits: [
    "Organiser", "ChitValue",
    ...Array.from({ length: 20 }, (_, i) => `Term${i + 1}`)
  ]
};

/**
* Decrypts a Users sheet data matrix (preserving header row, UUID salt, and PIN hash columns).
*/
function decryptUsersMatrix(vals) {
  if (!vals || vals.length <= 1) return vals || [];
  const cols = getUsersColumnIndices(vals[0] || []);
  return vals.map((row, idx) => {
    if (idx === 0) return row.slice();
    return row.map((cell, cIdx) => {
      if (cIdx === cols.uuidCol || cIdx === cols.pinCol) return cell;
      if (cell instanceof Date) return cell;
      const s = String(cell !== undefined && cell !== null ? cell : "");
      if (s.startsWith("ENC_")) return decryptValue(s);
      return cell;
    });
  });
}

/**
* Returns cached decrypted rows from the Users sheet for the current execution.
*/
function getAllUsersSheetData() {
  if (_cache.allUsersSheetData) return _cache.allUsersSheetData;
  try {
    const sheet = getUsersSheet();
    const vals = sheet ? decryptUsersMatrix(sheet.getDataRange().getValues()) : [];
    return (_cache.allUsersSheetData = vals);
  } catch (e) {
    return [];
  }
}

/**
* Returns [Name, Email] pairs for all rows in the Users sheet using header-resolved column indices.
*/
function getAllUserNameEmailPairs() {
  const allUsers = getAllUsersSheetData();
  if (!allUsers || allUsers.length <= 1) return [];
  const cols = getUsersColumnIndices(allUsers[0] || []);
  return allUsers.slice(1).map((r) => [
    r[cols.nameCol] !== undefined ? r[cols.nameCol] : r[0],
    r[cols.emailCol] !== undefined ? r[cols.emailCol] : r[1]
  ]);
}

/**
* Looks up a user's display name by email address with title-case fallback.
*/
function getUserNameByEmail(email) {
  if (!email) return "";
  const clean = String(email).trim().toLowerCase();
  try {
    const pairs = getAllUserNameEmailPairs();
    const match = pairs.find((r) => extractCleanEmail(r[1]) === clean || String(r[1] || "").trim().toLowerCase() === clean);
    if (match && match[0]) return String(match[0]).trim();
  } catch (e) {}
  return clean.split("@")[0].replace(/[._-]/g, " ").replace(/\b\w/g, (l) => l.toUpperCase());
}

/**
* Returns the server-authenticated email from UserProperties or Google Session (never trusts arbitrary client input).
*/
function getActiveOrLoggedInEmail(verifiedEmail) {
  if (verifiedEmail && String(verifiedEmail).includes(".") && verifyAuthSession(verifiedEmail)) {
    return verifyAuthSession(verifiedEmail).email;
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
}

/**
* Returns the active or logged in user email.
*/
function getLoggedInUserEmail() {
  return getActiveOrLoggedInEmail();
}

/**
* Checks if the user has an active privileged role (Admin or Manager).
*/
function isPrivilegedUserRole(email) {
  const role = getUserRole(email);
  return role === "manager" || role === "admin";
}

/**
* Checks if the user has an active Admin role.
*/
function isAdminUserRole(email) {
  return getUserRole(email) === "admin";
}

/**
* Returns the normalized active user role ('admin', 'manager', or 'user').
*/
function getUserRole(email) {
  const targetEmail = email && String(email).includes("@")
  ? extractCleanEmail(email)
  : getActiveOrLoggedInEmail(email);
  if (!targetEmail) return "user";
  try {
    const allUsersFull = getAllUsersSheetData();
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
}

/**
* Finds a populated Users sheet row by email, full name, or unambiguous pure name.
*/
function findUserRowByIdentifier(emailOrName) {
  if (!emailOrName) return null;
  const allUsers = getAllUsersSheetData();
  if (!allUsers || allUsers.length <= 1) return null;
  const headers = (allUsers[0] || []).map((h) => String(h || "").trim().toLowerCase());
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
  if (exact) return { row: exact, cols: cols };

  if (cleanName && cleanName.length >= 2) {
    const prefixMatches = rows.filter((r) => {
      const uPureName = String(r[cols.nameCol] || "").split("(")[0].trim().toLowerCase();
      return uPureName && (uPureName.startsWith(cleanName + " ") || cleanName.startsWith(uPureName + " "));
    });
    if (prefixMatches.length === 1) return { row: prefixMatches[0], cols: cols };
  }
  return null;
}

const PORTAL_MODULES_CANONICAL = ["Plan My Day", "Finance", "Gold", "Event"];

/**
* Resolves semantic column indices in the Users sheet header row with safe defaults. Resolves column indices by Users sheet header name (A..N).
*/
function getUsersColumnIndices(headers) {
  const hList = Array.isArray(headers) ? headers.map((h) => String(h || "").trim().toLowerCase()) : [];
  const findCol = (pred, fallback) => {
    const idx = hList.findIndex(pred);
    return idx !== -1 ? idx : fallback;
  };
  return {
    nameCol: findCol((h) => h === "name" || h === "full name" || h === "user name" || h === "username" || h.includes("member name"), 0),
    emailCol: findCol((h) => h === "email" || h === "e-mail" || h === "email id" || h === "email address" || h === "user email" || h === "mail", 1),
    statusCol: findCol((h) => h === "status" || h.includes("account status"), 2),
    roleCol: findCol((h) => h === "role" || h.includes("user role"), 3),
    moduleAccessCol: findCol((h) => h === "access to" || h.includes("access to") || h.includes("accessible tab") || h.includes("portal module") || h.includes("allowed module") || h === "modules" || h === "tabs", 4),
    pendingModulesCol: findCol((h) => h === "requested modules" || h.includes("requested module") || h.includes("pending module") || h.includes("requested access"), 5),
    billPaidCol: findCol((h) => h.includes("bill paid") || h.includes("mark bill"), 6),
    internalEmployeeCol: findCol((h) => h.includes("internal employee") || h.includes("internal emp"), 7),
    lastLoginCol: findCol((h) => h.includes("last log") || h.includes("last login") || h.includes("last sign"), 8),
    dobCol: findCol((h) => h === "dob" || h.includes("date of birth") || h.includes("birth"), 9),
    pinDateCol: findCol((h) => h.includes("pin") && (h.includes("date") || h.includes("change") || h.includes("update") || h.includes("modified") || h.includes("time")), 10),
    managersCol: findCol((h) => h === "managers" || h === "assigned managers" || (h.includes("manager") && (h.includes("view") || h.includes("data") || h.includes("consent") || h.includes("list"))), 11),
    managerViewCol: findCol((h) => h === "managers" || h === "assigned managers" || (h.includes("manager") && (h.includes("view") || h.includes("data") || h.includes("consent") || h.includes("list"))), 11),
    uuidCol: findCol((h) => h.includes("uuid") || h.includes("uid") || h === "id" || h.includes("salt"), 12),
    pinCol: findCol((h) => (h.includes("pin") || h.includes("password")) && !h.includes("date") && !h.includes("change") && !h.includes("update") && !h.includes("modified") && !h.includes("expiry"), 13)
  };
}

/**
* Normalizes semicolon/comma lists or arrays of module selections into canonical portal tab names.
*/
function normalizePortalModules(rawInput) {
  if (!rawInput) return [];
  const tokens = Array.isArray(rawInput)
  ? rawInput
  : String(rawInput).split(/[;,|\n]+/);
  const matched = new Set();
  tokens.forEach((tok) => {
    const clean = String(tok || "").trim().toLowerCase();
    if (!clean) return;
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
function formatPortalModules(rawInput) {
  return normalizePortalModules(rawInput).join(";");
}

/**
* Returns active Administrator email addresses for private admin-only lifecycle notifications.
*/
function getActiveAdminEmails() {
  try {
    const allUsers = getAllUsersSheetData();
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
}

/**
* Returns active Manager emails from the Users sheet (falls back to active Admins if no Managers exist).
*/
function getActiveManagerEmails() {
  const mgrs = getAllActiveManagerEmails_();
  return mgrs.length > 0 ? mgrs : getActiveAdminEmails();
}

/**
* Returns the Users directory sheet from the operational workbook.
*/
function getUsersSheet() {
  if (_cache.usersSheet) return _cache.usersSheet;
  try {
    const wb = getUsersWorkbook();
    if (wb) {
      const sheet = findSheetByNames(wb, USERS_SHEET_CANDIDATES);
      if (sheet) return (_cache.usersSheet = sheet);
    }
  } catch (e) {}
  try {
    const active = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = findSheetByNames(active, USERS_SHEET_CANDIDATES);
    if (sheet) return (_cache.usersSheet = sheet);
  } catch (e3) {}
  return null;
}

/**
* Sends a birthday wish immediately via sendDailyBirthdayGreetings if an updated DOB matches today.
*/
function triggerBirthdayWishIfDobIsToday_(dobVal, userEmail) {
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
      sendDailyBirthdayGreetings(false, cleanEmail);
    }
  } catch (e) {}
}

/**
* Returns active/filtered user list for the "Send Email to Users" trigger modal.
*/
function getUsersDirectoryForEmail(authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return [];
  const allUsers = getAllUsersSheetData();
  if (!allUsers || allUsers.length <= 1) return [];
  const cols = getUsersColumnIndices(allUsers[0] || []);
  const mgrTeam = session.roleLower === "manager" ? getManagerTeamEmailsSet_(session.email) : null;
  const mCol = cols.managersCol !== undefined ? cols.managersCol : cols.managerViewCol;
  return allUsers.slice(1)
    .map((r) => {
      const email = extractCleanEmail(r[cols.emailCol]);
      if (!email || email.toLowerCase() === session.email.toLowerCase()) return null;
      if (mgrTeam && !mgrTeam.has(email.toLowerCase())) return null;
      return {
        name: String(r[cols.nameCol] || email).split("(")[0].trim(),
        email,
        status: String(r[cols.statusCol] || "").trim() || "Unknown",
        role: String(r[cols.roleCol] || "User").trim(),
        managers: parseUserManagers_(r[mCol]).join(", "),
        dob: r[cols.dobCol] ? (r[cols.dobCol] instanceof Date ? formatDateIST(r[cols.dobCol], "yyyy-MM-dd") : String(decryptValue(r[cols.dobCol]) || r[cols.dobCol]).slice(0, 10)) : "",
        pinChangedOn: r[cols.pinDateCol] ? (r[cols.pinDateCol] instanceof Date ? formatDateIST(r[cols.pinDateCol], "yyyy-MM-dd") : String(r[cols.pinDateCol]).slice(0, 10)) : "",
        lastLogin: r[cols.lastLoginCol] ? (r[cols.lastLoginCol] instanceof Date ? formatDateIST(r[cols.lastLoginCol], "yyyy-MM-dd") : String(r[cols.lastLoginCol]).slice(0, 10)) : "",
        accessibleTabs: formatPortalModules(r[cols.moduleAccessCol]).split(";").filter(Boolean).join(", "),
        billPaid: isTruthyUserFlag(r[cols.billPaidCol]) ? "Yes" : "No",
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
    const isTokenValid = verifyActionToken("approve_user", targetEmail, approvalToken);
    const approveResult = isTokenValid
    ? approveUserDirectInternal(targetEmail)
    : "Error - Unauthorized or expired approval link. Please log in as an administrator to approve users.";
    const isSuccess = String(approveResult).toLowerCase().includes("success");
    const portalUrl = getDynamicPortalUrl();
    const appTitle = getDynamicAppTitle();
    const appLogoUrl = normalizeAppLogoUrl(getAppDetailsConfig().appLogoUrl || "");
    const approvalOut = HtmlService.createHtmlOutput(`
    <!DOCTYPE html>
    <html>
    <head>
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>${escapeHtml(appTitle)} - User Approval</title>
      <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0b1329; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; box-sizing: border-box; }
        .card { background: #111e38; border: 1px solid rgba(255,255,255,0.1); border-radius: 16px; box-shadow: 0 20px 40px rgba(0,0,0,0.5); padding: 36px 28px; max-width: 480px; width: 100%; text-align: center; border-top: 5px solid ${isSuccess ? '#10b981' : '#ef4444'}; }
        h2 { margin-top: 0; font-size: 20px; font-weight: 700; color: #ffffff; }
        p { color: #94a3b8; font-size: 14px; line-height: 1.6; margin: 12px 0 20px; }
        .badge { display: inline-block; padding: 6px 14px; background: ${isSuccess ? 'rgba(16, 185, 129, 0.15)' : 'rgba(239, 68, 68, 0.15)'}; color: ${isSuccess ? '#34d399' : '#f87171'}; border: 1px solid ${isSuccess ? 'rgba(16, 185, 129, 0.3)' : 'rgba(239, 68, 68, 0.3)'}; border-radius: 20px; font-weight: 600; font-size: 13px; margin-bottom: 16px; }
        .btn { display: inline-block; padding: 12px 28px; background: #6366f1; color: #ffffff; text-decoration: none; border-radius: 8px; font-weight: 600; font-size: 14px; transition: background 0.2s; }
        .btn:hover { background: #4f46e5; }
      </style>
    </head>
    <body>
      <div class="card">
        <h2>${isSuccess ? 'User Access Approved' : 'Approval Request Status'}</h2>
        <div class="badge">${escapeHtml(approveResult)}</div>
        <p>${isSuccess ? `User account for <strong>${escapeHtml(targetEmail)}</strong> has been successfully approved and activated. The user has been notified via email.` : `Action could not be completed: ${escapeHtml(approveResult)}`}</p>
      <a class="btn" href="${escapeHtml(portalUrl)}">Open ${escapeHtml(getDynamicAppName())}</a>
      </div>
      </body>
      </html>
      `)
      .addMetaTag("viewport", "width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no, viewport-fit=cover")
      .setTitle(appTitle + " - User Approval")
      .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
      return applyFaviconSafely(approvalOut, appLogoUrl);
    }

      try {
        const cachedAppDetails = getCachedAppDetailsConfigOnly();
        if (!cachedAppDetails) {
          // Fast cold-start shell: return WebPage immediately without blocking on SpreadsheetApp/DriveApp; client fetches getPublicAppConfig() async.
          return HtmlService.createHtmlOutputFromFile("WebPage")
          .addMetaTag("viewport", "width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no, viewport-fit=cover")
          .setTitle(getDynamicAppName())
          .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
        }

        const publicCfg = buildPublicAppConfig(cachedAppDetails);
        const dynamicAppName = publicCfg.appName;
        const dynamicAppVersion = publicCfg.appVersion;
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

        const serverBrandVerHtml = dynamicAppVersion
        ? ` <span class="brand-version app-version-display" style="font-size: inherit; font-weight: inherit; color: inherit; letter-spacing: inherit; background: transparent; margin: 0 !important; padding: 0 !important; display: inline !important; line-height: inherit !important;">(${escapeHtmlAttrText(dynamicAppVersion)})</span>`
    : "";
    const serverBrandInnerHtml = `<span class="app-name-display">${escapeHtmlAttrText(dynamicAppName)}</span>${serverBrandVerHtml}`;

    const hydratedHtml = HtmlService.createHtmlOutputFromFile("WebPage").getContent()
    .replace(/<title>[\s\S]*?<\/title>/i, () => "<title>" + escapeHtmlAttrText(dynamicAppTitle) + "</title>")
    .replace(/(<h2\b[^>]*\bid="navbar-brand-title"[^>]*>)[\s\S]*?(<\/h2>)/i, (_, a, b) => a + serverBrandInnerHtml + b)
    .replace(/(<div id="server-app-config"[^>]*>)[\s\S]*?(<\/div>)/i, (_, a, b) => a + escapeHtmlAttrText(safeAppConfigJson) + b);

    const output = HtmlService.createHtmlOutput(hydratedHtml)
    .addMetaTag("viewport", "width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no, viewport-fit=cover")
    .setTitle(dynamicAppTitle)
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
    return applyFaviconSafely(output, publicCfg.appLogoUrl);
  } catch (err) {
    const safeMsg = escapeHtml(err && err.message ? err.message : err);
    return HtmlService.createHtmlOutput(
    "<div style=\"font-family:'Segoe UI',Arial,sans-serif;font-size:13.5px;padding:30px;color:#d32f2f;background:#fff8f8;border:1px solid #ffcdd2;border-radius:8px;max-width:600px;margin:40px auto;\">" +
    "<h2>Application Initialization Error</h2>" +
    "<p><b>Message:</b> " + safeMsg + "</p>" +
    "<p style='color:#555;'>Please ensure both WebPageAndTriggerHandler.gs and WebPage.html are saved and deployed as a New Deployment.</p>" +
    "</div>"
    )
    .setTitle(getDynamicAppTitle())
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
  }
}

/**
* Registers a new user (or re-registers a closed/inactive user) with strict role/status validation.
*/
function saveNewUser(data) {
  return withScriptLock(() => {
    const userData = JSON.parse(data);
    if (checkAndBlockMaliciousInput(userData, "saveNewUser", userData.email || "")) {
      return "Error - Security alert triggered. Request blocked.";
    }
    const callerSession = requireAuthSession(userData, { requirePrivileged: true });
    const allUsers = decryptUsersMatrix(getUsersSheet().getDataRange().getValues());
    const cols = getUsersColumnIndices(allUsers[0] || []);

    let userName = sanitizeSheetInput(String(userData.name || "").trim());
    if (!userName || /^\d+$/.test(userName) || userName.length < 2) {
      return "Error - Full name cannot be numeric or a PIN. Please enter a valid name.";
    }

    const cleanPinStr = String(userData.pin || "").trim();
    if (cleanPinStr) {
      if (!/^\d+$/.test(cleanPinStr)) return "Error - PIN must contain numbers only.";
      if (cleanPinStr.length < 4) return "Error - PIN must be at least 4 digits.";
      if (cleanPinStr.length > 6) return "Error - PIN cannot exceed 6 digits.";
    }

    const cleanNewUserEmail = extractCleanEmail(userData.email);
    if (!cleanNewUserEmail || !cleanNewUserEmail.includes("@")) {
      return "Error - Please enter a valid email address.";
    }
    const rawReferralEmail = String(userData.referralEmail || "").trim();
    if (rawReferralEmail) {
      const refParts = rawReferralEmail.split(",").map((s) => s.trim()).filter(Boolean);
      if (refParts.length === 0 || refParts.some((e) => !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e))) {
        return "Error - Please enter valid referral manager email address(es) separated by commas.";
      }
    }
    if (userData.dob && isFutureDateStringIST(userData.dob)) {
      return "Error - Date of Birth cannot be a future date.";
    }

    if (!callerSession) {
      const signUpOtp = String(userData.otp || "").trim();
      if (!signUpOtp) return "Error - Please enter the 6-digit OTP sent to your email.";
      const otpRes = verifyEmailOtpCode(cleanNewUserEmail, signUpOtp);
      if (!otpRes.ok) return otpRes.message;
    }

    const existingUserIndex = allUsers.findIndex((row, idx) => idx > 0 && extractCleanEmail(row[cols.emailCol]) === cleanNewUserEmail);
    if (existingUserIndex !== -1) {
      const existingRow = allUsers[existingUserIndex];
      const existingStatus = String(existingRow[cols.statusCol] || "").toLowerCase().trim();

      if (existingStatus === "closed" || existingStatus === "reopen requested" || existingStatus === "inactive" || existingStatus === "rejected") {
        const sheetRow = existingUserIndex + 1;
        const uuid = Utilities.getUuid().replace(/-/g, "");
        const encryptedPIN = cleanPinStr ? computeSha256Hex(cleanPinStr + uuid) : "";
        getUsersSheet().getRange(sheetRow, cols.nameCol + 1).setValue(encryptValue(userName));
        getUsersSheet().getRange(sheetRow, cols.dobCol + 1).setValue(encryptValue(userData.dob || ""));
        getUsersSheet().getRange(sheetRow, cols.statusCol + 1).setValue(encryptValue("Pending"));
        getUsersSheet().getRange(sheetRow, cols.uuidCol + 1).setValue(uuid);
        if (encryptedPIN) getUsersSheet().getRange(sheetRow, cols.pinCol + 1).setValue(encryptedPIN);
        getUsersSheet().getRange(sheetRow, cols.pinDateCol + 1).setValue(encryptValue(formatDateIST(new Date(), "yyyy-MM-dd HH:mm:ss")));

        try {
          const portalUrl = getDynamicPortalUrl();
          const userReopenMail = `
          <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 24px; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px;">
            <h2 style="color: #0284c7; margin-top: 0;">Account Reopen Request Received</h2>
            <p>Hello <b>${escapeHtml(userName)}</b>,</p>
            <p>We have received your registration to reopen your account for <strong>${escapeHtml(getDynamicAppTitle())}</strong>.</p>
            <p>Your account status has been set to <strong>Pending Approval</strong>. An administrator will review and re-activate your account shortly.</p>
            <p style="margin-top: 20px;"><a href="${escapeHtml(portalUrl)}" style="background: #0284c7; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Go to Portal</a></p>
          </div>`;
          sendMailAsync_("Account Reopen Request Received", cleanNewUserEmail, userReopenMail);

          const adminReopenMail = `
          <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 24px; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px;">
            <h2 style="color: #d97706; margin-top: 0;">User Account Reopen Registration</h2>
            <p>User <b>${escapeHtml(userName)}</b> (<code>${escapeHtml(cleanNewUserEmail)}</code>) has submitted a sign up registration to reopen their previously closed account.</p>
            <p>Their status in the Users sheet has been updated to <strong>Pending</strong>. Please review and approve their access.</p>
          </div>`;
          const userMgrs = getUserManagers(cleanNewUserEmail);
          const targetAdminGroup = (userMgrs.length > 0 ? userMgrs : getAllActiveManagerEmails_()).join(",");
          if (targetAdminGroup) {
            sendMailAsync_("User Reopen Registration", targetAdminGroup, adminReopenMail, null, false, targetAdminGroup, { noManagerCc: true });
          }
        } catch (mailErr) {}
        _cache.allUsersSheetData = null;
        invalidateSummaryCache();
        return "Success - Registration received. Your account status is now Pending and awaiting administrator approval.";
      }
      return "Error - An account with this email already exists. Please log in using the Log In option below.";
    }

    // Never allow public sign-up to self-assign privileged roles or Active status.
    const status = callerSession ? (userData.status || "Pending") : "Pending";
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
    const normalizedMods = hasExplicitMods ? normalizePortalModules(rawModInput) : [];
    if (String(status).trim().toLowerCase() === "active" && normalizedMods.length === 0) {
      return "Error - Please select at least one Accessible Tab when activating an account.";
    }
    const moduleAccessStr = normalizedMods.length > 0 ? normalizedMods.join(";") : "";

    const uuid = Utilities.getUuid().replace(/-/g, "");
    const encryptedPIN = cleanPinStr ? computeSha256Hex(cleanPinStr + uuid) : "";
    const usersSheet = getUsersSheet();
    const sheetHeaders = usersSheet.getLastRow() >= 1 ? usersSheet.getRange(1, 1, 1, Math.max(14, usersSheet.getLastColumn())).getValues()[0] : [];
    const effCols = getUsersColumnIndices(sheetHeaders);

    const rowWidth = Math.max(14, effCols.nameCol + 1, effCols.emailCol + 1, effCols.dobCol + 1, effCols.statusCol + 1, effCols.roleCol + 1, effCols.uuidCol + 1, effCols.pinCol + 1, effCols.pinDateCol + 1, effCols.lastLoginCol + 1, effCols.managerViewCol + 1, effCols.moduleAccessCol + 1, effCols.pendingModulesCol + 1, effCols.billPaidCol + 1, effCols.internalEmployeeCol + 1);
    const newRow = new Array(rowWidth).fill("");
    newRow[effCols.nameCol] = encryptValue(userName);
    newRow[effCols.emailCol] = encryptValue(cleanNewUserEmail);
    newRow[effCols.dobCol] = encryptValue(userData.dob || "");
    newRow[effCols.statusCol] = encryptValue(sanitizeSheetInput(status));
    newRow[effCols.roleCol] = encryptValue(sanitizeSheetInput(role));
    let markBillPaidVal = "Yes";
    let internalEmployeeVal = "No";
    if (callerSession) {
      const rawBill = String(userData.markBillPaid || "").trim().toLowerCase();
      const rawEmp = String(userData.internalEmployee || "").trim().toLowerCase();
      if ((rawBill !== "yes" && rawBill !== "no") || (rawEmp !== "yes" && rawEmp !== "no")) {
        return "Error - Bill Paid? and Internal Employee are required.";
      }
      markBillPaidVal = rawBill === "yes" ? "Yes" : "No";
      internalEmployeeVal = rawEmp === "yes" ? "Yes" : "No";
    }
    newRow[effCols.billPaidCol] = encryptValue(markBillPaidVal);
    newRow[effCols.internalEmployeeCol] = encryptValue(internalEmployeeVal);
    newRow[effCols.uuidCol] = uuid;
    newRow[effCols.pinCol] = encryptedPIN;
    newRow[effCols.pinDateCol] = encryptValue(formatDateIST(new Date(), "yyyy-MM-dd HH:mm:ss"));
    newRow[effCols.lastLoginCol] = "";
    const allActiveMgrs = getAllActiveManagerEmails_();
    let managersList = [];
    if (callerSession) {
      managersList = parseUserManagers_(userData.managers !== undefined ? userData.managers : (userData.managerView || ""));
    } else {
      const refEmails = [...new Set(
        String(userData.referralEmail || "")
          .split(",")
          .map((s) => extractCleanEmail(s) || s.trim().toLowerCase())
          .filter(Boolean)
      )];
      const matchedMgrs = refEmails.filter((e) => allActiveMgrs.includes(e));
      managersList = matchedMgrs.length > 0 ? matchedMgrs : allActiveMgrs;
    }
    const managersStr = managersList.join(", ");
    newRow[effCols.managerViewCol] = managersStr ? encryptValue(sanitizeSheetInput(managersStr)) : "";
    newRow[effCols.moduleAccessCol] = moduleAccessStr ? encryptValue(sanitizeSheetInput(moduleAccessStr)) : "";

    usersSheet.insertRowBefore(2);
    usersSheet.getRange(2, 1, 1, newRow.length).setValues([newRow]);
    _cache.allUsersSheetData = null;
    invalidateSummaryCache();

      // Assign a review/approval task to each active Manager when a user signs up or is created as Pending.
      if (String(status).trim().toLowerCase() === "pending") {
        const dueDt = new Date(Date.now() + 2 * 24 * 60 * 60 * 1000);
        const dueStr = Utilities.formatDate(dueDt, "Asia/Kolkata", "yyyy-MM-dd");
        const approvalDesc = `Review & approve new user registration: ${userName}`;
        const targetMgrs = managersList.length > 0 ? managersList : getAllActiveManagerEmails_();
        targetMgrs.forEach((mgrEmail) => {
          createSystemTask_(mgrEmail, approvalDesc, dueStr, "System", `approve new user registration: ${userName}`);
        });
      }

      const portalUrl = getDynamicPortalUrl();
      if (status === "Pending" || status === "Pending Approval") {
        const userWelcomeBody = `
        <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Welcome to ${escapeHtml(getDynamicAppName())}!</div>
        <p style="margin: 0 0 12px; font-size: 14px; color: #334155;">Dear <b>${escapeHtml(userName)}</b>,</p>
        <p style="margin: 0 0 14px; font-size: 13.5px; line-height: 1.6; color: #334155;">
        Welcome to <strong>${escapeHtml(getDynamicAppName())}</strong>! Your account registration has been received successfully.
        </p>
        <div style="background-color: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 8px; padding: 12px 16px; margin: 16px 0; font-size: 13.5px; color: #166534; line-height: 1.6;">
        ⏳ <strong>Status:</strong> Your access is pending approval and will be approved within 48 hours.
        </div>
        <p style="margin: 14px 0; font-size: 13.5px; line-height: 1.6; color: #334155;">
        Meanwhile, contact us using the button we have on page and give button to navigate if you have any questions.
        </p>
        <div style="margin: 24px 0; text-align: center;">
        <a href="${escapeHtml(portalUrl)}" style="background-color: #6366f1; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Go to ${escapeHtml(getDynamicAppName())}</a>
        </div>
        <p style="color: #64748b; font-size: 12.5px; text-align: center;">Direct URL: <a href="${escapeHtml(portalUrl)}" style="color: #6366f1;">${escapeHtml(portalUrl)}</a></p>
        <p style="margin: 16px 0 0; font-size: 13px; color: #64748b;">
        <b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        </p>
        `;
        sendMailAsync_(userLifecycleSubject, cleanNewUserEmail, userWelcomeBody, null, false, cleanNewUserEmail, { consentTargetEmail: cleanNewUserEmail });
      } else if (status === "Active") {
        const welcomeBody = `
        <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Welcome to ${escapeHtml(getDynamicAppName())}!</div>
        <p>Dear <b>${escapeHtml(userName)}</b>,</p>
        <p>Welcome! Your account for <strong>${escapeHtml(getDynamicAppName())}</strong> has been created with Active status.</p>
        <p>You can now log in to access your portfolio, track transactions, manage chits, gold holdings, and assigned tasks securely.</p>
        <div style="margin: 24px 0; text-align: center;">
        <a href="${escapeHtml(portalUrl)}" style="background-color: #6366f1; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Open ${escapeHtml(getDynamicAppName())}</a>
        </div>
        <p style="color: #64748b; font-size: 13px;">Direct URL: <a href="${escapeHtml(portalUrl)}" style="color: #6366f1;">${escapeHtml(portalUrl)}</a></p>
        <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        `;
        sendMailAsync_("Welcome - Account Activated", cleanNewUserEmail, welcomeBody, null, false, cleanNewUserEmail, { consentTargetEmail: cleanNewUserEmail });
      }

      return "Success - Account created. Your access is pending approval and will be approved within 48 hours.";
    });
    }

/**
* Updates a user's PIN or profile details after verifying either an active session + current PIN or a valid OTP.
*/
function saveUserDetails(data) {
  return withScriptLock(() => {
    const userData = JSON.parse(data);
    const allUsers = decryptUsersMatrix(getUsersSheet().getDataRange().getValues());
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
      return "Error - User not found or unauthorized.";
    }

    const userRowIndex = matchingIndex;
    const sheetRow = matchingIndex + 1;
    const targetUserEmail = extractCleanEmail(allUsers[userRowIndex][cols.emailCol]) || String(allUsers[userRowIndex][cols.emailCol] || "").trim().toLowerCase();
    const uuid = String(allUsers[userRowIndex][cols.uuidCol] || Utilities.getUuid());
    const oldPin = allUsers[userRowIndex][cols.pinCol];

    const hasOtp = Boolean(userData.loggeduserotp && String(userData.loggeduserotp).trim());
    const hasOldPin = Boolean("loggeduseroldpin" in userData && userData.loggeduseroldpin && String(userData.loggeduseroldpin).trim());

    // Fail-closed: require either a verified OTP or an authenticated session with verified old PIN.
    if (!hasOtp && !(session && hasOldPin)) {
      return "Error - Authentication or OTP verification is required to update security credentials.";
    }

    if (hasOtp) {
      const otpRes = verifyEmailOtpCode(targetUserEmail, userData.loggeduserotp);
      if (!otpRes.ok) return otpRes.message;
    }

    const cleanNewPin = String(userData["loggeduserpin"] || "").trim();
    if (!/^\d{4,6}$/.test(cleanNewPin)) {
      return "Error - PIN must be 4 to 6 digits.";
    }
    const encryptedPIN = computeSha256Hex(cleanNewPin + uuid);
    const existingPinStr = String(oldPin !== undefined && oldPin !== null ? oldPin : "").trim();
    const isSameAsExisting = Boolean(existingPinStr) && (
      constantTimeEquals(existingPinStr, encryptedPIN) ||
      constantTimeEquals(existingPinStr, cleanNewPin) ||
      constantTimeEquals(decryptValue(existingPinStr), cleanNewPin)
    );
    if (isSameAsExisting) {
      return "Error - New PIN cannot be the same as your current PIN.";
    }

    if (hasOldPin) {
      const inputOldPin = String(userData.loggeduseroldpin).trim();
      const encryptedInputOldPin = computeSha256Hex(inputOldPin + uuid);
      const oldPinStr = String(oldPin !== undefined && oldPin !== null ? oldPin : "").trim();
      const isOldMatch = constantTimeEquals(oldPinStr, encryptedInputOldPin) ||
      constantTimeEquals(oldPinStr, inputOldPin) ||
      constantTimeEquals(decryptValue(oldPinStr), inputOldPin);
      if (!isOldMatch) {
        return "Error - Current PIN is incorrect";
      }
    }

    if ("loggeduserdob" in userData || "dob" in userData) {
      const newDob = userData.hasOwnProperty("loggeduserdob") ? (userData.loggeduserdob || "") : (userData.dob || "");
      if (newDob && isFutureDateStringIST(newDob)) {
        return "Error - Date of Birth cannot be a future date.";
      }
      getUsersSheet().getRange(sheetRow, cols.dobCol + 1).setValue(encryptValue(newDob));
    }

    if ("loggedusername" in userData && userData["loggedusername"] && String(userData["loggedusername"]).trim()) {
      const cleanLoggedName = sanitizeSheetInput(String(userData["loggedusername"]).trim());
      if (!/^\d+$/.test(cleanLoggedName) && cleanLoggedName.length >= 2) {
        getUsersSheet().getRange(sheetRow, cols.nameCol + 1).setValue(encryptValue(cleanLoggedName));
        invalidateSummaryCache();
      }
    }

    if (session && ("portalModules" in userData || "moduleAccess" in userData || "accessTo" in userData)) {
      const modRaw = userData.hasOwnProperty("portalModules") ? userData.portalModules : (userData.hasOwnProperty("moduleAccess") ? userData.moduleAccess : userData.accessTo);
      const modsArr = normalizePortalModules(modRaw);
      if (modsArr.length === 0) {
        return "Error - Please select at least one Portal Module (Plan My Day, Finance, Gold, or Event).";
      }
      getUsersSheet().getRange(sheetRow, cols.moduleAccessCol + 1).setValue(encryptValue(sanitizeSheetInput(modsArr.join(";"))));
      invalidateSummaryCache();
    }

    getUsersSheet().getRange(sheetRow, cols.pinCol + 1).setValue(encryptedPIN);
    getUsersSheet().getRange(sheetRow, cols.pinDateCol + 1).setValue(encryptValue(formatDateIST(new Date(), "yyyy-MM-dd HH:mm:ss")));
    _cache.allUsersSheetData = null;

    try {
      if (targetUserEmail && targetUserEmail.includes("@")) {
        const pinUserName = String((userData.loggedusername || existingRow[cols.nameCol] || targetUserEmail)).split("(")[0].trim();
        const portalUrl = getDynamicPortalUrl();
        const pinChangedBody = `
          <div style="font-size:15px; font-weight:600; color:#1e293b; margin-bottom:10px;">Security PIN Updated</div>
          <p>Dear <b>${escapeHtml(pinUserName)}</b>,</p>
          <p>Your security PIN for <strong>${escapeHtml(getDynamicAppTitle())}</strong> was updated on ${escapeHtml(formatDateIST(new Date(), "MMM dd, yyyy hh:mm a"))}.</p>
          <p style="font-size:13px; color:#dc2626; font-weight:600;">If you did not change your PIN, please immediately reset your PIN in the portal or contact your manager.</p>
          <div style="margin: 16px 0; text-align: center;">
            <a href="${escapeHtml(portalUrl)}" style="background-color: #6366f1; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Open Portal / Reset PIN</a>
          </div>
          <b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        `;
        sendMailAsync_("Security PIN Updated", targetUserEmail, pinChangedBody, null, false, targetUserEmail, { noManagerCc: true });
      }
    } catch (pinMailErr) {}

    if ("loggeduserdob" in userData || "dob" in userData) {
      const updatedDobVal = userData.hasOwnProperty("loggeduserdob") ? (userData.loggeduserdob || "") : (userData.dob || "");
      triggerBirthdayWishIfDobIsToday_(updatedDobVal, targetUserEmail);
    }

    return "Success - User data updated successfully";
  });
}

/**
* Authenticates a user with rate-limited PIN verification and issues a signed session token.
*/
function loginUser(identifier, pin) {
  const cleanId = String(identifier || "").replace(/\u00a0/g, " ").replace(/\s+/g, " ").trim().toLowerCase();
  const cleanIdEmail = extractCleanEmail(cleanId);
  const cleanPin = String(pin || "").trim();

  if (!cleanId) return { success: false, message: "Please enter your username or email." };
  if (!cleanPin || cleanPin.length < 4) return { success: false, message: "Please enter a valid PIN (at least 4 digits)." };
  if (cleanPin.length > 32) return { success: false, message: "Error - Invalid PIN entered." };

  const rlKey = cleanIdEmail || cleanId;
  const loginRate = checkRateLimit("login", rlKey, 5, 900);
  if (!loginRate.allowed) {
    return { success: false, message: "Too many failed login attempts. Please wait 15 minutes and try again." };
  }

  const uSheet = getUsersSheet();
  if (!uSheet) {
    return {
      success: false,
      isConfigError: true,
      message: "Unable to access the Users sheet. Set usersSpreadsheetUrl or appDataAndOtherContributionsSpreadsheetUrl in App Details (or USERS_SPREADSHEET_URL in Script Properties).",
    };
  }
  const allUsersWithHeader = decryptUsersMatrix(uSheet.getDataRange().getValues());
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
    return { success: false, isNotFound: true, message: "Error - User not found in Users directory." };
  }

  const headerPinCol = headers.findIndex((h) => (h.includes("pin") || h.includes("password")) && !h.includes("date") && !h.includes("change") && !h.includes("update") && !h.includes("modified") && !h.includes("expiry"));
  const headerUuidCol = headers.findIndex((h) => h.includes("uuid") || h.includes("uid") || h === "id" || h.includes("salt"));

  let authenticatedIndex = -1;
  let authenticatedRow = null;
  let authenticatedPinCol = -1;
  let authenticatedStoredStr = "";
  let authenticatedSha256WithUuid = "";

  for (const idx of candidateIndices) {
    const r = allUsers[idx];
    const uEmail = String(r[emailCol] !== undefined ? r[emailCol] : (r[1] || "")).trim().toLowerCase();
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

      const sha256WithUuid = computeSha256Hex(cleanPin + uuid);
      const sha256WithStrippedUuid = computeSha256Hex(cleanPin + uuid.replace(/-/g, ""));
      const sha256Plain = computeSha256Hex(cleanPin);

      const isPlaintextMatch = constantTimeEquals(storedStr, cleanPin);
      const isNumericPlaintextMatch = (!isNaN(cleanPin) && !isNaN(storedStr) && Number(cleanPin) === Number(storedStr)) ||
      (storedStr.padStart(cleanPin.length, "0") === cleanPin) ||
      (cleanPin.padStart(storedStr.length, "0") === storedStr);

      let isLegacyCipherMatch = false;
      try {
        const dec = decryptValue(storedStr);
        if (constantTimeEquals(dec, cleanPin) || (dec && !isNaN(cleanPin) && !isNaN(dec) && Number(cleanPin) === Number(dec))) {
          isLegacyCipherMatch = true;
        }
      } catch (e) {}

      let isEncryptedMatch = false;
      try {
        if (constantTimeEquals(encryptValue(cleanPin), storedStr)) isEncryptedMatch = true;
      } catch (e) {}

      let isEmailSaltMatch = false;
      if (uEmail) {
        const hashEmail = computeSha256Hex(cleanPin + uEmail);
        const hashEmailPrefix = computeSha256Hex(cleanPin + uEmail.split("@")[0]);
        if (constantTimeEquals(storedStr, hashEmail) || constantTimeEquals(storedStr, hashEmailPrefix)) isEmailSaltMatch = true;
      }

      let isMd5Match = false;
      try {
        const md5Uuid = Utilities.computeDigest(Utilities.DigestAlgorithm.MD5, cleanPin + uuid).map((b) => ("0" + (b & 0xff).toString(16)).slice(-2)).join("");
        const md5Plain = Utilities.computeDigest(Utilities.DigestAlgorithm.MD5, cleanPin).map((b) => ("0" + (b & 0xff).toString(16)).slice(-2)).join("");
        if (constantTimeEquals(storedStr, md5Uuid) || constantTimeEquals(storedStr, md5Plain)) isMd5Match = true;
      } catch (e) {}

      pinMatches = constantTimeEquals(storedStr, sha256WithUuid) ||
      constantTimeEquals(storedStr, sha256WithStrippedUuid) ||
      constantTimeEquals(storedStr, sha256Plain) ||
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
        authenticatedSha256WithUuid = sha256WithUuid;
        break;
      }
    }

    if (authenticatedIndex !== -1) break;
  }

  if (authenticatedIndex === -1) {
    return { success: false, message: "Error - Invalid PIN entered." };
  }

  clearRateLimit("login", rlKey);

  const userRowIndex = authenticatedIndex;
  const userRow = authenticatedRow;
  const storedStr = authenticatedStoredStr;
  const sha256WithUuid = authenticatedSha256WithUuid;

  const status = String(userRow[statusCol] || "Active").trim();
  const cleanUserEmail = extractCleanEmail(userRow[emailCol] !== undefined ? userRow[emailCol] : userRow[1]);
  const displayUserName = String(userRow[nameCol] !== undefined ? userRow[nameCol] : (userRow[0] || "")).trim();
  if (status.toLowerCase() === "closed") {
    return {
      success: false,
      isClosed: true,
      userEmail: cleanUserEmail,
      userName: displayUserName.split("(")[0].trim(),
      reopenToken: signActionToken("reopen_account", cleanUserEmail, 900),
      message: "Your account is closed. Would you like to request to reopen your account?"
    };
  }
  if (status.toLowerCase() === "reopen requested") {
    return {
      success: false,
      message: "Pending - Your request to reopen your account is currently awaiting administrator review and approval."
    };
  }
  if (status.toLowerCase() === "inactive" || status.toLowerCase() === "rejected") {
    return { success: false, message: "Error - Your account is " + status + ". Please contact administrator." };
  }
  if (status.toLowerCase() === "pending bill payment") {
    return { success: false, isPendingBill: true, message: "Your account is pending bill payment. Please clear your monthly bill to restore access." };
  }
  if (status.toLowerCase() === "pending") {
    return { success: false, isPending: true, message: "Your account registration is pending approval. You can contact admin using Contact Us button." };
  }

  if (storedStr !== sha256WithUuid) {
    try {
      const targetPinCol = authenticatedPinCol !== -1 ? authenticatedPinCol : userCols.pinCol;
      getUsersSheet().getRange(userRowIndex + 2, targetPinCol + 1).setValue(sha256WithUuid);
    } catch (upgradeErr) {}
  }

  const userRoleStr = String(userRow[roleCol] || "User").trim();
  const isPrivileged = (userRoleStr === "Manager" || userRoleStr === "Admin");
  const maintWindow = checkIsUnderMaintenance();
  const isMaintenanceActive = maintWindow.isUnderMaintenance;

  if (isMaintenanceActive && !isPrivileged) {
    return {
      success: false,
      isUnderMaintenance: true,
      message: "Application is currently under scheduled maintenance. Non-admin access is temporarily restricted. Please try again later."
    };
  }

  const sessionToken = createAuthSession(cleanUserEmail, userRoleStr, displayUserName);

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
    getUsersSheet().getRange(userRowIndex + 2, userCols.lastLoginCol + 1).setValue(encryptValue(formatDateIST(new Date(), "yyyy-MM-dd HH:mm:ss")));
    _cache.allUsersSheetData = null;
  } catch (logErr) {}

  const configuredExpiryDays = getDynamicIntConfig("pinExpiryDays", 30, 1);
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
  let dobStr = rawDob ? decryptValue(rawDob) : "";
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
    const rowManagers = parseUserManagers_(row[userCols.managerViewCol]);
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

    const vipBdayEmail = getDynamicVipBirthdayEmail();
    const isAshok = Boolean(vipBdayEmail && cleanUserEmail === vipBdayEmail);
    if (todayMMDD === "12-30" && isAshok) {
      isBirthdayToday = true;
      isChildBirthday = true;
      childBirthdayName = "Kutty admin, Lokshith";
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

  return {
    success: true,
    sessionToken: sessionToken,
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
}

/**
* Revokes the active session token and clears stored session state on logout.
*/
function logoutUser(authToken) {
  revokeAuthSession(authToken);
  return "Success - Logged out";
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
  const allUsersFull = getAllUsersSheetData();
  const cols = getUsersColumnIndices(allUsersFull[0] || []);
  const allUsers = allUsersFull.slice(1);
  const userRow = allUsers.find((r) => extractCleanEmail(r[cols.emailCol]) === session.email);
  if (!userRow) return "Error - User not found";

  const uuid = userRow[cols.uuidCol];
  const storedPIN = userRow[cols.pinCol];
  const encryptedPIN = computeSha256Hex(String(parsed && parsed.pin ? parsed.pin : parsed) + uuid);

  return constantTimeEquals(storedPIN, encryptedPIN)
  ? "Success - Logging in"
  : "Error - Invalid PIN";
}

/**
* Returns list of users strictly for Administrator management preserving the Users sheet column order (supports server-side pagination). Sends a Reset PIN email to the target user, CC'd to the triggering admin/manager, with Reply-To set to groupEmail.
*/
function adminSendResetPasswordEmail(targetEmail, authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return { success: false, message: "Unauthorized: Admin or Manager session required." };
  const cleanTarget = extractCleanEmail(targetEmail);
  if (!cleanTarget || !cleanTarget.includes("@")) return { success: false, message: "Valid target user email is required." };
  if (session.roleLower === "manager" && !getManagerTeamEmailsSet_(session.email).has(cleanTarget.toLowerCase())) {
    return { success: false, message: "Unauthorized: You can only manage users in your team." };
  }

  const found = findUserRowByIdentifier(cleanTarget);
  if (!found || !found.row) {
    return { success: false, message: "User not found." };
  }
  const targetStatus = String(found.row[found.cols.statusCol] || "").trim().toLowerCase();
  if (targetStatus !== "active") {
    return { success: false, message: "Reset PIN is only available for Active users." };
  }
  const userName = String(found.row[found.cols.nameCol] || cleanTarget).split("(")[0].trim();
  if (found.rowIndex >= 0 && found.cols && found.cols.pinDateCol !== undefined && found.cols.pinDateCol !== -1) {
    getUsersSheet().getRange(found.rowIndex + 1, found.cols.pinDateCol + 1).setValue("");
    _cache.allUsersSheetData = null;
    invalidateSummaryCache();
  }
  const appTitle = getDynamicAppTitle();
  const portalUrl = getDynamicPortalUrl();
  const subject = "Reset PIN";
  const body = `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; max-width: 600px; margin: 0 auto;">
      <p style="margin: 0 0 10px;">Dear <b>${escapeHtml(userName)}</b>,</p>
      <p style="margin: 0 0 12px;">Your PIN has been reset by an administrator/manager for <strong>${escapeHtml(appTitle)}</strong>.</p>
      <p style="margin: 0 0 14px;">Please log in to the portal; you will be prompted to set a new PIN:</p>
      <div style="margin: 16px 0; text-align: center;">
        <a href="${escapeHtml(portalUrl)}" style="background-color: #6366f1; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Open Portal</a>
      </div>
      <b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
    </div>
  `;
  const userMgrs = getUserManagers(cleanTarget);
  const ccSet = new Set(userMgrs);
  if (session.email && session.email !== cleanTarget) ccSet.add(session.email.toLowerCase());
  const ccEmail = ccSet.size > 0 ? Array.from(ccSet).join(",") : null;
  const replyToEmail = userMgrs.join(",") || getAllActiveManagerEmails_().join(",") || null;
  sendThreadedBillingEmailAsync_(subject, cleanTarget, body, ccEmail, replyToEmail);
  return { success: true, message: "PIN reset for " + cleanTarget + ". They will be prompted to set a new PIN on next login." };
}

/**
* Executes getUsers.
*/
function getUsers(authToken, options) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return options ? JSON.stringify({ rows: [], page: 1, pageSize: 10, totalCount: 0, totalPages: 0 }) : JSON.stringify([]);
  const isMgrScoped = session.roleLower === "manager";
  const cacheKey = isMgrScoped ? ("usersList_mgr_" + session.email) : "usersList_admin";
  const fullJson = getOrComputeSummary(cacheKey, () => {
    const userSheetValues = getAllUsersSheetData();
    if (!userSheetValues || userSheetValues.length === 0) return JSON.stringify([]);
    const rawHeaders = userSheetValues[0] || [];
    const cols = getUsersColumnIndices(rawHeaders);
    const mgrTeam = isMgrScoped ? getManagerTeamEmailsSet_(session.email) : null;
    const hiddenCols = new Set([cols.uuidCol, cols.pinCol]);
    const visibleColIndices = [];
    for (let c = 0; c < rawHeaders.length; c++) {
      if (!hiddenCols.has(c)) visibleColIndices.push(c);
    }
    const filteredSourceRows = [userSheetValues[0]];
    for (let r = 1; r < userSheetValues.length; r++) {
      if (mgrTeam) {
        const rowEm = (extractCleanEmail(userSheetValues[r][cols.emailCol]) || String(userSheetValues[r][cols.emailCol] || "")).trim().toLowerCase();
        if (!rowEm || !mgrTeam.has(rowEm)) continue;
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
          return rowDob ? (rowDob instanceof Date ? formatDateIST(rowDob, "yyyy-MM-dd") : decryptValue(rowDob)) : "";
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
        if (c === cols.moduleAccessCol || c === cols.pendingModulesCol) {
          return formatPortalModules(row[c]);
        }
        if (c === cols.billPaidCol || c === cols.internalEmployeeCol) {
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
  });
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

    if (!isPrivileged && !isSelf) return "Error - Unauthorized: Admin or Manager session required to manage other users.";

    const usersSheet = getUsersSheet();
    const allUsers = decryptUsersMatrix(usersSheet.getDataRange().getValues());
    const cols = getUsersColumnIndices(allUsers[0] || []);
    const matchingIndex =
    allUsers.findIndex((row, idx) => idx > 0 && extractCleanEmail(row[cols.emailCol]) === targetEmail) + 1;

    if (matchingIndex === 0) return "Error - User not found";

    const sheetRow = matchingIndex;
    const userRowIndex = matchingIndex - 1;
    const userStatus = allUsers[userRowIndex][cols.statusCol];
    let userName = allUsers[userRowIndex][cols.nameCol];
    const currentRole = String(allUsers[userRowIndex][cols.roleCol] || "").trim();
    const oldDobRaw = allUsers[userRowIndex][cols.dobCol] ? (allUsers[userRowIndex][cols.dobCol] instanceof Date ? formatDateIST(allUsers[userRowIndex][cols.dobCol], "yyyy-MM-dd") : decryptValue(allUsers[userRowIndex][cols.dobCol])) : "";
    const oldModulesStr = formatPortalModules(allUsers[userRowIndex][cols.moduleAccessCol] || "");
    const changes = [];

    const modInput = userData.hasOwnProperty("portalModules")
    ? userData.portalModules
    : (userData.hasOwnProperty("moduleAccess") ? userData.moduleAccess : (userData.hasOwnProperty("accessTo") ? userData.accessTo : undefined));
    let normalizedModulesStr = null;
    const requestedStatusForMod = userData.hasOwnProperty("status") ? String(userData.status).trim() : String(userStatus).trim();
    if (modInput !== undefined) {
      const modsArr = normalizePortalModules(modInput);
      if (requestedStatusForMod.toLowerCase() === "active" && modsArr.length === 0) {
        return "Error - Please select at least one Accessible Tab when activating an account.";
      }
      normalizedModulesStr = modsArr.join(";");
    }

    const requestedRole = userData.hasOwnProperty("role") ? String(userData.role).trim() : "";
    if (!isPrivileged && (requestedRole || userData.hasOwnProperty("status") || userData.hasOwnProperty("managerView") || userData.hasOwnProperty("managerview"))) {
      return "Error - Unauthorized: Only Administrators or Managers can modify roles, status, or Manager view permissions.";
    }
    if (isPrivileged && (userData.hasOwnProperty("managers") || userData.hasOwnProperty("managerView") || userData.hasOwnProperty("managerview"))) {
      const rawMgrInputCheck = userData.hasOwnProperty("managers") ? userData.managers : (userData.managerView !== undefined ? userData.managerView : userData.managerview);
      if (parseUserManagers_(rawMgrInputCheck).length === 0) {
        return "Error - Every user must have at least one manager assigned.";
      }
    }
    if (!isAdmin && !isSelf && currentRole.toLowerCase() === "admin") {
      return "Error - Unauthorized: Managers cannot modify Administrator accounts.";
    }
    if (!isAdmin && requestedRole && requestedRole.toLowerCase() === "admin" && currentRole.toLowerCase() !== "admin") {
      return "Error - Unauthorized: Only Administrators can assign the Admin role.";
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

    if (userData.hasOwnProperty("name")) {
      const cleanName = sanitizeSheetInput(String(userData.name || "").trim());
      if (cleanName) {
        if (cleanName !== String(userName || "").trim()) {
          changes.push({ field: "Name", oldVal: String(userName || "").trim() || "-", newVal: cleanName });
        }
        usersSheet.getRange(sheetRow, cols.nameCol + 1).setValue(encryptValue(cleanName));
        userName = cleanName;
      }
    }
    if (userData.hasOwnProperty("dob")) {
      if (userData.dob && isFutureDateStringIST(userData.dob)) {
        return "Error - Date of Birth cannot be a future date.";
      }
      const nextDob = String(userData.dob || "").trim();
      if (nextDob !== String(oldDobRaw || "").trim()) {
        changes.push({ field: "Date of Birth", oldVal: String(oldDobRaw || "").trim() || "-", newVal: nextDob || "-" });
      }
      usersSheet.getRange(sheetRow, cols.dobCol + 1).setValue(userData.dob ? encryptValue(userData.dob) : "");
    }
    const pendingModsStr = (cols.pendingModulesCol !== -1)
      ? normalizePortalModules(allUsers[userRowIndex][cols.pendingModulesCol]).join(";")
      : "";
    const requestedNewStatus = (isPrivileged && userData.hasOwnProperty("status")) ? sanitizeSheetInput(String(userData.status || "").trim()) : "";
    const isApprovingPendingAccess = (userStatus === "Pending Access Approval" && requestedNewStatus === "Active");
    const isRejectingPendingAccess = (userStatus === "Pending Access Approval" && (requestedNewStatus === "Reject" || requestedNewStatus === "Rejected"));

    if (isPrivileged && userData.hasOwnProperty("status")) {
      const nextStatus = isRejectingPendingAccess ? "Active" : requestedNewStatus;
      if (nextStatus !== String(userStatus || "").trim()) {
        changes.push({ field: "Status", oldVal: String(userStatus || "").trim() || "-", newVal: nextStatus || "-" });
      }
      usersSheet.getRange(matchingIndex, cols.statusCol + 1).setValue(encryptValue(nextStatus));
    }
    if (isPrivileged && userData.hasOwnProperty("role")) {
      const nextRole = sanitizeSheetInput(String(userData.role || "").trim());
      if (nextRole !== currentRole) {
        changes.push({ field: "Role", oldVal: currentRole || "-", newVal: nextRole || "-" });
      }
      usersSheet.getRange(matchingIndex, cols.roleCol + 1).setValue(encryptValue(nextRole));
      if (currentRole.toLowerCase() === "manager" && nextRole.toLowerCase() !== "manager") {
        removeManagerFromAllUsers_(targetEmail);
      }
    }
    if (isPrivileged && userData.hasOwnProperty("status")) {
      const nextStLower = String(userData.status || "").trim().toLowerCase();
      if (nextStLower && nextStLower !== "active") {
        removeManagerFromAllUsers_(targetEmail);
      }
    }
    if (isPrivileged && (userData.hasOwnProperty("managers") || userData.hasOwnProperty("managerView") || userData.hasOwnProperty("managerview"))) {
      const oldMgrs = parseUserManagers_(allUsers[userRowIndex][cols.managerViewCol]);
      const rawMgrInput = userData.hasOwnProperty("managers") ? userData.managers : (userData.managerView !== undefined ? userData.managerView : userData.managerview);
      const nextMgrs = parseUserManagers_(rawMgrInput);
      const nextMgrStr = nextMgrs.join(", ");
      const oldMgrStr = oldMgrs.join(", ");
      if (nextMgrStr !== oldMgrStr) {
        changes.push({ field: "Managers", oldVal: oldMgrStr || "-", newVal: nextMgrStr || "-" });
      }
      usersSheet.getRange(matchingIndex, cols.managerViewCol + 1).setValue(nextMgrStr ? encryptValue(sanitizeSheetInput(nextMgrStr)) : "");
    }
    let effectiveNewModulesStr = normalizedModulesStr;
    if (isApprovingPendingAccess && pendingModsStr && (effectiveNewModulesStr === null || effectiveNewModulesStr === oldModulesStr)) {
      effectiveNewModulesStr = pendingModsStr;
    }
    if (isRejectingPendingAccess) {
      effectiveNewModulesStr = null;
    }
    if (effectiveNewModulesStr !== null) {
      if (effectiveNewModulesStr !== oldModulesStr) {
        changes.push({
          field: "Accessible Tabs",
          oldVal: oldModulesStr ? oldModulesStr.replace(/;/g, ", ") : "-",
          newVal: effectiveNewModulesStr ? effectiveNewModulesStr.replace(/;/g, ", ") : "-"
        });
      }
      usersSheet.getRange(matchingIndex, cols.moduleAccessCol + 1).setValue(effectiveNewModulesStr ? encryptValue(sanitizeSheetInput(effectiveNewModulesStr)) : "");
    }
    if ((isApprovingPendingAccess || isRejectingPendingAccess) && cols.pendingModulesCol !== -1) {
      usersSheet.getRange(matchingIndex, cols.pendingModulesCol + 1).setValue("");
    }
    if (isPrivileged && (userData.hasOwnProperty("internalEmployee") || userData.hasOwnProperty("internalemployee"))) {
      const nextIntEmp = isTruthyUserFlag(userData.internalEmployee !== undefined ? userData.internalEmployee : userData.internalemployee) ? "Yes" : "No";
      const oldIntEmp = isTruthyUserFlag(allUsers[userRowIndex][cols.internalEmployeeCol]) ? "Yes" : "No";
      if (nextIntEmp !== oldIntEmp) {
        changes.push({ field: "Internal Employee", oldVal: oldIntEmp, newVal: nextIntEmp });
      }
      usersSheet.getRange(matchingIndex, cols.internalEmployeeCol + 1).setValue(encryptValue(nextIntEmp));
    }
    if (isPrivileged && (userData.hasOwnProperty("markBillPaid") || userData.hasOwnProperty("markbillpaid"))) {
      const markedPaid = isTruthyUserFlag(userData.markBillPaid !== undefined ? userData.markBillPaid : userData.markbillpaid);
      if (markedPaid) {
        usersSheet.getRange(matchingIndex, cols.billPaidCol + 1).setValue(encryptValue("No"));
        if (userStatus === "Pending Bill Payment") {
          usersSheet.getRange(matchingIndex, cols.statusCol + 1).setValue(encryptValue("Active"));
          changes.push({ field: "Status", oldVal: userStatus, newVal: "Active" });
        }
        changes.push({ field: "Bill Payment", oldVal: "Pending", newVal: "Paid (Flag Reset)" });
      } else {
        usersSheet.getRange(matchingIndex, cols.billPaidCol + 1).setValue(encryptValue("No"));
      }
    }
    if (isPrivileged && userData.hasOwnProperty("lastpinchangedate")) {
      const pinDtVal = userData.lastpinchangedate instanceof Date ? formatDateIST(userData.lastpinchangedate, "yyyy-MM-dd HH:mm:ss") : String(userData.lastpinchangedate || "");
      usersSheet.getRange(sheetRow, cols.pinDateCol + 1).setValue(pinDtVal ? encryptValue(pinDtVal) : "");
    }
    _cache.allUsersSheetData = null;
    invalidateSummaryCache();

    const userMgrsList = getUserManagers(targetEmail);
    const allActiveMgrsList = getAllActiveManagerEmails_();
    const mgrsCc = userMgrsList.join(",") || null;
    const mgrsReplyTo = mgrsCc || allActiveMgrsList.join(",") || null;

    if (isPrivileged && userData.hasOwnProperty("status") && userData.status && targetEmail) {
      const newStatus = String(userData.status).trim();
      const statusSubject = "User Account Update";
      let statusMsg = `Your account status in ${escapeHtml(getDynamicAppName())} has been updated to <b>${escapeHtml(newStatus)}</b>.`;
if (userStatus === "Pending Access Approval" && newStatus === "Active") {
  statusMsg = "Good news! Your requested tab access update has been approved and activated in " + getDynamicAppName() + ".";
} else if (userStatus === "Pending Access Approval" && (newStatus === "Reject" || newStatus === "Rejected")) {
  statusMsg = "Your requested tab access change in " + getDynamicAppName() + " was not approved. Your existing access remains active.";
} else if (userStatus === "Pending" && newStatus === "Active") {
  statusMsg = "Good news! Your account request has been approved. You can now log in to " + getDynamicAppName() + " using your registered email and PIN.";
} else if (userStatus === "Pending" && (newStatus === "Reject" || newStatus === "Rejected")) {
  statusMsg = "Unfortunately, we are unable to proceed with your request. Your account request for " + getDynamicAppName() + " has been declined. Please contact the administrator if you have any questions.";
} else if (newStatus === "Inactive") {
  statusMsg = "Your user account for " + getDynamicAppName() + " has been inactivated. Please contact the administrator if you have any questions.";
}

const statusBody = `
  <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Account Status Update</div>
  <p>Dear <b>${escapeHtml(userName)}</b>,</p>
  <p>${statusMsg}</p>
  <table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13.5px;">
    <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">User Name</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(userName)}</td></tr>
    <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Email</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(targetEmail)}</td></tr>
    <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Status</td><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; color: ${newStatus === "Active" ? "#10b981" : "#ef4444"};">${escapeHtml(newStatus)}</td></tr>
  </table>
  <div style="margin: 20px 0; text-align: center;">
    <a href="${escapeHtml(getDynamicPortalUrl())}" style="background-color: #6366f1; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Log in to Portal</a>
  </div>
  <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
`;
sendMailAsync_(statusSubject, targetEmail, statusBody, mgrsCc, false, mgrsReplyTo, { consentTargetEmail: targetEmail });
    }

    try {
if (userData.hasOwnProperty("dob") && userData.dob) {
  _cache.allUsersSheetData = null;
  triggerBirthdayWishIfDobIsToday_(userData.dob, targetEmail);
}
if (changes.length > 0 && targetEmail) {
  const updatedByName = getUserNameByEmail(activeEmail) || "Administrator";
  const changeRowsHtml = changes.map(c =>
  `<tr>
      <td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">${escapeHtml(c.field)}</td>
      <td style="padding: 8px; border: 1px solid #e2e8f0; color: #64748b;">${escapeHtml(c.oldVal)}</td>
      <td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: 600; color: #0f172a;">${escapeHtml(c.newVal)}</td>
    </tr>`
  ).join("");
  const userChangeSubject = "Account Updated";
  const userChangeBody = `
    <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Account Details Updated</div>
    <p>Dear <b>${escapeHtml(userName)}</b>,</p>
    <p>Your account in <strong>${escapeHtml(getDynamicAppTitle())}</strong> was updated by <b>${escapeHtml(updatedByName)}</b> (${escapeHtml(activeEmail)}). Summary of changes:</p>
    <table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13px;">
      <thead>
        <tr style="background: #f1f5f9; text-align: left;">
          <th style="padding: 8px; border: 1px solid #e2e8f0;">Field</th>
          <th style="padding: 8px; border: 1px solid #e2e8f0;">Previous Value</th>
          <th style="padding: 8px; border: 1px solid #e2e8f0;">New Value</th>
        </tr>
      </thead>
      <tbody>${changeRowsHtml}</tbody>
    </table>
    <div style="margin: 18px 0; text-align: center;">
      <a href="${escapeHtml(getDynamicPortalUrl())}" style="background-color: #6366f1; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Open Portal</a>
    </div>
    <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
  `;
  sendMailAsync_(userChangeSubject, targetEmail, userChangeBody, mgrsCc, false, mgrsReplyTo, { consentTargetEmail: targetEmail });
}
    } catch (auditErr) {}

    return "Success - User updated successfully";
  });
}

// 32-DAY USER INACTIVITY MANAGEMENT & NOTIFICATION LIFECYCLE.

/**
* Approves a pending user account strictly after Admin or Manager session verification.
*/
function approveUserDirect(userEmail, authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return "Error - Unauthorized: Admin or Manager session required.";
  return approveUserDirectInternal(userEmail);
}

/**
* Activates a user account in Users sheet and sends confirmation emails (called after auth or signed link verification).
*/
function approveUserDirectInternal(userEmail) {
  return withScriptLock(() => {
    const targetEmail = String(userEmail || "").trim().toLowerCase();
    if (!targetEmail) return "Error - Invalid user email";

    const usersSheet = getUsersSheet();
    const allUsers = decryptUsersMatrix(usersSheet.getDataRange().getValues());
    const cols = getUsersColumnIndices(allUsers[0] || []);
    const matchingIndex = allUsers.findIndex(
    (row, idx) => idx > 0 && String(row[cols.emailCol] || "").trim().toLowerCase() === targetEmail
    );

    if (matchingIndex === -1) return "Error - User not found in Users directory";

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
    if (curStatus === "pending access approval" && cols.pendingModulesCol !== -1) {
      const pendingMods = normalizePortalModules(allUsers[matchingIndex][cols.pendingModulesCol]).join(";");
      if (pendingMods) {
        usersSheet.getRange(rowNum, cols.moduleAccessCol + 1).setValue(encryptValue(sanitizeSheetInput(pendingMods)));
      }
      usersSheet.getRange(rowNum, cols.pendingModulesCol + 1).setValue("");
    }
    usersSheet.getRange(rowNum, cols.statusCol + 1).setValue(encryptValue("Active"));
    _cache.allUsersSheetData = null;

    const portalUrl = getDynamicPortalUrl();
    const welcomeBody = `
      <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Welcome to ${escapeHtml(getDynamicAppName())}!</div>
      <p>Dear <b>${escapeHtml(userName)}</b>,</p>
      <p>Congratulations! Your account for <strong>${escapeHtml(getDynamicAppName())}</strong> has been approved and activated by the administrator.</p>
      <p>You can now log in to access your portfolio, track transactions, manage chits, gold holdings, and assigned tasks securely.</p>
      <div style="margin: 24px 0; text-align: center;">
        <a href="${escapeHtml(portalUrl)}" style="background-color: #6366f1; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">Open ${escapeHtml(getDynamicAppName())}</a>
      </div>
      <p style="color: #64748b; font-size: 13px;">Direct URL: <a href="${escapeHtml(portalUrl)}" style="color: #6366f1;">${escapeHtml(portalUrl)}</a></p>
      <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
    `;
    const userMgrsList = getUserManagers(targetEmail);
    const mgrCcStr = userMgrsList.join(",") || null;
    const allMgrsStr = getAllActiveManagerEmails_().join(",") || null;
    const userLifecycleSubject = "User Account Update";
    sendMail(
    userLifecycleSubject,
    targetEmail,
    welcomeBody,
    null,
    mgrCcStr,
    false,
    mgrCcStr || allMgrsStr,
    { consentTargetEmail: targetEmail }
    );

    const adminApprovalBody = `
      <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">User Account Approved</div>
      <p>The following user account has been approved and activated in <strong>${escapeHtml(getDynamicAppName())}</strong>:</p>
      <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 18px; margin: 16px 0; font-size: 13px; color: #334155; line-height: 1.8;">
        <b>Name:</b> ${escapeHtml(userName)}<br>
        <b>Email Address:</b> ${escapeHtml(targetEmail)}<br>
        <b>Status:</b> Active<br>
        <b>Approved On:</b> ${new Date().toLocaleString("en-IN", { timeZone: "Asia/Kolkata" })}
      </div>
      <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
    `;
    const notifyTargets = userMgrsList.length > 0 ? userMgrsList : getAllActiveManagerEmails_();
    if (notifyTargets.length > 0) {
      const targetStr = notifyTargets.join(",");
      sendMail(userLifecycleSubject, targetStr, adminApprovalBody, null, null, false, targetStr, { noManagerCc: true });
    }

    invalidateSummaryCache();
    return `Success - User ${targetEmail} approved and activated`;
  });
}

/**
* Rejects a user access or reopen request strictly after Admin or Manager session verification.
*/
function rejectUserDirect(userEmail, authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return "Error - Unauthorized: Admin or Manager session required.";
  try {
    return withScriptLock(() => {
      const cleanEmail = String(userEmail || "").trim().toLowerCase();
      if (!cleanEmail) return "Error - Invalid user email";

      const usersSheet = getUsersSheet();
      const allUsers = decryptUsersMatrix(usersSheet.getDataRange().getValues());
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
        usersSheet.getRange(rowNum, cols.statusCol + 1).setValue(encryptValue("Active"));
        _cache.allUsersSheetData = null;
        invalidateSummaryCache();
        const declineBody = `
          <div style="font-size: 15px; font-weight: 600; color: #dc2626; margin-bottom: 12px;">Tab Access Request Declined</div>
          <p>Dear <b>${escapeHtml(userName)}</b>,</p>
          <p>Your requested tab access update in <strong>${escapeHtml(getDynamicAppTitle())}</strong> was not approved by the administrator. Your existing access remains active.</p>
          <br><p>Thanks,<br><b>Team ${escapeHtml(getDynamicAppName())}</b></p>
        `;
        sendMailAsync_("Account Updated", cleanEmail, declineBody);
        return `Success - Tab access request for ${cleanEmail} declined; existing access kept Active`;
      }
      usersSheet.getRange(rowNum, cols.statusCol + 1).setValue(encryptValue("Rejected"));
      _cache.allUsersSheetData = null;

      const userBody = `
        <div style="font-size: 15px; font-weight: 600; color: #dc2626; margin-bottom: 12px;">Account Request Update</div>
        <p>Dear <b>${escapeHtml(userName)}</b>,</p>
        <p>Your account access or reopen request for <strong>${escapeHtml(getDynamicAppTitle())}</strong> has been reviewed and was not approved by the administrator.</p>
        <p>If you believe this decision was made in error, please contact the administrator.</p>
        <br><p>Thanks,<br><b>Team ${escapeHtml(getDynamicAppName())}</b></p>
      `;
      sendMailAsync_("Account Request Status", cleanEmail, userBody);

      invalidateSummaryCache();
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
      const usersSheet = getUsersSheet();
      const allUsers = usersSheet.getDataRange().getValues();
      const cols = getUsersColumnIndices(allUsers[0] || []);
      const matchingIndex = allUsers.findIndex(
      (row, idx) => idx > 0 && extractCleanEmail(decryptValue(String(row[cols.emailCol] || "")) || row[cols.emailCol]) === targetEmail.toLowerCase()
      );

      if (matchingIndex === -1) return "Error - User not found in Users directory.";

      const rowNum = matchingIndex + 1;
      const userName = decryptValue(String(allUsers[matchingIndex][cols.nameCol] || "")) || allUsers[matchingIndex][cols.nameCol] || "User";
      usersSheet.getRange(rowNum, cols.statusCol + 1).setValue(encryptValue("Inactive"));
      _cache.allUsersSheetData = null;

      enqueueAsyncAppDetailNotification({
        type: "purgeUserData",
        targetEmail: targetEmail,
        actorEmail: targetEmail,
        reason: "Account Closed by User"
      });

      const userBody = `
        <div style="font-size: 15px; font-weight: 600; color: #dc2626; margin-bottom: 12px;">Account Closure Notice</div>
        <p>Dear <b>${escapeHtml(userName)}</b>,</p>
        <p>As requested, your account for <strong>${escapeHtml(getDynamicAppTitle())}</strong> has been closed and set to <strong>Inactive</strong>.</p>
        <p>All your personal data across Finance, Gold, Events, and Plan My Day is being permanently deleted immediately and will no longer be accessible.</p>
        <br><p>Thanks,<br><b>Team ${escapeHtml(getDynamicAppName())}</b></p>
      `;
      sendMailAsync_("Account Closure Processed", targetEmail, userBody);

      const userMgrs = getUserManagers(targetEmail);
      const mgrTargets = (userMgrs.length > 0 ? userMgrs : getAllActiveManagerEmails_()).join(",");
      if (mgrTargets) {
        const adminBody = `
          <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">User Account Closed</div>
          <p>User <b>${escapeHtml(userName)}</b> has closed their account.</p>
          <p>Their account status has been updated to <strong>Inactive</strong> and all associated data is being purged in the background.</p>
          <br><p>Thanks,<br><b>Team ${escapeHtml(getDynamicAppName())}</b></p>
        `;
        sendMailAsync_("User Account Closed", mgrTargets, adminBody, null, false, mgrTargets, { noManagerCc: true });
      }

      revokeAuthSession(authToken);
      invalidateSummaryCache();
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
function purgeUserDataAsync_(targetEmail, actorEmail, reason) {
  const cleanEmail = extractCleanEmail(targetEmail);
  if (!cleanEmail) return;

  const userName = getUserNameByEmail(cleanEmail) || cleanEmail;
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
      const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows;
      const purgedPartyIds = new Set();
      const remainingParties = [];
      partiesRows.forEach((p) => {
        const ownerClean = extractCleanEmail(p[2]);
        if (ownerClean === cleanEmail) {
          purgedPartyIds.add(String(p[0] || ""));
          archive.parties.push({
            partyId: p[0] || "", sheetName: p[1] || "", livingArea: p[3] || "",
            contact: p[4] || "", email: p[5] || "", interestType: p[6] || "",
            isAuction: p[7] || "", status: p[9] || ""
          });
        } else {
          remainingParties.push(p);
        }
      });
      if (purgedPartyIds.size > 0) {
        writeFinTabRows_(FIN_TABS.PARTIES, remainingParties);

        const ledgerRows = readDecryptedFinTab_(FIN_TABS.LEDGER).rows;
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
        writeFinTabRows_(FIN_TABS.LEDGER, remainingLedger);

        const chitRows = readDecryptedFinTab_(FIN_TABS.CHIT).rows;
        const remainingChit = chitRows.filter((c) => !purgedPartyIds.has(String(c[0] || "")));
        if (remainingChit.length !== chitRows.length) {
          writeFinTabRows_(FIN_TABS.CHIT, remainingChit);
        }
      }
    } catch (eFin) {}

    // 2. Gold Transactions
    try {
      const gSheet = getGoldSheet();
      if (gSheet) {
        const gData = gSheet.getDataRange().getValues();
        const rowsToDelete = [];
        for (let i = 1; i < gData.length; i++) {
          const rowOwner = extractCleanEmail(decryptValue(String(gData[i][3] || "")) || gData[i][3]);
          if (rowOwner === cleanEmail) {
            archive.gold.push({
              date: decryptValue(String(gData[i][1] || "")) || gData[i][1] || "",
              type: decryptValue(String(gData[i][2] || "")) || gData[i][2] || "",
              carat: decryptValue(String(gData[i][4] || "")) || gData[i][4] || "",
              gram: decryptValue(String(gData[i][5] || "")) || gData[i][5] || "",
              price: decryptValue(String(gData[i][6] || "")) || gData[i][6] || ""
            });
            rowsToDelete.push(i + 1);
          }
        }
        for (let r = rowsToDelete.length - 1; r >= 0; r--) {
          gSheet.deleteRow(rowsToDelete[r]);
        }
      }
    } catch (eGold) {}

    // 3. Ceremonial / Events
    try {
      const evSheet = getEventSheet();
      if (evSheet) {
        const colMap = getEventColumnMap(evSheet);
        const evData = evSheet.getDataRange().getValues();
        const rowsToDelete = [];
        const emailIdx = colMap.emailCol >= 0 ? colMap.emailCol : 2;
        for (let i = 1; i < evData.length; i++) {
          const rowEmail = extractCleanEmail(decryptValue(String(evData[i][emailIdx] || "")) || evData[i][emailIdx]);
          if (rowEmail === cleanEmail) {
            archive.events.push({
              date: colMap.dateCol >= 0 ? (decryptValue(String(evData[i][colMap.dateCol] || "")) || evData[i][colMap.dateCol] || "") : "",
              ceremony: colMap.ceremonyNameCol >= 0 ? (decryptValue(String(evData[i][colMap.ceremonyNameCol] || "")) || evData[i][colMap.ceremonyNameCol] || "") : "",
              type: colMap.typeCol >= 0 ? (decryptValue(String(evData[i][colMap.typeCol] || "")) || evData[i][colMap.typeCol] || "") : "",
              toWhom: colMap.toWhomCol >= 0 ? (decryptValue(String(evData[i][colMap.toWhomCol] || "")) || evData[i][colMap.toWhomCol] || "") : "",
              desc: colMap.descCol >= 0 ? (decryptValue(String(evData[i][colMap.descCol] || "")) || evData[i][colMap.descCol] || "") : "",
              amount: colMap.amountCol >= 0 ? (decryptValue(String(evData[i][colMap.amountCol] || "")) || evData[i][colMap.amountCol] || "") : ""
            });
            rowsToDelete.push(i + 1);
          }
        }
        for (let r = rowsToDelete.length - 1; r >= 0; r--) {
          evSheet.deleteRow(rowsToDelete[r]);
        }
      }
    } catch (eEv) {}

    // 4. Plan My Day Tasks
    try {
      const tSheet = getTasksSheet();
      if (tSheet) {
        const tData = tSheet.getDataRange().getValues();
        const tCols = getTaskSheetColumnIndices(tData[0] || []);
        const rowsToDelete = [];
        for (let i = 1; i < tData.length; i++) {
          const assignee = extractCleanEmail(decryptTaskField(tData[i][tCols.assigneeCol]));
          if (assignee === cleanEmail) {
            archive.tasks.push({
              taskId: tCols.idCol >= 0 ? String(tData[i][tCols.idCol] || "") : "",
              desc: tCols.descCol >= 0 ? decryptTaskField(tData[i][tCols.descCol]) : "",
              priority: tCols.priorityCol >= 0 ? decryptTaskField(tData[i][tCols.priorityCol]) : "",
              status: tCols.statusCol >= 0 ? decryptTaskField(tData[i][tCols.statusCol]) : "",
              dueDate: tCols.dueDateCol >= 0 ? decryptTaskField(tData[i][tCols.dueDateCol]) : "",
              recurrence: tCols.recurrenceCol >= 0 ? decryptTaskField(tData[i][tCols.recurrenceCol]) : ""
            });
            if (tCols.calendarEventIdCol >= 0 && tData[i][tCols.calendarEventIdCol]) {
              try {
                const calEvt = CalendarApp.getDefaultCalendar().getEventById(String(tData[i][tCols.calendarEventIdCol]));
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
    } catch (eTask) {}

    invalidateFinCache_();
    invalidateSummaryCache();
    removeManagerFromAllUsers_(cleanEmail);
  });

  const userMgrs = getUserManagers(cleanEmail);
  const mgrTargets = (userMgrs.length > 0 ? userMgrs : getAllActiveManagerEmails_()).join(",");
  if (mgrTargets) {
    try {
      const tpl = HtmlService.createTemplateFromFile("UserDataPurgeArchiveMail");
      tpl.archive = archive;
      const htmlBody = tpl.evaluate().getContent();
      sendMail(
        `Deleted Data Archive (${userName}) - ${getDynamicAppTitle()}`,
        mgrTargets,
        htmlBody,
        null,
        null,
        false,
        mgrTargets,
        { noManagerCc: true }
      );
    } catch (eMail) {}
  }
}

/**
* Submits a reopen request for a closed account using a verified reopenToken or privileged session.
*/
function requestReopenAccount(userEmail, reopenToken) {
  try {
    const cleanEmail = extractCleanEmail(userEmail);
    if (!cleanEmail) return "Error - Invalid email address.";

    const privSession = requireAuthSession(reopenToken, { requirePrivileged: true });
    if (!privSession && !verifyActionToken("reopen_account", cleanEmail, reopenToken)) {
      return "Error - Unauthorized or expired reopen request. Please sign in with your PIN to request reopening.";
    }

    return withScriptLock(() => {
      const usersSheet = getUsersSheet();
      const allUsers = usersSheet.getDataRange().getValues();
      const matchingIndex = allUsers.findIndex(
      (row, idx) => idx > 0 && String(row[1] || "").trim().toLowerCase() === cleanEmail
      );

      if (matchingIndex === -1) return "Error - User not found in Users directory.";

      const rowNum = matchingIndex + 1;
      const userName = allUsers[matchingIndex][0] || "User";
      usersSheet.getRange(rowNum, 4).setValue(encryptValue("Reopen Requested"));
      _cache.allUsersSheetData = null;

      const userBody = `
        <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Account Reopen Request Received</div>
        <p>Dear <b>${escapeHtml(userName)}</b>,</p>
        <p>We have received your request to reopen your account for <strong>${escapeHtml(getDynamicAppTitle())}</strong>.</p>
        <p>An administrator has been notified and will review your request shortly. You will receive an email once your account is reapproved.</p>
        <br><p>Thanks,<br><b>Team ${escapeHtml(getDynamicAppName())}</b></p>
      `;
      sendMailAsync_("Account Reopen Request Received", cleanEmail, userBody);

      const userMgrs = getUserManagers(cleanEmail);
      const mgrTargets = (userMgrs.length > 0 ? userMgrs : getAllActiveManagerEmails_()).join(",");
      if (mgrTargets) {
        const adminBody = `
          <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Action Required: User Requested Account Reopen</div>
          <p>User <b>${escapeHtml(userName)}</b> has submitted a request to reopen their closed account.</p>
          <p>Please log in to the User Management console to reapprove or reject their request.</p>
          <br><p>Thanks,<br><b>Team ${escapeHtml(getDynamicAppName())}</b></p>
        `;
        sendMailAsync_("Action Required: Account Reopen Request", mgrTargets, adminBody, null, false, mgrTargets, { noManagerCc: true });
      }

      invalidateSummaryCache();
      return "Success - Reopen request submitted successfully. You will receive an email once an administrator reapproves your account.";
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
    const usersSheet = getUsersSheet();
    const allUsers = decryptUsersMatrix(usersSheet.getDataRange().getValues());
    if (!allUsers || allUsers.length <= 1) return "Error - Users directory is empty.";
    const cols = getUsersColumnIndices(allUsers[0] || []);
    const mCol = cols.managersCol !== undefined ? cols.managersCol : cols.managerViewCol;
    const rowIdx = allUsers.findIndex((r, idx) => idx > 0 && (extractCleanEmail(r[cols.emailCol]) || String(r[cols.emailCol] || "").trim().toLowerCase()) === cleanTarget);
    if (rowIdx === -1) return "Error - User not found.";

    const existing = parseUserManagers_(allUsers[rowIdx][mCol]);
    if (!existing.includes(cleanMgr)) return "Notice - You are not assigned as a manager for this user.";
    const remaining = existing.filter((em) => em !== cleanMgr);
    if (remaining.length === 0) {
      return "Error - Every user must have at least one manager assigned.";
    }
    const val = remaining.join(", ");
    usersSheet.getRange(rowIdx + 1, mCol + 1).setValue(val ? encryptValue(val) : "");
    _cache.allUsersSheetData = null;
    invalidateSummaryCache();
    const targetName = String(allUsers[rowIdx][cols.nameCol] || cleanTarget).split("(")[0].trim();
    return "Success - Removed you as manager for " + targetName + ".";
  });
}

/**
* Updates the authenticated user's own profile name, DOB, PIN, or Portal Modules (Col K).
*/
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
    const usersSheet = getUsersSheet();
    const allUsers = decryptUsersMatrix(usersSheet.getDataRange().getValues());
    const cols = getUsersColumnIndices(allUsers[0] || []);
    const matchingIndex =
    allUsers.findIndex((row, idx) => idx > 0 && extractCleanEmail(row[cols.emailCol]) === targetEmail) + 1;

    if (matchingIndex === 0) return "Error - User not found";

    if (checkAndBlockMaliciousInput(userData, "saveAccountDetails", targetEmail)) {
      return "Error - Security alert triggered. Request blocked.";
    }
    const modInput = userData.hasOwnProperty("portalModules")
    ? userData.portalModules
    : (userData.hasOwnProperty("moduleAccess") ? userData.moduleAccess : (userData.hasOwnProperty("accessTo") ? userData.accessTo : undefined));
    let normalizedModulesStr = null;
    if (modInput !== undefined) {
      const modsArr = normalizePortalModules(modInput);
      normalizedModulesStr = modsArr.join(";");
    }

    const sheetRow = matchingIndex;
    if (userData.hasOwnProperty("name") || userData.hasOwnProperty("loggedusername")) {
      const newName = sanitizeSheetInput(String(userData.name || userData.loggedusername || "").trim());
      if (newName && !/^\d+$/.test(newName) && newName.length >= 2) {
        usersSheet.getRange(sheetRow, cols.nameCol + 1).setValue(encryptValue(newName));
      }
    }
    if (userData.hasOwnProperty("dob") || userData.hasOwnProperty("loggeduserdob")) {
      const newDob = userData.dob || userData.loggeduserdob || "";
      if (newDob && isFutureDateStringIST(newDob)) {
        return "Error - Date of Birth cannot be a future date.";
      }
      usersSheet.getRange(sheetRow, cols.dobCol + 1).setValue(encryptValue(newDob));
    }
    let accessApprovalRequested = false;
    if (normalizedModulesStr !== null) {
      const existingRow = allUsers[matchingIndex - 1] || [];
      const existingModsStr = normalizePortalModules(existingRow[cols.moduleAccessCol]).join(";");
      const userRoleLower = String(existingRow[cols.roleCol] || "User").trim().toLowerCase();
      const isPrivilegedRole = (userRoleLower === "admin" || userRoleLower === "manager");
      if (normalizedModulesStr !== existingModsStr) {
        if (!isPrivilegedRole) {
          usersSheet.getRange(sheetRow, cols.pendingModulesCol + 1).setValue(normalizedModulesStr ? encryptValue(sanitizeSheetInput(normalizedModulesStr)) : "");
          usersSheet.getRange(sheetRow, cols.statusCol + 1).setValue(encryptValue("Pending Access Approval"));
          accessApprovalRequested = true;

          try {
            const requesterName = String(existingRow[cols.nameCol] || "User").split("(")[0].trim();
            const reqModsLabel = normalizedModulesStr ? normalizedModulesStr.replace(/;/g, ", ") : "None";
            const mgrs = getUserManagers(targetEmail);
            const targetMgrs = mgrs.length > 0 ? mgrs : getAllActiveManagerEmails_();
            const dueStr = Utilities.formatDate(new Date(Date.now() + 2 * 24 * 60 * 60 * 1000), "Asia/Kolkata", "yyyy-MM-dd");
            const desc = `Review & approve tab access change (${reqModsLabel}) for ${requesterName}`;
            targetMgrs.forEach((m) => {
              createSystemTask_(m, desc, dueStr, targetEmail, `approve tab access change`);
            });
          } catch (mailErr) {}
        } else {
          usersSheet.getRange(sheetRow, cols.moduleAccessCol + 1).setValue(normalizedModulesStr ? encryptValue(sanitizeSheetInput(normalizedModulesStr)) : "");
        }
      }
    }
    _cache.allUsersSheetData = null;
    invalidateSummaryCache();

    if (userData.hasOwnProperty("dob") || userData.hasOwnProperty("loggeduserdob")) {
      const updatedDobVal = userData.dob || userData.loggeduserdob || "";
      triggerBirthdayWishIfDobIsToday_(updatedDobVal, targetEmail);
    }

    return accessApprovalRequested
      ? "Success - Profile updated. Your requested access change is Pending Access Approval from a Manager."
      : "Success - Account details updated successfully.";
  });
}

/**
* Generates a rate-limited 6-digit OTP, emails it, and stores its SHA-256 hash for 10-minute verification. Verifies a 6-digit email OTP against Forgot Password History and marks it Used on success.
*/
function verifyEmailOtpCode(targetEmail, rawOtp) {
  const cleanEmail = String(targetEmail || "").trim().toLowerCase();
  const cleanOtp = String(rawOtp || "").trim();
  if (!cleanEmail || !/^\d{6}$/.test(cleanOtp)) {
    return { ok: false, message: "Error - Please enter a valid 6-digit OTP." };
  }
  const otpRate = checkRateLimit("otp_verify", cleanEmail, 5, 600);
  if (!otpRate.allowed) {
    return { ok: false, message: "Error - Too many failed OTP attempts. Please request a new OTP later." };
  }
  const forgotSheet = getUsersWorkbook().getSheetByName("Forgot Password History");
  if (!forgotSheet || forgotSheet.getLastRow() < 2) {
    return { ok: false, message: "Error - Invalid or expired OTP. Please request a new OTP." };
  }
  const historyVals = forgotSheet.getDataRange().getValues();
  const expectedOtpSha = computeSha256Hex(cleanOtp + "|" + cleanEmail);
  const otpExpiryMs = getDynamicIntConfig("otpExpiryMinutes", 10, 1) * 60 * 1000;
  for (let r = 1; r < historyVals.length; r++) {
    const hEmail = String(decryptValue(String(historyVals[r][0] || "")) || historyVals[r][0] || "").trim().toLowerCase();
    const hHash = String(historyVals[r][1] || "").trim();
    const hStatus = String(decryptValue(String(historyVals[r][3] || "")) || historyVals[r][3] || "").trim();
    if (hEmail === cleanEmail && hStatus === "Requested") {
      const rawHTime = historyVals[r][2];
      const decHTime = (rawHTime instanceof Date) ? rawHTime : decryptValue(String(rawHTime || "")).trim();
      const hDate = decHTime instanceof Date ? decHTime : (decHTime ? new Date(decHTime) : null);
      if (hDate && !isNaN(hDate.getTime()) && (Date.now() - hDate.getTime()) > otpExpiryMs) {
        forgotSheet.getRange(r + 1, 4).setValue(encryptValue("Expired"));
        continue;
      }
      if (constantTimeEquals(hHash, expectedOtpSha) || constantTimeEquals(hHash, encryptValue(cleanOtp))) {
        forgotSheet.getRange(r + 1, 4).setValue(encryptValue("Used"));
        clearRateLimit("otp_verify", cleanEmail);
        try { CacheService.getScriptCache().remove("active_otp_" + computeSha256Hex(cleanEmail).slice(0, 32)); } catch (cErr) {}
        return { ok: true };
      }
    }
  }
  return { ok: false, message: "Error - Invalid or expired OTP. Please request a new OTP." };
}

/**
* Generates or resends an unexpired 6-digit OTP to targetEmail, storing its SHA-256 hash.
*/
function issueAndStoreEmailOtp(targetEmail, targetName, purposeText, emailSubject, successMsg) {
  const cleanEmail = String(targetEmail || "").trim().toLowerCase();
  const otpCacheKey = "active_otp_" + computeSha256Hex(cleanEmail).slice(0, 32);
  const otpExpiryMinutes = getDynamicIntConfig("otpExpiryMinutes", 10, 1);
  const otpExpiryMs = otpExpiryMinutes * 60 * 1000;

  let existingValidOtp = "";
  let shouldReuseRow = false;

  const lockResult = withScriptLock(() => {
    let forgotSheet = getUsersWorkbook().getSheetByName("Forgot Password History");
    if (!forgotSheet) {
      forgotSheet = getUsersWorkbook().insertSheet("Forgot Password History");
      forgotSheet.getRange(1, 1, 1, 4).setValues([["Email", "OTP Hash", "Timestamp", "Status"]]);
      forgotSheet.getRange(1, 1, 1, 4).setFontWeight("bold").setBackground("#f1f5f9");
    }

    let cachedOtp = "";
    try {
      const encCached = CacheService.getScriptCache().get(otpCacheKey);
      if (encCached) cachedOtp = String(decryptValue(encCached) || "").trim();
    } catch (cErr) {}

    const histVals = forgotSheet.getDataRange().getValues();
    const expectedCachedSha = cachedOtp ? computeSha256Hex(cachedOtp + "|" + cleanEmail) : "";
    for (let r = 1; r < histVals.length; r++) {
      const hEmail = String(decryptValue(String(histVals[r][0] || "")) || histVals[r][0] || "").trim().toLowerCase();
      const hStatus = String(decryptValue(String(histVals[r][3] || "")) || histVals[r][3] || "").trim();
      if (hEmail === cleanEmail && hStatus === "Requested") {
        const rawHTime = histVals[r][2];
        const decHTime = (rawHTime instanceof Date) ? rawHTime : decryptValue(String(rawHTime || "")).trim();
        const hDate = decHTime instanceof Date ? decHTime : (decHTime ? new Date(decHTime) : null);
        const isUnexpired = hDate && !isNaN(hDate.getTime()) && (Date.now() - hDate.getTime()) <= otpExpiryMs;
        if (!shouldReuseRow && isUnexpired && cachedOtp && constantTimeEquals(String(histVals[r][1] || "").trim(), expectedCachedSha)) {
          existingValidOtp = cachedOtp;
          shouldReuseRow = true;
        } else if (!isUnexpired || !shouldReuseRow) {
          forgotSheet.getRange(r + 1, 4, 1, 1).setValue(encryptValue("Expired"));
        }
      }
    }

    const otpToSend = shouldReuseRow ? existingValidOtp : Math.floor(100000 + Math.random() * 900000).toString();
    if (!shouldReuseRow) {
      const otpSha = computeSha256Hex(otpToSend + "|" + cleanEmail);
      forgotSheet.insertRowBefore(2);
      forgotSheet.getRange(2, 1, 1, 4).setValues([[encryptValue(cleanEmail), otpSha, encryptValue(new Date().toISOString()), encryptValue("Requested")]]);
      try {
        CacheService.getScriptCache().put(otpCacheKey, encryptValue(otpToSend), Math.min(21600, otpExpiryMinutes * 60));
      } catch (cPutErr) {}
    }
    return otpToSend;
  });

  const OTP = lockResult;
  const greetingName = targetName ? `Hello ${escapeHtml(targetName)},` : "Hello,";
  const HTML_BODY = `
      <p style="margin-top:0; font-size:15px; color:#1e293b; font-weight:600;">${greetingName}</p>
      <p style="font-size:14px; color:#475569; line-height:1.6;">
        You have requested a one-time verification code (OTP) to ${purposeText} for ${escapeHtml(getDynamicAppName())}.
      </p>
      <div style="background:#f8fafc; border:1.5px dashed #6366f1; border-radius:10px; padding:20px; text-align:center; margin:22px 0;">
        <div style="font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:1.5px; color:#64748b; margin-bottom:8px;">Your 6-Digit Verification Code</div>
        <div style="font-size:32px; font-weight:800; letter-spacing:8px; color:#4338ca; line-height:1;">${OTP}</div>
        <div style="font-size:11.5px; color:#94a3b8; margin-top:8px;">Valid for ${otpExpiryMinutes} minutes &bull; Please do not share this code with anyone</div>
      </div>
      <p style="font-size:13px; color:#64748b; line-height:1.5;">
        If you did not initiate this request, you can safely ignore this email.
      </p>
  `;

  const sent = sendMail(emailSubject, cleanEmail, HTML_BODY, null, null, false, null, { noManagerCc: true });
  if (!sent) return "Error - Unable to send OTP email. Please try again.";
  return successMsg;
}

/**
* Sends a rate-limited 6-digit email verification OTP for public Sign Up.
*/
function sendSignUpOtp(email, name) {
  const cleanEmail = extractCleanEmail(email);
  if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return "Error - Please enter a valid email address first.";
  }
  const otpRate = checkRateLimit("signup_otp", cleanEmail, 3, 600);
  if (!otpRate.allowed) {
    return "Error - Too many OTP requests. Please wait 10 minutes before requesting another code.";
  }

  const allUsersFull = getAllUsersSheetData();
  const cols = getUsersColumnIndices(allUsersFull[0] || []);
  const existingRow = allUsersFull.slice(1).find((r) => extractCleanEmail(r[cols.emailCol]) === cleanEmail);
  if (existingRow) {
    const existingStatus = String(existingRow[cols.statusCol] || "").toLowerCase().trim();
    if (existingStatus !== "closed" && existingStatus !== "reopen requested" && existingStatus !== "inactive" && existingStatus !== "rejected") {
      return "Error - An account with this email already exists. Please log in using the Log In option below.";
    }
  }

  const cleanName = sanitizeSheetInput(String(name || "").split("(")[0].trim());
  return issueAndStoreEmailOtp(
    cleanEmail,
    cleanName,
    "verify your email address and complete your registration",
    "Email Verification OTP",
    "Success - A 6-digit verification OTP has been sent to " + cleanEmail + "."
  );
}

/**
* Generates a rate-limited 6-digit OTP, emails it, and stores its SHA-256 hash for 10-minute verification.
*/
function handleForgotPIN(userIdentifier) {
  const cleanId = String(userIdentifier || "").trim().toLowerCase();
  const rlKey = cleanId || getActiveOrLoggedInEmail() || "anon";
  const otpRate = checkRateLimit("forgot_pin", rlKey, 3, 600);
  if (!otpRate.allowed) {
    return "Error - Too many OTP requests. Please wait 10 minutes before requesting another code.";
  }

  const allUsersFull = getAllUsersSheetData();
  const uColsForgot = getUsersColumnIndices(allUsersFull[0] || []);
  const allUsers = allUsersFull.slice(1);
  let targetEmail = "";
  let targetName = "";

  if (cleanId) {
    const cleanIdEmail = extractCleanEmail(cleanId);
    const matchedUser = allUsers.find((r) => {
      const rowEmail = String(r[uColsForgot.emailCol] || "").trim().toLowerCase();
      const rowName = String(r[uColsForgot.nameCol] || "").trim().toLowerCase();
      const pureRowEmail = extractCleanEmail(rowEmail);
      const pureName = rowName.split("(")[0].trim();
      return (
      rowEmail === cleanId ||
      pureRowEmail === cleanId ||
      (cleanIdEmail && pureRowEmail === cleanIdEmail) ||
      rowName === cleanId ||
      pureName === cleanId ||
      rowEmail.split("@")[0].toLowerCase() === cleanId
      );
    });

    if (matchedUser) {
      targetEmail = String(matchedUser[uColsForgot.emailCol] || "").trim().toLowerCase();
      targetName = String(matchedUser[uColsForgot.nameCol] || "").split("(")[0].trim();
    } else {
      return "Error - Username or Email not found in Users directory.";
    }
  } else {
    targetEmail = getLoggedInUserEmail();
    if (!targetEmail) {
      return "Error - Please enter your Username or Email first.";
    }
    const matchedUser = allUsers.find((r) => extractCleanEmail(r[1]) === extractCleanEmail(targetEmail));
    if (matchedUser) {
      targetName = String(matchedUser[0] || "").split("(")[0].trim();
    }
  }

  return issueAndStoreEmailOtp(
    targetEmail,
    targetName,
    "update or reset your security PIN",
    "PIN Reset OTP",
    "Success - Password reset OTP has been sent to your registered email."
  );
}

// --- 1.3 HOME, DASHBOARD, MARKET RATES & SUPPORT ---

/**
* Returns cached live Gold prices from ScriptCache and UserCache without caching empty arrays.
*/
function getCachedGoldLivePrice() {
  if (_cache.liveGoldPrice) return _cache.liveGoldPrice;
  const sc = CacheService.getScriptCache();
  const uc = CacheService.getUserCache();
  try {
    const cached = sc.get("liveGoldPrice") || uc.get("liveGoldPrice");
    if (cached && cached !== "[]") {
      const parsed = JSON.parse(cached);
      if (Array.isArray(parsed) && parsed.length > 1) return (_cache.liveGoldPrice = cached);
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
    _cache.liveGoldPrice = fresh;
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
* Returns cached live Silver prices from ScriptCache and UserCache with defaults.
*/
function getCachedSilverLivePrice() {
  if (_cache.liveSilverPrice) return _cache.liveSilverPrice;
  const sc = CacheService.getScriptCache();
  const uc = CacheService.getUserCache();
  try {
    const cached = sc.get("liveSilverPrice") || uc.get("liveSilverPrice");
    if (cached && cached !== "[]") {
      const parsed = JSON.parse(cached);
      if (Array.isArray(parsed) && parsed.length > 1) return (_cache.liveSilverPrice = cached);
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

  if (!values || values.length === 0) {
    values = [
      ["Gram", "Today", "Yesterday", "Change"],
      ["1", "₹184.90", "₹185", "- ₹0.10"],
      ["8", "₹1,479.20", "₹1,480", "- ₹0.80"],
      ["10", "₹1,849", "₹1,850", "- ₹1"],
      ["100", "₹18,490", "₹18,500", "- ₹10"],
      ["1000", "₹1,84,900", "₹1,85,000", "- ₹100"]
    ];
  }

  const fresh = JSON.stringify(values);
  if (hasSheetData) {
    _cache.liveSilverPrice = fresh;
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
  const cacheKey = !isPrivileged ? `interestSummary_${targetEmail}` : "interestSummary";
  return getOrComputeSummary(cacheKey, () => computeInterestSummary(targetEmail));
}

/**
* Returns current month financial data scoped to the authenticated user's permissions.
*/
function getCurrentMonthData(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify([]);
  const targetEmail = session.email;
  const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
  const cacheKey = !isPrivileged ? `currentMonthData_${targetEmail}` : "currentMonthData";
  return getOrComputeSummary(cacheKey, () => computeCurrentMonthData(targetEmail));
}

/**
* Returns chit summary matrix scoped to the authenticated user's permissions.
*/
function getChitSummary(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ matrix: [], owners: [], totals: {} });
  const targetEmail = session.email;
  const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
  const cacheKey = !isPrivileged ? `chitSummary_${targetEmail}` : "chitSummary";
  return getOrComputeSummary(cacheKey, () => computeChitSummary(targetEmail));
}

/**
* Returns consolidated dashboard summary metrics scoped to the authenticated user.
*/
function getDashboardSummary(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({});
  const targetEmail = session.email;
  const cacheKey = `dashboardSummary_${targetEmail}`;
  return getOrComputeSummary(cacheKey, () => {
    const summary = computeDashboardSummary(targetEmail);
    try {
      const parsed = typeof summary === "string" ? JSON.parse(summary) : Object.assign({}, summary);
      const ceremonialSummary = JSON.parse(computeEventSummary(targetEmail));
      parsed.totalCeremonyReceived = Number(ceremonialSummary.totalCeremonyReceived) || 0;
      parsed.totalCeremonyPaid = Number(ceremonialSummary.totalCeremonyPaid) || 0;
      const tasksSummary = JSON.parse(computeTasksSummaryForEmail(targetEmail));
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
function getDashboardFinanceChitsCached_(targetEmail) {
  const cacheKey = `dashboardSummary_${targetEmail}`;
  const raw = getOrComputeSummary(cacheKey, () => computeDashboardSummary(targetEmail));
  return typeof raw === "string" ? JSON.parse(raw) : (raw || {});
}

/**
* Independent Home tile endpoints so an error in one tile never affects others.
*/
function getHomePrincipalTile(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ error: "Unauthorized" });
  try {
    const d = getDashboardFinanceChitsCached_(session.email);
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
    const d = getDashboardFinanceChitsCached_(session.email);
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
    const d = getDashboardFinanceChitsCached_(session.email);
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
    const d = getDashboardFinanceChitsCached_(session.email);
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
    const d = getDashboardFinanceChitsCached_(session.email);
    const list = Array.isArray(d.chitDueSheets) ? d.chitDueSheets : [];
    return JSON.stringify({
      totalChitDueAmount: Number(d.totalChitDueAmount) || 0,
      chitDueCount: list.length,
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
    const d = getDashboardFinanceChitsCached_(session.email);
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
    return getOrComputeSummary(cacheKey, () => {
      let totalGoldGrams = 0;
      let totalGoldValue = 0;
      const gSheet = getGoldSheet();
      const goldValues = gSheet ? gSheet.getDataRange().getValues() : [];
      goldValues.forEach((row, i) => {
        const decId = decryptValue(String(row[0] || ""));
        if (i === 0 || !decId) return;
        const rowOwnerRaw = String(decryptValue(String(row[3] || "")) || row[3] || "").trim();
        const emailMatch = rowOwnerRaw.match(/\(([^)]+@[^)]+)\)/);
        let rowOwnerEmail = (emailMatch ? emailMatch[1] : (rowOwnerRaw.includes("@") ? rowOwnerRaw : "")).toLowerCase().trim();
        if (!rowOwnerEmail && rowOwnerRaw) {
          const matchedOwner = findUserRowByIdentifier(rowOwnerRaw);
          if (matchedOwner && matchedOwner.row) {
            rowOwnerEmail = extractCleanEmail(matchedOwner.row[matchedOwner.cols.emailCol]) || "";
          }
        }
        if (!canCallerAccessRecord(rowOwnerEmail || rowOwnerRaw, targetEmail)) return;
        const type = String(decryptValue(String(row[2] || "")) || row[2] || "").trim();
        const gram = Number(String(decryptValue(String(row[5] || "")) || row[5] || "0").replace(/[^0-9.-]+/g, "")) || 0;
        const price = Number(String(decryptValue(String(row[6] || "")) || row[6] || "0").replace(/[^0-9.-]+/g, "")) || 0;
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
    const ceremonialSummary = JSON.parse(computeEventSummary(session.email));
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
    const ceremonialSummary = JSON.parse(computeEventSummary(session.email));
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
    const tasksSummary = JSON.parse(computeTasksSummaryForEmail(session.email));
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
    const tasksSummary = JSON.parse(computeTasksSummaryForEmail(session.email));
    return JSON.stringify({ overdueTaskCount: Number(tasksSummary.overdueCount) || 0 });
  } catch (e) {
    return JSON.stringify({ error: e.message || "Failed" });
  }
}

/**
* Computes aggregated principal, interest, chit, and gold metrics scoped to targetEmail.
*/
function computeDashboardSummary(clientEmail) {
  const targetEmail = extractCleanEmail(
  String(
  clientEmail ||
  getLoggedInUserEmail() ||
  PropertiesService.getUserProperties().getProperty("activeUserEmail") ||
  ""
  ).trim()
  );
  const isPrivileged = isPrivilegedUserRole(targetEmail);
  const isUser = !isPrivileged;
  const now = new Date();
  const currentMonthIdx = now.getMonth();
  const targetRow = currentMonthIdx + 3;
  const monthsLeftInYear = 11 - currentMonthIdx;
  const usersSheetValues = getAllUserNameEmailPairs();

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
  const interestCollectedSheets = [];
  const byOwner = {};

  const monthNames = [
    "january", "february", "march", "april", "may", "june",
    "july", "august", "september", "october", "november", "december"
  ];
  const currentMonthName = monthNames[currentMonthIdx];

  readDecryptedFinTab_(FIN_TABS.PARTIES).rows
  .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
  .forEach((p) => {
    const { grid: block } = buildVirtualPartyGrid_(p);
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
      if (20 - chitTermThisMonth <= monthsLeftInYear) chitsEndingThisYear++;
      if (20 - chitTermThisMonth <= 3) chitsEndingSooner++;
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

    if (chitTermThisMonth > 0 && col7Num >= 0) {
      const chitVal = cleanNum(targetRowValues[8]);
      const chitDueAmt = cleanNum(targetRowValues[9]);
      totalChitDueAmount += chitDueAmt;
      chitDueSheets.push({
        sheetName: p[1],
        owner: ownerName,
        ownerEmail: ownerEmail,
        phone: String(p[4] || "").replace(/^'/, "").trim(),
        email: String(p[5] || "").trim().toLowerCase(),
        isAuctionChit: String(p[7] || "").toUpperCase() === "TRUE",
        chitTerm: chitTermThisMonth,
        chitValue: chitVal,
        chitDue: chitDueAmt
      });
    }
    const isCol7NonEmpty =
    col7Raw !== "" &&
    col7Raw !== null &&
    col7Raw !== undefined &&
    String(col7Raw).trim() !== "" &&
    String(col7Raw).trim() !== "0" &&
    col7Num > 0;

    if (isCol7NonEmpty) {
      const interest = col7Num;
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
        principal: cleanNum(targetRowValues[2]),
        rate: targetRowValues[3],
        balance: cleanNum(targetRowValues[10]),
        rowData: targetRowValues,
      });
    } else {

      let latestRow = null;
      let latestPrinc = cleanNum(targetRowValues[2]);

      if (latestPrinc > 0) {
        latestRow = targetRowValues;
      } else {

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

      const isYearly = String(interestType || "").trim().toLowerCase() === "yearly";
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
    const gSheet = getGoldSheet();
    if (gSheet) goldValues = gSheet.getDataRange().getValues();
  } catch (eGold) {}
  goldValues.forEach((row, i) => {
    const decId = decryptValue(String(row[0] || ""));
    if (i === 0 || !decId) return;
    const rowOwnerRaw = String(decryptValue(String(row[3] || "")) || row[3] || "").trim();
    const emailMatch = rowOwnerRaw.match(/\(([^)]+@[^)]+)\)/);
    let rowOwnerEmail = (emailMatch ? emailMatch[1] : (rowOwnerRaw.includes("@") ? rowOwnerRaw : "")).toLowerCase().trim();
    if (!rowOwnerEmail && rowOwnerRaw) {
      const matchedOwner = findUserRowByIdentifier(rowOwnerRaw);
      if (matchedOwner && matchedOwner.row) {
        rowOwnerEmail = extractCleanEmail(matchedOwner.row[matchedOwner.cols.emailCol]) || "";
      }
    }
    if (!canCallerAccessRecord(rowOwnerEmail || rowOwnerRaw, targetEmail)) return;

    const type = String(decryptValue(String(row[2] || "")) || row[2] || "").trim();
    const gram = Number(String(decryptValue(String(row[5] || "")) || row[5] || "0").replace(/[^0-9.-]+/g, "")) || 0;
    const price = Number(String(decryptValue(String(row[6] || "")) || row[6] || "0").replace(/[^0-9.-]+/g, "")) || 0;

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
  });
}

/**
* Computes active and pending monthly interest breakdown scoped to targetEmail.
*/
function computeInterestSummary(clientEmail) {
  const interestDetails = {};
  const usersSheetValues = getAllUserNameEmailPairs();
  const targetEmail = extractCleanEmail(
  String(
  clientEmail ||
  getLoggedInUserEmail() ||
  PropertiesService.getUserProperties().getProperty("activeUserEmail") ||
  ""
  ).trim()
  );
  const isPrivileged = isPrivilegedUserRole(targetEmail);
  const isUser = !isPrivileged;
  const now = new Date();
  const targetRow = now.getMonth() + 3;

  readDecryptedFinTab_(FIN_TABS.PARTIES).rows
  .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
  .forEach((p) => {
    const { grid: block } = buildVirtualPartyGrid_(p);
    const row1 = block[0];
    const targetRowValues = block[targetRow - 1];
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
}

/**
* Computes current-month transaction summary rows scoped to targetEmail.
*/
function computeCurrentMonthData(clientEmail) {
  const returnData = [];
  let lastOwnerEmail = null;
  const targetEmail = extractCleanEmail(
  String(
  clientEmail ||
  getLoggedInUserEmail() ||
  PropertiesService.getUserProperties().getProperty("activeUserEmail") ||
  ""
  ).trim()
  );
  const isPrivileged = isPrivilegedUserRole(targetEmail);
  const isUser = !isPrivileged;
  const now = new Date();
  const usersMap = new Map(
  getAllUserNameEmailPairs().map((r) => [r[1], r[0]])
  );

  const candidateParties = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.filter((p) => {
    if (String(p[9] || "").toLowerCase() === "closed") return false;
    if (isUser && targetEmail) {
      const sheetOwner = extractCleanEmail(p[2] || "");
      if (sheetOwner !== targetEmail) return false;
    }
    return true;
  });

  const sortedParties = candidateParties.sort((a, b) => {
    const vA = String(a[2] || "");
    const vB = String(b[2] || "");
    return vA < vB ? -1 : vA > vB ? 1 : 0;
  });

  sortedParties.forEach((p) => {
    const ownerEmail = p[2];
    const cleanOwnerEmail = extractCleanEmail(ownerEmail);
    if (isUser && cleanOwnerEmail !== targetEmail) return;

    const { grid } = buildVirtualPartyGrid_(p);
    const currentMonthRow = grid[now.getMonth() + 2].slice();

    if (returnData.length === 0) {
      const headers = grid[1].slice();
      headers[0] = "Organiser(Owner)";
      headers.push("Action");
      returnData.push(headers);
    } else if (lastOwnerEmail !== null && lastOwnerEmail !== ownerEmail) {
      returnData.push(new Array(12).fill(""));
    }

    const ownerName = usersMap.get(ownerEmail) || ownerEmail;
    currentMonthRow[0] = `${p[1]}(${ownerName})`;
    currentMonthRow.push("Edit");

    returnData.push(currentMonthRow);
    lastOwnerEmail = ownerEmail;
  });

  return JSON.stringify({ data: returnData, error: null });
}

/**
* Computes auction chit overview matrix data scoped to targetEmail.
*/
function computeChitSummary(clientEmail) {
  const ov = buildChitOverviewMatrix_();
  const values = ov.values;
  const backgrounds = ov.backgrounds;
  if (!values || values.length === 0 || values[0].length === 0) return "[]";

  const targetEmail = extractCleanEmail(
  String(
  clientEmail ||
  getLoggedInUserEmail() ||
  PropertiesService.getUserProperties().getProperty("activeUserEmail") ||
  ""
  ).trim()
  );
  const isPrivileged = isPrivilegedUserRole(targetEmail);
  const isUser = !isPrivileged;
  const userPairs = getAllUserNameEmailPairs();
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
      });
    }
    data.push(row);
  }

  return JSON.stringify(data);
}

/**
* Sends authenticated user feedback text to the management group email.
*/
function sendFeedbackEmail(text, authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return "Error - Unauthorized: Valid session required.";
  const userEmail = session.email;
  const userName = session.name || getUserNameByEmail(userEmail);
  const mgrs = getUserManagers(userEmail);
  const targetMgrs = mgrs.length > 0 ? mgrs : getAllActiveManagerEmails_();
  const body = `Feedback received from <b>${escapeHtml(userName)}</b>:<br><br><b>App Version:</b> ${escapeHtml(getDynamicAppVersion())}<br><br>${escapeHtml(text)}<br><br><b><i>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</i></b>`;
  if (targetMgrs.length > 0) {
    sendMailAsync_("Feedback", targetMgrs.join(","), body, userEmail, false, targetMgrs.join(","), { noManagerCc: true });
  }
  return "Success - Thank you for your feedback!";
}

/**
* Creates a Plan My Day task for Contact Us support requests (assigned to user's managers, or all managers outside login).
*/
function sendContactEmail(text, clientName, clientEmail, clientPhone) {
  let userEmail = String(clientEmail || "").trim();
  if (!userEmail) userEmail = getActiveOrLoggedInEmail();
  const rl = checkRateLimit("contact_email", userEmail || "anon", 5, 600);
  if (!rl.allowed) return "Too many support requests sent. Please wait a few minutes before trying again.";
  if (isSuspiciousInputPayload(text) || isSuspiciousInputPayload(clientName) || isSuspiciousInputPayload(clientEmail) || isSuspiciousInputPayload(clientPhone)) {
    return "Error - Invalid or disallowed characters detected in your message.";
  }

  let userName = String(clientName || "").trim();
  if (!userName && userEmail) userName = getUserNameByEmail(userEmail);
  if (!userName) userName = "User";

  const loggedEmail = getActiveOrLoggedInEmail() || extractCleanEmail(userEmail);
  const userMgrs = loggedEmail ? getUserManagers(loggedEmail) : [];
  const targetMgrs = userMgrs.length > 0 ? userMgrs : getAllActiveManagerEmails_();
  const dueStr = Utilities.formatDate(new Date(Date.now() + 2 * 24 * 60 * 60 * 1000), "Asia/Kolkata", "yyyy-MM-dd");
  const taskDesc = `Contact Us request from ${userName}: ${String(text || "").trim()}`;
  targetMgrs.forEach((mgrEmail) => {
    createSystemTask_(mgrEmail, taskDesc, dueStr, loggedEmail || "System");
  });
  return "Thank you for reaching out. Your request has been logged for review.";
}

// FORGOT PASSWORD HISTORY MANAGEMENT & OTP EXPIRY (10-MINUTE VALIDITY).

/**
* Records authenticated user feedback into the Feedback sheet and emails the management group.
*/
function submitFeedback(rating, category, comments, authToken) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return "Error - Unauthorized: Valid session required.";
    const callerEmail = session.email;
    const callerName = session.name || getUserNameByEmail(callerEmail);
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
      <div style="font-family: 'Plus Jakarta Sans', Arial, sans-serif; padding: 20px; color: #1e293b; max-width: 600px; margin: 0 auto; border: 1px solid #e2e8f0; border-radius: 8px;">
        <h3 style="color: #0f172a; margin-top: 0; border-bottom: 2px solid #6366f1; padding-bottom: 8px;">New User Feedback Submitted</h3>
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
      const mgrs = getUserManagers(callerEmail);
      const targetMgrs = mgrs.length > 0 ? mgrs : getAllActiveManagerEmails_();
      if (targetMgrs.length > 0) {
        sendMailAsync_(
          "Feedback",
          targetMgrs.join(","),
          feedbackMailBody,
          callerEmail,
          false,
          targetMgrs.join(","),
          { noManagerCc: true }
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
function resolveProfitMailRecipients_(ownerEmail) {
  const allMgrs = getAllActiveManagerEmails_();
  const cleanOwner = extractCleanEmail(ownerEmail) || String(ownerEmail || "").trim().toLowerCase();
  const found = cleanOwner ? findUserRowByIdentifier(cleanOwner) : null;
  const statusVal = found && found.row ? String(found.row[found.cols.statusCol] || "").trim().toLowerCase() : "";
  const isActive = statusVal === "active";
  const userMgrs = getUserManagers(cleanOwner);
  const effectiveMgrs = userMgrs.length > 0 ? userMgrs : allMgrs;

  if (isActive && cleanOwner) {
    return {
      to: cleanOwner,
      cc: userMgrs.length > 0 ? userMgrs.join(",") : null,
      replyTo: effectiveMgrs.join(",") || cleanOwner
    };
  }
  return {
    to: effectiveMgrs.join(","),
    cc: null,
    replyTo: effectiveMgrs.join(",")
  };
}

/**
* Executes normalizeOrganiserName_.
*/
function normalizeOrganiserName_(sheetOrOrgName) {
  return String(sheetOrOrgName || "")
    .split("-")[0]
    .replace(/\b(omit|closed)\b/gi, "")
    .trim()
    .toLowerCase();
}

/**
* Reads a chunked JSON payload from ScriptCache.
*/
function getScriptCacheJson_(key) {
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
}

/**
* Writes a JSON payload to ScriptCache, chunking automatically when >85KB.
*/
function putScriptCacheJson_(key, obj, ttlSeconds) {
  try {
    const cache = CacheService.getScriptCache();
    const json = JSON.stringify(obj);
    const ttl = ttlSeconds || 21600;
    if (json.length <= 85000) {
      cache.put(key, json, ttl);
      return;
    }
    const chunkSize = 85000;
    const count = Math.ceil(json.length / chunkSize);
    const batch = {};
    batch[key + "_n"] = String(count);
    for (let i = 0; i < count; i++) {
      batch[key + "_" + i] = json.substring(i * chunkSize, (i + 1) * chunkSize);
    }
    cache.putAll(batch, ttl);
  } catch (e) {}
}

/**
* Executes readDecryptedFinTab_.
*/
function readDecryptedFinTab_(tabName) {
  if (!_cache.finTabs) _cache.finTabs = {};
  if (_cache.finTabs[tabName]) return _cache.finTabs[tabName];

  let epoch = _cache.summaryEpoch || "";
  if (!epoch) {
    try {
      epoch = CacheService.getScriptCache().get("summary_cache_epoch") || "0";
      _cache.summaryEpoch = epoch;
    } catch (e) {
      epoch = "0";
    }
  }
  const cacheKey = "finTab_" + epoch + "_" + tabName;
  const cached = getScriptCacheJson_(cacheKey);
  if (cached && Array.isArray(cached.rows)) {
    const cachedRes = {
      headers: cached.headers || FIN_HEADERS[tabName] || [],
      rows: cached.rows,
      get sheet() {
        return getSpreadsheet().getSheetByName(tabName);
      }
    };
    _cache.finTabs[tabName] = cachedRes;
    return cachedRes;
  }

  const ss = getSpreadsheet();
  let sheet = ss.getSheetByName(tabName);
  if (!sheet) {
    sheet = ss.insertSheet(tabName);
    const hdr = FIN_HEADERS[tabName] || [];
    if (hdr.length > 0) sheet.getRange(1, 1, 1, hdr.length).setValues([hdr]);
    const emptyRes = { sheet: sheet, headers: hdr, rows: [] };
    _cache.finTabs[tabName] = emptyRes;
    putScriptCacheJson_(cacheKey, { headers: hdr, rows: [] }, 21600);
    return emptyRes;
  }

  const raw = sheet.getDataRange().getValues();
  if (!raw || raw.length === 0) {
    const hdr = FIN_HEADERS[tabName] || [];
    const emptyRes = { sheet: sheet, headers: hdr, rows: [] };
    _cache.finTabs[tabName] = emptyRes;
    putScriptCacheJson_(cacheKey, { headers: hdr, rows: [] }, 21600);
    return emptyRes;
  }

  const headers = raw[0];
  const rows = raw.slice(1).map((r) =>
    r.map((c) => {
      if (c === "" || c === null || c === undefined) return "";
      return decryptValue(c);
    })
  );
  const res = { sheet: sheet, headers: headers, rows: rows };
  _cache.finTabs[tabName] = res;
  putScriptCacheJson_(cacheKey, { headers: headers, rows: rows }, 21600);
  return res;
}

/**
* Executes writeFinTabRows_.
*/
function writeFinTabRows_(tabName, plainRows) {
  const { sheet, headers } = readDecryptedFinTab_(tabName);
  const hdr = headers && headers.length ? headers : (FIN_HEADERS[tabName] || []);
  const encRows = plainRows.map((r) => {
    const padded = new Array(hdr.length).fill("");
    for (let c = 0; c < hdr.length; c++) {
      const v = r[c];
      padded[c] = (v === null || v === undefined || v === "") ? "" : encryptValue(String(v));
    }
    return padded;
  });

  const allValues = [hdr, ...encRows];
  const prevLastRow = sheet.getLastRow();
  sheet.getRange(1, 1, allValues.length, hdr.length).setValues(allValues);
  if (prevLastRow > allValues.length) {
    sheet.getRange(allValues.length + 1, 1, prevLastRow - allValues.length, Math.max(sheet.getLastColumn(), hdr.length)).clearContent();
  }
  invalidateFinCache_();
}

/**
* Executes finNumOrBlank_.
*/
function finNumOrBlank_(v) {
  if (v === "" || v === null || v === undefined) return "";
  const n = Number(v);
  return isNaN(n) ? "" : n;
}

/**
* Executes getPartyLedgerRows_.
*/
function getPartyLedgerRows_(partyId, targetYear) {
  const ledgerTab = readDecryptedFinTab_(FIN_TABS.LEDGER);
  if (!ledgerTab._byParty) {
    const map = {};
    ledgerTab.rows.forEach((r) => {
      const pid = String(r[0] || "");
      if (!map[pid]) map[pid] = [];
      map[pid].push(r);
    });
    ledgerTab._byParty = map;
  }
  const allForParty = ledgerTab._byParty[String(partyId || "")] || [];
  if (allForParty.length === 0) return [];
  const yrStr = targetYear ? String(targetYear) : "";
  let yrRows = yrStr ? allForParty.filter((r) => String(r[1] || "") === yrStr) : [];
  if (yrRows.length === 0) {
    const years = Array.from(new Set(allForParty.map((r) => String(r[1] || "")).filter(Boolean))).sort();
    const latestYr = years[years.length - 1] || String((typeof date !== "undefined" ? date : new Date()).getFullYear());
    yrRows = allForParty.filter((r) => String(r[1] || "") === latestYr);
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
}

/**
* Executes recalcPartyLedger_.
*/
function recalcPartyLedger_(partyRow, monthRows) {
  const closedDateStr = String(partyRow[10] || "").trim();
  const closedDateObj = closedDateStr ? new Date(closedDateStr) : null;
  const validClosedDate = closedDateObj && !isNaN(closedDateObj.getTime()) ? closedDateObj : null;
  const currYear = (typeof date !== "undefined" ? date : new Date()).getFullYear();
  const prevBalIsFormula = [];

  for (let i = 0; i < monthRows.length; i++) {
    const r = monthRows[i];
    const txStr = String(r[3] || "").trim();
    const principal = finNumOrBlank_(r[4]);
    const rate = finNumOrBlank_(r[5]);

    let expInt = "";
    if (principal !== "" && rate !== "") {
      const nextPrincipalBlank = (i === monthRows.length - 1) || (finNumOrBlank_(monthRows[i + 1][4]) === "");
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

    const isManual = String(r[13] || "").toUpperCase() === "TRUE";
    const isPrevEmpty = i > 0 && !monthRows[i - 1][3] && finNumOrBlank_(monthRows[i - 1][4]) === "";
    if (i > 0 && !isManual && !isPrevEmpty) {
      const prevCur = finNumOrBlank_(monthRows[i - 1][12]);
      r[7] = prevCur !== "" ? prevCur : "";
      prevBalIsFormula.push(true);
    } else {
      r[7] = finNumOrBlank_(r[7]);
      prevBalIsFormula.push(false);
    }

    const amtRec = finNumOrBlank_(r[8]);
    const chitAmt = finNumOrBlank_(r[11]);
    if (amtRec === "" && chitAmt === "") {
      r[12] = "";
    } else {
      const g = Number(amtRec || 0);
      const j = Number(chitAmt || 0);
      const c = Number(principal || 0);
      const e = Number(expInt || 0);
      const f = Number(r[7] || 0);
      const bal = (c > 0 && g >= c) ? (c + e + f - (g + j)) : (e + f - (g + j));
      r[12] = Math.round(bal * 100) / 100;
    }
  }

  return { rows: monthRows, prevBalIsFormula: prevBalIsFormula };
}

/**
* Executes buildVirtualPartyGrid_.
*/
function buildVirtualPartyGrid_(partyRow, monthRowsOpt) {
  const rawMonths = monthRowsOpt || getPartyLedgerRows_(partyRow[0]);
  const { rows, prevBalIsFormula } = recalcPartyLedger_(partyRow, rawMonths);
  const today = typeof date !== "undefined" ? date : new Date();
  const currMonthIdx = today.getMonth();
  const yearLabel = (rawMonths[0] && rawMonths[0][1]) ? String(rawMonths[0][1]) : String(today.getFullYear());
  const baseOrg = String(partyRow[1] || "").replace(/^Closed\s+/i, "").split("-")[0].trim();
  const livingAreaStr = String(partyRow[3] || "").trim();
  const displayHeader = `${baseOrg}${livingAreaStr ? " " + livingAreaStr : ""} - ${yearLabel}`;

  let sumExp = 0, sumRec = 0, sumChit = 0, lastCurBal = "";
  const grid = [
    ["Owner", partyRow[2] || "", displayHeader, "", "", "", "", "Interest amount will be paid", "", partyRow[6] || "", ""],
    ["Month", "Transaction Date", "Principal", "Interest", "Actual Interest Amount", "Previous Month Balance", "Amount Received", "Chit Term", "Chit Type", "Chit Amount", "Current Balance"]
  ];

  rows.forEach((r) => {
    const exp = finNumOrBlank_(r[6]);
    const rec = finNumOrBlank_(r[8]);
    const chit = finNumOrBlank_(r[11]);
    const cur = finNumOrBlank_(r[12]);
    if (exp !== "") sumExp += Number(exp);
    if (rec !== "") sumRec += Number(rec);
    if (chit !== "") sumChit += Number(chit);
    if (cur !== "") lastCurBal = cur;

    grid.push([
      r[2] || "",
      r[3] || "",
      finNumOrBlank_(r[4]),
      finNumOrBlank_(r[5]),
      exp,
      finNumOrBlank_(r[7]),
      rec,
      finNumOrBlank_(r[9]),
      finNumOrBlank_(r[10]),
      chit,
      cur
    ]);
  });

  const curRow = rows[currMonthIdx] || [];
  const curPrinc = finNumOrBlank_(curRow[4]);
  const curRate = finNumOrBlank_(curRow[5]);
  const proratedToday = (curPrinc !== "" && curRate !== "")
    ? Math.round((today.getDate() * ((Number(curPrinc) * (Number(curRate) / 100)) / 30)) * 1e6) / 1e6
    : "";
  const curExp = finNumOrBlank_(curRow[6]);
  const curPrev = finNumOrBlank_(curRow[7]);
  const monthEndDue = (curExp !== "" || curPrev !== "") ? Math.round((Number(curExp || 0) + Number(curPrev || 0)) * 100) / 100 : "";

  const isAucStr = String(partyRow[7] || "").toUpperCase();
  const isAucVal = isAucStr === "TRUE" ? true : (isAucStr === "FALSE" ? false : "");
  const commVal = finNumOrBlank_(partyRow[8]);

  grid.push(["Year Calculation", "", "", "", Math.round(sumExp * 100) / 100, "", Math.round(sumRec * 100) / 100, "", "", Math.round(sumChit * 100) / 100, lastCurBal]);
  grid.push(["Amount Outstanding This Month (as of Today)", "", "", proratedToday, "", "", "", "", "", isAucVal, ""]);
  grid.push(["Amount Due at Month-End", "", "", monthEndDue, "", "", "Commission Percentage", "", commVal, "", ""]);
  grid.push(["", "", "", partyRow[10] || "", String(partyRow[11] || "").toUpperCase() === "TRUE", "", "Contact Number", "", partyRow[4] || "", "", ""]);
  grid.push(["", "", "", String(partyRow[9] || "").toLowerCase() === "closed", "", "", partyRow[2] || "", "", partyRow[5] || "", livingAreaStr, "", JSON.stringify(prevBalIsFormula)]);

  return { grid: grid, prevBalIsFormula: prevBalIsFormula, calcRows: rows };
}

/**
* Executes buildChitOverviewMatrix_.
*/
function buildChitOverviewMatrix_() {
  const chitTab = readDecryptedFinTab_(FIN_TABS.CHIT);
  const partiesTab = readDecryptedFinTab_(FIN_TABS.PARTIES);
  const ledgerTab = readDecryptedFinTab_(FIN_TABS.LEDGER);
  const currMonthName = monthNames[(typeof date !== "undefined" ? date : new Date()).getMonth()].toLowerCase();

  const chitRows = chitTab.rows.filter((r) => String(r[1] || "").trim() !== "");
  const numChits = chitRows.length;

  const rowLabels = [
    "Organiser", "Chit Value", "Commission Percentage", "Is this Auction Chit?",
    "Owner Contact Number", "Owner Email", "Owner",
    ...Array.from({ length: 20 }, (_, i) => String(i + 1)),
    "Total Chit Amount Paid", "Commission Amount", "Profit"
  ];

  const values = rowLabels.map((lbl) => [lbl]);
  const backgrounds = rowLabels.map(() => ["#ffffff"]);

  chitRows.forEach((cr) => {
    const partyId = String(cr[0] || "");
    const org = String(cr[1] || "");
    const val = finNumOrBlank_(cr[2]) || 0;
    const party = partiesTab.rows.find((p) => (partyId && String(p[0] || "") === partyId) || String(p[1] || "").trim().toLowerCase() === org.trim().toLowerCase());
    const commPct = party ? (finNumOrBlank_(party[8]) || 0) : 0;
    const isAuc = party ? (String(party[7] || "").toUpperCase() === "TRUE") : false;
    const contact = party ? String(party[4] || "") : "";
    const email = party ? String(party[5] || "").toLowerCase() : "";
    const owner = party ? String(party[2] || "") : "";

    let currTermNum = -1;
    if (partyId) {
      const mRow = ledgerTab.rows.find((lr) => String(lr[0]) === partyId && String(lr[2] || "").toLowerCase() === currMonthName);
      if (mRow) {
        const t = finNumOrBlank_(mRow[9]);
        if (t !== "" && t >= 1 && t <= 20) currTermNum = Number(t);
      }
    }

    values[0].push(org); backgrounds[0].push("#ffffff");
    values[1].push(val); backgrounds[1].push("#ffffff");
    values[2].push(commPct); backgrounds[2].push("#ffffff");
    values[3].push(isAuc); backgrounds[3].push("#ffffff");
    values[4].push(contact); backgrounds[4].push("#ffffff");
    values[5].push(email); backgrounds[5].push("#ffffff");
    values[6].push(owner); backgrounds[6].push("#ffffff");

    let sumPaid = 0;
    for (let t = 0; t < 20; t++) {
      const amt = finNumOrBlank_(cr[3 + t]);
      if (amt !== "") sumPaid += Number(amt);
      values[7 + t].push(amt === "" ? "" : Number(amt));
      backgrounds[7 + t].push((currTermNum === t + 1) ? "#ee82ee" : "#ffffff");
    }

    const commAmt = Math.round((val * (commPct / 100)) * 100) / 100;
    const profit = Math.round((val - sumPaid - commAmt) * 100) / 100;
    values[27].push(Math.round(sumPaid * 100) / 100); backgrounds[27].push("#ffffff");
    values[28].push(commAmt); backgrounds[28].push("#ffffff");
    values[29].push(profit); backgrounds[29].push("#ffffff");
  });

  return { values: values, backgrounds: backgrounds, chitRows: chitRows };
}

/**
* Executes buildNonAuctionMatrix_.
*/
function buildNonAuctionMatrix_() {
  const nonAucTab = readDecryptedFinTab_(FIN_TABS.NON_AUCTION);
  const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows;
  const ledgerRows = readDecryptedFinTab_(FIN_TABS.LEDGER).rows;
  const activeCols = nonAucTab.rows.filter((r) => String(r[0] || "").trim() !== "");
  const userPairs = getAllUserNameEmailPairs();
  const emailToNameMap = {};
  userPairs.forEach((u) => {
    const uName = u[0] ? String(u[0]).split("(")[0].trim() : "";
    const uEmail = u[1] ? (extractCleanEmail(u[1]) || String(u[1]).trim().toLowerCase()) : "";
    if (uEmail && uName) emailToNameMap[uEmail] = uName;
  });

  const rowLabels = [
    "Organiser", "Chit Value", "Commission Percentage", "Contact Number", "Email",
    "Chits Count",
    ...Array.from({ length: 20 }, (_, i) => String(i + 1)),
    "Total Chit Amount to be Paid", "Commission Amount", "Profit"
  ];
  const matrix = rowLabels.map((lbl) => [lbl]);

  const partyChitValueMap = new Map();
  const partyHasChitLedger = new Set();
  ledgerRows.forEach((lr) => {
    const pid = String(lr[0] || "");
    if (!pid) return;
    const hasChit = (lr[9] !== "" && lr[9] !== null && lr[9] !== undefined) || (lr[10] !== "" && lr[10] !== null && lr[10] !== undefined);
    if (hasChit) partyHasChitLedger.add(pid);
    if (!partyChitValueMap.has(pid) && lr[10] !== "" && !isNaN(Number(lr[10]))) {
      partyChitValueMap.set(pid, Number(lr[10]));
    }
  });

  activeCols.forEach((cr) => {
    const orgName = String(cr[0] || "").trim();
    const targetOrg = normalizeOrganiserName_(orgName);
    const val = finNumOrBlank_(cr[1]) || 0;
    const sameOrgColCount = activeCols.filter((c) => normalizeOrganiserName_(c[0]) === targetOrg).length;
    const matchingParties = partiesRows.filter((p) => normalizeOrganiserName_(p[1]) === targetOrg);
    const nonAucParties = matchingParties.filter((p) => {
      if (String(p[7] || "").toUpperCase() !== "FALSE") return false;
      const pid = String(p[0] || "");
      if (!partyHasChitLedger.has(pid)) return false;
      if (sameOrgColCount > 1 && val > 0) {
        const pVal = partyChitValueMap.get(pid);
        return pVal === undefined || Number(pVal) === Number(val);
      }
      return true;
    });
    const nonAucParty = nonAucParties[0];
    const piiParty = nonAucParty || matchingParties[0];

    const commPct = nonAucParty ? (finNumOrBlank_(nonAucParty[8]) || 0) : 0;
    const contact = piiParty ? String(piiParty[4] || "") : "";
    const email = piiParty ? String(piiParty[5] || "").toLowerCase() : "";

    const ownerCountMap = {};
    nonAucParties.forEach((p) => {
      const rawOwner = String(p[2] || "").trim();
      const cleanEm = extractCleanEmail(rawOwner) || rawOwner.toLowerCase();
      const ownerLabel = (emailToNameMap[cleanEm] || rawOwner || "Unknown").split("(")[0].trim();
      ownerCountMap[ownerLabel] = (ownerCountMap[ownerLabel] || 0) + 1;
    });
    const countStr = Object.keys(ownerCountMap).sort().map((o) => `${o}(${ownerCountMap[o]})`).join(", ");

    matrix[0].push(orgName);
    matrix[1].push(val);
    matrix[2].push(commPct);
    matrix[3].push(contact);
    matrix[4].push(email);
    matrix[5].push(countStr || "");

    let sumPaid = 0;
    for (let t = 0; t < 20; t++) {
      const amt = finNumOrBlank_(cr[2 + t]);
      if (amt !== "") sumPaid += Number(amt);
      matrix[6 + t].push(amt === "" ? "" : Number(amt));
    }
    const commAmt = Math.round((val * (commPct / 100)) * 100) / 100;
    const profit = Math.round((val - sumPaid - commAmt) * 100) / 100;
    matrix[26].push(Math.round(sumPaid * 100) / 100);
    matrix[27].push(commAmt);
    matrix[28].push(profit);
  });

  return matrix;
}

/**
* Returns deduplicated finance organiser contact suggestions permitted for the authenticated user.
*/
function getFinanceContactSuggestions(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify([]);
  const targetEmail = session.email;
  const isManager = session.roleLower === "manager" || session.roleLower === "admin";

  const contactsMap = {};
  const parties = readDecryptedFinTab_(FIN_TABS.PARTIES).rows;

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
function getDataForReport(owner, targetMonthIndex = null) {
  let parties = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.filter((p) => String(p[9] || "").toLowerCase() !== "closed");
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
    const { grid } = buildVirtualPartyGrid_(p);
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
}

/**
* Collects current-month chit metadata across all active finance sheets.
*/
function getAllChitSheetDetails(targetMonthIndex = null) {
  const chitSheetDetails = [];
  const effectiveMonthIdx = (targetMonthIndex !== null && targetMonthIndex !== undefined && !isNaN(Number(targetMonthIndex)))
  ? Number(targetMonthIndex)
  : new Date().getMonth();
  const currMonthName = monthNames[effectiveMonthIdx].toLowerCase();

  const parties = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.filter((p) => String(p[9] || "").toLowerCase() !== "closed");
  parties.forEach((p) => {
    const mRows = getPartyLedgerRows_(p[0]);
    const row = mRows.find((r) => String(r[2] || "").toLowerCase() === currMonthName);
    if (row && row[9] !== "") {
      const isAucStr = String(p[7] || "").toUpperCase();
      chitSheetDetails.push({
        partyId: p[0],
        name: p[1],
        whosChitIsThis: p[2] || "",
        chitValue: Number(row[10]) || 0,
        auctionChit: isAucStr === "TRUE" ? true : (isAucStr === "FALSE" ? false : ""),
        commissionPercentage: p[8] !== "" ? Number(p[8]) : "",
        contactNumber: String(p[4] || "").replace(/^'/, "").trim(),
        email: String(p[5] || "").trim().toLowerCase(),
      });
    }
  });

  return chitSheetDetails.sort((a, b) =>
  a.name.toUpperCase().localeCompare(b.name.toUpperCase()),
  );
}

/**
* Sends final interest and profit settlement email when a finance sheet closes.
*/
function sendInterestProfitMail(partyNameOrId) {
  const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.map((r) => r.slice());
  const pIdx = partiesRows.findIndex((p) => String(p[0]) === String(partyNameOrId) || String(p[1] || "").toLowerCase() === String(partyNameOrId || "").toLowerCase());
  if (pIdx === -1) return String(partyNameOrId || "");
  const party = partiesRows[pIdx];
  const { grid } = buildVirtualPartyGrid_(party);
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

    htmlBody += `<table style="width: 100%; border-collapse: collapse; font-family: Arial, sans-serif; font-size: 14px; margin-top: 10px;">
      <thead><tr style="background-color: #f2f2f2;"><th style="padding: 10px; border: 1px solid #ddd; text-align: left;">Title</th><th style="padding: 10px; border: 1px solid #ddd; text-align: left;">Result</th></tr></thead>
      <tbody>
        <tr><td style="padding: 10px; border: 1px solid #ddd;">Total Days</td><td style="padding: 10px; border: 1px solid #ddd;">${totalDays}</td></tr>
        <tr><td style="padding: 10px; border: 1px solid #ddd;">Total Actual Interest Amount</td><td style="padding: 10px; border: 1px solid #ddd;">${interestAmount}</td></tr>
      </tbody></table><br><strong>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</strong>`;

    const email = party[2] || (getAllActiveManagerEmails_()[0] || "");
    const recip = resolveProfitMailRecipients_(email);
    const threads = GmailApp.search(
    `subject:"Interest Earnings Report" to:${recip.to} from:me in:sent`,
    );

    if (threads.length > 0) {
      replyMail(threads[0].getMessages(), recip.to, htmlBody, null, recip.cc, { consentTargetEmail: email, forceReplyToGroup: true }, recip.cc ? null : false, recip.replyTo);
    } else {
      sendMail(
      "Interest Earnings Report",
      recip.to,
      htmlBody,
      null,
      recip.cc,
      recip.cc ? null : false,
      recip.replyTo,
      { consentTargetEmail: email, forceReplyToGroup: true },
      );
    }
  }

  const nextRow = lastNonEmptyRow !== -1 ? monthRows[lastNonEmptyRow + 1] : null;
  if (
  !rangeData ||
  !rangeData[6] ||
  (Number(rangeData[6]) >= 20 && (!nextRow || !nextRow[8]))
  ) {
    party[9] = "Closed";
    if (!String(party[1]).toLowerCase().startsWith("closed ")) {
      party[1] = "Closed " + party[1];
    }
  }
  writeFinTabRows_(FIN_TABS.PARTIES, partiesRows);
  return party[1];
}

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
    const cached = CacheService.getScriptCache().get(cacheKey) || CacheService.getUserCache().get(cacheKey);
    if (cached) return cached;
  } catch (e) {}
  const formatter = new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: "INR",
    minimumFractionDigits: 0,
    maximumFractionDigits: 2,
  });

  const usersData = getAllUserNameEmailPairs();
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

  readDecryptedFinTab_(FIN_TABS.PARTIES).rows.forEach((p) => {
    const name = String(p[1] || "").trim();
    if (!name) return;
    const owner = String(p[2] || "").trim();
    const isClosed = String(p[9] || "").toLowerCase() === "closed" || name.toLowerCase().includes("closed");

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

    const mRows = getPartyLedgerRows_(p[0]);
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
    const firstSheetName = data[0].sheetName;
    let initialSheetData = null;
    try {
      const rawFirst = getSheetData(firstSheetName, filterData.sessionToken);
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
function getSheetData(sheetName, authToken) {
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
  const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
  const isUser = !isPrivileged;

  const buildUserMaps = () => {
    const userPairs = getAllUserNameEmailPairs();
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
    return getOrComputeSummary("goldData_" + targetEmail, () => {
      const { userMap, nameToEmailMap } = buildUserMaps();
      let goldSheet = getGoldSheet();
      let goldValues = goldSheet ? goldSheet.getDataRange().getValues() : [];
      if (!goldValues || goldValues.length <= 1) {
        _cache.goldSheet = null;
        _cache.goldCandidateWorkbooks = null;
        goldSheet = getGoldSheet();
        goldValues = goldSheet ? goldSheet.getDataRange().getValues() : [];
      }
      const liveData = JSON.parse(getCachedGoldLivePrice() || "[]");

      const filtered = goldValues.reduce((result, rawRow, i) => {
        if (i === 0) {
          result.push([...rawRow, "Row#"]);
          return result;
        }

        const row = rawRow.map((cell, cIdx) => {
          if (cell instanceof Date) return cIdx === 1 ? formatDateIST(cell, "MM/dd/yyyy") : cell;
          const s = String(cell !== undefined && cell !== null ? cell : "").trim();
          return s.startsWith("ENC_") ? decryptValue(s) : cell;
        });

        const rowOwnerRaw = String(row[3] || "").trim();
        const emailMatch = rowOwnerRaw.match(/\(([^)]+@[^)]+)\)/);
        const rowOwnerEmail = (emailMatch ? emailMatch[1] : (rowOwnerRaw.includes("@") ? rowOwnerRaw : "")).toLowerCase().trim();
        let resolvedName = userMap[rowOwnerEmail] || userMap[rowOwnerRaw.toLowerCase()] || rowOwnerRaw;
        let resolvedEmail = rowOwnerEmail || nameToEmailMap[String(resolvedName || "").toLowerCase()] || "";
        if (!resolvedEmail && rowOwnerRaw) {
          const matchedOwner = findUserRowByIdentifier(rowOwnerRaw);
          if (matchedOwner && matchedOwner.row) {
            resolvedName = String(matchedOwner.row[matchedOwner.cols.nameCol] || resolvedName).split("(")[0].trim();
            resolvedEmail = extractCleanEmail(matchedOwner.row[matchedOwner.cols.emailCol]) || resolvedEmail;
          }
        }

        if (!canCallerAccessRecord(resolvedEmail || rowOwnerRaw, targetEmail)) {
          return result;
        }

        row[3] = resolvedEmail ? `${resolvedName} (${resolvedEmail})` : resolvedName;
        result.push([...row, i + 1]);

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
    });
  }

  if (lower.includes("auction")) {
    return getOrComputeSummary("auction_v3_" + lower + "_" + targetEmail, () => {
      if (lower.includes("non-auction")) {
        const naMatrix = buildNonAuctionMatrix_();
        if (!isUser || !targetEmail || !naMatrix || naMatrix.length === 0) {
          return JSON.stringify(naMatrix);
        }
        const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows;
        const keepCols = [0];
        for (let col = 1; col < naMatrix[0].length; col++) {
          const targetOrg = normalizeOrganiserName_(naMatrix[0][col]);
          const hasAccess = partiesRows.some((p) => normalizeOrganiserName_(p[1]) === targetOrg && String(p[7] || "").toUpperCase() === "FALSE" && canCallerAccessRecord(p[2], targetEmail));
          if (hasAccess) keepCols.push(col);
        }
        return JSON.stringify(naMatrix.map((row) => keepCols.map((c) => row[c])));
      }
      const { nameToEmailMap } = isUser ? buildUserMaps() : { nameToEmailMap: {} };
      const data = buildChitOverviewMatrix_().values;
      if (!isUser || !targetEmail || !data || data.length === 0) {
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

  return getOrComputeSummary("sheetData_" + lower + "_" + targetEmail, () => {
    const party = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.find((p) => String(p[1] || "").trim().toLowerCase() === lower);
    if (!party) return "[]";

    const sheetOwnerRaw = String(party[2] || "").trim().toLowerCase();
    if (!canCallerAccessRecord(sheetOwnerRaw, targetEmail)) {
      return "[]";
    }

    const { grid } = buildVirtualPartyGrid_(party);
    const { userMap } = buildUserMaps();
    grid[18][6] = grid[0][1];
    grid[0][1] = userMap[grid[0][1]] || grid[0][1];

    return JSON.stringify(grid);
  });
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
    return "Error - Invalid or protected sheet.";
  }

  return withScriptLock(() => {
    const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.map((r) => r.slice());
    const party = partiesRows.find((p) => String(p[1] || "").trim().toLowerCase() === cleanName.toLowerCase());
    if (!party) return "Error - Sheet not found";
    const sheetOwnerRaw = String(party[2] || "").trim();
    if (!canCallerAccessRecord(sheetOwnerRaw, session.email)) {
      return "Error - Unauthorized to edit this sheet.";
    }

    if ("owner" in inputData && session.roleLower === "manager") {
      party[2] = sanitizeSheetInput(inputData.owner);
    }
    if ("interesttype" in inputData) party[6] = sanitizeSheetInput(inputData.interesttype);
    if ("chitcommissionpercentage" in inputData) party[8] = Number(inputData.chitcommissionpercentage) || 0;

    const targetOrg = normalizeOrganiserName_(cleanName);
    const hasLiving = "livingarea" in inputData;
    const hasContact = "contactnumber" in inputData;
    const hasEmail = "email" in inputData;
    const hasComm = "chitcommissionpercentage" in inputData;
    if (String(party[7] || "").toUpperCase() === "FALSE" && (hasContact || hasEmail || hasComm)) {
      return "Error - For Non-Auction Chits, please edit Commission %, Contact Number, and Email in Non-Auction Chit Summary.";
    }
    const cleanLiving = hasLiving ? sanitizeSheetInput(String(inputData.livingarea || "").trim()) : "";
    const cleanContact = hasContact ? String(inputData.contactnumber || "").trim() : "";
    const cleanEmailVal = hasEmail ? sanitizeSheetInput(String(inputData.email || "").trim().toLowerCase()) : "";
    const cleanComm = hasComm ? (Number(inputData.chitcommissionpercentage) || 0) : 0;

    if (hasLiving) party[3] = cleanLiving;
    if (hasContact) party[4] = cleanContact;
    if (hasEmail) party[5] = cleanEmailVal;
    if (hasComm) party[8] = cleanComm;

    if ((hasLiving || hasContact || hasEmail || (hasComm && String(party[7] || "").toUpperCase() === "FALSE")) && targetOrg) {
      partiesRows.forEach((p) => {
        if (normalizeOrganiserName_(p[1]) === targetOrg) {
          if (hasLiving) p[3] = cleanLiving;
          if (hasContact) p[4] = cleanContact;
          if (hasEmail) p[5] = cleanEmailVal;
          if (hasComm && String(party[7] || "").toUpperCase() === "FALSE" && String(p[7] || "").toUpperCase() === "FALSE") {
            p[8] = cleanComm;
          }
        }
      });
    }

    writeFinTabRows_(FIN_TABS.PARTIES, partiesRows);

    if (hasComm || hasContact || hasEmail) {
      enqueueAsyncAppDetailNotification({ type: "refreshChitOverview" });
    }

    return "Success - Data updated successfully";
  });
}

/**
* Applies monthly interest and chit row edits in MonthlyLedger and recalculates balances.
*/
function applySheetRowEdit(partyRow, data) {
  const partyId = String(partyRow[0]);
  const allLedger = readDecryptedFinTab_(FIN_TABS.LEDGER).rows.map((r) => r.slice());
  const partyMonths = getPartyLedgerRows_(partyId).slice().sort((a, b) => {
    const idxA = monthNames.findIndex((m) => m.toLowerCase() === String(a[2] || "").trim().toLowerCase());
    const idxB = monthNames.findIndex((m) => m.toLowerCase() === String(b[2] || "").trim().toLowerCase());
    return (idxA === -1 ? 99 : idxA) - (idxB === -1 ? 99 : idxB);
  });
  const yearStr = String((partyMonths[0] && partyMonths[0][1]) || (typeof date !== "undefined" ? date : new Date()).getFullYear());

  let foundRow = false;
  let chitTerm = data[7];
  let isInterestClosed = false;

  const targetMonth = (data[0] && monthNames.some(m => m.toLowerCase() === String(data[0]).trim().toLowerCase()))
    ? monthNames.find(m => m.toLowerCase() === String(data[0]).trim().toLowerCase())
    : monthNames[new Date().getMonth()];

  const isOverridden = data[12] === true || data[12] === "true";
  const isRestoreFormula = data[12] === "restore_formula";

  for (let rowIndex = 0; rowIndex < partyMonths.length; rowIndex++) {
    const row = partyMonths[rowIndex];
    const isPrevRowEmpty = rowIndex > 0 && !partyMonths[rowIndex - 1][3] && finNumOrBlank_(partyMonths[rowIndex - 1][4]) === "";

    if (String(row[2] || "").trim().toLowerCase() === targetMonth.toLowerCase() || foundRow) {
      let txFormatted = "";
      if (data[1]) {
        const d = new Date(Date.parse(data[1]));
        txFormatted = !isNaN(d.getTime()) ? Utilities.formatDate(d, "Asia/Kolkata", "yyyy-MM-dd") : String(data[1]);
      }
      row[3] = txFormatted;
      row[4] = data[2] !== undefined && data[2] !== "" ? data[2] : "";
      row[5] = data[3] !== undefined && data[3] !== "" ? data[3] : "";

      if (chitTerm) {
        row[9] = chitTerm++;
        if (chitTerm > 20) chitTerm = 1;
      } else {
        row[9] = "";
      }

      row[10] = row[9] ? (data[8] || "") : "";
      row[11] = !foundRow && row[9] ? (data[9] !== undefined ? data[9] : "") : (!row[9] ? "" : row[11]);

      const isJan = rowIndex === 0;
      if (!foundRow) {
        if (isRestoreFormula && !isJan) {
          row[13] = "FALSE";
        } else if (isOverridden) {
          row[13] = "TRUE";
          row[7] = (data[5] !== undefined && data[5] !== "") ? Number(data[5]) : "";
        } else if (isJan || isPrevRowEmpty) {
          row[13] = "TRUE";
          row[7] = (data[5] !== undefined && data[5] !== "") ? Number(data[5]) : "";
        }

        if (data[6] !== undefined && data[6] !== "" && data[6] !== null) {
          row[8] = Number(data[6]);
        } else if (!foundRow && (data[6] === "" || data[6] === null)) {
          row[8] = "";
        }
      }

      if (!foundRow) {
        const hasPrincipalClosed = row[8] !== "" && row[4] !== "" && Number(row[4]) > 0 && Number(row[8]) >= Number(row[4]);
        const isClearedRow = !row[3] && row[4] === "" && row[5] === "" && !row[9] && !row[10] && row[11] === "";
        isInterestClosed = hasPrincipalClosed || isClearedRow;
      } else if (foundRow && isInterestClosed) {
        row[3] = "";
        row[4] = "";
        row[5] = "";
      }

      foundRow = true;
    }
  }

  const { rows: recalculated } = recalcPartyLedger_(partyRow, partyMonths);
  const otherRows = allLedger.filter((r) => !(String(r[0]) === partyId && String(r[1]) === yearStr));
  writeFinTabRows_(FIN_TABS.LEDGER, [...otherRows, ...recalculated]);

  return isInterestClosed;
}

/**
* Saves edited monthly interest/chit data on an authorized finance party under script lock.
*/
function saveEditedData(sheetName, rowData, authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ message: "Error - Unauthorized: Valid session required." });

  const cleanSheetName = String(sheetName || "").trim();
  if (!cleanSheetName || SYSTEM_SHEET_NAMES.includes(cleanSheetName.toLowerCase())) {
    return JSON.stringify({ message: "Error - Invalid or protected sheet." });
  }

  const data = JSON.parse(rowData);

  try {
    return withScriptLock(() => {
      const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.map((r) => r.slice());
      const party = partiesRows.find((p) => String(p[1] || "").trim().toLowerCase() === cleanSheetName.toLowerCase());
      if (!party) {
        return JSON.stringify({ message: "Error - Sheet '" + cleanSheetName + "' not found" });
      }
      if (!canCallerAccessRecord(String(party[2] || "").trim(), session.email)) {
        return JSON.stringify({ message: "Error - Unauthorized to edit this sheet." });
      }

      const hasInterest = Boolean(data[2] && data[3]);
      if (hasInterest && data[13]) {
        party[6] = sanitizeSheetInput(String(data[13]).trim());
        writeFinTabRows_(FIN_TABS.PARTIES, partiesRows);
      } else if (!hasInterest && (!data[2] && !data[3])) {
        party[6] = "";
        writeFinTabRows_(FIN_TABS.PARTIES, partiesRows);
      }
      const hasChit = Boolean(data[7] || data[8]);
      if (!hasChit && (party[7] !== "" || party[8] !== "")) {
        party[7] = "";
        party[8] = "";
        writeFinTabRows_(FIN_TABS.PARTIES, partiesRows);
      }

      const editedTerm = Number(data[7]);
      const editedAmt = (data[9] !== undefined && data[9] !== "" && !isNaN(Number(data[9]))) ? Number(data[9]) : "";
      if (String(party[7] || "").toUpperCase() === "FALSE" && editedTerm >= 1 && editedTerm <= 20 && editedAmt !== "") {
        const targetOrg = normalizeOrganiserName_(party[1]);
        const targetVal = Number(data[8]) || 0;
        const nonAucRows = readDecryptedFinTab_(FIN_TABS.NON_AUCTION).rows;
        const orgMatches = nonAucRows.filter((r) => normalizeOrganiserName_(r[0]) === targetOrg);
        const naRow = (orgMatches.length > 1 && targetVal > 0)
          ? (orgMatches.find((r) => Number(r[1]) === targetVal) || orgMatches[0])
          : orgMatches[0];
        if (naRow) {
          const expectedAmt = naRow[2 + (editedTerm - 1)];
          if (expectedAmt !== "" && expectedAmt !== undefined && expectedAmt !== null && Number(expectedAmt) !== Number(editedAmt)) {
            const msg = "Chit Amount does not match Non-Auction Chit Summary (₹" + expectedAmt + "). Please update it in Non-Auction Chit Summary.";
            return JSON.stringify({
              message: "Error - " + msg,
              fieldError: { field: "chitAmount", msg: msg }
            });
          }
        }
      }

      const isInterestClosed = applySheetRowEdit(party, data);
      if (isInterestClosed) sendMailToCloseSheets(party[1]);

      if (editedTerm >= 1 && editedTerm <= 20) {
        const chitRows = readDecryptedFinTab_(FIN_TABS.CHIT).rows.map((r) => r.slice());
        const cRow = chitRows.find((r) => String(r[0] || "") === String(party[0]) || String(r[1] || "").trim().toLowerCase() === cleanSheetName.toLowerCase());
        if (cRow) {
          while (cRow.length < 23) cRow.push("");
          cRow[3 + (editedTerm - 1)] = editedAmt;
          writeFinTabRows_(FIN_TABS.CHIT, chitRows);
        }
      }

      return JSON.stringify({
        message: "Success - Data saved successfully",
        sheetData: getSheetData(cleanSheetName, authToken),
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
    if (!session) return "Error - Unauthorized: Admin or Manager session required.";

    return withScriptLock(() => {
      const col = Number(payload.sheetCol);
      if (!col || col < 2) return "Error - Invalid column index";

      const chitRows = readDecryptedFinTab_(FIN_TABS.CHIT).rows.map((r) => r.slice());
      const chitIdx = col - 2;
      if (chitIdx < 0 || chitIdx >= chitRows.length) return "Error - Invalid column index";
      while (chitRows[chitIdx].length < 23) chitRows[chitIdx].push("");

      const partyId = String(chitRows[chitIdx][0] || "").trim();
      const sheetName = String(chitRows[chitIdx][1] || "").trim();
      const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows;
      const party = partiesRows.find((p) => (partyId && String(p[0] || "") === partyId) || String(p[1] || "").trim().toLowerCase() === sheetName.toLowerCase());

      const ov = buildChitOverviewMatrix_();
      const updatedTerms = new Map();
      if (Array.isArray(payload.cellUpdates)) {
        payload.cellUpdates.forEach((u) => {
          const r = Number(u.row);
          if (r >= 8 && r <= 27) {
            const bg = String((ov.backgrounds[r - 1] && ov.backgrounds[r - 1][col - 1]) || "").toLowerCase();
            if (bg === "#ee82ee") return;
            const term = r - 7;
            const val = Number(u.value) || 0;
            chitRows[chitIdx][3 + (term - 1)] = val;
            updatedTerms.set(term, val);
          }
        });
      }

      writeFinTabRows_(FIN_TABS.CHIT, chitRows);

      if (updatedTerms.size > 0 && party) {
        const pid = String(party[0]);
        const allLedger = readDecryptedFinTab_(FIN_TABS.LEDGER).rows.map((r) => r.slice());
        const partyLedger = allLedger.filter((lr) => String(lr[0]) === pid);
        let ledgerChanged = false;
        partyLedger.forEach((lr) => {
          const term = Number(lr[9]);
          if (updatedTerms.has(term)) {
            lr[11] = updatedTerms.get(term);
            ledgerChanged = true;
          }
        });
        if (ledgerChanged) {
          const { rows: recalcRows } = recalcPartyLedger_(party, partyLedger);
          const otherLedger = allLedger.filter((lr) => String(lr[0]) !== pid);
          writeFinTabRows_(FIN_TABS.LEDGER, [...otherLedger, ...recalcRows]);
        }

        if (String(party[7] || "").toUpperCase() === "FALSE") {
          const targetOrg = normalizeOrganiserName_(party[1]);
          const nonAucRows = readDecryptedFinTab_(FIN_TABS.NON_AUCTION).rows.map((r) => r.slice());
          const naRow = nonAucRows.find((r) => normalizeOrganiserName_(r[0]) === targetOrg);
          if (naRow) {
            while (naRow.length < 22) naRow.push("");
            updatedTerms.forEach((val, term) => {
              naRow[2 + (term - 1)] = val;
            });
            writeFinTabRows_(FIN_TABS.NON_AUCTION, nonAucRows);
          }
        }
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
    return "Error - Invalid organiser or sheet name.";
  }
  const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
  const ownerName = isPrivileged ? sanitizeSheetInput(newSheetData.owner || session.email) : session.email;
  const transactionDate = new Date(newSheetData.date);

  try {
    return withScriptLock(() => {
      const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.map((r) => r.slice());
      const targetOrg = normalizeOrganiserName_(organiserName);
      const matchingParties = partiesRows.filter(
        (p) => normalizeOrganiserName_(p[1]) === targetOrg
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
      const commPct = ("chitDetails" in newSheetData) ? (Number(newSheetData.chitDetails.chitcommissionpercentage) || 0) : "";

      const newPartyRow = [
        newPartyId,
        newSheetName,
        ownerName,
        livingArea,
        resolvedContact,
        resolvedEmail,
        interestType,
        isAuctionStr,
        commPct,
        "Active",
        "",
        "FALSE"
      ];
      partiesRows.push(newPartyRow);
      partiesRows.sort((a, b) => String(a[1] || "").localeCompare(String(b[1] || "")));
      writeFinTabRows_(FIN_TABS.PARTIES, partiesRows);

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
          newPartyId, String(yearNum), monthNames[i], tx, princ, rate, "", prevBal, "", cTerm, cType, "", "", isManual
        ]);
      }

      const { rows: calcLedger } = recalcPartyLedger_(newPartyRow, newLedgerRows);
      const existingLedger = readDecryptedFinTab_(FIN_TABS.LEDGER).rows.map((r) => r.slice());
      writeFinTabRows_(FIN_TABS.LEDGER, [...existingLedger, ...calcLedger]);

      if ("chitDetails" in newSheetData && "chitTermAmount" in newSheetData.chitDetails) {
        const nonAucRows = readDecryptedFinTab_(FIN_TABS.NON_AUCTION).rows.map((r) => r.slice());
        const chitValues = newSheetData.chitDetails.chitTermAmount || [];
        const paddedTerms = Array.from({ length: 20 }, (_, idx) => chitValues[idx] !== undefined ? chitValues[idx] : "");
        const targetChitVal = Number(newSheetData.chitDetails.chittype) || 0;
        const existingIdx = nonAucRows.findIndex((r) => normalizeOrganiserName_(r[0]) === targetOrg && (targetChitVal <= 0 || Number(r[1]) === targetChitVal));
        if (existingIdx === -1) {
          nonAucRows.unshift([
            organiserName,
            newSheetData.chitDetails.chittype,
            ...paddedTerms
          ]);
        } else {
          nonAucRows[existingIdx][1] = newSheetData.chitDetails.chittype;
          for (let t = 0; t < 20; t++) nonAucRows[existingIdx][2 + t] = paddedTerms[t];
        }
        writeFinTabRows_(FIN_TABS.NON_AUCTION, nonAucRows);
      }

      if ("chitDetails" in newSheetData) {
        refreshChitOverview();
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
* Updates non-auction chit overview monthly terms for privileged administrators/managers.
*/
function updateNonAuctionChit(data) {
  try {
    const payload = JSON.parse(data);
    const session = requireAuthSession(payload, { requirePrivileged: true });
    if (!session) return "Error - Unauthorized: Admin or Manager session required.";

    return withScriptLock(() => {
      const col = Number(payload.sheetCol);
      if (!col || col < 2) return "Error - Invalid column index";

      const nonAucRows = readDecryptedFinTab_(FIN_TABS.NON_AUCTION).rows.map((r) => r.slice());
      const rowIdx = col - 2;
      if (rowIdx < 0 || rowIdx >= nonAucRows.length) return "Error - Invalid column index";
      const targetRow = nonAucRows[rowIdx];
      while (targetRow.length < 22) targetRow.push("");

      const organiserName = String(targetRow[0] || "").trim();
      const targetOrg = normalizeOrganiserName_(organiserName);
      const currentChitVal = Number(targetRow[1]) || 0;
      const hasChitValue = "chitValue" in payload && payload.chitValue !== undefined;
      if (hasChitValue) {
        const nextChitVal = Number(payload.chitValue) || 0;
        const duplicateExists = nonAucRows.some((r, idx) => idx !== rowIdx && normalizeOrganiserName_(r[0]) === targetOrg && Number(r[1]) === nextChitVal);
        if (duplicateExists) {
          return "Error - A Non-Auction Chit with this Organiser and Chit Value already exists.";
        }
        targetRow[1] = nextChitVal;
      }

      const updatedTerms = new Map();
      if (Array.isArray(payload.cellUpdates)) {
        payload.cellUpdates.forEach((u) => {
          const r = Number(u.row);
          if (r >= 6 && r <= 25) {
            const term = r - 5;
            const val = Number(u.value) || 0;
            targetRow[2 + (term - 1)] = val;
            updatedTerms.set(term, val);
          }
        });
      }
      writeFinTabRows_(FIN_TABS.NON_AUCTION, nonAucRows);

      const hasComm = "commissionPercentage" in payload && payload.commissionPercentage !== undefined;
      const hasContact = "contactNumber" in payload && payload.contactNumber !== undefined;
      const hasEmail = "email" in payload && payload.email !== undefined;
      const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.map((r) => r.slice());
      const allLedgerSnapshot = readDecryptedFinTab_(FIN_TABS.LEDGER).rows;
      const sameOrgColCount = nonAucRows.filter((r) => normalizeOrganiserName_(r[0]) === targetOrg).length;
      const partyChitValMap = new Map();
      allLedgerSnapshot.forEach((lr) => {
        const pid = String(lr[0] || "");
        if (pid && !partyChitValMap.has(pid) && lr[10] !== "" && !isNaN(Number(lr[10]))) {
          partyChitValMap.set(pid, Number(lr[10]));
        }
      });
      let partiesChanged = false;
      const matchingNonAuctionParties = [];

      if (targetOrg) {
        partiesRows.forEach((p) => {
          if (normalizeOrganiserName_(p[1]) !== targetOrg) return;
          if (hasContact) { p[4] = String(payload.contactNumber || "").trim(); partiesChanged = true; }
          if (hasEmail) { p[5] = sanitizeSheetInput(String(payload.email || "").trim().toLowerCase()); partiesChanged = true; }
          if (String(p[7] || "").toUpperCase() === "FALSE") {
            const pid = String(p[0] || "");
            const pVal = partyChitValMap.get(pid);
            const matchesChitVal = (sameOrgColCount <= 1 || currentChitVal <= 0 || pVal === undefined || Number(pVal) === currentChitVal);
            if (!matchesChitVal) return;
            if (hasComm) { p[8] = Number(payload.commissionPercentage) || 0; partiesChanged = true; }
            if (String(p[9] || "").toLowerCase() !== "closed") matchingNonAuctionParties.push(p);
          }
        });
      }
      if (partiesChanged) writeFinTabRows_(FIN_TABS.PARTIES, partiesRows);

      if ((hasChitValue || updatedTerms.size > 0) && matchingNonAuctionParties.length > 0) {
        const chitRows = readDecryptedFinTab_(FIN_TABS.CHIT).rows.map((r) => r.slice());
        let chitChanged = false;
        matchingNonAuctionParties.forEach((p) => {
          const cRow = chitRows.find((r) => String(r[0] || "") === String(p[0]) || String(r[1] || "").trim().toLowerCase() === String(p[1] || "").trim().toLowerCase());
          if (cRow) {
            while (cRow.length < 23) cRow.push("");
            if (hasChitValue) { cRow[2] = Number(payload.chitValue) || 0; chitChanged = true; }
            updatedTerms.forEach((val, term) => { cRow[3 + (term - 1)] = val; chitChanged = true; });
          }
        });
        if (chitChanged) writeFinTabRows_(FIN_TABS.CHIT, chitRows);

        if (updatedTerms.size > 0) {
          let allLedger = readDecryptedFinTab_(FIN_TABS.LEDGER).rows.map((r) => r.slice());
          let anyLedgerChanged = false;
          matchingNonAuctionParties.forEach((p) => {
            const pid = String(p[0]);
            const partyLedger = allLedger.filter((lr) => String(lr[0]) === pid);
            let pChanged = false;
            partyLedger.forEach((lr) => {
              const term = Number(lr[9]);
              if (updatedTerms.has(term)) {
                lr[11] = updatedTerms.get(term);
                pChanged = true;
              }
            });
            if (pChanged) {
              const { rows: recalcRows } = recalcPartyLedger_(p, partyLedger);
              allLedger = [...allLedger.filter((lr) => String(lr[0]) !== pid), ...recalcRows];
              anyLedgerChanged = true;
            }
          });
          if (anyLedgerChanged) writeFinTabRows_(FIN_TABS.LEDGER, allLedger);
        }
      }

      return "Success - Non-auction chit updated successfully";
    });
  } catch (e) {
    return "Error - Failed to update non-auction chit: " + e;
  }
}

/**
* Returns non-auction chit term amounts matching columnName and chit value.
*/
function getChitTermAmount(columnName, value, authToken, isInternal = false) {
  if (!isInternal) {
    const session = requireAuthSession(authToken);
    if (!session) return JSON.stringify("Error - Unauthorized");
  }

  const data = buildNonAuctionMatrix_();
  const headerRows = data.slice(0, 5);
  let colIndex = -1;

  for (let col = 0; col < headerRows[0].length; col++) {
    if (
    headerRows[0][col].toString().toLowerCase().trim() == String(columnName || "").toLowerCase().trim() &&
    Number(headerRows[1][col]) == Number(value)
    ) {
      colIndex = col;
      break;
    }
  }

  if (colIndex === -1) return JSON.stringify("Error - No match found");
  return JSON.stringify(data.slice(6).map((row) => row[colIndex]));
}

/**
* Marks a finance party as closed on closedDate and triggers profit summary email.
*/
function approveSheet(closedDate, sheetName, authToken) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return JSON.stringify("Error - Unauthorized: Valid session required.");
    const cleanSheetName = String(sheetName || "").trim();
    if (!cleanSheetName || SYSTEM_SHEET_NAMES.includes(cleanSheetName.toLowerCase())) {
      return JSON.stringify("Error - Invalid or protected sheet.");
    }

    return withScriptLock(() => {
      const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.map((r) => r.slice());
      const party = partiesRows.find((p) => String(p[1] || "").trim().toLowerCase() === cleanSheetName.toLowerCase());
      if (!party) return JSON.stringify("Error - Sheet not found.");
      if (!canCallerAccessRecord(String(party[2] || "").trim(), session.email)) {
        return JSON.stringify("Error - Unauthorized to close this sheet.");
      }

      const dateObj = new Date(closedDate);
      const formattedDate = new Intl.DateTimeFormat("en-US", {
        month: "short",
        day: "numeric",
        year: "numeric",
      }).format(dateObj);

      party[10] = formattedDate;
      party[11] = "TRUE";
      writeFinTabRows_(FIN_TABS.PARTIES, partiesRows);

      return JSON.stringify({
        message: "Success - Approve successful",
        sheetName: sendInterestProfitMail(party[1]),
      });
    });
  } catch (e) {
    return JSON.stringify("Error - The following error occurred when approving the sheet: " + e);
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
  return getOrComputeSummary(cacheKey, () => computeAllActiveChitsDetails(targetEmail));
}

/**
* Computes active chit metadata and ending dates scoped to targetEmail.
*/
function computeAllActiveChitsDetails(clientEmail) {
  const targetEmail = String(
  clientEmail ||
  getLoggedInUserEmail() ||
  PropertiesService.getUserProperties().getProperty("activeUserEmail") ||
  ""
  ).trim().toLowerCase();
  const isPrivileged = isPrivilegedUserRole(targetEmail);
  const isUser = !isPrivileged;
  const targetRow = date.getMonth() + 3;
  const usersSheetValues = getAllUserNameEmailPairs();
  const activeChits = [];

  const ovRows = readDecryptedFinTab_(FIN_TABS.CHIT).rows;
  readDecryptedFinTab_(FIN_TABS.PARTIES).rows
  .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
  .forEach((p) => {
    const { grid: block } = buildVirtualPartyGrid_(p);
    const row1 = block[0];
    const targetRowValues = block[targetRow - 1];

    const ownerEmail = row1[1];
    if (isUser && ownerEmail !== getLoggedInUserEmail()) return;

    const chitTermThisMonth = Number(targetRowValues[7]) || 0;
    if (chitTermThisMonth > 0) {
      const remainingTerms = 20 - chitTermThisMonth;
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
        remainingTerms: remainingTerms,
        endsThisYear: endsThisYear,
        endsSooner: endsSooner,
        endYear: endDate.getFullYear(),
      });
    }
  });

  return JSON.stringify(activeChits);
}

/**
* Deletes an authorized finance sheet permanently and sends an audit snapshot to management group.
*/
function deleteFinanceSheet(sheetName, authToken) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return "Error - Unauthorized: Valid session required.";
    if (!sheetName || typeof sheetName !== "string") {
      return "Error - Invalid sheet name provided.";
    }
    const cleanSheetName = sheetName.trim();
    const cleanLower = cleanSheetName.toLowerCase();
    if (SYSTEM_SHEET_NAMES.includes(cleanLower) || ["parties", "monthlyledger", "chitoverview", "nonauctionchits"].includes(cleanLower)) {
      return "Error - Protected or system sheet cannot be deleted.";
    }

    return withScriptLock(() => {
      const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.map((r) => r.slice());
      const pIdx = partiesRows.findIndex((p) => String(p[1] || "").trim().toLowerCase() === cleanLower);
      if (pIdx === -1) {
        return "Error - Sheet '" + cleanSheetName + "' not found.";
      }
      const party = partiesRows[pIdx];
      const ownerRaw = String(party[2] || "").trim();
      if (!canCallerAccessRecord(ownerRaw, session.email)) {
        return "Error - Unauthorized: You do not have permission to delete this sheet.";
      }

      let tableHtml = "";
      let textFormulaBackup = "";
      let rowCount = 0;
      let colCount = 0;

      try {
        const { grid } = buildVirtualPartyGrid_(party);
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
                <table style="width: 100%; border-collapse: collapse; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; min-width: 500px;">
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
      writeFinTabRows_(FIN_TABS.PARTIES, partiesRows);

      const remainingLedger = readDecryptedFinTab_(FIN_TABS.LEDGER).rows.filter((lr) => String(lr[0]) !== partyId);
      writeFinTabRows_(FIN_TABS.LEDGER, remainingLedger);

      const remainingChit = readDecryptedFinTab_(FIN_TABS.CHIT).rows.filter((cr) => String(cr[0]) !== partyId && String(cr[1] || "").trim().toLowerCase() !== cleanLower);
      writeFinTabRows_(FIN_TABS.CHIT, remainingChit);

      const senderEmail = session.email;
      const senderName = session.name || getUserNameByEmail(senderEmail) || "User";
      const formattedDate = formatDateIST(new Date(), "MMM d, yyyy h:mm a");

      const emailSubject = "Finance Sheet Deleted Alert";
      const emailBody = `
        <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; max-width: 800px; margin: 0 auto; padding: 24px; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; color: #1e293b;">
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
          <p style="font-size: 12px; color: #94a3b8; margin-top: 24px; border-top: 1px solid #f1f5f9; padding-top: 12px;">
            This is an automated security audit notification generated by ${escapeHtml(getDynamicAppTitle())}.
          </p>
        </div>
      `;

      try {
        const ownerIdentifier = String(party[2] || "").trim() || senderEmail;
        const recip = resolveProfitMailRecipients_(ownerIdentifier);
        if (recip && recip.to) {
          sendMailAsync_(emailSubject, recip.to, emailBody, recip.cc, recip.cc ? null : false, recip.replyTo, { consentTargetEmail: ownerIdentifier, forceReplyToGroup: true });
        }
      } catch (mailErr) {}

      return "Success - Sheet '" + cleanSheetName + "' was deleted successfully.";
    });
  } catch (err) {
    return "Error - Failed to delete sheet: " + (err.message || err);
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
    tryOpenUrl(getDynamicGoldTransactionsSpreadsheetUrl());
    tryOpenUrl(getDynamicGoldSpreadsheetUrl());
    const props = PropertiesService.getScriptProperties();
    ["GOLD_TRANSACTIONS_SPREADSHEET_URL", "GOLD_SPREADSHEET_URL", "LIVE_GOLD_SPREADSHEET_URL"].forEach((k) => {
      tryOpenUrl(props.getProperty(k));
    });
  } catch (eCfg) {}

  try { addWb(SpreadsheetApp.getActiveSpreadsheet()); } catch (eAct) {}
  try { addWb(getSpreadsheet()); } catch (eFin) {}
  try { addWb(getUsersWorkbook()); } catch (eUsr) {}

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
function getGoldWorkbook() {
  if (_cache.goldWorkbook) return _cache.goldWorkbook;
  try {
    const goldUrl = getDynamicGoldSpreadsheetUrl() || getDynamicGoldTransactionsSpreadsheetUrl() || PropertiesService.getScriptProperties().getProperty("GOLD_SPREADSHEET_URL");
    if (goldUrl && String(goldUrl).trim()) return (_cache.goldWorkbook = SpreadsheetApp.openByUrl(String(goldUrl).trim()));
  } catch (e) {}
  const driveGoldWb = openWorkbookViaCacheOrDrive("wb_url_gold", ["FTH - Gold, Silver & GMP", "FTH - Gold & Silver", "FTH - Gold", "FM - Gold & Silver", "FM - Gold"], null);
  if (driveGoldWb) return (_cache.goldWorkbook = driveGoldWb);
  throw new Error("Unable to open Gold & Silver workbook");
}

/**
* Returns the Gold Transactions sheet prioritizing the App Details / App Data workbook first.
*/
function getGoldSheet() {
  if (_cache.goldSheet) return _cache.goldSheet;
  try {
    const cachedLoc = CacheService.getScriptCache().get("gold_sheet_loc");
    if (cachedLoc) {
      const parsed = JSON.parse(cachedLoc);
      if (parsed && parsed.url && parsed.sheetName) {
        const wb = SpreadsheetApp.openByUrl(parsed.url);
        const sh = wb ? wb.getSheetByName(parsed.sheetName) : null;
        if (sh && sh.getLastRow() > 1) return (_cache.goldSheet = sh);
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
  try { pushWb(getAppDetailsWorkbook()); } catch (e0) {}
  try { pushWb(getBaseAppDataWorkbook()); } catch (e1) {}
  try { pushWb(getUsersWorkbook()); } catch (e2) {}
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
        return (_cache.goldSheet = matched);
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
          return (_cache.goldSheet = sh);
        }
        if (!emptyMatch) emptyMatch = sh;
      }
    }
  }

  _cache.goldSheet = emptyMatch;
  return emptyMatch;
}

const CEREMONIAL_SHEET_NAME = "Transactions";

/**
* Returns the workbook hosting encrypted ceremonial contribution records.
*/
function getEventWorkbook() {
  if (_cache.ceremonialWorkbook) return _cache.ceremonialWorkbook;
  try {
    const url = String(getDynamicAppDataSpreadsheetUrl() || "").trim();
    if (url && !url.includes("PASTE_")) {
      return (_cache.ceremonialWorkbook = SpreadsheetApp.openByUrl(url));
    }
  } catch (e) {}
  const driveCeremonyWb = openWorkbookViaCacheOrDrive("wb_url_ceremony", ["FTH - Event", "FTH - Events", "FM - Event", "FTH - Ceremony", "FTH - Ceremonial", "FM - Ceremony"], null);
  if (driveCeremonyWb) return (_cache.ceremonialWorkbook = driveCeremonyWb);
  return (_cache.ceremonialWorkbook = getBaseAppDataWorkbook());
}

/**
* Returns or initializes the Ceremonial Contributions sheet.
*/
function getEventSheet() {
  if (_cache.ceremonialSheet) return _cache.ceremonialSheet;

  const workbook = getEventWorkbook();
  const configuredEventName = getConfiguredAppSheetName("ceremony", "Event");
  let sheet = workbook.getSheetByName(configuredEventName) || workbook.getSheetByName("Event") || workbook.getSheetByName("Events") || workbook.insertSheet(configuredEventName);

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

  _cache.ceremonialSheet = sheet;
  return sheet;
}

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
function computeEventUniqueOptions(targetEmail, fieldType) {
  const cleanEmail = extractCleanEmail(targetEmail);
  if (!cleanEmail) return JSON.stringify([]);
  return getOrComputeSummary("eventOpts_" + fieldType + "_" + cleanEmail, () => {
    const names = new Set();
    const isToWhom = fieldType === "toWhom";

    try {
      const contributions = JSON.parse(computeEventContributions(cleanEmail));
      (contributions || []).forEach((row) => {
        const val = String((isToWhom ? row.toWhom : row.ceremonyName) || "").trim();
        if (val && val !== "-" && val.toLowerCase() !== "null" && val.toLowerCase() !== "undefined") {
          names.add(val);
        }
      });
    } catch (err) {}

  try {
    const workbook = getEventWorkbook();
    if (workbook) {
      const primarySheet = getEventSheet();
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
          const emailCol3 = extractCleanEmail(decryptValue(rawCol3).trim()) || extractCleanEmail(rawCol3);
          const rawColMap = (row[emailIdx] !== undefined && row[emailIdx] !== null) ? String(row[emailIdx]).trim() : "";
          const emailColMap = extractCleanEmail(decryptValue(rawColMap).trim()) || extractCleanEmail(rawColMap);
          const rowEmail = emailCol3 || emailColMap;
          if (!rowEmail || rowEmail.toLowerCase() !== cleanEmail.toLowerCase()) return;

          const rawField = String(
          (row[targetIdx] !== undefined && String(row[targetIdx]).trim() !== "")
          ? row[targetIdx]
          : (isToWhom ? (row[5] || row[4] || "") : (row[3] || ""))
          ).trim();
          if (!rawField) return;

          const decVal = decryptValue(rawField).trim() || (isToWhom ? "" : rawField);
          if (decVal && decVal !== "-" && decVal.toLowerCase() !== "null" && decVal.toLowerCase() !== "undefined") {
            names.add(decVal);
          }
        });
      }
    }
  } catch (err) {}

  return JSON.stringify(Array.from(names).sort((a, b) => a.localeCompare(b)));
  });
}

/**
* Returns unique recipient ("To Whom") names from ceremonial contributions for the authenticated user.
*/
function getEventToWhomOptions(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify([]);
  return computeEventToWhomOptions(session.email);
}

/**
* Computes unique ceremonial recipient names for a given user email.
*/
function computeEventToWhomOptions(targetEmail) {
  return computeEventUniqueOptions(targetEmail, "toWhom");
}

/**
* Returns unique ceremony names from ceremonial contributions for the authenticated user.
*/
function getEventNameOptions(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify([]);
  return computeEventNameOptions(session.email);
}

/**
* Computes unique ceremony names for a given user email.
*/
function computeEventNameOptions(targetEmail) {
  return computeEventUniqueOptions(targetEmail, "ceremonyName");
}

/**
* Returns ceremonial contributions strictly scoped to the authenticated session user (supports server-side pagination).
*/
function getEventContributions(authToken, options) {
  const session = requireAuthSession(authToken);
  if (!session) return options ? JSON.stringify({ rows: [], page: 1, pageSize: 10, totalCount: 0, totalPages: 0 }) : JSON.stringify([]);
  const fullJson = getOrComputeSummary("ceremonialList_" + session.email, () => computeEventContributions(session.email));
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
function computeEventContributions(targetEmail) {
  const sheet = getEventSheet();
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
    const dateVal = (rawDateVal instanceof Date) ? rawDateVal : decryptValue(String(rawDateVal || "")).trim();

    const rawCol3 = (row[2] !== undefined && row[2] !== null) ? String(row[2]).trim() : "";
    const emailCol3 = extractCleanEmail(decryptValue(rawCol3).trim()) || extractCleanEmail(rawCol3);

    const rawColMap = (colMap && colMap.emailCol >= 0 && row[colMap.emailCol] !== undefined && row[colMap.emailCol] !== null) ? String(row[colMap.emailCol]).trim() : "";
    const emailColMap = extractCleanEmail(decryptValue(rawColMap).trim()) || extractCleanEmail(rawColMap);

    const rowEmail = emailCol3 || emailColMap;
    if (!rowEmail || rowEmail.toLowerCase() !== myEmail.toLowerCase()) return;

    const rawToWhom = colMap.toWhomCol >= 0 ? String(row[colMap.toWhomCol] || row[5] || row[4] || "").trim() : "";
    const toWhomVal = decryptValue(rawToWhom).trim();

    const rawAmount = colMap.amountCol >= 0 ? String(row[colMap.amountCol] || "").trim() : "";
    const decAmount = decryptValue(rawAmount);
    const amountNum = Number(String(decAmount).replace(/[^0-9.-]+/g, "")) || 0;
    if (!toWhomVal && !amountNum && !dateVal) return;

    const rawCeremonyName = colMap.ceremonyNameCol >= 0 ? String(row[colMap.ceremonyNameCol] || row[3] || "").trim() : "";
    const ceremonyNameVal = decryptValue(rawCeremonyName).trim();

    const rawType = colMap.typeCol >= 0 ? String(row[colMap.typeCol] || "").trim() : "";
    const decType = decryptValue(rawType).trim();
    const normType = normalizeEventType(decType);
    const rawDesc = colMap.descCol >= 0 ? String(row[colMap.descCol] || "").trim() : "";
    const descVal = decryptValue(rawDesc).trim();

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
}

/**
* Computes ceremonial received/paid totals for a given user email.
*/
function computeEventSummary(targetEmail) {
  const cleanEmail = extractCleanEmail(targetEmail);
  if (!cleanEmail) {
    return JSON.stringify({ totalCeremonyReceived: 0, totalCeremonyPaid: 0, rows: [] });
  }
  const contributionsJson = computeEventContributions(cleanEmail);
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
}

/**
* Returns ceremonial summary totals strictly for the authenticated session user.
*/
function getEventSummary(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ totalCeremonyReceived: 0, totalCeremonyPaid: 0, rows: [] });
  return computeEventSummary(session.email);
}

/**
* Saves a new encrypted ceremonial contribution scoped to the authenticated session user.
*/
function saveEventContribution(data) {
  const input = JSON.parse(data);
  const session = requireAuthSession(input);
  if (!session) return "Error - Unauthorized: Valid session required.";

  return withScriptLock(() => {
    const sheet = getEventSheet();
    const colMap = getEventColumnMap(sheet);
    const uniqueId = Utilities.getUuid();
    const myEmail = session.email;
    const parsedDate = input.date ? new Date(Date.parse(input.date)) : new Date();

    const lastCol = Math.max(sheet.getLastColumn(), 8);
    const newRow = new Array(lastCol).fill("");

    const encCeremonyName = encryptValue(sanitizeSheetInput(input.ceremonyName || input.ceremony || ""));
    const encToWhom = encryptValue(sanitizeSheetInput(input.toWhom || ""));
    const encType = encryptValue(sanitizeSheetInput(input.type || "Lend"));
    const encDesc = encryptValue(sanitizeSheetInput(input.description || ""));
    const encAmount = encryptValue(String(Number(input.amount) || 0));
    const encEmail = encryptValue(myEmail);

    if (colMap.idCol >= 0) newRow[colMap.idCol] = uniqueId;
    if (colMap.dateCol >= 0) newRow[colMap.dateCol] = encryptValue(Utilities.formatDate(parsedDate, "Asia/Kolkata", "yyyy-MM-dd"));
    if (colMap.emailCol >= 0) newRow[colMap.emailCol] = encEmail;
    newRow[2] = encEmail;
    if (colMap.ceremonyNameCol >= 0) newRow[colMap.ceremonyNameCol] = encCeremonyName;
    if (colMap.typeCol >= 0) newRow[colMap.typeCol] = encType;
    if (colMap.toWhomCol >= 0) newRow[colMap.toWhomCol] = encToWhom;
    if (colMap.descCol >= 0) newRow[colMap.descCol] = encDesc;
    if (colMap.amountCol >= 0) newRow[colMap.amountCol] = encAmount;

    sheet.insertRowBefore(2);
    sheet.getRange(2, 1, 1, newRow.length).setValues([newRow]);
    invalidateSummaryCache();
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

  return withScriptLock(() => {
    const sheet = getEventSheet();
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
    const rowEmail = extractCleanEmail(decryptValue(rawEmail));
    if (!rowEmail || rowEmail !== myEmail) {
      return "Error - Not authorized to edit this entry";
    }

    const updatedRow = [...sheetRow];
    while (updatedRow.length < maxCol) updatedRow.push("");

    if (colMap.idCol >= 0) updatedRow[colMap.idCol] = input.uniqueId;
    if (colMap.dateCol >= 0 && input.date) updatedRow[colMap.dateCol] = encryptValue(Utilities.formatDate(new Date(Date.parse(input.date)), "Asia/Kolkata", "yyyy-MM-dd"));
    if (colMap.ceremonyNameCol >= 0 && ("ceremonyName" in input || "ceremony" in input)) {
      updatedRow[colMap.ceremonyNameCol] = encryptValue(sanitizeSheetInput(input.ceremonyName || input.ceremony || ""));
    }
    if (colMap.toWhomCol >= 0 && "toWhom" in input) updatedRow[colMap.toWhomCol] = encryptValue(sanitizeSheetInput(input.toWhom || ""));
    if (colMap.typeCol >= 0 && "type" in input) updatedRow[colMap.typeCol] = encryptValue(sanitizeSheetInput(input.type || "Lend"));
    if (colMap.descCol >= 0 && "description" in input) updatedRow[colMap.descCol] = encryptValue(sanitizeSheetInput(input.description || ""));
    if (colMap.amountCol >= 0 && "amount" in input) updatedRow[colMap.amountCol] = encryptValue(String(Number(input.amount) || 0));
    if (colMap.emailCol >= 0) updatedRow[colMap.emailCol] = encryptValue(rowEmail);
    updatedRow[2] = encryptValue(rowEmail);

    sheet.getRange(rowIndex + 2, 1, 1, updatedRow.length).setValues([updatedRow]);
    invalidateSummaryCache();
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
      const sheet = getEventSheet();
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
      const rowEmail = extractCleanEmail(decryptValue(rawEmail));
      if (!rowEmail || rowEmail !== myEmail) {
        return "Error - Not authorized to delete this entry";
      }

      const frozenRows = sheet.getFrozenRows() || 1;
      if (sheet.getMaxRows() <= frozenRows + 1) {
        sheet.insertRowAfter(sheet.getMaxRows());
      }
      sheet.deleteRow(rowIndex + 2);
      invalidateSummaryCache();
      return "Success - Contribution deleted";
    });
  } catch (e) {
    return "Error - Failed to delete contribution: " + e;
  }
}

/**
* Inserts a new gold transaction entry scoped by authenticated user permissions.
*/
function submitGoldData(data) {
  const newSheetData = JSON.parse(data);
  const session = requireAuthSession(newSheetData);
  if (!session) return "Error - Unauthorized: Valid session required.";

  try {
    return withScriptLock(() => {
      const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
      const ownerVal = isPrivileged ? sanitizeSheetInput(newSheetData.goldowner || session.email) : session.email;
      getGoldSheet().insertRowBefore(2);
      const formattedDate = Utilities.formatDate(new Date(newSheetData.golddate), tz, "MM/dd/yyyy");
      const uniqueId = Utilities.getUuid();

      const rowValues = [[
          encryptValue(uniqueId),
          encryptValue(formattedDate),
          encryptValue(sanitizeSheetInput(newSheetData.type)),
          encryptValue(ownerVal),
          encryptValue(sanitizeSheetInput(newSheetData.carat)),
          encryptValue(String(Number(newSheetData.gram) || 0)),
          encryptValue(String(Number(newSheetData.price) || 0)),
      ]];

      getGoldSheet().getRange(2, 1, 1, rowValues[0].length).setValues(rowValues);

      invalidateSummaryCache();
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
    const data = getGoldSheet().getDataRange().getValues();
    const rowIndex = data.findIndex((row, idx) => idx > 0 && String(decryptValue(String(row[0] || "")) || row[0]) === String(uniqueId));
    if (rowIndex === -1) return "Error - Transaction not found";

    const rowOwnerRaw = String(decryptValue(String(data[rowIndex][3] || "")) || data[rowIndex][3] || "").trim();
    if (!canCallerAccessRecord(rowOwnerRaw, session.email)) {
      return "Error - Unauthorized to delete this transaction.";
    }

    getGoldSheet().deleteRow(rowIndex + 1);
    invalidateSummaryCache();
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
      const goldSheet = getGoldSheet();
      const sheetValues = goldSheet.getDataRange().getValues();
      const rowIndex = sheetValues.findIndex((row, idx) => idx > 0 && String(decryptValue(String(row[0] || "")) || row[0]) === String(uniqueId));
      if (rowIndex === -1) return "Error - Transaction not found";

      const existingOwnerRaw = String(decryptValue(String(sheetValues[rowIndex][3] || "")) || sheetValues[rowIndex][3] || "").trim();
      if (!canCallerAccessRecord(existingOwnerRaw, session.email)) {
        return "Error - Unauthorized to update this transaction.";
      }

      const formattedDate = Utilities.formatDate(new Date(editData.golddate), tz, "MM/dd/yyyy");
      const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
      let ownerEmail = isPrivileged ? String(editData.goldowner || "").trim() : session.email;
      const emailMatch = ownerEmail.match(/\(([^)]+@[^)]+)\)/);
      if (emailMatch) {
        ownerEmail = emailMatch[1].trim();
      } else if (isPrivileged) {
        const userPairs = getAllUserNameEmailPairs();
        const matchedUser = userPairs.find(([name]) => String(name).trim().toLowerCase() === ownerEmail.toLowerCase());
        if (matchedUser) ownerEmail = matchedUser[1];
      }

      const updatedRow = [
        encryptValue(uniqueId),
        encryptValue(formattedDate),
        encryptValue(sanitizeSheetInput(editData.type)),
        encryptValue(sanitizeSheetInput(ownerEmail)),
        encryptValue(sanitizeSheetInput(editData.carat)),
        encryptValue(String(Number(editData.gram) || 0)),
        encryptValue(String(Number(editData.price) || 0)),
      ];

      goldSheet.getRange(rowIndex + 1, 1, 1, updatedRow.length).setValues([updatedRow]);

      invalidateSummaryCache();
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
function getTasksWorkbook() {
  if (_cache.tasksWorkbook) return _cache.tasksWorkbook;
  try {
    const url = String(getDynamicAppDataSpreadsheetUrl() || "").trim();
    if (url) {
      return (_cache.tasksWorkbook = SpreadsheetApp.openByUrl(url));
    }
  } catch (e) {}
  const driveTasksWb = openWorkbookViaCacheOrDrive("wb_url_tasks", ["FTH - Tasks", "FM - Tasks"], null);
  if (driveTasksWb) return (_cache.tasksWorkbook = driveTasksWb);
  return (_cache.tasksWorkbook = getBaseAppDataWorkbook());
}

/**
* Returns or initializes the Plan My Day Tasks sheet.
*/
function getTasksSheet() {
  if (_cache.tasksSheet) return _cache.tasksSheet;
  try {
    const cachedLoc = CacheService.getScriptCache().get("tasks_sheet_loc");
    if (cachedLoc) {
      const parsed = JSON.parse(cachedLoc);
      if (parsed && parsed.url && parsed.sheetName) {
        const wbCached = SpreadsheetApp.openByUrl(parsed.url);
        const shCached = wbCached ? wbCached.getSheetByName(parsed.sheetName) : null;
        if (shCached) return (_cache.tasksSheet = shCached);
      }
    }
  } catch (eCache) {}
  const wb = getTasksWorkbook();
  const configuredTasksName = getConfiguredAppSheetName("tasks", "Plan My Day");
  let sheet = wb.getSheetByName(configuredTasksName) || wb.getSheetByName("Plan My Day") || wb.getSheetByName("Tasks") || wb.getSheetByName("PlanMyDay") || (wb.getSheets().find(s => s.getName().toLowerCase().includes("plan") || s.getName().toLowerCase().includes("task"))) || wb.getSheets()[0];
  if (sheet.getLastRow() === 0) {
    sheet.appendRow(["Task ID", "Assignee", "Description", "Priority", "Status", "Due Date", "Created Date", "Created By", "Recurrence"]);
    sheet.getRange(1, 1, 1, 9).setFontWeight("bold").setBackground("#f1f5f9");
  }
  try {
    if (wb && sheet) CacheService.getScriptCache().put("tasks_sheet_loc", JSON.stringify({ url: wb.getUrl(), sheetName: sheet.getName() }), 3600);
  } catch (ePut) {}
  _cache.tasksSheet = sheet;
  return _cache.tasksSheet;
}

/**
* Decrypts a Plan My Day sheet cell, formatting legacy Date objects cleanly when dateFormat is provided.
*/
function decryptTaskField(val, dateFormat = null) {
  if (val instanceof Date && !isNaN(val.getTime())) {
    return dateFormat ? Utilities.formatDate(val, "Asia/Kolkata", dateFormat) : String(val);
  }
  const s = String(val !== undefined && val !== null ? val : "").trim();
  if (!s) return "";
  return String(decryptValue(s) || "").trim();
}

/**
* Normalizes task priority from rawPriority or adjacent columns to High/Normal.
*/
function normalizeTaskPriority_(rawPriority, row) {
  let decPriority = decryptTaskField(rawPriority);
  if (!/^(high|normal)$/i.test(decPriority) && Array.isArray(row)) {
    const fallbackCandidates = [row[4], row[5], row[3]].map(v => decryptTaskField(v));
    const matchedPri = fallbackCandidates.find(v => /^(high|normal)$/i.test(v));
    decPriority = matchedPri || "Normal";
  }
  return /^high$/i.test(decPriority) ? "High" : "Normal";
}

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
    const fullJson = getOrComputeSummary("tasksList_" + targetEmail, () => {
      const sheet = getTasksSheet();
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

        const assignee = decryptValue(rawAssignee).trim().toLowerCase();
        const createdBy = decryptValue(rawCreatedBy).trim().toLowerCase();
        const decDesc = decryptValue(rawDesc).trim();
        if (!decDesc && !assignee && !String(r[0] || "").startsWith("TSK-")) return false;
        if (targetEmail) {
          const cleanTarget = extractCleanEmail(targetEmail);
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

        let dueDate = decryptTaskField(rawDueDate, "yyyy-MM-dd");
        if (String(dueDate || "").trim().toLowerCase() === "normal" || String(dueDate || "").trim().toLowerCase() === "high") {
          dueDate = "";
        }
        const createdDate = decryptTaskField(rawCreatedDate, "yyyy-MM-dd HH:mm");

        const rawAssignee = idxAssignee !== -1 ? r[idxAssignee] : (isCol1Id ? r[1] : r[0]);
        const rawCreatedBy = idxCreatedBy !== -1 ? r[idxCreatedBy] : (isCol1Id ? (isRecAtD ? (r[9] !== undefined ? r[9] : r[8]) : r[7]) : r[8]);
        const rawDesc = idxDesc !== -1 ? r[idxDesc] : (isCol1Id ? r[2] : r[1]);
        const rawRec = idxRec !== -1 ? r[idxRec] : (isCol1Id ? (isRecAtD ? r[3] : r[8]) : r[2]);
        const rawCal = idxCal !== -1 ? r[idxCal] : (isCol1Id ? r[9] : r[4]);
        const rawPriority = idxPriority !== -1 ? r[idxPriority] : (isCol1Id ? (isRecAtD ? (r[5] !== undefined ? r[5] : r[4]) : r[3]) : r[3]);
        const rawStatus = idxStatus !== -1 ? r[idxStatus] : (isCol1Id ? (isRecAtD ? (r[6] !== undefined ? r[6] : r[5]) : r[4]) : r[5]);
        const rawTaskId = (idxTaskId !== -1 && String(r[idxTaskId] || "").trim()) ? String(r[idxTaskId]) : (isCol1Id ? String(r[0] || "") : "");

        const decAssignee = decryptValue(rawAssignee);
        const decCreatedBy = decryptValue(rawCreatedBy);

        let cleanRec = decryptTaskField(rawRec) || "None";
        if (!/^(Daily|Weekly|Monthly|Yearly|Every)/i.test(cleanRec)) cleanRec = "None";

        const decPriority = normalizeTaskPriority_(rawPriority, r);
        const decStatus = decryptTaskField(rawStatus) || "Open";
        const decCal = decryptTaskField(rawCal) || (isCol1Id ? decryptTaskField(r[9]) : decryptTaskField(r[8]));

        return {
          assignee: decAssignee || (isCol1Id ? decryptValue(r[1]) : decryptValue(r[0])),
          assigneeName: getUserNameByEmail(decAssignee),
          description: decryptValue(rawDesc),
          recurrence: cleanRec,
          priority: decPriority,
          status: decStatus,
          dueDate: dueDate || "",
          createdDate: createdDate || "",

          createdBy: decCreatedBy || (isCol1Id ? decryptValue(isRecAtD ? (r[9] !== undefined ? r[9] : r[8]) : r[7]) : decryptValue(r[8])),
          createdByName: getUserNameByEmail(decCreatedBy),
          taskId: rawTaskId,

          calendarEventId: decCal
        };
      });

      return JSON.stringify(userTasks);
    });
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
    return options ? JSON.stringify({ rows: [], page: 1, pageSize: 10, totalCount: 0, totalPages: 0 }) : JSON.stringify([]);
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
  return getOrComputeSummary("tasksSummary_" + session.email, () => computeTasksSummaryForEmail(session.email));
}

/**
* Computes task summary counts and list for a verified user email.
*/
function computeTasksSummaryForEmail(targetEmailInput) {
  try {
    const targetEmail = extractCleanEmail(targetEmailInput);
    if (!targetEmail) {
      return JSON.stringify({ openCount: 0, overdueCount: 0, dueTodayCount: 0, assignedByMeCount: 0, tasks: [] });
    }
    const isAdmin = false;
    const sheet = getTasksSheet();
    const rows = sheet.getDataRange().getValues();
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

      const decAssignee = decryptValue(rawAssignee).trim().toLowerCase();
      const decCreatedBy = decryptValue(rawCreatedBy).trim().toLowerCase();
      const decDesc = decryptValue(rawDesc).trim();

      if (!decDesc && !decAssignee && !String(r[0] || "").startsWith("TSK-")) return;
      const assignee = decAssignee;
      const createdBy = decCreatedBy;

      const cleanAssignee = extractCleanEmail(decAssignee);
      const cleanCreatedBy = extractCleanEmail(decCreatedBy);
      const cleanTarget = extractCleanEmail(targetEmail);

      const targetName = getUserNameByEmail(targetEmail).trim().toLowerCase();
      const isAssignedToMe = Boolean(targetEmail && assignee === targetEmail);
      const isTrulyAssignedToMe = isAssignedToMe || Boolean(cleanTarget && cleanAssignee === cleanTarget) || Boolean(targetName && (assignee === targetName || decAssignee.includes(targetName)));
      const isAssignedByMe = Boolean(targetEmail && createdBy === targetEmail);
      const isTrulyAssignedByMe = isAssignedByMe || Boolean(cleanTarget && cleanCreatedBy === cleanTarget) || Boolean(targetName && (createdBy === targetName || decCreatedBy.includes(targetName)));

      const decStatusStr = decryptTaskField(rawStatus) || "Open";
      const status = decStatusStr.toLowerCase();
      const isOpen = (status !== "closed" && status !== "completed");

      if ((isAssignedByMe || isTrulyAssignedByMe) && isOpen) {
        assignedByMeCount++;
      }

      if (targetEmail && !isAdmin && !(isAssignedToMe || isTrulyAssignedToMe || isAssignedByMe || isTrulyAssignedByMe)) return;

      const dueDate = decryptTaskField(rawDueDate, "yyyy-MM-dd");
      const createdDate = decryptTaskField(rawCreatedDate, "yyyy-MM-dd HH:mm");

      if (isOpen && (isAssignedToMe || isTrulyAssignedToMe)) {
        openCount++;
        if (dueDate) {
          if (dueDate < todayStr) overdueCount++;
          else if (dueDate === todayStr) dueTodayCount++;
        }
      }

      userTasks.push({
        assignee: decAssignee || (isCol1Id ? decryptValue(r[1]) : decryptValue(r[0])),
        assigneeName: getUserNameByEmail(decAssignee),
        description: decryptValue(rawDesc),
        recurrence: decryptTaskField(rawRec) || "None",
        priority: decryptTaskField(rawPriority) || "Normal",
        status: decStatusStr,
        dueDate: dueDate,
        createdDate: createdDate,
        createdBy: decCreatedBy || (isCol1Id ? decryptValue(isRecAtD ? r[8] : r[7]) : decryptValue(r[6])),
        createdByName: getUserNameByEmail(decCreatedBy),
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
    return JSON.stringify({ openCount: 0, overdueCount: 0, dueTodayCount: 0, assignedByMeCount: 0, tasks: [] });
  }
}

/**
* Synchronizes task operations with Google Calendar using CalendarApp.
*/
function syncTaskWithCalendar(taskData, action) {
  try {
    if (typeof CalendarApp === "undefined") {
      return null;
    }

    const cal = CalendarApp.getDefaultCalendar();
    if (!cal) {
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

    const assigneeName = getUserNameByEmail(assignee);
    const creatorName = getUserNameByEmail(creator);

    const eventDesc = [
      "Task ID: " + taskId,
      "Description: " + description,
      "Priority: " + priority,
      "Status: " + status,
      "Assignee: " + (assigneeName ? (assigneeName + " (" + assignee + ")") : assignee),
      "Assigned By: " + (creatorName ? (creatorName + " (" + creator + ")") : creator),
      "Recurrence: " + recurrence,
      "Managed by: ${escapeHtml(getDynamicAppTitle())}"
    ].join("\n");

    const eventTitle = (status.toLowerCase() === "closed" ? "[COMPLETED] " : "[Task] ") + description + (priority.toLowerCase() === "high" ? " [HIGH]" : "");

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
        return syncTaskWithCalendar(taskData, "CREATE");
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
        return syncTaskWithCalendar(taskData, "CREATE");
      } else if (dueDateStr) {
        return syncTaskWithCalendar(taskData, "CREATE");
      }
      return null;
    }

    if (action === "CREATE") {
      if (!dueDateStr) return null;
      const dParts = dueDateStr.split("-");
      if (dParts.length !== 3) return null;
      const dObj = new Date(Number(dParts[0]), Number(dParts[1]) - 1, Number(dParts[2]));
      if (isNaN(dObj.getTime())) return null;

      const calOptions = {
        description: eventDesc
      };
      if (assignee && assignee.includes("@")) {
        calOptions.guests = assignee;
        calOptions.sendInvites = false;
      }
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
    return null;
  }
}

/**
* Searches for an existing calendar event matching taskId in tags or description.
*/
function findCalendarEventByTaskId(cal, taskId, dueDateStr) {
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
    for (let i = 0; i < events.length; i++) {
      const ev = events[i];
      try {
        if (ev.getTag("taskId") === taskId) return ev;
      } catch (e) {}
      const desc = ev.getDescription() || "";
      if (desc.indexOf("Task ID: " + taskId) !== -1 || desc.indexOf(taskId) !== -1) {
        return ev;
      }
      const title = ev.getTitle() || "";
      if (title.indexOf(taskId) !== -1) {
        return ev;
      }
    }
    return null;
  } catch (err) {
    return null;
  }
}

/**
* Creates a new task in the Tasks spreadsheet, loops assigned by user in CC, and syncs calendar.
*/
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

    return withScriptLock(() => {
      const sheet = getTasksSheet();
      const taskId = "TSK-" + formatDateIST(new Date(), "yyyyMMdd") + "-" + Math.floor(1000 + Math.random() * 9000);
      const nowStr = formatDateIST(new Date(), "yyyy-MM-dd HH:mm:ss");
      const recurrence = sanitizeSheetInput(String(payload.recurrence || "None").trim());
      const sendInvite = !!payload.sendCalendarInvite;
      let calEventId = "";
      if (sendInvite && dueDate) {
        try {
          calEventId = syncTaskWithCalendar({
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

      const taskHeaders = (sheet.getRange(1, 1, 1, Math.max(1, sheet.getLastColumn())).getValues()[0] || []).map(h => String(h || "").trim().toLowerCase());
      const hasTaskIdCol = taskHeaders.some(h => h.includes("task id") || h.includes("unique id") || h === "id");
      const hasCalCol = taskHeaders.some(h => h.includes("calendar") || h.includes("invite") || h.includes("event"));
      const calValue = sendInvite ? (calEventId || "Yes") : "No";

      let newTaskRow = [];
      const encAssignee = encryptValue(assignee);
      const encDesc = encryptValue(description);
      const encRec = encryptValue(recurrence);
      const encCal = encryptValue(calValue);
      const encPriority = encryptValue(priority);
      const encStatus = encryptValue("Open");
      const encDue = dueDate ? encryptValue(dueDate) : "";
      const encCreated = encryptValue(nowStr);
      const encCreator = encryptValue(creatorEmail);
      if (hasTaskIdCol) {
        if (hasCalCol || taskHeaders.length >= 10) {
          newTaskRow = [taskId, encAssignee, encDesc, encRec, encCal, encPriority, encStatus, encDue, encCreated, encCreator];
        } else {
          newTaskRow = [taskId, encAssignee, encDesc, encRec, encPriority, encStatus, encDue, encCreated, encCreator];
        }
      } else {
        newTaskRow = [encAssignee, encDesc, encRec, encCal, encPriority, encStatus, encDue, encCreated, encCreator];
      }

      sheet.insertRowBefore(2);
      sheet.getRange(2, 1, 1, newTaskRow.length).setValues([newTaskRow]);
      invalidateSummaryCache();

      const body = `
        <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">New Task Assigned to You</div>
        <p>A new task has been assigned to you by <b>${escapeHtml(getUserNameByEmail(creatorEmail))}</b> in Plan My Day:</p>
        <table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13.5px;">
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Description</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(String(description || "").length > 120 ? String(description || "").slice(0, 120).trim() + "..." : String(description || ""))}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Priority</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${escapeHtml(priority)}</td></tr>
          <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Due Date</td><td style="padding: 8px; border: 1px solid #e2e8f0; color: #ef4444; font-weight: bold;">${escapeHtml(dueDate || "No deadline")}</td></tr>
        </table>
        <div style="margin: 20px 0; text-align: center;">
          <a href="${escapeHtml(getDynamicPortalUrl())}" style="background-color: #6366f1; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">View in Portal</a>
        </div>
        <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
      `;

      let icsSpec = null;
      if (sendInvite) {
        try {
          const cleanDateStr = dueDate ? dueDate.replace(/-/g, "") : Utilities.formatDate(new Date(), "UTC", "yyyyMMdd");
          const icsContent = [
            "BEGIN:VCALENDAR",
            "PRODID:-//" + getDynamicAppName() + "//Plan My Day//EN",
            "VERSION:2.0",
            "CALSCALE:GREGORIAN",
            "METHOD:REQUEST",
            "BEGIN:VEVENT",
            `UID:${taskId}@wealthmanagement.app`,
            `DTSTAMP:${Utilities.formatDate(new Date(), "UTC", "yyyyMMdd'T'HHmmss'Z'")}`,
            `ORGANIZER;CN=Wealth Manager:mailto:${creatorEmail || assignee}`,
            `ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=${assignee}:mailto:${assignee}`,
            `SUMMARY:Plan My Day: ${description.substring(0, 50)}`,
            `DESCRIPTION:Task: ${description}\\nPriority: ${priority}\\nDue Date: ${dueDate || "No deadline"}\\nAssigned By: ${creatorEmail}\\nPortal: ${getDynamicPortalUrl()}`,
            `DTSTART;VALUE=DATE:${cleanDateStr}`,
            `DTEND;VALUE=DATE:${cleanDateStr}`,
            "STATUS:CONFIRMED",
            "SEQUENCE:0",
            "END:VEVENT",
            "END:VCALENDAR"
          ].join("\r\n");
          icsSpec = { content: icsContent, filename: `task-${taskId}.ics` };
        } catch (icsErr) {}
      }

      const todayStrTask = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
      const ccSet = new Set();
      const cleanAssigneeLower = assignee.toLowerCase().trim();
      if (creatorEmail && creatorEmail.includes("@") && creatorEmail.toLowerCase().trim() !== cleanAssigneeLower) {
        ccSet.add(creatorEmail.toLowerCase().trim());
      }
      if (dueDate && dueDate <= todayStrTask) {
        getUserManagers(cleanAssigneeLower).forEach((m) => {
          if (m && m !== cleanAssigneeLower) ccSet.add(m);
        });
      }
      const ccCreator = ccSet.size > 0 ? Array.from(ccSet).join(",") : null;
      const taskSubjWithId = "[Plan My Day] Task Notification";
      sendMailAsync_(taskSubjWithId, assignee, body, ccCreator, false, creatorEmail || assignee, { noManagerCc: true }, icsSpec);

      return "Success - Task created successfully";
    });
  } catch (e) {
    return "Error - Failed to create task: " + (e.message || e);
  }
}

/**
* Updates task progress status (Open, In Progress, Completed/Closed) for authorized caller.
*/
function updateTaskStatus(taskId, newStatus, authToken) {
  try {
    const session = requireAuthSession(authToken);
    if (!session) return "Error - Unauthorized: Valid session required.";
    const callerEmail = session.email;
    const isPrivileged = session.roleLower === "admin" || session.roleLower === "manager";
    const cleanTaskId = String(taskId || "").trim();
    const cleanStatus = sanitizeSheetInput(String(newStatus || "Closed").trim());

    if (!cleanTaskId) return "Error - Task ID is required.";

    const sheet = getTasksSheet();
    const allRows = sheet.getDataRange().getValues();
    const rowIndex = allRows.findIndex((r, i) => i > 0 && (String(r[0] || "").trim() === cleanTaskId || String(r[7] || "").trim() === cleanTaskId));

    if (rowIndex === -1) return "Error - Task not found.";

    const rowNum = rowIndex + 1;
    const isCol1Id = String(allRows[rowIndex][0] || "").startsWith("TSK-");
    const taskAssignee = decryptValue(isCol1Id ? allRows[rowIndex][1] : allRows[rowIndex][0]).trim().toLowerCase();

    if (taskAssignee !== callerEmail && !isPrivileged) {
      return "Error - Unauthorized to update this task.";
    }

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
    String(decryptTaskField(allRows[rowIndex][3]) || "").toLowerCase().match(/^(none|daily|weekly|monthly|yearly|every)/i) ||
    String(decryptTaskField(allRows[rowIndex][4]) || "").toLowerCase().match(/^(normal|high)/i)
    );

    const statusCol = idxStatusHeader !== -1 ? (idxStatusHeader + 1) : (isCol1Id ? (isRecAtD ? (taskHeaders.length >= 10 ? 7 : 6) : 5) : 4);
    sheet.getRange(rowNum, statusCol).setValue(encryptValue(cleanStatus));

    const taskRecurrence = decryptTaskField(idxRec !== -1 ? allRows[rowIndex][idxRec] : (isCol1Id ? (isRecAtD ? allRows[rowIndex][3] : allRows[rowIndex][8]) : allRows[rowIndex][7])) || "None";
    const taskPriority = decryptTaskField(idxPriority !== -1 ? allRows[rowIndex][idxPriority] : (isCol1Id ? (isRecAtD ? (allRows[rowIndex][5] !== undefined ? allRows[rowIndex][5] : allRows[rowIndex][4]) : allRows[rowIndex][3]) : allRows[rowIndex][2])) || "Normal";
    const taskDueDate = decryptTaskField(idxDueDate !== -1 ? allRows[rowIndex][idxDueDate] : (isCol1Id ? (isRecAtD ? (allRows[rowIndex][7] !== undefined ? allRows[rowIndex][7] : allRows[rowIndex][6]) : allRows[rowIndex][5]) : allRows[rowIndex][4]), "yyyy-MM-dd");
    const rawCreator = idxCreatedBy !== -1 ? allRows[rowIndex][idxCreatedBy] : (isCol1Id ? (isRecAtD ? (allRows[rowIndex][9] !== undefined ? allRows[rowIndex][9] : allRows[rowIndex][8]) : allRows[rowIndex][7]) : allRows[rowIndex][6]);
    const taskCreator = decryptValue(rawCreator);
    const existingCalId = decryptTaskField(idxCal !== -1 ? allRows[rowIndex][idxCal] : (isCol1Id ? (allRows[rowIndex][4] || allRows[rowIndex][9]) : (allRows[rowIndex][3] || allRows[rowIndex][8])));

    try {
      syncTaskWithCalendar({
        taskId: cleanTaskId,
        description: decryptValue(isCol1Id ? allRows[rowIndex][2] : allRows[rowIndex][1]),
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
          const creatorToStore = taskCreator ? encryptValue(taskCreator) : (isCol1Id ? (isRecAtD ? allRows[rowIndex][8] : allRows[rowIndex][7]) : allRows[rowIndex][6]);

          sheet.insertRowBefore(2);
          if (taskHeaders.length >= 10 || idxCal !== -1) {
            sheet.getRange(2, 1, 1, 10).setValues([[
                nextTaskId,
                encryptedAssignee,
                encryptedDesc,
                encryptValue(recurrence),
                encryptValue(existingCalId ? (existingCalId === "Yes" ? "Yes" : existingCalId) : "No"),
                encryptValue(taskPriority),
                encryptValue("Open"),
                encryptValue(nextDueDateStr),
                encryptValue(nowStr),
                creatorToStore
            ]]);
          } else {
            sheet.getRange(2, 1, 1, 9).setValues([[
                nextTaskId,
                encryptedAssignee,
                encryptedDesc,
                encryptValue(recurrence),
                encryptValue(taskPriority),
                encryptValue("Open"),
                encryptValue(nextDueDateStr),
                encryptValue(nowStr),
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
        const rawDesc = decryptValue(isCol1Id ? allRows[rowIndex][2] : allRows[rowIndex][1]);
        const shortDesc = rawDesc ? rawDesc.substring(0, 50).trim() : "Task Update";

        const taskSubject = "[Plan My Day] Task Notification";
        const updatedByName = getUserNameByEmail(callerEmail) || "User";
        const statusTitle = isClosed ? "Task Marked as Completed / Closed" : "Task Reopened";
        const statusBadgeColor = isClosed ? "#10b981" : "#6366f1";
        const statusBadgeText = isClosed ? "Closed" : "Open";

        const notifBody = `
          <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">${statusTitle}</div>
          <p>The following task has been ${isClosed ? "marked as <b>Closed</b>" : "reopened (status: <b>Open</b>)"} by <b>${updatedByName}</b> in Plan My Day:</p>
          <table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13.5px;">
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Description</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${rawDesc || "Task update"}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Priority</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${taskPriority}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Status</td><td style="padding: 8px; border: 1px solid #e2e8f0; color: ${statusBadgeColor}; font-weight: bold;">${statusBadgeText}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Assignee</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${getUserNameByEmail(taskAssignee) || taskAssignee}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Assigned By</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${getUserNameByEmail(taskCreator) || taskCreator}</td></tr>
          </table>
          <div style="margin: 20px 0; text-align: center;">
            <a href="${getDynamicPortalUrl()}" style="background-color: #6366f1; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">View in Portal</a>
          </div>
          <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        `;

        if (taskAssignee && taskAssignee.includes("@")) {
          let ccFinal = null;
          if (!isClosed) {
            const todayStrTask = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
            const ccSet = new Set();
            const cleanAssigneeLower = taskAssignee.toLowerCase().trim();
            if (taskCreator && taskCreator.includes("@") && taskCreator.toLowerCase().trim() !== cleanAssigneeLower) {
              ccSet.add(taskCreator.toLowerCase().trim());
            }
            if (taskDueDate && taskDueDate <= todayStrTask) {
              getUserManagers(cleanAssigneeLower).forEach((m) => {
                if (m && m !== cleanAssigneeLower) ccSet.add(m);
              });
            }
            ccFinal = ccSet.size > 0 ? Array.from(ccSet).join(",") : null;
          }
          sendMailAsync_(taskSubject, taskAssignee, notifBody, ccFinal, false, taskAssignee, { noManagerCc: true });
        }
      }
    } catch (mailNotifErr) {
    }

    invalidateSummaryCache();
    return "Success - Task status updated to " + cleanStatus + "." + nextMsg;
  } catch (e) {
    return "Error - Failed to update task: " + (e.message || e);
  }
}

/**
* Modifies an existing task's fields and dispatches reassignment emails to previous and new assignees. Edits an open task's fields and notifies assignees for privileged Admins or Managers.
*/
function editTask(taskId, taskDataJson, authToken) {
  try {
    const session = requireAuthSession(authToken, { requirePrivileged: true });
    if (!session) {
      return "Error - Unauthorized: Only Admins and Managers can edit tasks.";
    }
    const callerEmail = session.email;

    const cleanTaskId = String(taskId || "").trim();
    if (!cleanTaskId) return "Error - Task ID is required.";

    let payload;
    try {
      payload = typeof taskDataJson === "object" ? taskDataJson : JSON.parse(taskDataJson);
    } catch (e) {
      return "Error - Invalid task data payload.";
    }

    const sheet = getTasksSheet();
    const allRows = sheet.getDataRange().getValues();
    const rowIndex = allRows.findIndex((r, i) => i > 0 && (String(r[0] || "").trim() === cleanTaskId || String(r[7] || "").trim() === cleanTaskId));

    if (rowIndex === -1) return "Error - Task not found.";

    const rowNum = rowIndex + 1;
    const isCol1Id = String(allRows[rowIndex][0] || "").startsWith("TSK-");
    const taskHeaders = (allRows[0] || []).map(h => String(h || "").trim().toLowerCase());

    const idxStatusHeader = taskHeaders.findIndex(h => h.includes("status"));
    const rawExistingStatus = idxStatusHeader !== -1 ? allRows[rowIndex][idxStatusHeader] : (isCol1Id ? allRows[rowIndex][4] : allRows[rowIndex][3]);
    if (decryptTaskField(rawExistingStatus).toLowerCase() === "closed") {
      return "Error - Closed tasks cannot be edited or deleted.";
    }

    const idxAssigneeHeader = taskHeaders.findIndex(h => h.includes("assignee") || h.includes("assigned to"));
    const rawOldAssignee = idxAssigneeHeader !== -1 ? allRows[rowIndex][idxAssigneeHeader] : (isCol1Id ? allRows[rowIndex][1] : allRows[rowIndex][0]);
    const oldAssignee = decryptValue(rawOldAssignee).trim().toLowerCase();

    const idxDescHeader = taskHeaders.findIndex(h => h.includes("desc") || h === "task");
    const rawOldDesc = decryptValue(idxDescHeader !== -1 ? allRows[rowIndex][idxDescHeader] : (isCol1Id ? allRows[rowIndex][2] : allRows[rowIndex][1])).trim();

    const newAssignee = payload.assignee ? encryptValue(String(payload.assignee).trim().toLowerCase()) : allRows[rowIndex][isCol1Id ? 1 : 0];
    const newDesc = payload.description ? encryptValue(String(payload.description).trim()) : allRows[rowIndex][isCol1Id ? 2 : 1];
    const hasCalColHeader = taskHeaders.some(h => h.includes("calendar") || h.includes("invite") || h.includes("event"));
    const idxPriorityHeader = taskHeaders.findIndex(h => h.includes("priority"));
    const defaultPriorityIdx = isCol1Id ? ((hasCalColHeader || taskHeaders.length >= 10) ? 5 : 3) : 3;
    const defaultStatusIdx = isCol1Id ? ((hasCalColHeader || taskHeaders.length >= 10) ? 6 : 4) : 5;
    const defaultDueIdx = isCol1Id ? ((hasCalColHeader || taskHeaders.length >= 10) ? 7 : 5) : 6;
    const newPriority = payload.priority ? String(payload.priority).trim() : (decryptTaskField(allRows[rowIndex][idxPriorityHeader !== -1 ? idxPriorityHeader : defaultPriorityIdx]) || "Normal");
    const newStatus = payload.status ? String(payload.status).trim() : (decryptTaskField(allRows[rowIndex][idxStatusHeader !== -1 ? idxStatusHeader : defaultStatusIdx]) || "Open");
    const idxDueHeader = taskHeaders.findIndex(h => h.includes("due"));
    const newDueDate = payload.dueDate !== undefined ? String(payload.dueDate || "").trim() : decryptTaskField(allRows[rowIndex][idxDueHeader !== -1 ? idxDueHeader : defaultDueIdx], "yyyy-MM-dd");

    const finalNewAssignee = decryptValue(newAssignee).trim().toLowerCase();
    const finalDesc = decryptValue(newDesc).trim();

    const idxRecHeader = taskHeaders.findIndex(h => h.includes("recur"));
    const newRecurrence = payload.recurrence ? String(payload.recurrence).trim() : (decryptTaskField(idxRecHeader !== -1 ? allRows[rowIndex][idxRecHeader] : (isCol1Id ? allRows[rowIndex][3] : allRows[rowIndex][7])) || "None");
    const idxCalCol = taskHeaders.findIndex(h => h.includes("calendar") || h.includes("invite") || h.includes("event"));
    let existingEventId = decryptTaskField(idxCalCol !== -1 ? allRows[rowIndex][idxCalCol] : (isCol1Id ? (allRows[rowIndex][4] || allRows[rowIndex][9]) : (allRows[rowIndex][3] || allRows[rowIndex][8])));

    const sendInvite = !!payload.sendCalendarInvite;
    let updatedEventId = existingEventId;
    try {
      updatedEventId = syncTaskWithCalendar({
        taskId: cleanTaskId,
        description: finalDesc,
        priority: newPriority,
        status: newStatus,
        dueDate: newDueDate,
        assignee: finalNewAssignee,
        createdBy: decryptValue(isCol1Id ? allRows[rowIndex][7] : allRows[rowIndex][6]),
        recurrence: newRecurrence,
        calendarEventId: existingEventId
      }, existingEventId ? "UPDATE" : (sendInvite ? "CREATE" : "UPDATE")) || existingEventId;
    } catch (calErr) {
    }

    const isRecAtD = isCol1Id && (
    String(allRows[0] && allRows[0][3] || "").toLowerCase().includes("recur") ||
    String(allRows[rowIndex][3] || "").toLowerCase().match(/^(none|daily|weekly|monthly|yearly|every)/i) ||
    String(allRows[rowIndex][4] || "").toLowerCase().match(/^(normal|high)/i)
    );

    const hasCalCol = taskHeaders.some(h => h.includes("calendar") || h.includes("invite") || h.includes("event"));

    const encRec = encryptValue(newRecurrence);
    const encCal = encryptValue(updatedEventId || existingEventId || (sendInvite ? "Yes" : "No"));
    const encPriority = encryptValue(newPriority);
    const encStatus = encryptValue(newStatus);
    const encDue = newDueDate ? encryptValue(newDueDate) : "";

    if (isCol1Id) {
      if (hasCalCol || taskHeaders.length >= 10) {
        const createdVal = decryptTaskField(allRows[rowIndex][8], "yyyy-MM-dd HH:mm:ss");
        sheet.getRange(rowNum, 2, 1, 9).setValues([[
            newAssignee,
            newDesc,
            encRec,
            encCal,
            encPriority,
            encStatus,
            encDue,
            createdVal ? encryptValue(createdVal) : "",
            allRows[rowIndex][9]
        ]]);
      } else if (isRecAtD) {
        const createdVal = decryptTaskField(allRows[rowIndex][7], "yyyy-MM-dd HH:mm:ss");
        sheet.getRange(rowNum, 2, 1, 9).setValues([[
            newAssignee,
            newDesc,
            encRec,
            encPriority,
            encStatus,
            encDue,
            createdVal ? encryptValue(createdVal) : "",
            allRows[rowIndex][8],
            encCal
        ]]);
      } else {
        const createdVal = decryptTaskField(allRows[rowIndex][6], "yyyy-MM-dd HH:mm:ss");
        sheet.getRange(rowNum, 2, 1, 9).setValues([[
            newAssignee,
            newDesc,
            encPriority,
            encStatus,
            encDue,
            createdVal ? encryptValue(createdVal) : "",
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
        const cleanDateStr = newDueDate ? newDueDate.replace(/-/g, "") : Utilities.formatDate(new Date(), "UTC", "yyyyMMdd");
        const icsContent = [
          "BEGIN:VCALENDAR",
          "PRODID:-//" + getDynamicAppName() + "//Plan My Day//EN",
          "VERSION:2.0",
          "CALSCALE:GREGORIAN",
          "METHOD:REQUEST",
          "BEGIN:VEVENT",
          `UID:${cleanTaskId}@wealthmanagement.app`,
          `DTSTAMP:${Utilities.formatDate(new Date(), "UTC", "yyyyMMdd'T'HHmmss'Z'")}`,
          `ORGANIZER;CN=Wealth Manager:mailto:${callerEmail || finalNewAssignee}`,
          `ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=${finalNewAssignee}:mailto:${finalNewAssignee}`,
          `SUMMARY:Plan My Day: ${finalDesc.substring(0, 50)}`,
          `DESCRIPTION:Task: ${finalDesc}\\nPriority: ${newPriority}\\nDue Date: ${newDueDate || "No deadline"}\\nAssigned By: ${callerEmail}\\nPortal: ${getDynamicPortalUrl()}`,
          `DTSTART;VALUE=DATE:${cleanDateStr}`,
          `DTEND;VALUE=DATE:${cleanDateStr}`,
          "STATUS:CONFIRMED",
          "SEQUENCE:1",
          "END:VEVENT",
          "END:VCALENDAR"
        ].join("\r\n");
        icsSpec = { content: icsContent, filename: `task-${cleanTaskId}.ics` };
      } catch (icsErr) {
      }
    }

    try {
      const truncateDesc = (str, maxLen = 120) => {
        const s = String(str || "").trim();
        return s.length > maxLen ? s.slice(0, maxLen).trim() + "..." : s;
      };
      const shortDesc = escapeHtml(truncateDesc(finalDesc, 120));
      const taskSubject = "[Plan My Day] Task Notification";
      const editorName = getUserNameByEmail(callerEmail) || "Administrator";

      if (oldAssignee && finalNewAssignee && oldAssignee !== finalNewAssignee) {

        const oldBody = `
          <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Task Reassigned</div>
          <p>The task "<b>${shortDesc}</b>" previously assigned to you has been reassigned to <b>${getUserNameByEmail(finalNewAssignee) || finalNewAssignee}</b> by <b>${editorName}</b> in Plan My Day.</p>
          <div style="margin: 20px 0; text-align: center;">
            <a href="${getDynamicPortalUrl()}" style="background-color: #6366f1; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">View in Portal</a>
          </div>
          <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        `;
        if (oldAssignee.includes("@")) {
          const ccEditor = (callerEmail && callerEmail.toLowerCase().trim() !== oldAssignee.toLowerCase().trim()) ? callerEmail : null;
          sendMailAsync_(taskSubject, oldAssignee, oldBody, ccEditor, null, oldAssignee);
        }

        const newBody = `
          <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">New Task Assigned to You</div>
          <p>A task has been assigned to you by <b>${editorName}</b> in Plan My Day:</p>
          <table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13.5px;">
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Description</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${shortDesc}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Priority</td><td style="padding: 8px; border: 1px solid #e2e8f0;">${newPriority}</td></tr>
            <tr><td style="padding: 8px; border: 1px solid #e2e8f0; font-weight: bold; background: #f8fafc;">Due Date</td><td style="padding: 8px; border: 1px solid #e2e8f0; color: #ef4444; font-weight: bold;">${newDueDate || "No deadline"}</td></tr>
          </table>
          <div style="margin: 20px 0; text-align: center;">
            <a href="${getDynamicPortalUrl()}" style="background-color: #6366f1; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">View in Portal</a>
          </div>
          <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        `;
        if (finalNewAssignee.includes("@")) {
          const todayStrTask = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
          const isEditClosed = String(newStatus || "").trim().toLowerCase() === "closed" || String(newStatus || "").trim().toLowerCase() === "completed";
          let ccFinal = null;
          if (!isEditClosed) {
            const ccSet = new Set();
            const cleanAssigneeLower = finalNewAssignee.toLowerCase().trim();
            if (callerEmail && callerEmail.toLowerCase().trim() !== cleanAssigneeLower) ccSet.add(callerEmail.toLowerCase().trim());
            if (newDueDate && newDueDate <= todayStrTask) {
              getUserManagers(cleanAssigneeLower).forEach((m) => { if (m && m !== cleanAssigneeLower) ccSet.add(m); });
            }
            ccFinal = ccSet.size > 0 ? Array.from(ccSet).join(",") : null;
          }
          sendMailAsync_(taskSubject, finalNewAssignee, newBody, ccFinal, false, finalNewAssignee, { noManagerCc: true }, icsSpec);
        }
      } else {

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
            <a href="${getDynamicPortalUrl()}" style="background-color: #6366f1; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">View in Portal</a>
          </div>
          <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        `;
        if (finalNewAssignee && finalNewAssignee.includes("@")) {
          const todayStrTask = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
          const isEditClosed = String(newStatus || "").trim().toLowerCase() === "closed" || String(newStatus || "").trim().toLowerCase() === "completed";
          let ccFinal = null;
          if (!isEditClosed) {
            const ccSet = new Set();
            const cleanAssigneeLower = finalNewAssignee.toLowerCase().trim();
            if (callerEmail && callerEmail.toLowerCase().trim() !== cleanAssigneeLower) ccSet.add(callerEmail.toLowerCase().trim());
            if (newDueDate && newDueDate <= todayStrTask) {
              getUserManagers(cleanAssigneeLower).forEach((m) => { if (m && m !== cleanAssigneeLower) ccSet.add(m); });
            }
            ccFinal = ccSet.size > 0 ? Array.from(ccSet).join(",") : null;
          }
          sendMailAsync_(taskSubject, finalNewAssignee, updateBody, ccFinal, false, finalNewAssignee, { noManagerCc: true }, icsSpec);
        }
      }
    } catch (mailErr) {
    }

    invalidateSummaryCache();
    return "Success - Task updated successfully (" + cleanTaskId + ")";
  } catch (e) {
    return "Error - Failed to edit task: " + (e.message || e);
  }
}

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
      const sheet = getTasksSheet();
      const allRows = sheet.getDataRange().getValues();
      const rowIndex = allRows.findIndex((r, i) => i > 0 && (String(r[0] || "").trim() === cleanTaskId || String(r[7] || "").trim() === cleanTaskId));

      if (rowIndex === -1) return "Error - Task not found.";

      const isCol1Id = String(allRows[rowIndex][0] || "").startsWith("TSK-");
      const headers = (allRows[0] || []).map(h => String(h || "").trim().toLowerCase());

      const idxCreatedBy = headers.findIndex(h => h.includes("created by") || h.includes("assigned by"));
      const rawCreator = idxCreatedBy !== -1 ? allRows[rowIndex][idxCreatedBy] : (isCol1Id ? (allRows[rowIndex][9] !== undefined ? allRows[rowIndex][9] : allRows[rowIndex][7]) : allRows[rowIndex][6]);
      const creatorEmail = decryptValue(rawCreator).trim().toLowerCase();

      if (!isPrivileged && creatorEmail !== callerEmail.toLowerCase()) {
        return "Error - Unauthorized: You can only delete tasks that you created.";
      }

      const idxAssignee = headers.findIndex(h => h.includes("assignee") || h.includes("assigned to"));
      const rawAssignee = idxAssignee !== -1 ? allRows[rowIndex][idxAssignee] : (isCol1Id ? allRows[rowIndex][1] : allRows[rowIndex][0]);
      const taskAssignee = decryptValue(rawAssignee).trim().toLowerCase();
      const idxDesc = headers.findIndex(h => h.includes("desc") || h === "task");
      const rawDesc = decryptValue(idxDesc !== -1 ? allRows[rowIndex][idxDesc] : (isCol1Id ? allRows[rowIndex][2] : allRows[rowIndex][1]));

      const existingDeleteCalId = (isCol1Id ? String(allRows[rowIndex][4] || allRows[rowIndex][9] || "") : String(allRows[rowIndex][3] || allRows[rowIndex][8] || "")).trim();
      try {
        syncTaskWithCalendar({
          taskId: cleanTaskId,
          dueDate: isCol1Id ? allRows[rowIndex][5] : allRows[rowIndex][4],
          calendarEventId: existingDeleteCalId
        }, "DELETE");
      } catch (calErr) {}

      const frozenRows = sheet.getFrozenRows() || 1;
      if (sheet.getMaxRows() <= frozenRows + 1) {
        sheet.insertRowAfter(sheet.getMaxRows());
      }
      sheet.deleteRow(rowIndex + 1);
      invalidateSummaryCache();

      try {
        if (taskAssignee && taskAssignee.includes("@")) {
          const taskSubject = "[Plan My Day] Task Notification";
          const deleterName = getUserNameByEmail(callerEmail) || "Administrator";
          const deleteBody = `
            <div style="font-size: 15px; font-weight: 600; color: #1e293b; margin-bottom: 12px;">Task Deleted</div>
            <p>The task "<b>${escapeHtml(rawDesc || "Task")}</b>" previously assigned to you has been deleted by <b>${escapeHtml(deleterName)}</b> in Plan My Day.</p>
            <div style="margin: 20px 0; text-align: center;">
              <a href="${escapeHtml(getDynamicPortalUrl())}" style="background-color: #6366f1; color: #ffffff; padding: 10px 20px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">View in Portal</a>
            </div>
            <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
          `;
          const ccUser = (creatorEmail && creatorEmail.includes("@") && creatorEmail !== taskAssignee) ? creatorEmail : ((callerEmail && callerEmail !== taskAssignee) ? callerEmail : null);
          sendMailAsync_(taskSubject, taskAssignee, deleteBody, ccUser, null, taskAssignee);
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
    const cfg = getAppDetailsConfig();
    const list = parseAppsListConfig(cfg && cfg.appsList);
    const match = list.find((a) => a.tabId === tabId);
    if (match && match.name) return match.name;
  } catch (e) {}
  return fallbackName;
}

/**
* Executes syncAppCoreSheetsOnAppsListChange.
*/
function syncAppCoreSheetsOnAppsListChange(oldRawAppsList, newRawAppsList) {
  let coreWb = null;
  try { coreWb = getBaseAppDataWorkbook(); } catch (e) {}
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

  _cache.tasksSheet = null;
  _cache.goldSheet = null;
  _cache.ceremonialSheet = null;
  try { CacheService.getScriptCache().removeAll(["tasks_sheet_loc", "gold_sheet_loc"]); } catch (e) {}
}

/**
* Immediately enables Under Maintenance in App Details, emails group mail, and assigns a manager investigation task.
*/
function triggerEmergencyMaintenanceLock(reason, actorEmail, source, offendingPayload) {
  try {
    const now = new Date();
    const end = new Date(now.getFullYear(), now.getMonth() + 1, now.getDate(), now.getHours(), now.getMinutes());
    const fmt = (d) => Utilities.formatDate(d, "Asia/Kolkata", "yyyy-MM-dd HH:mm");
    const maintStr = `${fmt(now)} to ${fmt(end)}`;
    try {
      const sheet = getAppDetailsSheet();
      if (sheet) {
        const vals = sheet.getDataRange().getValues();
        let foundRow = -1;
        for (let i = 1; i < vals.length; i++) {
          if (String(vals[i][0] || "").trim().toLowerCase() === "appscheduledmaintanencedate") {
            foundRow = i + 1;
            break;
          }
        }
        if (foundRow !== -1) sheet.getRange(foundRow, 2).setValue(maintStr);
        else sheet.appendRow(["appScheduledMaintanenceDate", maintStr]);
      }
      _cache.appDetailsConfig = null;
      try { CacheService.getScriptCache().remove("app_details_config"); } catch (cErr) {}
    } catch (mErr) {}

    const actorDisplay = actorEmail ? (getUserNameByEmail(actorEmail) || String(actorEmail).split("@")[0]) : "Unknown / Unauthenticated";
    const safeActor = escapeHtml(actorDisplay);
    const safeSource = escapeHtml(source || "Unknown Endpoint");
    const safeReason = escapeHtml(reason || "Suspicious activity detected");
    const safePayload = escapeHtml(String(offendingPayload || "").slice(0, 300));
    const ts = Utilities.formatDate(now, "Asia/Kolkata", "dd MMM yyyy, hh:mm:ss a");

    const alertHtml = `
      <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 640px; margin: 0 auto; border: 1px solid #fecaca; border-radius: 10px; overflow: hidden;">
        <div style="background: #dc2626; color: #ffffff; padding: 16px 20px; font-weight: 800; font-size: 16px;">SECURITY ALERT: Malicious Activity Detected — App Locked</div>
        <div style="padding: 18px 20px; background: #ffffff; color: #1e293b; font-size: 13.5px; line-height: 1.6;">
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
    const allMgrs = getAllActiveManagerEmails_();
    if (allMgrs.length > 0) {
      const mgrTarget = allMgrs.join(",");
      sendMail("[SECURITY ALERT] Malicious Activity Detected", mgrTarget, alertHtml, null, null, false, mgrTarget, { noManagerCc: true });
    }

    try {
      const tasksSheet = getTasksSheet();
      if (tasksSheet) {
        const taskHeaders = (tasksSheet.getRange(1, 1, 1, Math.max(1, tasksSheet.getLastColumn())).getValues()[0] || []).map(h => String(h || "").trim().toLowerCase());
        const hasTaskIdCol = taskHeaders.some(h => h.includes("task id") || h.includes("unique id") || h === "id");
        const hasCalCol = taskHeaders.some(h => h.includes("calendar") || h.includes("invite") || h === "event");
        const dueStr = Utilities.formatDate(now, "Asia/Kolkata", "yyyy-MM-dd");
        const nowStr = Utilities.formatDate(now, "Asia/Kolkata", "yyyy-MM-dd HH:mm:ss");
        const sysEmail = allMgrs[0] || "System";
        const taskDesc = `SECURITY INVESTIGATION: ${reason} at ${source} by ${actorDisplay} (${ts}). Payload: ${String(offendingPayload || "").slice(0, 120)}`;
        allMgrs.forEach((mgrEmail) => {
          const tId = "TSK-" + Utilities.formatDate(now, "Asia/Kolkata", "yyyyMMdd") + "-" + Math.floor(1000 + Math.random() * 9000);
          let row = [];
          if (hasTaskIdCol && (hasCalCol || taskHeaders.length >= 10)) {
            row = [tId, encryptValue(mgrEmail), encryptValue(taskDesc), encryptValue("None"), encryptValue("No"), encryptValue("High"), encryptValue("Open"), encryptValue(dueStr), encryptValue(nowStr), encryptValue(sysEmail)];
          } else if (hasTaskIdCol) {
            row = [tId, encryptValue(mgrEmail), encryptValue(taskDesc), encryptValue("None"), encryptValue("High"), encryptValue("Open"), encryptValue(dueStr), encryptValue(nowStr), encryptValue(sysEmail)];
          } else {
            row = [encryptValue(mgrEmail), encryptValue(taskDesc), encryptValue("None"), encryptValue("No"), encryptValue("High"), encryptValue("Open"), encryptValue(dueStr), encryptValue(nowStr), encryptValue(sysEmail)];
          }
          tasksSheet.insertRowBefore(2);
          tasksSheet.getRange(2, 1, 1, row.length).setValues([row]);
        });
      }
    } catch (tErr) {}
  } catch (e) {}
}

/**
* Loads and caches key-value application settings including maintenance window state.
*/
function getAppDetailsConfig() {
  if (_cache.appDetailsConfig) return _cache.appDetailsConfig;
  const cacheKey = "app_details_config";
  try {
    const cached = CacheService.getScriptCache().get(cacheKey);
    if (cached) {
      const parsed = JSON.parse(cached);
      if (parsed && typeof parsed === "object" && Object.keys(parsed).length > 2) {
        _cache.appDetailsConfig = parsed;
        return parsed;
      }
    }
  } catch (e) {}

  const config = {};
  let hasSheetEntries = false;
  try {
    const sheet = getAppDetailsSheet();
    if (sheet) {
      const vals = sheet.getDataRange().getValues();
      if (vals && vals.length > 1) {
        for (let i = 1; i < vals.length; i++) {
          const k = String(decryptValue(String(vals[i][0] || "")) || vals[i][0] || "").trim();
          const rawV = vals[i][1] !== undefined && vals[i][1] !== null ? vals[i][1] : "";
          const v = String(decryptValue(String(rawV)) || rawV).trim();
          if (k) {
            config[k] = v;
            hasSheetEntries = true;
          }
        }
      }
    }
    config.portalUrl = config.appProdUrl || (typeof ScriptApp !== "undefined" && ScriptApp.getService ? ScriptApp.getService().getUrl() : "");
    config.viewInPortalUrl = config.portalUrl;

    const maintWindow = parseMaintenanceWindow(config.appScheduledMaintanenceDate);
    config.isUnderMaintenance = Boolean(maintWindow.isUnderMaintenance);
    config.maintenanceStart = maintWindow.startStr;
    config.maintenanceEnd = maintWindow.endStr;
    config.maintStartTs = maintWindow.startDate ? maintWindow.startDate.getTime() : 0;
    config.maintEndTs = maintWindow.endDate ? maintWindow.endDate.getTime() : 0;

    if (hasSheetEntries) {
      try {
        CacheService.getScriptCache().put(cacheKey, JSON.stringify(config), 21600);
      } catch (cErr) {}
    }
  } catch (err) {}

  _cache.appDetailsConfig = config;
  return config;
}

/**
* Returns cached App Details config without opening spreadsheets or Drive.
*/
function getCachedAppDetailsConfigOnly() {
  if (_cache.appDetailsConfig && Object.keys(_cache.appDetailsConfig).length > 2) {
    return _cache.appDetailsConfig;
  }
  try {
    const cached = CacheService.getScriptCache().get("app_details_config");
    if (cached) {
      const parsed = JSON.parse(cached);
      if (parsed && typeof parsed === "object" && Object.keys(parsed).length > 2) {
        _cache.appDetailsConfig = parsed;
        return parsed;
      }
    }
  } catch (e) {}
  return null;
}

/**
* Converts a Google Drive share/uc URL into a direct .png image URL for favicon/logo rendering.
*/
function normalizeAppLogoUrl(rawUrl) {
  const url = String(rawUrl || "").trim();
  if (!url) return "";
  const m = url.match(/drive\.google\.com\/file\/d\/([^/?#]+)/i) || url.match(/drive\.google\.com\/.*[?&]id=([^&#]+)/i);
  return (m && m[1]) ? ("https://drive.google.com/thumbnail?id=" + m[1] + "&sz=w256&ext=.png") : url;
}

/**
* Safely sets favicon URL on HtmlOutput without failing page initialization if Apps Script rejects the image type.
*/
function applyFaviconSafely(htmlOutput, faviconUrl) {
  if (!htmlOutput || !faviconUrl) return htmlOutput;
  try {
    htmlOutput.setFaviconUrl(faviconUrl);
  } catch (e) {}
  return htmlOutput;
}

/**
* Builds the sanitized public application configuration object safe for client hydration.
*/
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
  if (leadershipTeam.length === 0) {
    const ceoFallback = String(getCfgCI("ceo") || "").trim();
    const archFallback = String(getCfgCI("leadArchitect") || getCfgCI("architect") || "").trim();
    const devFallback = String(getCfgCI("leadDeveloper") || getCfgCI("developer") || "").trim();
    if (ceoFallback) leadershipTeam.push({ role: "CEO", name: ceoFallback });
    if (archFallback) leadershipTeam.push({ role: "Architect", name: archFallback });
    if (devFallback) leadershipTeam.push({ role: "Developer", name: devFallback });
  }
  return {
    appName: dynamicAppName,
    appVersion: dynamicAppVersion,
    appTitle: dynamicAppTitle,
    appLogoUrl: normalizeAppLogoUrl(getCfgCI("appLogoUrl")),
    appScheduledMaintanenceDate: cfg.appScheduledMaintanenceDate || "",
    isUnderMaintenance: Boolean(maintWindow.isUnderMaintenance),
    maintenanceStart: maintWindow.startStr,
    maintenanceEnd: maintWindow.endStr,
    appsList: cfg.appsList || "",
    leadershipTeam: leadershipTeam,
    inactivityTimeoutMinutes: cfg.inactivityTimeoutMinutes || "5",
    sessionWarningCountdownSeconds: cfg.sessionWarningCountdownSeconds || "60",
    closedTasksRetentionDays: cfg.closedTasksRetentionDays || "15",
    otpHistoryRetentionDays: cfg.otpHistoryRetentionDays || "30",
    otpExpiryMinutes: cfg.otpExpiryMinutes || "10",
    inactiveWarnDay1: cfg.inactiveWarnDay1 || "25",
    inactiveWarnDay2: cfg.inactiveWarnDay2 || "31",
    inactiveDeactivateDays: cfg.inactiveDeactivateDays || "32",
    goldMilestoneStep: cfg.goldMilestoneStep || "100000",
    principalMilestoneStep: cfg.principalMilestoneStep || "1000000",
    pinExpiryDays: cfg.pinExpiryDays || "30"
  };
}

/**
* Reads a required App Details setting (case-insensitive key match) and throws if missing or empty (no fallback).
*/
function getRequiredAppDetail(key) {
  const cfg = getAppDetailsConfig();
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
}

/**
* Reads a required positive integer setting from App Details config and throws if missing or invalid.
*/
function getDynamicIntConfig(key, _unusedDefault = null, minVal = 1) {
  const raw = getRequiredAppDetail(key);
  const parsed = parseInt(raw, 10);
  if (isNaN(parsed) || parsed < minVal) {
    throw new Error("Invalid integer value for App Details key '" + key + "': " + raw);
  }
  return parsed;
}

/**
* Returns the configured application display name directly from App Details (throws if missing).
*/
function getDynamicAppName() {
  return getRequiredAppDetail("appName");
}

/**
* Returns the configured application version label directly from App Details config.
*/
function getDynamicAppVersion() {
  const cfg = getAppDetailsConfig();
  return (cfg && cfg.appVersion !== undefined && cfg.appVersion !== null) ? String(cfg.appVersion).trim() : "";
}

/**
* Returns the active production portal URL directly from App Details (throws if missing).
*/
function getDynamicPortalUrl() {
  return getRequiredAppDetail("appProdUrl");
}

/**
* Returns the optional VIP birthday email in lowercase if configured in App Details.
*/
function getDynamicVipBirthdayEmail() {
  try {
    const cfg = getAppDetailsConfig();
    const raw = cfg && cfg.vipBirthdayEmail ? String(cfg.vipBirthdayEmail).trim() : "";
    return raw.toLowerCase();
  } catch (e) {
    return "";
  }
}

/**
* Returns the configured spreadsheet URL for application operational data and Users sheet (throws if missing).
*/
function getDynamicAppDataSpreadsheetUrl() {
  return getRequiredAppDetail("appDataAndOtherContributionsSpreadsheetUrl");
}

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
function getDynamicGoldSpreadsheetUrl() {
  return getRequiredAppDetail("liveGoldSilverGMPSpreadsheetUrl");
}

/**
* Returns the configured spreadsheet URL for Gold Transactions (checks optional goldSpreadsheetUrl, else requires liveGoldSilverGMPSpreadsheetUrl).
*/
function getDynamicGoldTransactionsSpreadsheetUrl() {
  const cfg = getAppDetailsConfig();
  const specific = cfg && (cfg.goldTransactionsSpreadsheetUrl || cfg.goldSpreadsheetUrl);
  if (specific && String(specific).trim()) return String(specific).trim();
  return getRequiredAppDetail("liveGoldSilverGMPSpreadsheetUrl");
}

/**
* Returns the configured maximum number of active Manager accounts allowed (throws if missing or invalid).
*/
function getDynamicMaxActiveManagers() {
  return getDynamicIntConfig("maxActiveManagers", null, 1);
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
function clearAppDetailsCache(clearUrlDiscovery = false) {
  try {
    _cache.appDetailsConfig = null;
    _cache.allUsersSheetData = null;
    _cache.liveGoldPrice = null;
    _cache.liveSilverPrice = null;
    if (clearUrlDiscovery) {
      _cache.appDetailsWorkbook = null;
      _cache.appDetailsSheet = null;
      _cache.usersWorkbook = null;
      _cache.usersSheet = null;
      _cache.goldWorkbook = null;
      _cache.goldSheet = null;
      _cache.goldCandidateWorkbooks = null;
      _cache.liveGoldPrice = null;
      _cache.liveSilverPrice = null;
      try { PropertiesService.getScriptProperties().deleteProperty("AUTO_DISCOVERED_USERS_SPREADSHEET_URL"); } catch (pErr) {}
      try { PropertiesService.getScriptProperties().deleteProperty("AUTO_DISCOVERED_APP_DETAILS_SPREADSHEET_URL"); } catch (pErr2) {}
    }
    const sc = CacheService.getScriptCache();
    const keysToRemove = ["app_details_config"];
    if (clearUrlDiscovery) {
      keysToRemove.push("wb_url_finance", "wb_url_gold", "wb_url_ceremony", "wb_url_tasks", "wb_url_base", "liveGoldPrice", "liveSilverPrice");
    }
    sc.removeAll(keysToRemove);
    try { invalidateSummaryCache(); } catch (eInv) {}
    invalidateSummaryCache();
  } catch (e) {}
}

/**
* Returns App Details configuration key-value rows for Admin/Manager portal users (supports server-side pagination).
*/
function getAppDetailsData(authToken, options) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return options ? { rows: [], page: 1, pageSize: 10, totalCount: 0, totalPages: 0 } : [];
  const allRows = getOrComputeSummary("appDetailsData_admin", () => {
    let sheet = getAppDetailsSheet();
    let vals = sheet ? sheet.getDataRange().getValues() : [];
    if (!vals || vals.length <= 1) {
      _cache.appDetailsWorkbook = null;
      _cache.appDetailsSheet = null;
      sheet = getAppDetailsSheet();
      vals = sheet ? sheet.getDataRange().getValues() : [];
    }
    if (!vals || vals.length <= 1) return [];
    return buildAppDetailsRowsFromValues(vals);
  });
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
function notifyAppDetailChange(action, key, oldValue, newValue, callerEmailInput) {
  try {
    const allMgrs = getAllActiveManagerEmails_();
    if (!allMgrs || allMgrs.length === 0) return;
    const mgrTarget = allMgrs.join(",");

    const callerEmail = callerEmailInput && String(callerEmailInput).includes("@")
    ? extractCleanEmail(callerEmailInput)
    : getActiveOrLoggedInEmail(callerEmailInput);
    const callerName = getUserNameByEmail(callerEmail) || (callerEmail ? callerEmail.split("@")[0] : "Administrator");
    const performedByDisplay = callerEmail ? (callerName + " (" + callerEmail + ")") : callerName;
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
    if (action === "CREATED") {
      changeDetailsHtml = '<tr>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #475569; width: 35%;">New Value</td>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; color: #0f172a; word-break: break-all; font-size: 13px;">' + escapeHtml(newValue || "(Empty)") + '</td>' +
      '</tr>';
    } else if (action === "UPDATED") {
      changeDetailsHtml = '<tr>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #475569; width: 35%;">Previous Value</td>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; color: #64748b; word-break: break-all; font-size: 13px; text-decoration: line-through;">' + escapeHtml(oldValue || "(Empty)") + '</td>' +
      '</tr>' +
      '<tr>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #475569; width: 35%;">New Value</td>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; color: #0f172a; word-break: break-all; font-size: 13px; font-weight: 700;">' + escapeHtml(newValue || "(Empty)") + '</td>' +
      '</tr>';
    } else if (action === "DELETED") {
      changeDetailsHtml = '<tr>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #475569; width: 35%;">Deleted Value</td>' +
      '<td style="padding: 10px 14px; border: 1px solid #e2e8f0; color: #ef4444; word-break: break-all; font-size: 13px; text-decoration: line-through;">' + escapeHtml(oldValue || "(Empty)") + '</td>' +
      '</tr>';
    }

    const bodyHtml = '<div style="font-family: Arial, sans-serif; max-width: 560px; color: #1e293b; margin: 0 auto;">' +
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

    const threadSubject = "App Configuration Updates";
    let threads = null;
    try {
      threads = GmailApp.search('subject:"' + threadSubject + '" to:' + allMgrs[0], 0, 3);
      if (!threads || threads.length === 0) {
        threads = GmailApp.search('subject:"' + threadSubject + '"', 0, 3);
      }
    } catch (tErr) {}

    if (threads && threads.length > 0) {
      const msgs = threads[0].getMessages();
      if (msgs && msgs.length > 0) {
        replyMail(msgs, mgrTarget, bodyHtml, null, null, { noManagerCc: true }, false, mgrTarget);
        return;
      }
    }

    sendMail(threadSubject, mgrTarget, bodyHtml, null, null, false, mgrTarget, { noManagerCc: true });
  } catch (err) {}
}

/**
* Queues App Details email + audit log notifications to run asynchronously via a 1s time-based trigger.
*/
function enqueueAsyncAppDetailNotification(taskPayload) {
  try {
    const props = PropertiesService.getScriptProperties();
    const lock = LockService.getScriptLock();
    const locked = lock.tryLock(2000);
    try {
      const raw = props.getProperty("PENDING_ASYNC_NOTIFY_QUEUE_V1");
      const queue = raw ? JSON.parse(raw) : [];
      queue.push(taskPayload);
      props.setProperty("PENDING_ASYNC_NOTIFY_QUEUE_V1", JSON.stringify(queue.slice(-25)));
    } finally {
      if (locked) lock.releaseLock();
    }
    if (typeof ScriptApp !== "undefined" && typeof ScriptApp.newTrigger === "function") {
      const existing = ScriptApp.getProjectTriggers().some((t) => t.getHandlerFunction() === "flushAsyncNotificationQueue");
      if (!existing) {
        ScriptApp.newTrigger("flushAsyncNotificationQueue").timeBased().after(1000).create();
      }
      return true;
    }
  } catch (e) {}
  try {
    processSingleAsyncNotificationTask(taskPayload);
  } catch (fallbackErr) {}
  return false;
}

/**
* Executes notifyActiveUsersOnAppsListChange.
*/
function notifyActiveUsersOnAppsListChange(oldRaw, newRaw) {
  try {
    const oldList = parseAppsListConfig(oldRaw);
    const newList = parseAppsListConfig(newRaw);
    const oldByTab = {};
    const oldByName = {};
    oldList.forEach((it) => {
      if (it.tabId) oldByTab[it.tabId] = it;
      if (it.name) oldByName[it.name.toLowerCase()] = it;
    });

    const now = new Date();
    const istY = Number(Utilities.formatDate(now, "Asia/Kolkata", "yyyy"));
    const istM = Number(Utilities.formatDate(now, "Asia/Kolkata", "M"));
    const lastDayStr = Utilities.formatDate(new Date(istY, istM, 0), "Asia/Kolkata", "dd MMMM yyyy");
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
      if (oldFree && !newFree) {
        changeLines.push(`<li><b>${escapeHtml(newName)} (Free to Paid):</b> This app is no longer free. The monthly fee is <b>₹${newPrice.toLocaleString("en-IN")}</b> and will be charged starting next month. If you do not wish to pay, please remove access from your Account Profile on or before <b>${escapeHtml(lastDayStr)}</b>.</li>`);
      } else if (!oldFree && newFree) {
        changeLines.push(`<li><b>${escapeHtml(newName)} (Paid to Free):</b> You no longer need to pay for this app from now on, and it remains available to you.</li>`);
      } else if (!oldFree && !newFree && newPrice !== oldPrice) {
        if (newPrice > oldPrice) {
          changeLines.push(`<li><b>${escapeHtml(newName)} (Price Increased):</b> Monthly fee changed from <b>₹${oldPrice.toLocaleString("en-IN")}</b> to <b>₹${newPrice.toLocaleString("en-IN")}</b>. If you do not wish to pay the increased price, please remove access from your Account Profile on or before <b>${escapeHtml(lastDayStr)}</b>.</li>`);
        } else {
          changeLines.push(`<li><b>${escapeHtml(newName)} (Price Decreased):</b> Monthly fee changed from <b>₹${oldPrice.toLocaleString("en-IN")}</b> to <b>₹${newPrice.toLocaleString("en-IN")}</b>.</li>`);
        }
      }
    });

    if (changeLines.length === 0) return;

    const allMgrs = getAllActiveManagerEmails_();
    const activeEmails = getAllActiveUserEmails_();
    if (activeEmails.length === 0 && allMgrs.length === 0) return;

    const appTitle = getDynamicAppTitle();
    const subject = "Portal Apps & Pricing Update";
    const bodyHtml = `
      <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; max-width: 600px; margin: 0 auto;">
        <p>Dear Member,</p>
        <p>The following updates have been made to <strong>${escapeHtml(appTitle)}</strong> apps and pricing:</p>
        <ul style="padding-left: 18px; line-height: 1.65; color: #334155;">${changeLines.join("")}</ul>
        <b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
      </div>
    `;
    const primaryTo = allMgrs[0] || activeEmails[0];
    const bccStr = activeEmails.filter((e) => e !== primaryTo).join(",");
    const threads = GmailApp.search(`subject:"${subject.replace(/"/g, '\\"')}"`, 0, 1);
    if (threads && threads.length > 0) {
      replyMail(threads[0].getMessages(), primaryTo, bodyHtml, null, groupEmail || null, null, bccStr || false, groupEmail || null);
    } else {
      sendMail(subject, primaryTo, bodyHtml, null, groupEmail || null, bccStr || false, groupEmail || null);
    }
  } catch (e) {}
}

/**
* Creates or updates an App Details configuration setting strictly after verifying Admin session.
*/
function saveAppDetail(key, value, authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return { success: false, message: "Unauthorized: Admin or Manager session required." };
  if (checkAndBlockMaliciousInput({ key, value }, "saveAppDetail", session.email)) {
    return { success: false, message: "Security alert triggered. Request blocked." };
  }
  if (!key || !String(key).trim()) return { success: false, message: "Key name cannot be empty." };
  const cleanKey = sanitizeSheetInput(String(key).trim());
  const cleanVal = sanitizeSheetInput(String(value !== undefined && value !== null ? value : "").trim());

  return withScriptLock(() => {
    const sheet = getAppDetailsSheet();
    const vals = sheet.getDataRange().getValues();
    let foundRow = -1;
    let oldVal = "";
    let actualKeyName = cleanKey;

    for (let i = 1; i < vals.length; i++) {
      const decK = String(decryptValue(String(vals[i][0] || "")) || vals[i][0] || "").trim();
      if (decK.toLowerCase() === cleanKey.toLowerCase()) {
        foundRow = i + 1;
        actualKeyName = decK || cleanKey;
        const rawOldV = vals[i][1] !== undefined && vals[i][1] !== null ? vals[i][1] : "";
        oldVal = String(decryptValue(String(rawOldV)) || rawOldV).trim();
        break;
      }
    }

    const isCreate = (foundRow === -1);
    const encKey = encryptValue(actualKeyName);
    const encVal = cleanVal ? encryptValue(cleanVal) : "";
    if (!isCreate) {
      sheet.getRange(foundRow, 1, 1, 2).setValues([[encKey, encVal]]);
      vals[foundRow - 1][0] = encKey;
      vals[foundRow - 1][1] = encVal;
    } else {
      sheet.appendRow([encKey, encVal]);
      vals.push([encKey, encVal]);
    }

    const isUrlKey = cleanKey.toLowerCase().includes("url");
    clearAppDetailsCache(isUrlKey);
    const warmedCfg = {};
    for (let i = 1; i < vals.length; i++) {
      const k = String(decryptValue(String(vals[i][0] || "")) || vals[i][0] || "").trim();
      const rawV = vals[i][1] !== undefined && vals[i][1] !== null ? vals[i][1] : "";
      const v = String(decryptValue(String(rawV)) || rawV).trim();
      if (k) warmedCfg[k] = v;
    }
    warmedCfg[actualKeyName] = cleanVal;
    _cache.appDetailsConfig = warmedCfg;
    const updatedRows = buildAppDetailsRowsFromValues(vals);

    if (isCreate || oldVal !== cleanVal) {
      if (actualKeyName.toLowerCase() === "appslist") {
        try { syncAppCoreSheetsOnAppsListChange(oldVal, cleanVal); } catch (syncErr) {}
      }
      if (actualKeyName.toLowerCase() === "appscheduledmaintanencedate" && oldVal && !cleanVal) {
        try {
          const oldW = parseMaintenanceWindow(oldVal);
          if (oldW && oldW.startDate) {
            PropertiesService.getScriptProperties().setProperty("maint_alert_" + oldW.startDate.getTime() + "_cancelled", new Date().toISOString());
          }
        } catch (mErr) {}
      }
      enqueueAsyncAppDetailNotification({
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
      appDetails: updatedRows
    };
  });
}

/**
* Cancels an active maintenance schedule and queues user restoration email notifications.
*/
function cancelScheduledMaintenance(authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return { success: false, message: "Unauthorized: Admin or Manager session required." };
  const config = getAppDetailsConfig();
  const rawVal = config.appScheduledMaintanenceDate;

  const saveRes = saveAppDetail("appScheduledMaintanenceDate", "", authToken);

  if (rawVal) {
    try {
      const mw = parseMaintenanceWindow(rawVal);
      if (mw && mw.startDate) {
        const props = PropertiesService.getScriptProperties();
        const prefix = "maint_alert_" + mw.startDate.getTime() + "_";
        props.setProperty(prefix + "cancelled", new Date().toISOString());
        props.setProperty(prefix + "finished", new Date().toISOString());
      }
    } catch (mErr) {}
    enqueueAsyncAppDetailNotification({
      type: "cancelMaintenance",
      rawVal: rawVal,
      actorEmail: session.email
    });
  }

  return {
    success: true,
    message: "Scheduled maintenance cancelled successfully.",
    appDetails: saveRes && saveRes.appDetails ? saveRes.appDetails : undefined
  };
}

/**
* Executes a privileged manual trigger job after verifying an Admin or Manager session.
*/
function getManualTriggerScopeSet_(session) {
  return (session && session.roleLower === "manager") ? getManagerTeamEmailsSet_(session.email) : null;
}

/**
* Executes a privileged manual trigger job after verifying an Admin or Manager session.
*/
function executeManualTriggerAction(actionFn, fallbackMessage, authToken, triggerName = "ManualTrigger") {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) {
    return { success: false, message: "Unauthorized: Admin or Manager session required." };
  }
  try {
    const res = actionFn(session);
    return res || fallbackMessage;
  } catch (e) {
    return { success: false, message: "Error executing action: " + (e.message || e) };
  }
}

/**
* Manually triggers chit profit email dispatch for privileged users.
*/
function executeManualChitProfitEmail(authToken) {
  return executeManualTriggerAction((s) => sendChitProfitMail(true, getManualTriggerScopeSet_(s)), "Success - Chit profit email triggered successfully", authToken, "executeManualChitProfitEmail");
}

/**
* Manually refreshes chit overview amounts for privileged users.
*/
function executeManualChitOverviewAmount(authToken) {
  return executeManualTriggerAction(() => { refreshChitOverview(); return "Success - Chit overview amounts updated successfully"; }, "Success - Chit overview amounts updated successfully", authToken, "executeManualChitOverviewAmount");
}

/**
* Manually triggers daily IPO GMP alert email dispatch for privileged users.
*/
function executeManualGmpAlertEmail(authToken) {
  return executeManualTriggerAction(() => sendDailyIpoGmpEmail(), "Success - Live GMP email check triggered successfully", authToken, "executeManualGmpAlertEmail");
}

/**
* Manually triggers daily gold and silver price email dispatch for privileged users.
*/
function executeManualGoldPriceEmail(authToken) {
  return executeManualTriggerAction(() => sendDailyGoldPriceEmail(true), "Success - Live Gold & Silver price email triggered successfully", authToken, "executeManualGoldPriceEmail");
}

/**
* Manually triggers daily task reminder email dispatch for privileged users.
*/
function executeManualTaskReminders(authToken) {
  return executeManualTriggerAction((s) => sendDailyTaskReminders(getManualTriggerScopeSet_(s)), "Success - Daily task reminders triggered successfully", authToken, "executeManualTaskReminders");
}

/**
* Manually dispatches monthly bill emails to all active users.
*/
function executeManualMonthlyBills(authToken) {
  return executeManualTriggerAction((s) => sendMonthlyBills(true, getManualTriggerScopeSet_(s)), "Success - Monthly bill emails processed", authToken, "executeManualMonthlyBills");
}

/**
* Manually enforces monthly bill payment check (normally runs on the 15th).
*/
function executeManualEnforceBillPayments(authToken) {
  return executeManualTriggerAction((s) => enforceMonthlyBillPayments(true, getManualTriggerScopeSet_(s)), "Success - Monthly bill payment enforcement completed", authToken, "executeManualEnforceBillPayments");
}

/**
* Encrypts or decrypts a string for privileged Admin/Manager manual trigger utility.
*/
function executeManualCryptoString(mode, text, authToken) {
  const session = requireAuthSession(authToken, { requirePrivileged: true });
  if (!session) return { success: false, message: "Unauthorized: Admin or Manager session required." };
  const raw = String(text === undefined || text === null ? "" : text);
  if (!raw) return { success: false, message: "Please enter a string." };
  const isDecrypt = String(mode || "").toLowerCase() === "decrypt";
  const result = isDecrypt ? String(decryptValue(raw) || "") : String(encryptValue(raw) || "");
  return { success: true, result };
}

/**
* Manually cleans expired OTP entries from Forgot Password History for privileged users.
*/
function executeManualCleanExpiredOtp(authToken) {
  return executeManualTriggerAction(() => "Success - Expired OTP cleanup completed (" + cleanExpiredForgotPasswordHistory() + " entries removed)", "Success - Expired OTP cleanup completed", authToken, "executeManualCleanExpiredOtp");
}

/**
* Manually cleans up closed tasks older than configured closedTasksRetentionDays (default 15 days).
*/
function executeManualCleanupClosedTasks(authToken) {
  const days = getDynamicIntConfig("closedTasksRetentionDays", 15, 1);
  return executeManualTriggerAction(() => cleanupOldClosedTasks(days), "Success - Closed tasks older than " + days + " days cleaned successfully", authToken, "executeManualCleanupClosedTasks");
}

/**
* Manually triggers estimated chit amount email dispatch for the selected month ("current" or "last").
*/
function executeManualEstimatedChitEmail(monthMode, authToken) {
  return executeManualTriggerAction((s) => {
    estimatedChitAmount(monthMode || "current", getManualTriggerScopeSet_(s));
    return "Success - Estimated chit email triggered for " + (String(monthMode || "current").toLowerCase() === "last" ? "Last Month" : "This Month");
  }, "Success - Estimated chit email triggered successfully", authToken, "executeManualEstimatedChitEmail");
}

/**
* Manually triggers consolidated monthly financial report emails for the selected month ("current" or "last").
*/
function executeManualMonthlyReportEmail(monthMode, authToken) {
  return executeManualTriggerAction((s) => {
    prepareOwnerMonthlyReport(true, monthMode || "current", getManualTriggerScopeSet_(s));
    return "Success - Monthly report triggered for " + (String(monthMode || "current").toLowerCase() === "last" ? "Last Month" : "This Month");
  }, "Success - Monthly report triggered successfully", authToken, "executeManualMonthlyReportEmail");
}

/**
* Manually runs 32-day user inactivity check for privileged users.
*/
function executeManualInactiveUsersCheck(authToken) {
  return executeManualTriggerAction((s) => processInactiveUsers(getManualTriggerScopeSet_(s)), "Success - Inactive users check completed", authToken, "executeManualInactiveUsersCheck");
}

/**
* Manually runs zero-entry month-end check for privileged users.
*/
function executeManualZeroEntryReminder(authToken) {
  return executeManualTriggerAction((s) => {
    reminderForAssigningZero(getManualTriggerScopeSet_(s));
    return "Success - Zero-entry month-end check completed";
  }, "Success - Zero-entry month-end check completed", authToken, "executeManualZeroEntryReminder");
}

/**
* Manually triggers daily birthday greeting emails for privileged users.
*/
function executeManualBirthdayGreetings(authToken) {
  return executeManualTriggerAction((s) => {
    sendDailyBirthdayGreetings(true, "", getManualTriggerScopeSet_(s));
    return "Success - Birthday greetings check completed";
  }, "Success - Birthday greetings check completed", authToken, "executeManualBirthdayGreetings");
}

/**
* Manually runs scheduled maintenance alert notifications for privileged users.
*/
function executeManualMaintenanceAlerts(authToken) {
  return executeManualTriggerAction(() => {
    sendScheduledMaintenanceAlerts();
    return "Success - Scheduled maintenance alerts check completed";
  }, "Success - Scheduled maintenance alerts check completed", authToken, "executeManualMaintenanceAlerts");
}

/**
* Manually marks pending OTP codes older than configured otpExpiryMinutes as Expired for privileged users.
*/
function executeManualExpirePendingOtps(authToken) {
  return executeManualTriggerAction(() => {
    expirePendingOtps();
    return "Success - Pending OTPs expired check completed";
  }, "Success - Pending OTPs expired check completed", authToken, "executeManualExpirePendingOtps");
}

/**
* Manually fills unassigned monthly balance cells with zeros across active finance sheets.
*/
function executeManualAssignZeros(authToken) {
  return executeManualTriggerAction((s) => {
    assignZeros(getManualTriggerScopeSet_(s));
    return "Success - Unassigned cells filled with zeros";
  }, "Success - Unassigned cells filled with zeros", authToken, "executeManualAssignZeros");
}

/**
* Manually archives and resets finance sheets for a new calendar year.
*/
function executeManualResetSheets(authToken) {
  return executeManualTriggerAction(() => {
    resetSheets();
    return "Success - Annual finance sheets reset completed";
  }, "Success - Annual finance sheets reset completed", authToken, "executeManualResetSheets");
}

/**
* Manually checks active finance sheets for missing mobile numbers and sends threaded alerts.
*/
function executeManualMissingMobileAlerts(authToken) {
  return executeManualTriggerAction((s) => sendMissingMobileNumberAlerts(getManualTriggerScopeSet_(s)), "Success - Missing mobile number alerts check completed", authToken, "executeManualMissingMobileAlerts");
}

/**
* Manually creates Plan My Day tasks for chits ending in the next 2 months within caller's team scope.
*/
function executeManualChitsEndingInTwoMonths(authToken) {
  return executeManualTriggerAction((s) => notifyChitsEndingInTwoMonths(true, getManualTriggerScopeSet_(s)), "Success - Chits ending in 2 months check completed", authToken, "executeManualChitsEndingInTwoMonths");
}

/**
* Manually clears all portal data (Finance, Gold, Events, Tasks) for selected Inactive users.
*/
function executeManualClearInactiveUsersData(userEmailsJson, authToken) {
  return executeManualTriggerAction((session) => {
    let emails = [];
    try {
      const parsed = typeof userEmailsJson === "string" ? JSON.parse(userEmailsJson) : userEmailsJson;
      if (Array.isArray(parsed)) emails = parsed;
    } catch (e) {}
    const cleanEmails = [...new Set(emails.map((e) => extractCleanEmail(e) || String(e || "").trim().toLowerCase()).filter(Boolean))];
    if (cleanEmails.length === 0) return "Error - Please select at least one inactive user.";

    const allUsers = getAllUsersSheetData();
    const cols = getUsersColumnIndices((allUsers && allUsers[0]) || []);
    const mgrScope = getManualTriggerScopeSet_(session);
    const inactiveSet = new Set();
    for (let i = 1; i < (allUsers ? allUsers.length : 0); i++) {
      const em = extractCleanEmail(allUsers[i][cols.emailCol]) || String(allUsers[i][cols.emailCol] || "").trim().toLowerCase();
      const st = String(allUsers[i][cols.statusCol] || "").trim().toLowerCase();
      if (em && st === "inactive" && (!mgrScope || mgrScope.has(em))) inactiveSet.add(em);
    }

    const validTargets = cleanEmails.filter((em) => inactiveSet.has(em));
    if (validTargets.length === 0) return "Error - Only Inactive users in your team can have their data cleared.";

    validTargets.forEach((em, idx) => {
      if (idx === 0) {
        purgeUserDataAsync_(em, session ? session.email : "Admin", "Cleared Manually via Admin Portal");
      } else {
        enqueueAsyncAppDetailNotification({
          type: "purgeUserData",
          targetEmail: em,
          actorEmail: session ? session.email : "Admin",
          reason: "Cleared Manually via Admin Portal"
        });
      }
    });
    invalidateFinCache_();
    invalidateSummaryCache();
    return "Success - Data cleared for " + validTargets.length + " inactive user(s).";
  }, "Success - Selected inactive user data cleared", authToken, "executeManualClearInactiveUsersData");
}

// --- 1.8 ADDITIONAL WEB APP HELPERS ---

/**
* Asynchronous client RPC returning sanitized public App Details configuration.
*/
function getPublicAppConfig() {
  return buildPublicAppConfig(getAppDetailsConfig());
}

/**
* Builds the decrypted App Details key-value array directly from in-memory sheet rows.
*/
function buildAppDetailsRowsFromValues(vals) {
  const result = [];
  if (!Array.isArray(vals) || vals.length <= 1) return result;
  for (let i = 1; i < vals.length; i++) {
    const k = String(decryptValue(String(vals[i][0] || "")) || vals[i][0] || "").trim();
    const rawV = vals[i][1] !== undefined && vals[i][1] !== null ? vals[i][1] : "";
    const v = String(decryptValue(String(rawV)) || rawV).trim();
    if (k) result.push({ key: k, value: v, rowIndex: i + 1 });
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
  const config = getAppDetailsConfig();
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
function sendMaintenanceCancelledBroadcast(rawVal) {
  if (!rawVal) return;
  const maintWindow = parseMaintenanceWindow(rawVal);
  const tz = "Asia/Kolkata";
  const startFmt = maintWindow.startDate ? Utilities.formatDate(maintWindow.startDate, tz, "dd MMM yyyy, hh:mm a") : "";
  const endFmt = maintWindow.endDate ? Utilities.formatDate(maintWindow.endDate, tz, "dd MMM yyyy, hh:mm a") : "";

  const activeUserEmails = getAllActiveUserEmails_();

  const body = `
    <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; color:#1e293b; max-width:600px; margin:0 auto; padding:20px; line-height:1.6;">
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

  const threadSubject = "Scheduled Maintenance";
  const allMgrs = getAllActiveManagerEmails_();
  const primaryRecipient = allMgrs[0] || "";
  const ccRecipient = allMgrs.slice(1).join(",") || null;
  const mgrSet = new Set(allMgrs);
  const bccRecipients = [...new Set(activeUserEmails.filter(e => e && !mgrSet.has(e)))].join(",");

  sendMail(
  threadSubject,
  primaryRecipient,
  body,
  null,
  ccRecipient,
  bccRecipients,
  allMgrs.join(",") || null,
  { noManagerCc: true }
  );
}

// ============================================================================

/**
* Fills unassigned monthly balance cells with zeros across active sheets.
*/
function assignZeros(allowedEmails = null) {
  const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows;
  const activePartiesMap = new Map();
  partiesRows
    .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
    .forEach((p) => {
      if (allowedEmails) {
        const pEm = extractCleanEmail(p[2]) || String(p[2] || "").trim().toLowerCase();
        if (!allowedEmails.has(pEm)) return;
      }
      activePartiesMap.set(String(p[0] || ""), p);
    });
  const nonAucRows = readDecryptedFinTab_(FIN_TABS.NON_AUCTION).rows;

  const currMonthName = monthNames[date.getMonth()].toLowerCase();
  const ledgerRows = readDecryptedFinTab_(FIN_TABS.LEDGER).rows.map((r) => r.slice());
  let changed = false;
  ledgerRows.forEach((r) => {
    const pid = String(r[0] || "");
    const party = activePartiesMap.get(pid);
    if (!party || String(r[2] || "").toLowerCase() !== currMonthName) return;
    if (r[8] === "" || r[8] === null || r[8] === undefined) {
      r[8] = "0";
      changed = true;
    }
    if (String(party[7] || "").toUpperCase() === "FALSE" && (r[11] === "" || r[11] === null || r[11] === undefined)) {
      const termNum = Number(r[9]);
      if (termNum >= 1 && termNum <= 20) {
        const targetOrg = normalizeOrganiserName_(party[1]);
        const targetVal = Number(r[10]) || 0;
        const orgMatches = nonAucRows.filter((nr) => normalizeOrganiserName_(nr[0]) === targetOrg);
        const naRow = (orgMatches.length > 1 && targetVal > 0)
          ? (orgMatches.find((nr) => Number(nr[1]) === targetVal) || orgMatches[0])
          : orgMatches[0];
        if (naRow && naRow[2 + (termNum - 1)] !== "" && naRow[2 + (termNum - 1)] !== undefined && naRow[2 + (termNum - 1)] !== null) {
          r[11] = Number(naRow[2 + (termNum - 1)]);
          changed = true;
        }
      }
    }
  });
  if (changed) writeFinTabRows_(FIN_TABS.LEDGER, ledgerRows);
  else invalidateSummaryCache();
}

/**
* Deletes expired or used OTP records older than configured otpHistoryRetentionDays (default 30 days).
*/
function cleanExpiredForgotPasswordHistory() {
  let sheet = null;
  try {
    const cachedLoc = CacheService.getScriptCache().get("otp_sheet_loc") || PropertiesService.getScriptProperties().getProperty("AUTO_DISCOVERED_OTP_SHEET_LOC");
    if (cachedLoc) {
      const parsed = JSON.parse(cachedLoc);
      if (parsed && parsed.url && parsed.sheetName) {
        const wbC = SpreadsheetApp.openByUrl(parsed.url);
        sheet = wbC ? wbC.getSheetByName(parsed.sheetName) : null;
      }
    }
  } catch (eCache) {}
  if (!sheet) {
    const wb = getUsersWorkbook();
    sheet = wb ? wb.getSheetByName("Forgot Password History") : null;
    try {
      if (wb && sheet) {
        const locJson = JSON.stringify({ url: wb.getUrl(), sheetName: sheet.getName() });
        CacheService.getScriptCache().put("otp_sheet_loc", locJson, 21600);
        PropertiesService.getScriptProperties().setProperty("AUTO_DISCOVERED_OTP_SHEET_LOC", locJson);
      }
    } catch (ePut) {}
  }
  if (!sheet || sheet.getLastRow() < 2) return 0;

  const vals = sheet.getDataRange().getValues();
  const now = new Date().getTime();
  const startMs = Date.now();
  const retentionDays = getDynamicIntConfig("otpHistoryRetentionDays", 30, 1);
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
    const rawTs = vals[r][2];
    const timestamp = (rawTs instanceof Date) ? rawTs : decryptValue(String(rawTs || "")).trim();
    const status = String(decryptValue(String(vals[r][3] || "")) || vals[r][3] || "").trim().toLowerCase();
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
}

/**
* Deletes closed tasks older than configured closedTasksRetentionDays (default 15 days; supports manual override).
*/
function cleanupOldClosedTasks(daysOverride = null) {
  try {
    const retentionDays = (daysOverride !== null && daysOverride !== undefined && !isNaN(Number(daysOverride)) && Number(daysOverride) >= 1)
    ? Math.floor(Number(daysOverride))
    : getDynamicIntConfig("closedTasksRetentionDays", 15, 1);
    const sheet = getTasksSheet();
    const allRows = sheet.getDataRange().getValues();
    if (allRows.length <= 1) return "No tasks to clean up.";

    const header = allRows[0];
    const dataRows = allRows.slice(1);

    const cutoffDate = new Date();
    cutoffDate.setDate(cutoffDate.getDate() - retentionDays);
    const cutoffStr = Utilities.formatDate(cutoffDate, "Asia/Kolkata", "yyyy-MM-dd");

    let clearedCount = 0;
    const retainedRows = [];

    const cols = getTaskSheetColumnIndices(header);
    dataRows.forEach((r) => {
      const isCol1Id = String(r[0] || "").startsWith("TSK-");
      const isRecAtD = isCol1Id && (cols.isHeaderRecAtD || cols.idxRec === 3 || header.length >= 10);
      const rawStatus = cols.idxStatus !== -1 ? r[cols.idxStatus] : (isCol1Id ? (isRecAtD ? (r[6] !== undefined ? r[6] : r[5]) : r[4]) : r[5]);
      const status = decryptTaskField(rawStatus).toLowerCase();
      const rawDue = cols.idxDueDate !== -1 ? r[cols.idxDueDate] : (isCol1Id ? (isRecAtD ? (r[7] !== undefined ? r[7] : r[6]) : r[5]) : r[4]);
      const dueDate = decryptTaskField(rawDue, "yyyy-MM-dd");

      const isClosed = (status === "closed" || status === "completed");
      const isOlderThanMonth = dueDate && dueDate < cutoffStr;

      if (isClosed && isOlderThanMonth) {
        clearedCount++;
      } else {
        retainedRows.push(r);
      }
    });

    if (clearedCount > 0) {
      sheet.clearContents();
      sheet.getRange(1, 1, 1, header.length).setValues([header]);
      if (retainedRows.length > 0) {
        sheet.getRange(2, 1, retainedRows.length, header.length).setValues(retainedRows);
      }
    }

    return "Success - Cleared " + clearedCount + " closed tasks older than " + retentionDays + " days.";
  } catch (e) {
    return "Error - Failed to clean up tasks: " + (e.message || e);
  }
}

/**
* Runs on the 15th of each month: sets unpaid non-internal users to Pending Bill Payment, or unchecks Mark Bill Paid if already paid.
*/
function enforceMonthlyBillPayments(bypassDateCheck = false, allowedEmails = null) {
  const today = new Date();
  const istDay = Number(Utilities.formatDate(today, "Asia/Kolkata", "d"));
  if (bypassDateCheck !== true && istDay !== 15) {
    return "Skipped - Today is not the 15th of the month.";
  }
  const cfg = getAppDetailsConfig();
  const appsMeta = parseAppsListConfig(cfg.appsList);
  const priceMap = {};
  appsMeta.forEach((a) => { priceMap[a.name.toLowerCase()] = a; });

  const usersSheet = getUsersSheet();
  const allUsers = decryptUsersMatrix(usersSheet.getDataRange().getValues());
  if (!allUsers || allUsers.length <= 1) return "No users found.";
  const cols = getUsersColumnIndices(allUsers[0] || []);
  const allMgrs = getAllActiveManagerEmails_();
  const monthLabel = Utilities.formatDate(today, "Asia/Kolkata", "MMMM yyyy");
  const appTitle = getDynamicAppTitle();
  let pendingCount = 0;
  let clearedCount = 0;

  for (let i = 1; i < allUsers.length; i++) {
    const row = allUsers[i];
    const status = String(row[cols.statusCol] || "").trim().toLowerCase();
    const email = extractCleanEmail(row[cols.emailCol]);
    if (status !== "active" || !email) continue;
    if (allowedEmails && !allowedEmails.has(email.toLowerCase())) continue;
    if (isTruthyUserFlag(row[cols.internalEmployeeCol])) continue;

    const mods = normalizePortalModules(row[cols.moduleAccessCol]);
    let totalDue = 0;
    mods.forEach((m) => {
      const entry = priceMap[m.toLowerCase()];
      if (entry && !entry.free && entry.price > 0) totalDue += entry.price;
    });
    if (totalDue <= 0) continue;

    const isPaid = isTruthyUserFlag(row[cols.billPaidCol]);
    if (isPaid) {
      usersSheet.getRange(i + 1, cols.billPaidCol + 1).setValue(encryptValue("No"));
      clearedCount++;
    } else {
      const userName = String(row[cols.nameCol] || email).split("(")[0].trim();
      usersSheet.getRange(i + 1, cols.statusCol + 1).setValue(encryptValue("Pending Bill Payment"));
      pendingCount++;
      const subject = "Payment Overdue";
      const dueDateText = Utilities.formatDate(today, "Asia/Kolkata", "dd MMMM yyyy");
      const body = `
        <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; max-width: 600px; margin: 0 auto;">
          <p>Dear <b>${escapeHtml(userName)}</b>,</p>
          <p>Your monthly bill of <strong>₹${totalDue.toLocaleString("en-IN")}</strong> for <strong>${escapeHtml(monthLabel)}</strong> has not been received by <strong>${escapeHtml(dueDateText)}</strong>.</p>
          <p>Your account status has been updated to <strong>Pending Bill Payment</strong>. Login access will remain paused until your payment is made.</p>
          <b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
        </div>
      `;
      const userMgrs = getUserManagers(email);
      const ccEmail = userMgrs.filter((m) => m !== email).join(",") || null;
      const replyToEmail = userMgrs.join(",") || allMgrs.join(",") || null;
      sendThreadedBillingEmail_(subject, email, body, ccEmail, null, replyToEmail);
    }
  }
  _cache.allUsersSheetData = null;
  invalidateSummaryCache();
  return `Success - Bill enforcement completed: ${pendingCount} moved to Pending Bill Payment, ${clearedCount} paid flag(s) reset.`;
}

/**
* Calculates and emails estimated monthly chit payable amounts per owner and organiser.
*/
function estimatedChitAmount(monthMode = "current", allowedEmails = null) {
  const data = buildChitOverviewMatrix_().values;
  const organiserRow = data[0];
  const usersSheetValues = getAllUserNameEmailPairs();
  const ownersRow = data[6].map((value) => {
    const cleanVal = extractCleanEmail(value);
    const matchingRow = usersSheetValues.find((row) => row[1] === value || (cleanVal && extractCleanEmail(row[1]) === cleanVal));
    return matchingRow ? matchingRow[0] : null;
  });

  const chitDataRows = data.slice(7);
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

  readDecryptedFinTab_(FIN_TABS.PARTIES).rows
  .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
  .forEach((p) => {
    if (allowedEmails) {
      const pEm = extractCleanEmail(p[2]) || String(p[2] || "").trim().toLowerCase();
      if (!allowedEmails.has(pEm)) return;
    }
    const sheetName = p[1];
    const { grid } = buildVirtualPartyGrid_(p);
    const row = grid.slice(2, 14).find((r) => String(r[0] || "").trim().toLowerCase() === currentMonthLower);
    if (!row) return;
    chitSheetData.set(sheetName, row);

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
    const currChitRow = chitSheetData.get(fullOrganiser);
    if (!currChitRow) continue;

    const chitTerm = currChitRow[7];
    const lastChitAmount =
    chitTerm !== 1 ? Number(chitDataRows[chitTerm - 2]?.[col]) || 0 : "";

    let currChitAmount = 0;
    if (data[3][col]) {
      currChitAmount = lastChitAmount ? lastChitAmount + 250 : "";
    } else {
      const chitRow = JSON.parse(getChitTermAmount(organiser, currChitRow[8], null, true));
      currChitAmount = chitRow.includes("Error") ? "" : chitRow[chitTerm - 1];
    }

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
    if (!ownersData[owner]) ownersData[owner] = { total: 0, organisers: {}, _ownerEmail: cleanOwner };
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

  const allMgrs = getAllActiveManagerEmails_();
  const inactiveByMgr = {};
  const dispatchEstChit = (subsetOwners, toAddr, ccAddr, replyToAddr) => {
    const htmlPage = HtmlService.createTemplateFromFile("EstimatedChitAmountMail");
    htmlPage.appName = getDynamicAppName();
    htmlPage.lastMonth = monthNames[prevMonthIndex];
    htmlPage.currMonth = currentMonth.toLowerCase();
    htmlPage.ownersData = subsetOwners;
    htmlPage.dateAndTime = date.toLocaleString("en-US", { timeZone: "Asia/Kolkata" });
    const htmlContent = htmlPage.evaluate().getContent();
    const threads = GmailApp.search(`subject:"Estimated Chit Amount" to:${toAddr.split(",")[0]} from:me in:sent`);
    if (threads.length > 0) {
      replyMail(threads[0].getMessages(), toAddr, htmlContent, null, ccAddr || null, { noManagerCc: true }, false, replyToAddr);
    } else {
      sendMail("Estimated Chit Amount", toAddr, htmlContent, null, ccAddr || null, false, replyToAddr, { noManagerCc: true });
    }
  };

  Object.keys(ownersData).forEach((ownerKey) => {
    if (ownerKey === "grandTotal") return;
    const entry = ownersData[ownerKey];
    const ownerEm = entry._ownerEmail || extractCleanEmail(ownerKey) || "";
    const found = ownerEm ? findUserRowByIdentifier(ownerEm) : null;
    const isActive = found && found.row && String(found.row[found.cols.statusCol] || "").trim().toLowerCase() === "active";
    const mgrs = ownerEm ? getUserManagers(ownerEm) : [];
    const effMgrs = mgrs.length > 0 ? mgrs : allMgrs;

    if (isActive && ownerEm) {
      const sub = { grandTotal: entry.total || 0 };
      sub[ownerKey] = entry;
      dispatchEstChit(sub, ownerEm, mgrs.join(",") || null, effMgrs.join(",") || ownerEm);
    } else {
      effMgrs.forEach((m) => {
        if (!inactiveByMgr[m]) inactiveByMgr[m] = { grandTotal: 0 };
        inactiveByMgr[m][ownerKey] = entry;
        inactiveByMgr[m].grandTotal += Number(entry.total) || 0;
      });
    }
  });

  Object.keys(inactiveByMgr).forEach((mgrEmail) => {
    dispatchEstChit(inactiveByMgr[mgrEmail], mgrEmail, null, mgrEmail);
  });
}

/**
* Marks pending OTP records older than configured otpExpiryMinutes (default 10 minutes) as Expired.
*/
function expirePendingOtps() {
  let sheet = null;
  try {
    const cachedLoc = CacheService.getScriptCache().get("otp_sheet_loc") || PropertiesService.getScriptProperties().getProperty("AUTO_DISCOVERED_OTP_SHEET_LOC");
    if (cachedLoc) {
      const parsed = JSON.parse(cachedLoc);
      if (parsed && parsed.url && parsed.sheetName) {
        const wbC = SpreadsheetApp.openByUrl(parsed.url);
        sheet = wbC ? wbC.getSheetByName(parsed.sheetName) : null;
      }
    }
  } catch (eCache) {}
  if (!sheet) {
    const wb = getUsersWorkbook();
    sheet = wb ? wb.getSheetByName("Forgot Password History") : null;
    try {
      if (wb && sheet) {
        const locJson = JSON.stringify({ url: wb.getUrl(), sheetName: sheet.getName() });
        CacheService.getScriptCache().put("otp_sheet_loc", locJson, 21600);
        PropertiesService.getScriptProperties().setProperty("AUTO_DISCOVERED_OTP_SHEET_LOC", locJson);
      }
    } catch (ePut) {}
  }
  if (!sheet) return 0;
  const lastRow = sheet.getLastRow();
  if (lastRow < 2) return 0;

  const vals = sheet.getRange(2, 3, lastRow - 1, 2).getValues();
  const now = new Date().getTime();
  const expiryMinutes = getDynamicIntConfig("otpExpiryMinutes", 10, 1);
  const expiryMs = expiryMinutes * 60 * 1000;
  let expiredCount = 0;
  const colDOut = vals.map(r => [r[1]]);

  for (let r = 0; r < vals.length; r++) {
    const rawTs = vals[r][0];
    const rawStatus = vals[r][1];
    if (!rawTs && !rawStatus) continue;
    const status = String(decryptValue(String(rawStatus || "")) || rawStatus || "").trim();
    if (status === "Requested") {
      const timestamp = (rawTs instanceof Date) ? rawTs : decryptValue(String(rawTs || "")).trim();
      let rowDate = null;
      if (timestamp instanceof Date) {
        rowDate = timestamp;
      } else if (timestamp) {
        rowDate = new Date(timestamp);
      }
      if (rowDate && !isNaN(rowDate.getTime()) && (now - rowDate.getTime()) > expiryMs) {
        colDOut[r][0] = encryptValue("Expired");
        expiredCount++;
      }
    }
  }

  if (expiredCount > 0) {
    sheet.getRange(2, 4, colDOut.length, 1).setValues(colDOut);
  }

  return expiredCount;
}

/**
* Trigger handler draining queued App Details email and audit log tasks in the background.
*/
function flushAsyncNotificationQueue() {
  try {
    if (typeof ScriptApp !== "undefined" && typeof ScriptApp.getProjectTriggers === "function") {
      ScriptApp.getProjectTriggers().forEach((t) => {
        if (t.getHandlerFunction() === "flushAsyncNotificationQueue") {
          try { ScriptApp.deleteTrigger(t); } catch (dErr) {}
        }
      });
    }
  } catch (e) {}
  const props = PropertiesService.getScriptProperties();
  let queue = [];
  const lock = LockService.getScriptLock();
  const locked = lock.tryLock(3000);
  try {
    const raw = props.getProperty("PENDING_ASYNC_NOTIFY_QUEUE_V1");
    queue = raw ? JSON.parse(raw) : [];
    props.deleteProperty("PENDING_ASYNC_NOTIFY_QUEUE_V1");
  } catch (e) {
    queue = [];
  } finally {
    if (locked) lock.releaseLock();
  }
  if (!Array.isArray(queue)) return;
  queue.forEach((task) => {
    try { processSingleAsyncNotificationTask(task); } catch (tErr) {}
  });
}

/**
* Generates and emails monthly consolidated financial reports per owner.
*/
function prepareOwnerMonthlyReport(bypassEndOfMonth = false, monthMode = "current", allowedEmails = null) {
  const isManualBypass = (bypassEndOfMonth === true);
  if (!isManualBypass && !isLastDayOfMonth_(date)) return;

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
  const usersData = getAllUserNameEmailPairs();
  const emailToOwnerName = {};
  usersData.forEach((row) => {
    const uName = row[0] ? String(row[0]).trim() : "";
    const uEmail = row[1] ? String(row[1]).trim().toLowerCase() : "";
    if (uEmail && uName) emailToOwnerName[uEmail] = uName;
  });

  const currMonthName = monthNames[targetMonthIndex].toLowerCase();
  const reportByOwnerEmail = {};

  readDecryptedFinTab_(FIN_TABS.PARTIES).rows
  .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
  .forEach((p) => {
    const b1Email = String(p[2] || "").trim().toLowerCase();
    if (!b1Email || !emailToOwnerName[b1Email]) return;
    if (allowedEmails && !allowedEmails.has(extractCleanEmail(b1Email) || b1Email)) return;

    const { grid: sheetVals } = buildVirtualPartyGrid_(p);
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

  const allMgrs = getAllActiveManagerEmails_();
  const inactiveByMgr = {};

  const dispatchOwnerReport = (arr, toAddr, ccAddr, replyToAddr) => {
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
    const threads = GmailApp.search(`subject:"Monthly Finance Report" to:${toAddr.split(",")[0]} from:me in:sent`);
    if (threads.length > 0) {
      replyMail(threads[0].getMessages(), toAddr, htmlContent, null, ccAddr || null, { noManagerCc: true }, false, replyToAddr);
    } else {
      sendMail("Monthly Finance Report", toAddr, htmlContent, null, ccAddr || null, false, replyToAddr, { noManagerCc: true });
    }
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
    const found = cleanEm ? findUserRowByIdentifier(cleanEm) : null;
    const isActive = found && found.row && String(found.row[found.cols.statusCol] || "").trim().toLowerCase() === "active";
    const mgrs = cleanEm ? getUserManagers(cleanEm) : [];
    const effMgrs = mgrs.length > 0 ? mgrs : allMgrs;

    if (isActive && cleanEm) {
      dispatchOwnerReport([rowObj], cleanEm, mgrs.join(",") || null, effMgrs.join(",") || cleanEm);
    } else {
      effMgrs.forEach((m) => {
        if (!inactiveByMgr[m]) inactiveByMgr[m] = [];
        inactiveByMgr[m].push(rowObj);
      });
    }
  });

  Object.keys(inactiveByMgr).forEach((mgrEmail) => {
    dispatchOwnerReport(inactiveByMgr[mgrEmail], mgrEmail, null, mgrEmail);
  });
}

/**
* Daily trigger that warns users at 25/31 days of inactivity and deactivates at 32 days.
*/
function processInactiveUsers(allowedEmails = null) {
  const usersSheet = getUsersSheet();
  const allUsersWithHeader = decryptUsersMatrix(usersSheet.getDataRange().getValues());
  if (allUsersWithHeader.length <= 1) return "No users found";

  const allUsers = allUsersWithHeader.slice(1);
  const now = new Date().getTime();
  const props = PropertiesService.getScriptProperties();
  const oneDayMs = 24 * 60 * 60 * 1000;
  const portalUrl = getDynamicPortalUrl();

  const warnDay1 = getDynamicIntConfig("inactiveWarnDay1", 25, 1);
  const warnDay2 = getDynamicIntConfig("inactiveWarnDay2", 31, 1);
  const deactivateDays = getDynamicIntConfig("inactiveDeactivateDays", 32, 1);
  let countProcessed = 0;

  allUsers.forEach((userRow, idx) => {
    const userName = String(userRow[0] || "").trim();
    const userEmail = String(userRow[1] || "").trim().toLowerCase();
    const userStatus = String(userRow[3] || "").trim();

    if (!userEmail || userStatus.toLowerCase() !== "active") return;
    if (allowedEmails && !allowedEmails.has(userEmail)) return;

    const lastLoginRaw = userRow[8];
    let lastLoginDate = null;
    if (lastLoginRaw instanceof Date) {
      lastLoginDate = lastLoginRaw;
    } else if (lastLoginRaw) {
      const p = new Date(lastLoginRaw);
      if (!isNaN(p.getTime())) lastLoginDate = p;
    }

    if (!lastLoginDate) {
      const pinDateRaw = userRow[7];
      if (pinDateRaw instanceof Date) {
        lastLoginDate = pinDateRaw;
      } else if (pinDateRaw) {
        const p2 = new Date(pinDateRaw);
        if (!isNaN(p2.getTime())) lastLoginDate = p2;
      }
    }

    if (!lastLoginDate) return;

    const daysInactive = Math.floor((now - lastLoginDate.getTime()) / oneDayMs);
    const userLifecycleSubject = "User Account Update";

    if (daysInactive >= deactivateDays) {
      const propKey = "inactivity_deactivated_" + userEmail;
      if (!props.getProperty(propKey)) {
        usersSheet.getRange(idx + 2, 4).setValue(encryptValue("Inactive"));
        const body = `
          <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; color:#1e293b; max-width:600px; margin:0 auto; padding:20px; line-height:1.6;">
            <h3 style="margin-top:0; color:#ef4444; font-size:18px;">Account Deactivated Due to Inactivity</h3>
            <p style="font-size:14px; color:#475569;">Hello ${userName.split("(")[0].trim()},</p>
            <p style="font-size:14px; color:#475569;">
              Your account on <strong>${escapeHtml(getDynamicAppName())}</strong> has been deactivated because you have not logged in for the past <strong>${deactivateDays} days</strong>.
            </p>
            <p style="font-size:13.5px; color:#64748b;">
              If you wish to restore access to your account and records, please contact an administrator or request account reactivation.
            </p>
            <div style="margin:22px 0; text-align:center;">
              <a href="${portalUrl}" style="background-color:#6366f1; color:#ffffff; padding:12px 24px; text-decoration:none; border-radius:6px; font-weight:600; display:inline-block;">Open ${escapeHtml(getDynamicAppName())}</a>
            </div>
            <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
          </div>
        `;
        sendMail(userLifecycleSubject, userEmail, body, null, null, false, getUserManagers(userEmail).join(",") || null);
        props.setProperty(propKey, new Date().toISOString());
        countProcessed++;
      }
    } else if (daysInactive >= warnDay2) {
      const propKey = "inactivity_warn_1day_" + userEmail;
      if (!props.getProperty(propKey)) {
        const body = `
          <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; color:#1e293b; max-width:600px; margin:0 auto; padding:20px; line-height:1.6;">
            <h3 style="margin-top:0; color:#f59e0b; font-size:18px;">Urgent: Account Deactivation in 1 Day</h3>
            <p style="font-size:14px; color:#475569;">Hello ${userName.split("(")[0].trim()},</p>
            <p style="font-size:14px; color:#475569;">
              Your account on <strong>${escapeHtml(getDynamicAppName())}</strong> has been inactive for <strong>${warnDay2} days</strong>.
            </p>
            <p style="font-size:14px; color:#dc2626; font-weight:600;">
              Your account will be deactivated tomorrow (in 1 day) if you do not log in.
            </p>
            <div style="margin:22px 0; text-align:center;">
              <a href="${portalUrl}" style="background-color:#6366f1; color:#ffffff; padding:12px 24px; text-decoration:none; border-radius:6px; font-weight:600; display:inline-block;">Log In Now to Stay Active</a>
            </div>
            <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
          </div>
        `;
        sendMail(userLifecycleSubject, userEmail, body, null, null, false, getUserManagers(userEmail).join(",") || null);
        props.setProperty(propKey, new Date().toISOString());
        countProcessed++;
      }
    } else if (daysInactive >= warnDay1) {
      const propKey = "inactivity_warn_1week_" + userEmail;
      if (!props.getProperty(propKey)) {
        const body = `
          <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; color:#1e293b; max-width:600px; margin:0 auto; padding:20px; line-height:1.6;">
            <h3 style="margin-top:0; color:#f59e0b; font-size:18px;">Notice: Account Inactivity Warning (7 Days Remaining)</h3>
            <p style="font-size:14px; color:#475569;">Hello ${userName.split("(")[0].trim()},</p>
            <p style="font-size:14px; color:#475569;">
              We noticed that you have not logged in to <strong>${escapeHtml(getDynamicAppName())}</strong> for <strong>${warnDay1} days</strong>.
            </p>
            <p style="font-size:14px; color:#475569;">
              Accounts inactive for ${deactivateDays} days are automatically deactivated for security purposes. Please log in within the next <strong>${Math.max(1, deactivateDays - warnDay1)} days</strong> to maintain active status.
            </p>
            <div style="margin:22px 0; text-align:center;">
              <a href="${portalUrl}" style="background-color:#6366f1; color:#ffffff; padding:12px 24px; text-decoration:none; border-radius:6px; font-weight:600; display:inline-block;">Log In to ${escapeHtml(getDynamicAppName())}</a>
            </div>
            <br><b>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</b>
          </div>
        `;
        sendMail(userLifecycleSubject, userEmail, body, null, null, false, getUserManagers(userEmail).join(",") || null);
        props.setProperty(propKey, new Date().toISOString());
        countProcessed++;
      }
    }
  });

  return "Processed inactive users. Actions taken: " + countProcessed;
}

/**
* Processes a single queued App Details notification and audit log task.
*/
function processSingleAsyncNotificationTask(task) {
  if (!task || typeof task !== "object") return;
  if (task.type === "appDetailChange") {
    try {
      notifyAppDetailChange(task.action, task.key, task.oldVal, task.newVal, task.actorEmail);
      if (String(task.key || "").toLowerCase() === "appslist") {
        notifyActiveUsersOnAppsListChange(task.oldVal, task.newVal);
      }
    } catch (nErr) {}
  } else if (task.type === "cancelMaintenance" && task.rawVal) {
    try {
      sendMaintenanceCancelledBroadcast(task.rawVal);
    } catch (mErr) {}
  } else if (task.type === "purgeUserData" && task.targetEmail) {
    try {
      purgeUserDataAsync_(task.targetEmail, task.actorEmail, task.reason);
    } catch (pErr) {}
  } else if (task.type === "sendMail" && task.toEmail) {
    try {
      let attachment = null;
      if (task.icsSpec && task.icsSpec.content) {
        attachment = [Utilities.newBlob(task.icsSpec.content, "text/calendar; charset=utf-8; method=REQUEST", task.icsSpec.filename || "task.ics")];
      }
      if (task.threadedBilling) {
        sendThreadedBillingEmail_(task.subject, task.toEmail, task.bodyHtml, task.ccEmail || null, attachment, task.replyToEmail || null);
      } else {
        sendMail(task.subject, task.toEmail, task.bodyHtml, attachment, task.ccEmail || null, task.bccEmail !== undefined ? task.bccEmail : false, task.replyToEmail || null, task.options || undefined);
      }
    } catch (mErr) {}
  } else if (task.type === "refreshChitOverview") {
    try {
      refreshChitOverview();
    } catch (rErr) {}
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
}

/**
* Refreshes ChitOverview table from active Parties and MonthlyLedger.
*/
function refreshChitOverview() {
  const targetMonthIndex = new Date().getMonth();
  const chitSheetDetails = getAllChitSheetDetails(targetMonthIndex);
  if (!chitSheetDetails || chitSheetDetails.length === 0) {
    invalidateFinCache_();
    return;
  }

  const existingChitRows = readDecryptedFinTab_(FIN_TABS.CHIT).rows;
  const backupTermsByName = new Map();
  existingChitRows.forEach((cr) => {
    if (cr[1]) backupTermsByName.set(String(cr[1]).toLowerCase(), cr.slice(3, 23));
  });

  const newChitRows = chitSheetDetails.map((c) => {
    const existingTerms = backupTermsByName.get(c.name.toLowerCase()) || new Array(20).fill("");
    return [
      c.partyId || "",
      c.name,
      c.chitValue,
      ...existingTerms
    ];
  });

  writeFinTabRows_(FIN_TABS.CHIT, newChitRows);
  updateChitOverviewAmount(chitSheetDetails);
}

/**
* Checks for missing zero entries at month-end and creates reminder tasks.
*/
function reminderForAssigningZero(allowedEmails = null) {
  const missingSheets = [];
  const currMonthIdx = date.getMonth();

  readDecryptedFinTab_(FIN_TABS.PARTIES).rows
  .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
  .forEach((p) => {
    if (allowedEmails) {
      const pEm = extractCleanEmail(p[2]) || String(p[2] || "").trim().toLowerCase();
      if (!allowedEmails.has(pEm)) return;
    }
    const { grid } = buildVirtualPartyGrid_(p);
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

  const allUsersFull = decryptUsersMatrix(getUsersSheet().getDataRange().getValues());
  const uCols = getUsersColumnIndices(allUsersFull[0] || []);
  const allUsers = allUsersFull.slice(1);
  const managerEmails = getAllActiveManagerEmails_();

  const lastDay = new Date(date.getFullYear(), date.getMonth() + 1, 0).getDate();
  const dueDateStr = Utilities.formatDate(
  new Date(date.getFullYear(), date.getMonth(), lastDay),
  "Asia/Kolkata",
  "yyyy-MM-dd"
  );
  const nowStr = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd HH:mm:ss");

  const tasksSheet = getTasksSheet();
  const taskHeaders = (tasksSheet.getRange(1, 1, 1, Math.max(1, tasksSheet.getLastColumn())).getValues()[0] || [])
  .map((h) => String(h || "").trim().toLowerCase());
  const hasTaskIdCol = taskHeaders.some(
  (h) => h.includes("task id") || h.includes("unique id") || h === "id"
  );
  const hasCalCol = taskHeaders.some(
  (h) => h.includes("calendar") || h.includes("invite") || h.includes("event")
  );

  const existingRows = tasksSheet.getDataRange().getValues().slice(1);
  const consolidatedByAssignee = new Map();

  missingSheets.forEach((item) => {
    const b1Raw = item.ownerRaw || "";
    const ownerUser = allUsers.find((r) => {
      const email = extractCleanEmail(r[uCols.emailCol]) || String(r[uCols.emailCol] || "").trim().toLowerCase();
      const name = String(r[uCols.nameCol] || "").toLowerCase();
      return email === b1Raw || name === b1Raw || b1Raw.includes(email) || (name && b1Raw.includes(name));
    });
    const ownerEmail = ownerUser
      ? (extractCleanEmail(ownerUser[uCols.emailCol]) || String(ownerUser[uCols.emailCol] || "").toLowerCase())
      : (extractCleanEmail(b1Raw) || b1Raw);
    const ownerStatus = ownerUser ? String(ownerUser[uCols.statusCol] || "").trim().toLowerCase() : "";
    const isOwnerActive = ownerStatus === "active";
    const ownerMods = ownerUser ? normalizePortalModules(ownerUser[uCols.moduleAccessCol]) : [];
    const hasPlanAccess = ownerMods.includes("Plan My Day");
    const ownerMgrs = ownerEmail ? getUserManagers(ownerEmail) : [];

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
  consolidatedByAssignee.forEach((itemsList, assignee) => {
    const desc = `Update missing details for ${monthLabel}: ${itemsList.join("; ")}`;
    const alreadyExists = existingRows.some((row) => {
      const rowAssignee = decryptValue(row[1]).toLowerCase();
      const rowDesc = decryptValue(row[2]).toLowerCase();
      const rowStatus = String(row[6] || row[4] || "").toLowerCase();
      return (
        rowAssignee === assignee &&
        rowDesc.includes("update missing details") &&
        rowDesc.includes(monthLabel.toLowerCase()) &&
        rowStatus !== "closed"
      );
    });

    if (!alreadyExists) {
      const taskId = "TSK-" + Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyyMMdd") + "-" + Math.floor(1000 + Math.random() * 9000);
      let newRow = [];
      if (hasTaskIdCol) {
        if (hasCalCol || taskHeaders.length >= 10) {
          newRow = [
            taskId,
            encryptValue(assignee),
            encryptValue(desc),
            encryptValue("None"),
            encryptValue("No"),
            encryptValue("High"),
            encryptValue("Open"),
            encryptValue(dueDateStr),
            encryptValue(nowStr),
            encryptValue("System")
          ];
        } else {
          newRow = [
            taskId,
            encryptValue(assignee),
            encryptValue(desc),
            encryptValue("High"),
            encryptValue("Open"),
            encryptValue(dueDateStr),
            encryptValue(nowStr),
            encryptValue("System"),
            encryptValue("None")
          ];
        }
      } else {
        newRow = [
          encryptValue(assignee),
          encryptValue(desc),
          encryptValue("None"),
          encryptValue("High"),
          encryptValue("No"),
          encryptValue("Open"),
          encryptValue(dueDateStr),
          encryptValue(nowStr),
          encryptValue("System")
        ];
      }
      tasksSheet.appendRow(newRow);
    }
  });
}

/**
* Annual trigger that archives and resets finance sheets for the new calendar year.
*/
function resetSheets() {
  if (date.getMonth() !== 11) return;

  const originalSpreadsheet = getSpreadsheet();
  const origName = String(originalSpreadsheet.getName() || "").trim();
  const currYear = date.getFullYear();
  const nextYear = currYear + 1;
  const baseNameNoYear = origName.replace(/\b\d{4}\b/g, "").replace(/\s{2,}/g, " ").trim();
  const backupName = (origName.includes(String(currYear)) ? origName : (baseNameNoYear + " " + currYear)) + " Backup";
  const nextYearWbName = origName.includes(String(currYear))
  ? origName.replace(new RegExp(String(currYear), "g"), String(nextYear))
  : (baseNameNoYear + " " + nextYear);

  const clonedWorkbook = DriveApp.getFileById(
  originalSpreadsheet.getId(),
  ).makeCopy(backupName);

  let totalActualInterestAmount = 0,
  totalAmountReceived = 0,
  totalChitAmount = 0,
  totalCurrentBalance = 0;

  let htmlBody = `Dear,<br><br>Please find the overview of interest amount & chit amount for the year of ${date.getFullYear()}.<br><br><div style="width:100%; max-width:100%; overflow-x:auto; -webkit-overflow-scrolling:touch; margin:8px 0;"><table border='1' style='width: 100%; border-collapse: collapse; font-size: 12.5px;'><thead><tr><th style='font-weight: bold; padding: 8px;'>Name</th><th style='font-weight: bold; padding: 8px;'>Total Actual Interest Amount</th><th style='font-weight: bold; padding: 8px;'>Total Interest Amount</th><th style='font-weight: bold; padding: 8px;'>Total Chit Amount</th><th style='font-weight: bold; padding: 8px;'>Balance</th></tr></thead><tbody>`;

    const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows.map((r) => r.slice());
    const allLedgerRows = readDecryptedFinTab_(FIN_TABS.LEDGER).rows.map((r) => r.slice());

    partiesRows
    .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
    .forEach((p) => {
const { grid } = buildVirtualPartyGrid_(p);
const actualInterestAmount = Number(grid[14][4]) || 0;
const amountReceived = Number(grid[14][6]) || 0;
const chitAmount = Number(grid[14][9]) || 0;
const currentBalance = Number(grid[14][10]) || 0;

htmlBody += `<tr><td style='padding: 8px;'>${escapeHtml(p[1])}</td><td style='padding: 8px;'>${actualInterestAmount}</td><td style='padding: 8px;'>${amountReceived}</td><td style='padding: 8px;'>${chitAmount}</td><td style='padding: 8px;'>${currentBalance}</td></tr>`;

totalActualInterestAmount += actualInterestAmount;
totalAmountReceived += amountReceived;
totalChitAmount += chitAmount;
totalCurrentBalance += currentBalance;
    });

    htmlBody += `<tr><th style='font-weight: bold; padding: 8px;'>Total</th><th style='font-weight: bold; padding: 8px;'>${totalActualInterestAmount}</th><th style='font-weight: bold; padding: 8px;'>${totalAmountReceived}</th><th style='font-weight: bold; padding: 8px;'>${totalChitAmount}</th><th style='font-weight: bold; padding: 8px;'>${totalCurrentBalance}</th></tr></tbody></table></div><br><b>${date.getFullYear()} Backup Sheet Url:</b> ${SpreadsheetApp.openById(clonedWorkbook.getId()).getUrl()}`;
    htmlBody += `<br><br><b><center>✨ Advance Happy New Year ${date.getFullYear() + 1}!!! ✨</center></b><br><br><span>Thanks,<br>Team ${escapeHtml(getDynamicAppName())}</span>`;

    const threads = GmailApp.search(
    'subject: "Yearly Finance Report" from:me in:sent',
    );
    const attachment = [
originalSpreadsheet
.getAs(MimeType.PDF)
.setName(`${date.getFullYear()} - Yearly Report.pdf`),
    ];

    const mgrTarget = getAllActiveManagerEmails_().join(",");
    if (mgrTarget) {
      if (threads.length > 0) {
        replyMail(threads[0].getMessages(), mgrTarget, htmlBody, attachment, null, { noManagerCc: true }, false, mgrTarget);
      } else {
        sendMail("Yearly Finance Report", mgrTarget, htmlBody, attachment, null, false, mgrTarget, { noManagerCc: true });
      }
    }

    const nextLedgerRows = allLedgerRows.filter((lr) => {
const p = partiesRows.find((pr) => String(pr[0]) === String(lr[0]));
return p && String(p[9] || "").toLowerCase() === "closed";
    });

    partiesRows
    .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
    .forEach((p) => {
const mRows = getPartyLedgerRows_(p[0]);
const { calcRows } = buildVirtualPartyGrid_(p, mRows);
const dec = calcRows[11] || [];
const txDate = dec[3] || "";
const principle = dec[4] !== undefined ? dec[4] : "";
const interest = dec[5] !== undefined ? dec[5] : "";
const janPrevBal = dec[12] !== "" && dec[12] !== undefined ? dec[12] : 0;

let isThisChitSheet = dec[9] !== "" && dec[9] !== undefined;
let chitTerm = isThisChitSheet ? Number(dec[9]) : 0;
const chitType = isThisChitSheet ? (dec[10] || "") : "";

const yearRows = [];
for (let i = 0; i < 12; i++) {
  let currentChitTerm = "";
  let currentChitType = "";
  if (isThisChitSheet) {
    if (chitTerm >= 20) chitTerm = 0;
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
    "",
    currentChitTerm,
    currentChitType,
    "",
    "",
    "FALSE"
  ]);
}
nextLedgerRows.push(...recalcPartyLedger_(p, yearRows).rows);
    });

    writeFinTabRows_(FIN_TABS.PARTIES, partiesRows);
    writeFinTabRows_(FIN_TABS.LEDGER, nextLedgerRows);
    DriveApp.getFileById(originalSpreadsheet.getId()).setName(nextYearWbName);
    invalidateFinCache_();
  }

/**
* Calculates and emails profit summaries for chits reaching their final term.
*/
function sendChitProfitMail(bypassDateCondition = false, allowedEmails = null) {
  if (bypassDateCondition !== true && !isLastDayOfMonth_(date)) return "Skipped - Not end of month";

  const ov = buildChitOverviewMatrix_();
  const values = ov.values;
  if (!values || !values[0] || values[0].length <= 1) return "No chits found in overview sheet";

  const endingChitsCols = [];
  for (let col = 1; col < values[0].length; col++) {
    if (!values[0][col]) continue;
    if (allowedEmails) {
      const colOwnerEm = extractCleanEmail(values[6][col]) || String(values[6][col] || "").trim().toLowerCase();
      if (!allowedEmails.has(colOwnerEm)) continue;
    }
    let allTermsFilled = true;
    for (let r = 7; r <= 26; r++) {
      const v = values[r] ? values[r][col] : "";
      if (v === "" || v === null || v === undefined) {
        allTermsFilled = false;
        break;
      }
    }
    if (allTermsFilled) {
      endingChitsCols.push(col);
    }
  }

  if (endingChitsCols.length > 0) {
    let htmlBody = `Dear,<br><br>The following chits are ending in ${monthNames[date.getMonth()]} ${date.getFullYear()}. Please find its profit details below.<center><h3>Chit Details</h3></center>`;
    const usersData = getAllUserNameEmailPairs();

    endingChitsCols.forEach((col) => {
      const chitName = String(values[0][col] || "");
      const organiser = chitName.split("-")[0].trim();
      const type = values[3][col] === true ? "Auction" : "Non-Auction";
      const paidChitAmt = [];
      for (let r = 7; r <= 26; r++) paidChitAmt.push(Number(values[r][col]) || 0);
      const totalPaidAmt = Number(values[27][col] || 0).toFixed(2);
      const profitAmt = Number(values[29][col] || 0);
      const chitValNum = Number(values[1][col] || 0);
      const commPctNum = Number(values[2][col] || 0);
      const commAmtNum = Number(values[28][col] || 0);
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
        while (totalCompound(chigh) < profitAmt) chigh *= 2;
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

      let sectionHtml = `<b><i><u>${chitName}</u></i></b><br><br><b>Owner:</b> ${ownerName}<br><b>Organiser:</b> ${organiser}<br><b>Value:</b> ${chitValNum}<br><b>Type:</b> ${type}<br><b>Commission Percentage:</b> ${commPctNum}<br><b>Commission Amount:</b> ${commAmtNum}<br><b>Paid Amount:</b> ${paidChitAmt.join(", ")}<br><b>Total Paid Amount:</b> ${totalPaidAmt}<br><b>Profit:</b> ${profitAmt}<br><b>Profit Interest Percentage(Simple Interest | Compound Interest):</b> ${result.simpleRate * 100}% | ${result.compoundRate * 100}%<br><br><b>Imaginary Scenarios:</b><br><div style='width:100%; max-width:100%; overflow-x:auto; -webkit-overflow-scrolling:touch; margin:8px 0;'><table style='width:100%; min-width:520px; border-collapse:collapse; font-size:12px; background-color:#ffffff; color:#1e293b;'><thead style='background-color:#1e293b; color:#ffffff; text-align:left;'><tr><th style='padding:8px; border:1px solid #334155;'>Chit Term</th><th style='padding:8px; border:1px solid #334155;'>Paid Amount</th><th style='padding:8px; border:1px solid #334155;'>${(result.simpleRate * 100).toFixed(2)}% Interest</th><th style='padding:8px; border:1px solid #334155;'>${(result.compoundRate * 100).toFixed(2)}% (Compound Interest)</th><th style='padding:8px; border:1px solid #334155;'>0.8% Interest</th><th style='padding:8px; border:1px solid #334155;'>0.9% Interest</th><th style='padding:8px; border:1px solid #334155;'>1% Interest</th><th style='padding:8px; border:1px solid #334155;'>1.25% Interest</th></tr></thead><tbody>`;

      for (let i = 0; i < paidChitAmt.length; i++) {
        const bgColor = i % 2 === 0 ? "#ffffff" : "#f8fafc";
        sectionHtml += `<tr style='background-color:${bgColor}; color:#1e293b;'><td style='padding:8px; border:1px solid #e2e8f0;'>${i + 1}</td><td style='padding:8px; border:1px solid #e2e8f0;'>${paidChitAmt[i]}</td><td style='padding:8px; border:1px solid #e2e8f0;'>${result.simpleInterestArray[i]}</td><td style='padding:8px; border:1px solid #e2e8f0;'>${result.compoundInterestArray[i]}</td><td style='padding:8px; border:1px solid #e2e8f0;'>${interestForChitAmt_008Per[i]}</td><td style='padding:8px; border:1px solid #e2e8f0;'>${interestForChitAmt_009Per[i]}</td><td style='padding:8px; border:1px solid #e2e8f0;'>${interestForChitAmt_100Per[i]}</td><td style='padding:8px; border:1px solid #e2e8f0;'>${interestForChitAmt_125Per[i]}</td></tr>`;
      }

      sectionHtml += `<tr style='background-color:#f1f5f9; color:#0f172a; font-weight:bold;'><td style='padding:8px; border:1px solid #cbd5e1;'>Total</td><td style='padding:8px; border:1px solid #cbd5e1;'>${totalPaidAmt}</td><td style='padding:8px; border:1px solid #cbd5e1;'>${result.simpleInterestArray.reduce((a, b) => a + b, 0).toFixed(2)}</td><td style='padding:8px; border:1px solid #cbd5e1;'>${result.compoundInterestArray[result.compoundInterestArray.length - 1].toFixed(2)}</td><td style='padding:8px; border:1px solid #cbd5e1;'>${interestForChitAmt_008Per.reduce((a, b) => a + b, 0).toFixed(2)}</td><td style='padding:8px; border:1px solid #cbd5e1;'>${interestForChitAmt_009Per.reduce((a, b) => a + b, 0).toFixed(2)}</td><td style='padding:8px; border:1px solid #cbd5e1;'>${interestForChitAmt_100Per.reduce((a, b) => a + b, 0).toFixed(2)}</td><td style='padding:8px; border:1px solid #cbd5e1;'>${interestForChitAmt_125Per.reduce((a, b) => a + b, 0).toFixed(2)}</td></tr></tbody></table></div><br><hr>`;
      if (!globalThis.__chitProfitConsentBuckets) {
        globalThis.__chitProfitConsentBuckets = {};
      }
      const recip = resolveProfitMailRecipients_(ownerEmail);
      const bucketKey = `${recip.to}|${recip.cc || ""}`;
      if (!globalThis.__chitProfitConsentBuckets[bucketKey]) {
        globalThis.__chitProfitConsentBuckets[bucketKey] = {
          to: recip.to,
          cc: recip.cc,
          replyTo: recip.replyTo,
          consentTarget: ownerEmail,
          html: ""
        };
      }
      globalThis.__chitProfitConsentBuckets[bucketKey].html += sectionHtml;
    });

    const buckets = globalThis.__chitProfitConsentBuckets || {};
    delete globalThis.__chitProfitConsentBuckets;
    const footerStr = "<br><b>Thanks,<br>Team " + getDynamicAppName() + "</b>";
    Object.values(buckets).forEach((bucket) => {
      if (!bucket || !bucket.html) return;
      const threads = GmailApp.search(`subject:"Chit Earnings Report" to:${bucket.to} from:me in:sent`);
      if (threads.length > 0) {
        replyMail(threads[0].getMessages(), bucket.to, htmlBody + bucket.html + footerStr, null, bucket.cc, { consentTargetEmail: bucket.consentTarget, forceReplyToGroup: true }, bucket.cc ? null : false, bucket.replyTo);
      } else {
        sendMail("Chit Earnings Report", bucket.to, htmlBody + bucket.html + footerStr, null, bucket.cc, bucket.cc ? null : false, bucket.replyTo, { consentTargetEmail: bucket.consentTarget, forceReplyToGroup: true });
      }
    });
    return "Success - Chit profit emails sent (" + endingChitsCols.length + " ending chits processed)";
  }
  return "Notice - No chits ending in current cycle";
}

/**
* Daily trigger that sends birthday greetings to users whose birthday matches today.
*/
function sendDailyBirthdayGreetings(bypassDateCondition = false, onlyTargetEmail = "", allowedEmails = null) {
  try {
    const today = new Date();
    const todayMonth = today.getMonth();
    const todayDay = today.getDate();
    const filterEmail = onlyTargetEmail ? extractCleanEmail(onlyTargetEmail) : "";

    const isDec30 = (todayMonth === 11 && todayDay === 30);
    let countSent = 0;

    const vipBdayEmail = getDynamicVipBirthdayEmail();
    if (isDec30 && vipBdayEmail && (!filterEmail || filterEmail === vipBdayEmail) && (!allowedEmails || allowedEmails.has(vipBdayEmail.toLowerCase()))) {
      const specialRecipient = getDynamicVipBirthdayEmail();
      const specialName = "Ashok Kumar / Lokshith";
      const specialRole = "Kutty Admin & Cutie";
      const specialSubject = "Happy Birthday to our Esteemed Kutty admin, Lokshith!";
      const specialBody = `
        <div style="text-align: center; padding: 12px 0 22px 0;">
          <div style="font-size: 38px; margin-bottom: 8px;">&#127874; &#127880; &#129395; &#127873; &#10024; &#128150;</div>
          <h2 style="margin: 0 0 6px 0; color: #1e293b; font-size: 22px; font-weight: 800; letter-spacing: -0.02em;">
            Happiest Birthday to our Sweetest Cutie! &#127874;&#127881;
          </h2>
          <div style="display: inline-block; padding: 5px 18px; background: linear-gradient(135deg, #6366f1 0%, #4f46e5 100%); color: #ffffff; border-radius: 20px; font-size: 12px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 14px; box-shadow: 0 2px 8px rgba(99, 102, 241, 0.35);">
            &#127881; Kutty Admin &bull; Our Little Cutie
          </div>
        </div>

        <p style="font-size: 15px; line-height: 1.65; color: #334155; margin: 0 0 16px 0;">
          Dear sweetest <strong>Kutty admin, Lokshith</strong> & adorable <strong>cutie</strong>,
        </p>
        <p style="font-size: 14.5px; line-height: 1.65; color: #334155; margin: 0 0 16px 0;">
          On this very special day, December 30, the entire ${escapeHtml(getDynamicAppName())} team sends our most affectionate congratulations, heaps of love, huge hugs, and the happiest birthday wishes to our sweetest <strong>Kutty admin</strong> and lovely <strong>cutie</strong>! May your special day be overflowing with delightful toys, sweet chocolates, playful laughter, and endless giggles! &#127874;&#127880;&#127873;
        </p>
        <div style="background-color: #fdf2f8; border: 1px solid #fbcfe8; border-left: 4px solid #6366f1; border-radius: 8px; padding: 16px 18px; margin: 20px 0;">
          <p style="margin: 0; font-size: 14px; line-height: 1.6; color: #831843; font-style: italic;">
            &ldquo;Wishing our brilliant little child and sweetest cutie a magical year of joyful discoveries, wonderful adventures, good health, and cheerful smiles every single moment! Keep spreading your radiant sunshine!&rdquo;
          </p>
        </div>
        <div style="background: linear-gradient(135deg, rgba(99, 102, 241, 0.08) 0%, rgba(236, 72, 153, 0.08) 100%); border: 1px solid rgba(236, 72, 153, 0.25); border-radius: 10px; padding: 16px 18px; margin: 20px 0; text-align: center;">
          <p style="margin: 0; font-size: 14.5px; font-weight: 700; color: #4338ca; line-height: 1.6;">
            &#10084;&#65039; &ldquo;No matter how tall you grow or where life takes you, you will always be our precious little cutie and favourite Kutty admin! I'm there for you always!&rdquo;
          </p>
        </div>
        <p style="font-size: 14px; line-height: 1.65; color: #334155; margin: 0 0 20px 0;">
          Have the most wonderful, fun-packed birthday celebration ever! Enjoy every bite of cake and every colorful balloon! &#127881;&#128150;&#10024;
        </p>
        <div style="border-top: 1px solid #e2e8f0; padding-top: 16px; margin-top: 20px;">
          <p style="margin: 0; font-size: 13px; color: #64748b;">
            Thanks,<br>
            <strong style="color: #1e293b;">Team ${escapeHtml(getDynamicAppName())}</strong>
          </p>
        </div>
      `;
      const specMgrs = getUserManagers(specialRecipient);
      const specCc = (specMgrs.length > 0 ? specMgrs : getAllActiveManagerEmails_()).filter((m) => m !== specialRecipient).join(",") || null;
      sendMail(specialSubject, specialRecipient, specialBody, null, specCc, false, specCc || specialRecipient, { noManagerCc: true });
      countSent++;

    }

    const values = getAllUsersSheetData();
    if (!values || values.length <= 1) return;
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
      const vipBdayEmail = getDynamicVipBirthdayEmail();
      if (isDec30 && vipBdayEmail && email === vipBdayEmail) continue;

      let decDob = rawDob;
      if (typeof rawDob === "string") {
        decDob = decryptValue(rawDob);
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
              <div style="display: inline-block; padding: 5px 16px; background: linear-gradient(135deg, #6366f1 0%, #4f46e5 100%); color: #ffffff; border-radius: 20px; font-size: 11.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 12px; box-shadow: 0 2px 8px rgba(99, 102, 241, 0.35);">
                Executive Leadership &bull; ${role}
              </div>
            </div>

            <p style="font-size: 14.5px; line-height: 1.65; color: #334155; margin: 0 0 16px 0;">
              Dear <strong>${name}</strong>,
            </p>
            <p style="font-size: 14px; line-height: 1.65; color: #334155; margin: 0 0 16px 0;">
              On this special day, the entire ${escapeHtml(getDynamicAppName())} team extends our heartfelt congratulations, deepest gratitude, and warmest birthday greetings!
            </p>
            <div style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-left: 4px solid #6366f1; border-radius: 8px; padding: 16px 18px; margin: 20px 0;">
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

        sendMail(subject, email, bodyContent);
        countSent++;
        try {
          if (!globalThis.__bdayTasksByMgr) globalThis.__bdayTasksByMgr = new Map();
          const bMgrs = getUserManagers(email);
          const targetMgrs = bMgrs.length > 0 ? bMgrs : getAllActiveManagerEmails_();
          targetMgrs.forEach((m) => {
            if (!globalThis.__bdayTasksByMgr.has(m)) globalThis.__bdayTasksByMgr.set(m, new Set());
            globalThis.__bdayTasksByMgr.get(m).add(name);
          });
        } catch (bErr) {}
      }
    }
    if (globalThis.__bdayTasksByMgr) {
      const todayDue = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
      globalThis.__bdayTasksByMgr.forEach((namesSet, mgrEmail) => {
        const namesList = Array.from(namesSet);
        if (namesList.length > 0) {
          createSystemTask_(mgrEmail, `Wish Happy Birthday to: ${namesList.join(", ")}`, todayDue, "System", "wish happy birthday");
        }
      });
      delete globalThis.__bdayTasksByMgr;
    }
  } catch (err) {
  }
}

/**
* Runs on the 1st of every month to create Plan My Day tasks for chits ending in the next 2 months.
*/
function notifyChitsEndingInTwoMonths(bypassDateCondition = false, scopeSet = null) {
  const now = new Date();
  if (bypassDateCondition !== true && now.getDate() !== 1) {
    return "Skipped - Runs only on the 1st of every month";
  }

  const allUsersFull = getAllUsersSheetData();
  const cols = getUsersColumnIndices(allUsersFull[0] || []);
  const userRows = allUsersFull.slice(1);
  const dueTwoMonthsStr = Utilities.formatDate(
    new Date(now.getFullYear(), now.getMonth() + 2, now.getDate()),
    "Asia/Kolkata",
    "yyyy-MM-dd"
  );

  const targetRow = now.getMonth() + 3;
  const tasksByRecipient = new Map();

  readDecryptedFinTab_(FIN_TABS.PARTIES).rows
    .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
    .forEach((p) => {
      const { grid: block } = buildVirtualPartyGrid_(p);
      const ownerRaw = String((block[0] && block[0][1]) || p[2] || "").trim();
      const ownerEmail = extractCleanEmail(ownerRaw) || ownerRaw.toLowerCase();
      if (scopeSet && !scopeSet.has(ownerEmail)) return;
      const targetRowValues = block[targetRow - 1] || [];
      const chitTermThisMonth = Number(targetRowValues[7]) || 0;
      if (chitTermThisMonth <= 0) return;

      const remainingTerms = 20 - chitTermThisMonth;
      if (remainingTerms !== 2) return;

      const endDate = new Date(now.getFullYear(), now.getMonth() + remainingTerms, 1);
      const endLabel = endDate.toLocaleDateString("en-US", { month: "long", year: "numeric" });
      const label = `${p[1]} (Term ${chitTermThisMonth}/20, ends ${endLabel})`;

      const uRow = userRows.find((r) => extractCleanEmail(r[cols.emailCol]) === ownerEmail);
      const isActive = uRow && String(uRow[cols.statusCol] || "").trim().toLowerCase() === "active";
      const hasTaskAccess = uRow && normalizePortalModules(uRow[cols.moduleAccessCol] || "").includes("Plan My Day");

      const recipients = (isActive && hasTaskAccess)
        ? [ownerEmail]
        : (getUserManagers(ownerEmail).length > 0 ? getUserManagers(ownerEmail) : getAllActiveManagerEmails_());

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
    if (createSystemTask_(recipientEmail, desc, dueTwoMonthsStr, "System", "chit ending in 2 months")) {
      created++;
    }
  });

  return `Success - Created ${created} chit ending reminder task(s)`;
}

/**
* Sends daily live Gold and Silver price digest emails.
*/
function sendDailyGoldPriceEmail(bypassDateCondition = false) {
  const now = new Date();
  const dayOfWeek = now.getDay();
  if (bypassDateCondition !== true && dayOfWeek === 0) {
    return "Skipped - Sunday market closed";
  }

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
    return `<span style="color:${color}; font-size:11.5px; font-weight:bold; background:${bg}; padding:2px 6px; border-radius:4px; white-space:nowrap;">(${fmt(Math.abs(c.change))} ${arrow})</span>`;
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
    if (silverList.length === 0) {
      silverList = [
        ["1", "₹184.90", "₹185", "- ₹0.10"],
        ["8", "₹1,479.20", "₹1,480", "- ₹0.80"],
        ["10", "₹1,849", "₹1,850", "- ₹1"],
        ["100", "₹18,490", "₹18,500", "- ₹10"],
        ["1000", "₹1,84,900", "₹1,85,000", "- ₹100"]
      ];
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
      <td style="padding:9px 14px; border:1px solid #e2e8f0; font-weight:bold; text-align:left;">${gramLabel}</td>
      <td style="padding:9px 14px; border:1px solid #e2e8f0; text-align:right; font-weight:600;">
        <span style="color:#0f172a; font-weight:bold; margin-right:6px;">${today}</span>
        <span style="color:${chgColor}; font-size:11.5px; font-weight:bold; background:${chgBg}; padding:2px 6px; border-radius:4px; white-space:nowrap;">
          (${chg} ${arrow})
        </span>
      </td>
    </tr>`;
    }).join("");
  } catch (sErr) {
  }

  const body = `
      <div style="font-family: Arial, sans-serif; max-width: 520px; color:#1e293b;">
          <!-- Gold Rates Section -->
          <div style="display:flex; align-items:center; gap:8px; margin-bottom:10px;">
              <h2 style="color:#0f172a; margin:0; font-size:17px; font-weight:700;">Today's Gold Rates - ${todayStr}</h2>
          </div>
          <table style="border-collapse: collapse; width: 100%; font-size:13px; margin-bottom: 24px;">
              <tr style="background:#f1f5f9;">
                  <th style="padding:10px; border:1px solid #e2e8f0; text-align:left;">Gold Purity</th>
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
          <div style="display:flex; align-items:center; gap:8px; margin-bottom:10px;">
              <h2 style="color:#0f172a; margin:0; font-size:17px; font-weight:700;">Today's Silver Rates - ${todayStr}</h2>
          </div>
          <table style="border-collapse: collapse; width: 100%; font-size:13px; margin-bottom: 12px;">
              <tr style="background:#f1f5f9;">
                  <th style="padding:10px 14px; border:1px solid #e2e8f0; text-align:left; width:40%;">Gram</th>
                  <th style="padding:10px 14px; border:1px solid #e2e8f0; text-align:right; width:60%;">Today Price</th>
              </tr>
              ${silverRowsHtml}
          </table>
      </div>`;

  const activeEmails = getAllActiveUserEmails_();
  if (activeEmails.length === 0) {
    return "Notice - No active users found to send Live Gold & Silver Update.";
  }
  const allMgrs = getAllActiveManagerEmails_();
  const primaryTo = allMgrs.find((m) => activeEmails.includes(m)) || activeEmails[0];
  const bccList = activeEmails.filter((e) => e !== primaryTo).join(",");
  const sent = sendMail(
    "Live Gold & Silver Update",
    primaryTo,
    body,
    null,
    null,
    bccList || false,
    allMgrs.join(",") || primaryTo,
    { noManagerCc: true }
  );
  if (sent === false) {
    return "Error - Failed to send Live Gold & Silver Update email.";
  }
  return "Success - Live Gold & Silver price email sent to " + activeEmails.length + " active user(s).";
}

/**
* Fetches Live GMP Price data from the Gold, Silver & GMP workbook,.
*/
function sendDailyIpoGmpEmail() {
  try {

    const wb = getGoldWorkbook();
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

    const idxGmp = headers.findIndex(h => h.includes("gmp"));
    const colGmp = idxGmp !== -1 ? idxGmp : 1;

    const idxRating = headers.findIndex(h => h.includes("rating") || h.includes("fire"));
    const colRating = idxRating !== -1 ? idxRating : -1;

    const idxSub = headers.findIndex(h => h.includes("sub") || h.includes("status"));
    const colSub = idxSub !== -1 ? idxSub : -1;

    const idxPrice = headers.findIndex(h => (h.includes("price") || h.includes("band")) && !h.includes("gmp") && !h.includes("listing"));
    const colPrice = idxPrice !== -1 ? idxPrice : 2;

    const idxIpoSize = headers.findIndex(h => h.includes("ipo size") || (h.includes("size") && !h.includes("lot")));
    const colIpoSize = idxIpoSize !== -1 ? idxIpoSize : -1;

    const idxLot = headers.findIndex(h => h.includes("lot"));
    const colLot = idxLot !== -1 ? idxLot : -1;

    const idxOpen = headers.findIndex(h => h.includes("open"));
    const colOpen = idxOpen !== -1 ? idxOpen : -1;

    const idxDate = headers.findIndex(h => h.includes("close") || h.includes("due") || h.includes("end") || h.includes("date"));
    const colDate = idxDate !== -1 ? idxDate : 4;

    const idxBoa = headers.findIndex(h => h.includes("boa") || h.includes("allot"));
    const colBoa = idxBoa !== -1 ? idxBoa : -1;

    const idxListing = headers.findIndex(h => h.includes("listing") || h.includes("est"));
    const colListing = idxListing !== -1 ? idxListing : 3;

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

    const formatOpenCloseWithGmp = (val) => {
      const cleaned = cleanCellText(val);
      if (cleaned === "-") return "-";
      const m = cleaned.match(/^(.*?)\s+GMP:\s*(.+)$/i);
      if (m) {
        const dtPart = m[1].trim();
        const gmpPart = m[2].trim().replace(/^₹\s*/, "");
        return `${dtPart} (GMP: ₹${gmpPart})`;
      }
      return cleaned;
    };

    const parseGmpAmount = (gmpRaw) => {
      const s = String(gmpRaw || "").replace(/\*/g, "").trim();
      const m = s.match(/₹?\s*([+-]?\d+(?:,\d+)*(?:\.\d+)?)/);
      return m ? ("₹" + m[1]) : cleanCellText(gmpRaw);
    };

    const formatRatingHtml = (val) => {
      const raw = String(val || "").replace(/\*/g, "").trim();
      if (!raw) return "-";
      const fireCount = (raw.match(/\uD83D\uDD25/g) || []).length;
      if (fireCount > 0) {
        return Array(fireCount).fill("&#128293;").join(" ");
      }
      const cleaned = raw.replace(/\uFFFD/g, "").replace(/\s{2,}/g, " ").trim();
      return cleaned ? escapeHtml(cleaned) : "-";
    };

    const today = new Date();
    const todayMonth = today.getMonth();
    const todayDate = today.getDate();

    const isDateToday = (val) => {
      if (!val) return false;
      if (val instanceof Date && !isNaN(val.getTime())) {
        return val.getDate() === todayDate && val.getMonth() === todayMonth;
      }
      const dateOnlyStr = String(val).replace(/\*/g, "").split(/[\r\n]|gmp:/i)[0].trim().toLowerCase();
      if (!dateOnlyStr) return false;
      const parsed = new Date(dateOnlyStr);
      if (!isNaN(parsed.getTime())) {
        return parsed.getDate() === todayDate && parsed.getMonth() === todayMonth;
      }
      const months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
      const currentMonthStr = months[todayMonth];
      const dayRegex = new RegExp("\\b0?" + todayDate + "\\b");
      if (dateOnlyStr.includes(currentMonthStr) && dayRegex.test(dateOnlyStr)) {
        return true;
      }
      return false;
    };

    const parseGmpPercent = (gmpRaw, priceRaw) => {
      const gmpStr = String(gmpRaw || "").trim();
      const pctMatch = gmpStr.match(/([+-]?\d+(?:\.\d+)?)\s*%/);
      if (pctMatch) return parseFloat(pctMatch[1]);

      const gmpNum = parseFloat(gmpStr.replace(/[^0-9.-]+/g, ""));
      const priceNum = parseFloat(String(priceRaw || "").replace(/[^0-9.-]+/g, ""));
      if (!isNaN(gmpNum) && !isNaN(priceNum) && priceNum > 0) {
        return (gmpNum / priceNum) * 100;
      }
      return !isNaN(gmpNum) ? gmpNum : 0;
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
      const gmpRaw = colGmp < row.length ? row[colGmp] : "";
      const priceRaw = colPrice < row.length ? row[colPrice] : "";
      const gmpPct = parseGmpPercent(gmpRaw, priceRaw);

      if (isClosingToday && isMain && gmpPct >= 5) {
        qualifyingIpos.push({
          company: company,
          gmpAmount: parseGmpAmount(gmpRaw),
          gmpPct: gmpPct.toFixed(1) + "%",
          ratingHtml: colRating !== -1 && colRating < row.length ? formatRatingHtml(row[colRating]) : "-",
          sub: colSub !== -1 && colSub < row.length ? cleanCellText(row[colSub]) : "-",
          price: cleanCellText(priceRaw),
          ipoSize: colIpoSize !== -1 && colIpoSize < row.length ? cleanCellText(row[colIpoSize]) : "-",
          lot: colLot !== -1 && colLot < row.length ? cleanCellText(row[colLot]) : "-",
          openDate: colOpen !== -1 && colOpen < row.length ? formatOpenCloseWithGmp(row[colOpen]) : "-",
          closeDate: formatOpenCloseWithGmp(dateVal),
          boaDate: colBoa !== -1 && colBoa < row.length ? cleanCellText(row[colBoa]) : "-",
          listing: colListing < row.length ? cleanCellText(row[colListing]) : "-"
        });
      }
    }

    if (qualifyingIpos.length === 0) {
      return "No qualifying Mainboard IPOs with >= 5% GMP closing today.";
    }

    let ipoCardsHtml = "";

    qualifyingIpos.forEach(ipo => {
      ipoCardsHtml += `
        <div style="background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 20px; margin-bottom: 16px; box-shadow: 0 2px 6px rgba(0,0,0,0.04);">
          <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #f1f5f9; padding-bottom: 10px; margin-bottom: 12px; flex-wrap: wrap; gap: 8px;">
            <div style="font-size: 16px; font-weight: 800; color: #0f172a;">${escapeHtml(ipo.company)}</div>
            <div style="display: inline-block; background: #ecfdf5; border: 1px solid #a7f3d0; color: #059669; font-size: 12px; font-weight: 800; padding: 3px 10px; border-radius: 14px;">
              &#9650; ${escapeHtml(ipo.gmpPct)} GMP (${escapeHtml(ipo.gmpAmount)})
            </div>
          </div>
          <table role="presentation" width="100%" border="0" cellspacing="0" cellpadding="0" style="font-size: 13px; line-height: 1.5;">
            <tr>
              <td style="padding: 5px 6px 5px 0; color: #64748b; width: 33%;"><strong>Rating:</strong> <span style="color: #1e293b;">${ipo.ratingHtml}</span></td>
              <td style="padding: 5px 6px 5px 0; color: #64748b; width: 33%;"><strong>Sub:</strong> <span style="color: #1e293b;">${escapeHtml(ipo.sub)}</span></td>
              <td style="padding: 5px 0; color: #64748b; width: 34%;"><strong>Price (&#8377;):</strong> <span style="color: #1e293b;">${escapeHtml(ipo.price)}</span></td>
            </tr>
            <tr>
              <td style="padding: 5px 6px 5px 0; color: #64748b;"><strong>IPO Size:</strong> <span style="color: #1e293b;">${escapeHtml(ipo.ipoSize)}</span></td>
              <td style="padding: 5px 6px 5px 0; color: #64748b;"><strong>Lot:</strong> <span style="color: #1e293b;">${escapeHtml(ipo.lot)}</span></td>
              <td style="padding: 5px 0; color: #64748b;"><strong>BOA Dt:</strong> <span style="color: #1e293b;">${escapeHtml(ipo.boaDate)}</span></td>
            </tr>
            <tr>
              <td style="padding: 5px 6px 5px 0; color: #64748b;"><strong>Open:</strong> <span style="color: #1e293b;">${escapeHtml(ipo.openDate)}</span></td>
              <td style="padding: 5px 6px 5px 0; color: #64748b;"><strong>Close:</strong> <span style="color: #dc2626; font-weight: 700;">${escapeHtml(ipo.closeDate)}</span></td>
              <td style="padding: 5px 0; color: #64748b;"><strong>Listing:</strong> <span style="color: #059669; font-weight: 700;">${escapeHtml(ipo.listing)}</span></td>
            </tr>
          </table>
        </div>
      `;
    });

    const emailSubject = "Live GMP Price Alert - Mainboard IPOs Closing Today";
    const emailBody = `
      <p style="font-size: 14px; color: #334155; line-height: 1.6; margin-top: 0; margin-bottom: 18px;">
        Qualifying issues with Grey Market Premium &ge; 5% are listed below:
      </p>

      ${ipoCardsHtml}

      <div style="background-color: #f8fafc; border-left: 4px solid #6366f1; padding: 12px 14px; border-radius: 6px; margin: 18px 0; font-size: 12px; color: #475569; line-height: 1.5;">
        <strong>Reference:</strong> Rates retrieved live from <em>investorgain.com</em>.
      </div>

      <div style="border-top: 1px solid #e2e8f0; padding-top: 16px; margin-top: 22px; font-size: 13px; color: #475569;">
        Thanks,<br>
        <strong style="color: #1e293b;">Team ${escapeHtml(getDynamicAppName())}</strong>
      </div>
    `;

    const activeEmails = getAllActiveUserEmails_();
    if (activeEmails.length === 0) {
      return "Notice - No active users found to send Live GMP Price Alert.";
    }
    const allMgrs = getAllActiveManagerEmails_();
    const primaryTo = allMgrs.find((m) => activeEmails.includes(m)) || activeEmails[0];
    const bccList = activeEmails.filter((e) => e !== primaryTo).join(",");
    const gmpThreads = GmailApp.search(`subject:"${emailSubject}" to:${primaryTo}`, 0, 1);
    if (gmpThreads && gmpThreads.length > 0) {
      replyMail(gmpThreads[0].getMessages(), primaryTo, emailBody, null, null, { noManagerCc: true }, bccList || false, allMgrs.join(",") || primaryTo);
    } else {
      sendMail(emailSubject, primaryTo, emailBody, null, null, bccList || false, allMgrs.join(",") || primaryTo, { noManagerCc: true });
    }
    return "Success: Sent Live GMP Price Alert for " + qualifyingIpos.length + " IPOs to " + activeEmails.length + " active user(s).";
  } catch (err) {
    return "Error: " + (err.message || err);
  }
}

// ============================================================================

/**
* Daily trigger that emails each assignee a summary of their open tasks.
*/
function sendDailyTaskReminders(allowedEmails = null) {
  try {
    const sheet = getTasksSheet();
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
      const assignee = decryptValue(rawAssignee).trim().toLowerCase();
      const rawStatus = cols.idxStatus !== -1 ? r[cols.idxStatus] : (isCol1Id ? (isRecAtD ? (r[6] !== undefined ? r[6] : r[5]) : r[4]) : r[5]);
      const status = decryptTaskField(rawStatus).toLowerCase() || "open";
      if (!assignee || status === "closed" || status === "completed") return;

      const rawDue = cols.idxDueDate !== -1 ? r[cols.idxDueDate] : (isCol1Id ? (isRecAtD ? (r[7] !== undefined ? r[7] : r[6]) : r[5]) : r[4]);
      const dueDate = decryptTaskField(rawDue, "yyyy-MM-dd");
      const rawPriority = cols.idxPriority !== -1 ? r[cols.idxPriority] : (isCol1Id ? (isRecAtD ? (r[5] !== undefined ? r[5] : r[4]) : r[3]) : r[3]);
      const rawDesc = cols.idxDesc !== -1 ? r[cols.idxDesc] : (isCol1Id ? r[2] : r[1]);
      const rawTaskId = (cols.idxTaskId !== -1 && String(r[cols.idxTaskId] || "").trim()) ? String(r[cols.idxTaskId]) : (isCol1Id ? String(r[0] || "") : String(r[7] || ""));

      const decPriority = normalizeTaskPriority_(rawPriority, r);

      const taskObj = {
        taskId: rawTaskId,
        description: decryptValue(rawDesc) || "",
        priority: decPriority,
        dueDate: dueDate,
        isOverdue: dueDate && dueDate < todayStr,
        isDueToday: dueDate && dueDate === todayStr
      };

      if (!pendingByAssignee.has(assignee)) pendingByAssignee.set(assignee, []);
      pendingByAssignee.get(assignee).push(taskObj);
    });

    const portalUrl = getDynamicPortalUrl();
    const allUsers = getAllUsersSheetData();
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
        const priorityColor = t.priority === "High" ? "#ef4444" : "#6366f1";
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
        <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 650px; margin: 0 auto; color: #334155; line-height: 1.5;">
          <div style="background: linear-gradient(135deg, #312e81 0%, #4f46e5 50%, #6366f1 100%); padding: 24px; border-radius: 8px 8px 0 0; color: #ffffff; text-align: center;">
            <h2 style="margin: 0; font-size: 20px; font-weight: 700;">Daily Plan My Day Briefing</h2>
            <p style="margin: 6px 0 0; font-size: 13px; opacity: 0.9;">${escapeHtml(getDynamicAppTitle())}</p>
          </div>
          <div style="padding: 24px; background: #ffffff; border: 1px solid #e2e8f0; border-top: none; border-radius: 0 0 8px 8px;">
            <p style="font-size: 14px; margin-top: 0;">Good morning,</p>
            <p style="font-size: 14px;">Here is your summary of active tasks pending in the system as of today (<b>${todayStr}</b>):</p>
            <div style="width: 100%; max-width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; margin: 16px 0;">
            <table style="width: 100%; border-collapse: collapse; font-size: 13px; border: 1px solid #e2e8f0;">
              <thead>
                <tr style="background: #f8fafc; text-align: left; border-bottom: 2px solid #e2e8f0;">
                  <th style="padding: 10px 12px; width: 80px;">Priority</th>
                  <th style="padding: 10px 12px;">Task Description</th>
                  <th style="padding: 10px 12px; width: 140px; text-align: left;">Due Date</th>
                </tr>
              </thead>
              <tbody>
                ${taskRowsHtml}
              </tbody>
            </table>
            </div>
            <div style="text-align: center; margin: 24px 0 12px;">
              <a href="${portalUrl}" style="background-color: #6366f1; color: #ffffff; padding: 10px 24px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block; font-size: 13.5px;">Open Plan My Day</a>
            </div>
            <p style="font-size: 12px; color: #94a3b8; text-align: center; margin-top: 20px;">This automated daily notification keeps your tasks on schedule.</p>
          </div>
        </div>
      `;

      const hasDueTodayOrOverdue = tasks.some((t) => t.isDueToday || t.isOverdue);
      let mgrCc = null;
      if (hasDueTodayOrOverdue) {
        const mgrs = getUserManagers(cleanAssignee).filter((m) => m && m !== cleanAssignee);
        if (mgrs.length > 0) mgrCc = mgrs.join(",");
      }
      const existingThreads = GmailApp.search(`subject:"${emailSubject}" to:${assigneeEmail}`, 0, 1);
      if (existingThreads && existingThreads.length > 0) {
        replyMail(existingThreads[0].getMessages(), assigneeEmail, emailBody, null, mgrCc, { noManagerCc: true }, false, assigneeEmail);
      } else {
        sendMail(emailSubject, assigneeEmail, emailBody, null, mgrCc, false, assigneeEmail, { noManagerCc: true });
      }
      emailsSent++;
    });

    return `Success - Sent daily task reminders to ${emailsSent} assignee(s).`;
  } catch (e) {
    return "Error - Failed to send reminders: " + (e.message || e);
  }
}

/**
* Checks active finance sheets for missing mobile numbers (I18) and sends threaded alerts to group or owner.
*/
function sendMissingMobileNumberAlerts(allowedEmails = null) {
  const usersPairs = getAllUserNameEmailPairs();
  const tasksByAssignee = new Map();
  const allMgrs = getAllActiveManagerEmails_();

  const addMissing = (assignee, sheetLabel) => {
    const clean = extractCleanEmail(assignee) || String(assignee || "").trim().toLowerCase();
    if (!clean) return;
    if (!tasksByAssignee.has(clean)) tasksByAssignee.set(clean, new Set());
    tasksByAssignee.get(clean).add(sheetLabel);
  };

  readDecryptedFinTab_(FIN_TABS.PARTIES).rows
  .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
  .forEach((p) => {
    try {
      if (String(p[11] || "").toUpperCase() === "TRUE") return;
      const phone = String(p[4] || "").replace(/^'/, "").trim();
      if (phone) return;

      const b1Raw = String(p[2] || "").trim();
      const b1Email = extractCleanEmail(b1Raw);
      const userMatch = usersPairs.find((row) =>
        row[1] === b1Raw || (b1Email && extractCleanEmail(row[1]) === b1Email)
      );
      const ownerEmail = userMatch
        ? (extractCleanEmail(userMatch[1]) || String(userMatch[1] || "").trim().toLowerCase())
        : (b1Email || "");
      if (allowedEmails && !allowedEmails.has(ownerEmail || b1Raw.toLowerCase())) return;
      const sheetName = p[1];
      const assignees = resolveTaskAssigneesForUser_(ownerEmail || b1Raw);
      (assignees.length > 0 ? assignees : allMgrs).forEach((em) => addMissing(em, sheetName));
    } catch (err) {}
  });

  try {
    const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows;
    readDecryptedFinTab_(FIN_TABS.NON_AUCTION).rows.forEach((r) => {
      const orgName = String(r[0] || "").trim();
      if (!orgName) return;
      const targetOrg = normalizeOrganiserName_(orgName);
      const matchingParties = partiesRows.filter((p) => normalizeOrganiserName_(p[1]) === targetOrg);
      const hasContact = matchingParties.some((p) => String(p[4] || "").replace(/^'/, "").trim() !== "");
      if (!hasContact && matchingParties.length === 0) {
        allMgrs.forEach((em) => addMissing(em, `${orgName} (Non-Auction Chit Overview)`));
      }
    });
  } catch (nErr) {}

  if (tasksByAssignee.size === 0) {
    return "Notice - No active finance sheets missing mobile numbers";
  }

  const dueStr = Utilities.formatDate(new Date(Date.now() + 2 * 24 * 60 * 60 * 1000), "Asia/Kolkata", "yyyy-MM-dd");
  let createdCount = 0;
  tasksByAssignee.forEach((sheetsSet, assignee) => {
    const listStr = Array.from(sheetsSet).join(", ");
    const desc = `Update missing contact number for sheet(s): ${listStr}`;
    if (createSystemTask_(assignee, desc, dueStr, "System", "update missing contact number")) {
      createdCount++;
    }
  });

  return `Success - Missing mobile number tasks assigned to ${createdCount} recipient(s).`;
}

/**
* Sends separate threaded monthly bill emails to active users on the last day of the month.
*/
function sendMonthlyBills(bypassDateCheck = false, allowedEmails = null) {
  if (bypassDateCheck !== true && !isLastDayOfMonth_(new Date())) {
    return "Skipped - Today is not the last day of the month.";
  }
  const cfg = getAppDetailsConfig();
  const appsMeta = parseAppsListConfig(cfg.appsList);
  const priceMap = {};
  appsMeta.forEach((a) => { priceMap[a.name.toLowerCase()] = a; });

  const usersSheet = getUsersSheet();
  const allUsers = decryptUsersMatrix(usersSheet.getDataRange().getValues());
  if (!allUsers || allUsers.length <= 1) return "No users found.";
  const cols = getUsersColumnIndices(allUsers[0] || []);
  const allMgrs = getAllActiveManagerEmails_();
  const now = new Date();
  const istYear = Number(Utilities.formatDate(now, "Asia/Kolkata", "yyyy"));
  const istMonth = Number(Utilities.formatDate(now, "Asia/Kolkata", "M"));
  const monthLabel = Utilities.formatDate(now, "Asia/Kolkata", "MMMM yyyy");
  const dueDateLabel = Utilities.formatDate(new Date(istYear, istMonth, 15), "Asia/Kolkata", "dd MMMM yyyy");
  const appTitle = getDynamicAppTitle();
  const appName = getDynamicAppName();
  let sentCount = 0;

  for (let i = 1; i < allUsers.length; i++) {
    const row = allUsers[i];
    const status = String(row[cols.statusCol] || "").trim().toLowerCase();
    const email = extractCleanEmail(row[cols.emailCol]);
    if (status !== "active" || !email) continue;
    if (allowedEmails && !allowedEmails.has(email.toLowerCase())) continue;

    const userName = String(row[cols.nameCol] || email).split("(")[0].trim();
    const isInternal = isTruthyUserFlag(row[cols.internalEmployeeCol]);
    const mods = normalizePortalModules(row[cols.moduleAccessCol]);
    let totalDue = 0;
    const itemRows = mods.map((m) => {
      const entry = priceMap[m.toLowerCase()];
      const isFree = !entry || entry.free || entry.price <= 0;
      const price = isFree ? 0 : entry.price;
      if (!isInternal) totalDue += price;
      return `<tr>
        <td style="padding: 8px 10px; border: 1px solid #e2e8f0; text-align: left; word-break: break-word;">${escapeHtml(m)}</td>
        <td style="padding: 8px 10px; border: 1px solid #e2e8f0; text-align: left; white-space: nowrap;">${isInternal ? "Internal Employee (Waived)" : (isFree ? "Free" : "₹" + price.toLocaleString("en-IN"))}</td>
      </tr>`;
    }).join("");

    if (!isInternal) {
      usersSheet.getRange(i + 1, cols.billPaidCol + 1).setValue(encryptValue("No"));
    }

    const subject = "Monthly Bill";
    const body = `
      <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1e293b; max-width: 600px; width: 100%; margin: 0 auto;">
        <p style="margin: 0 0 10px;">Dear <b>${escapeHtml(userName)}</b>,</p>
        <p style="margin: 0 0 12px;">Here is your monthly access summary for <strong>${escapeHtml(monthLabel)}</strong> in <strong>${escapeHtml(appTitle)}</strong>:</p>
        <div style="width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; margin: 12px 0;">
          <table style="width: 100%; border-collapse: collapse; font-size: 13.5px; table-layout: auto;">
            <thead>
              <tr style="background: #f1f5f9; text-align: left;">
                <th style="padding: 8px 10px; border: 1px solid #e2e8f0; text-align: left;">Accessible Tab</th>
                <th style="padding: 8px 10px; border: 1px solid #e2e8f0; text-align: left;">Monthly Fee</th>
              </tr>
            </thead>
            <tbody>
              ${itemRows || `<tr><td colspan="2" style="padding: 8px 10px; border: 1px solid #e2e8f0; text-align: left;">No active tabs</td></tr>`}
              <tr style="background: #f8fafc; font-weight: 700;">
                <td style="padding: 8px 10px; border: 1px solid #e2e8f0; text-align: left;">Total Due${isInternal ? " (Internal Employee)" : ` (Due before ${escapeHtml(dueDateLabel)})`}</td>
                <td style="padding: 8px 10px; border: 1px solid #e2e8f0; text-align: left; white-space: nowrap;">₹${totalDue.toLocaleString("en-IN")}</td>
              </tr>
            </tbody>
          </table>
        </div>
        ${isInternal ? `<p style="font-size: 13px; color: #059669; margin: 0 0 10px;">As an Internal Employee, no payment action is required.</p>` : `<p style="font-size: 13px; color: #475569; margin: 0 0 10px;">Please complete payment before <strong>${escapeHtml(dueDateLabel)}</strong> to avoid service interruption.</p>`}
        <b>Thanks,<br>Team ${escapeHtml(appName)}</b>
      </div>
    `;
    const userMgrsBill = getUserManagers(email);
    const ccEmail = userMgrsBill.filter((m) => m !== email).join(",") || null;
    const replyToBill = userMgrsBill.join(",") || allMgrs.join(",") || null;
    sendThreadedBillingEmail_(subject, email, body, ccEmail, null, replyToBill);
    sentCount++;
  }
  _cache.allUsersSheetData = null;
  invalidateSummaryCache();
  return `Success - Sent ${sentCount} monthly bill email(s).`;
}

/**
* Time-driven trigger that sends upcoming and active maintenance alerts to active users.
*/
function sendScheduledMaintenanceAlerts() {
  const config = getAppDetailsConfig();
  const startTs = Number(config.maintStartTs) || 0;
  const endTs = Number(config.maintEndTs) || 0;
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

  if (!milestone) return "No maintenance notification threshold reached";

  const propKey = maintKeyPrefix + milestone;
  if (props.getProperty(propKey)) {
    return "Maintenance alert for " + milestone + " already sent";
  }

  const activeUserEmails = getAllActiveUserEmails_();

  const tz = "Asia/Kolkata";
  const startFmt = Utilities.formatDate(new Date(startTs), tz, "dd MMM yyyy, hh:mm a");
  const endFmt = Utilities.formatDate(new Date(endTs), tz, "dd MMM yyyy, hh:mm a");

  const body = `
    <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; color:#1e293b; max-width:600px; margin:0 auto; padding:20px; line-height:1.6;">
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

  const threadSubject = "Scheduled Maintenance";
  const allMgrs = getAllActiveManagerEmails_();
  const primaryRecipient = allMgrs[0] || "";
  const ccRecipient = allMgrs.slice(1).join(",") || null;
  const mgrSet = new Set(allMgrs);
  const bccRecipients = [...new Set(activeUserEmails.filter(e => e && !mgrSet.has(e)))].join(",");

  sendMail(
  threadSubject,
  primaryRecipient,
  body,
  null,
  ccRecipient,
  bccRecipients,
  allMgrs.join(",") || null,
  { noManagerCc: true }
  );

  props.setProperty(propKey, new Date().toISOString());
  return "Sent maintenance alert for milestone: " + milestone;
}

/**
* Updates monthly chit payable amounts in the ChitOverview table.
*/
function updateChitOverviewAmount(cachedDetails) {
  const chitSheetDetails = (Array.isArray(cachedDetails) && cachedDetails.length > 0)
  ? cachedDetails
  : getAllChitSheetDetails();
  if (!Array.isArray(chitSheetDetails) || chitSheetDetails.length === 0) {
    invalidateFinCache_();
    return;
  }

  const currMonthIdx = new Date().getMonth();
  const currMonthName = monthNames[currMonthIdx].toLowerCase();
  const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows;
  const chitRows = readDecryptedFinTab_(FIN_TABS.CHIT).rows.map((r) => r.slice());

  chitSheetDetails.forEach((chitObj) => {
    let cRow = chitRows.find((r) => String(r[1] || "").toLowerCase() === chitObj.name.toLowerCase());
    if (!cRow) return;
    const party = partiesRows.find((p) => String(p[1] || "").toLowerCase() === chitObj.name.toLowerCase());
    if (!party) return;

    const mRows = getPartyLedgerRows_(party[0]);
    let currentMonthRow = null;
    mRows.forEach((row, rowIdx) => {
      const monthStr = String(row[2] || "").trim().toLowerCase();
      if (!monthStr) return;
      const term = Number(row[9]);
      const chitAmount = row[11];
      const isCurrentMonth = monthStr === currMonthName;
      const isPreviousMonth = rowIdx < currMonthIdx;
      if (isCurrentMonth) currentMonthRow = row;

      if (term >= 1 && term <= 20) {
        const termCol = 3 + (term - 1);
        if (isPreviousMonth) {
          if (cRow[termCol] === "" || cRow[termCol] === null || cRow[termCol] === undefined) {
            cRow[termCol] = (chitAmount !== "" && !isNaN(chitAmount)) ? Number(chitAmount) : "";
          }
        } else if (isCurrentMonth) {
          if (chitAmount !== "" && chitAmount !== null && !isNaN(chitAmount)) {
            cRow[termCol] = Number(chitAmount);
          }
        }
      }
    });

    if (currentMonthRow && Number(currentMonthRow[9]) >= 1 && currentMonthRow[10] !== "") {
      const currTerm = Number(currentMonthRow[9]);
      for (let t = currTerm; t < 20; t++) {
        cRow[3 + t] = "";
      }
    }
  });

  writeFinTabRows_(FIN_TABS.CHIT, chitRows);
}

/**
* Returns a short deterministic hash key for a maintenance schedule string.
*/
function getMaintenanceKeyHash_(scheduleVal) {
  const bytes = Utilities.computeDigest(Utilities.DigestAlgorithm.MD5, String(scheduleVal || "").trim());
  return bytes.map((b) => ("0" + ((b + 256) % 256).toString(16)).slice(-2)).join("").slice(0, 12);
}

/**
* Persists dismissal of the scheduled maintenance banner for the authenticated user so it stays hidden on next login.
*/
function dismissMaintenanceBanner(scheduleVal, authToken) {
  const session = requireAuthSession(authToken);
  if (!session || !scheduleVal) return false;
  const propKey = "maint_dismissed_" + session.email + "_" + getMaintenanceKeyHash_(scheduleVal);
  PropertiesService.getScriptProperties().setProperty(propKey, "1");
  return true;
}

/**
* Checks whether the authenticated user has already dismissed the given scheduled maintenance banner.
*/
function isMaintenanceBannerDismissed(scheduleVal, authToken) {
  const session = requireAuthSession(authToken);
  if (!session || !scheduleVal) return false;
  const propKey = "maint_dismissed_" + session.email + "_" + getMaintenanceKeyHash_(scheduleVal);
  return PropertiesService.getScriptProperties().getProperty(propKey) === "1";
}

/**
* Checks Principal and Gold milestones (personal and team) once per day on first login for the authenticated user.
*/
function checkLoginMilestones(authToken) {
  const session = requireAuthSession(authToken);
  if (!session) return JSON.stringify({ milestones: [] });

  const todayIST = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
  const propKey = "milestone_shown_" + session.email + "_" + todayIST;
  const props = PropertiesService.getScriptProperties();
  if (props.getProperty(propKey) === "1") {
    return JSON.stringify({ milestones: [] });
  }

  const cfg = getAppDetailsConfig();
  const principalStep = Math.max(1, Number(cfg.principalMilestoneStep || 1000000) || 1000000);
  const goldStep = Math.max(1, Number(cfg.goldMilestoneStep || 100000) || 100000);
  const isPrivileged = session.roleLower === "manager" || session.roleLower === "admin";
  const currMonthIdx = new Date().getMonth();

  let selfPrincipal = 0;
  let teamPrincipal = 0;
  try {
    const dash = getDashboardFinanceChitsCached_(session.email);
    teamPrincipal = Number(dash.totalPrincipal) || 0;
    const partiesRows = readDecryptedFinTab_(FIN_TABS.PARTIES).rows;
    partiesRows
      .filter((p) => String(p[9] || "").toLowerCase() !== "closed")
      .forEach((p) => {
        const ownerEm = extractCleanEmail(p[2]) || String(p[2] || "").trim().toLowerCase();
        if (ownerEm === session.email) {
          const { grid } = buildVirtualPartyGrid_(p);
          selfPrincipal += Number((grid[currMonthIdx + 2] && grid[currMonthIdx + 2][2]) || 0) || 0;
        }
      });
  } catch (pErr) {}

  let selfGold = 0;
  let teamGold = 0;
  try {
    const gSheet = getGoldSheet();
    const goldValues = gSheet ? gSheet.getDataRange().getValues() : [];
    for (let i = 1; i < goldValues.length; i++) {
      const row = goldValues[i];
      const decId = decryptValue(String(row[0] || ""));
      if (!decId) continue;
      const rowOwnerRaw = String(decryptValue(String(row[3] || "")) || row[3] || "").trim();
      const emailMatch = rowOwnerRaw.match(/\(([^)]+@[^)]+)\)/);
      let rowOwnerEmail = (emailMatch ? emailMatch[1] : (rowOwnerRaw.includes("@") ? rowOwnerRaw : "")).toLowerCase().trim();
      if (!rowOwnerEmail && rowOwnerRaw) {
        const matchedOwner = findUserRowByIdentifier(rowOwnerRaw);
        if (matchedOwner && matchedOwner.row) {
          rowOwnerEmail = extractCleanEmail(matchedOwner.row[matchedOwner.cols.emailCol]) || "";
        }
      }
      const canAccess = canCallerAccessRecord(rowOwnerEmail || rowOwnerRaw, session.email);
      if (!canAccess) continue;
      const type = String(decryptValue(String(row[2] || "")) || row[2] || "").trim();
      const price = Number(String(decryptValue(String(row[6] || "")) || row[6] || "0").replace(/[^0-9.-]+/g, "")) || 0;
      const delta = type === "Buy" ? price : -price;
      teamGold += delta;
      if (rowOwnerEmail === session.email) {
        selfGold += delta;
      }
    }
  } catch (gErr) {}

  const milestones = [];
  if (selfPrincipal >= principalStep) {
    const lvl = Math.floor(selfPrincipal / principalStep) * principalStep;
    milestones.push({
      scope: "Personal",
      category: "Principal",
      milestoneAmount: lvl,
      actualAmount: selfPrincipal,
      title: "Personal Principal Milestone!",
      message: `Congratulations! Your personal Total Principal has crossed ₹${lvl.toLocaleString("en-IN")}!`
    });
  }
  if (isPrivileged && teamPrincipal >= principalStep && teamPrincipal > selfPrincipal) {
    const lvl = Math.floor(teamPrincipal / principalStep) * principalStep;
    milestones.push({
      scope: "Team",
      category: "Principal",
      milestoneAmount: lvl,
      actualAmount: teamPrincipal,
      title: "Team Principal Milestone!",
      message: `Congratulations! Your combined Personal & Team Principal has crossed ₹${lvl.toLocaleString("en-IN")}!`
    });
  }
  if (selfGold >= goldStep) {
    const lvl = Math.floor(selfGold / goldStep) * goldStep;
    milestones.push({
      scope: "Personal",
      category: "Gold",
      milestoneAmount: lvl,
      actualAmount: selfGold,
      title: "Personal Gold Milestone!",
      message: `Congratulations! Your personal Gold Holdings have crossed ₹${lvl.toLocaleString("en-IN")}!`
    });
  }
  if (isPrivileged && teamGold >= goldStep && teamGold > selfGold) {
    const lvl = Math.floor(teamGold / goldStep) * goldStep;
    milestones.push({
      scope: "Team",
      category: "Gold",
      milestoneAmount: lvl,
      actualAmount: teamGold,
      title: "Team Gold Milestone!",
      message: `Congratulations! Your combined Personal & Team Gold Holdings have crossed ₹${lvl.toLocaleString("en-IN")}!`
    });
  }

  props.setProperty(propKey, "1");
  return JSON.stringify({ milestones });
}

/**
* Returns all Active user emails from the Users sheet (excluding the system account).
*/
function getAllActiveUserEmails_() {
  try {
    const allUsers = getAllUsersSheetData();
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
}