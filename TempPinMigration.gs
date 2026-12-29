/**
 * Description: Previews and upgrades PIN verifiers and PIN history in the Apps Script editor.
 * Created By: Aswanth Kumar S
 * Created Date: 2026-12-29
 * Modified Version: V2.0
 *
 * Version     Date          Modified By        Reason
 * V2.0        2026-12-29    Aswanth Kumar S    Document the temporary PIN conversion tool.
 */
// Editor only. Deploy the compatible server first and back up Users before applying.
function previewPinMigration_() {
  return migratePinRecords_(false);
}

function applyPinMigration_() {
  return migratePinRecords_(true);
}

function migratePinRecords_(apply) {
  return withScriptLock(() => {
    const sheet = backendServices.getUsersSheet();
    const range = sheet.getDataRange();
    const raw = range.getValues();
    const formulas = range.getFormulas();
    const rows = backendServices.decryptUsersMatrix(raw);
    const headers = raw[0].map(backendServices.normalizeUserColumnHeader);
    const cols = getUsersColumnIndices(raw[0]);
    const unique = (pattern, col) => headers.filter(h => pattern.test(h)).length === 1 && pattern.test(headers[col]);
    if (!unique(/^(current pin|pin|password|pin hash|encrypted pin)$/, cols.pinCol) ||
        !unique(/^(uuid|uid|id|salt|user id|user uuid)$/, cols.uuidCol) ||
        (cols.oldPinsCol >= 0 && !unique(/^(old pins?|pin history|previous pins?)$/, cols.oldPinsCol))) {
      throw new Error("Check Users PIN, history and salt headers. No records changed.");
    }

    let key = backendServices.pinKey(false);
    const plan = [];
    const report = { preview: !apply, current: 0, history: 0, protectedCells: 0, reviewRows: [] };
    const valid = h => typeof h === "string" && /^(PIN2\$)?[a-f0-9]{64}$/.test(h);
    for (let i = 1; i < rows.length; i++) {
      const row = rows[i];
      const pin = row[cols.pinCol];
      const history = row[cols.oldPinsCol];
      if (String(pin ?? "") === "" && !history) continue;
      let old = [];
      try { if (history) old = JSON.parse(history); } catch (e) { old = null; }
      if (!String(row[cols.uuidCol] || "").trim() || formulas[i][cols.uuidCol] ||
          formulas[i][cols.pinCol] || formulas[i][cols.oldPinsCol] ||
          (pin !== "" && !valid(pin)) || !Array.isArray(old) || old.length > 3 || !old.every(valid)) {
        report.reviewRows.push(i + 1);
        continue;
      }
      for (const [col, values] of [[cols.pinCol, pin ? [pin] : []], [cols.oldPinsCol, old]]) {
        if (values.some(v => v.startsWith("PIN2$"))) report.protectedCells++;
        if (!values.some(v => !v.startsWith("PIN2$"))) continue;
        plan.push({i, col, values});
        if (col === cols.pinCol) report.current++;
        else report.history++;
      }
    }
    console.log(JSON.stringify(report));
    if (!apply) return report;
    if (report.reviewRows.length || (!key && report.protectedCells)) {
      throw new Error("Review flagged rows or restore the original PIN key before applying. No records changed.");
    }
    const props = PropertiesService.getScriptProperties();
    const secret = key || Utilities.getUuid() + Utilities.getUuid();
    const check = computeSha256Hex(secret);
    const oldKey = props.getProperty("PIN_PEPPER_V2");
    const oldCheck = props.getProperty("PIN_KEY_CHECK_V2");
    if ((oldKey && oldKey !== secret) || (oldCheck && oldCheck !== check)) {
      throw new Error("Conflicting PIN settings. Review backups before continuing.");
    }
    if (!props.getProperty("PIN_PEPPER")) props.setProperty("PIN_PEPPER", secret);
    if (!props.getProperty("PIN_KEY_CHECK")) props.setProperty("PIN_KEY_CHECK", check);
    if (props.getProperty("PIN_PEPPER") !== secret || props.getProperty("PIN_KEY_CHECK") !== check) {
      throw new Error("Could not verify PIN settings.");
    }
    key = backendServices.pinKey(true);
    if (oldKey) props.deleteProperty("PIN_PEPPER_V2");
    if (oldCheck) props.deleteProperty("PIN_KEY_CHECK_V2");
    const writes = plan.map(({i, col, values}) => {
      const hashes = values.map(h => backendServices.protectPinDigest(h, key));
      const value = col === cols.pinCol ? hashes[0] : backendServices.encryptValue(JSON.stringify(hashes));
      if (col !== cols.pinCol && backendServices.decryptValue(value) !== JSON.stringify(hashes)) throw new Error("History verification failed.");
      return {i, col, value};
    });
    for (const {i, col, value} of writes) {
      const line = sheet.getRange(i + 1, 1, 1, headers.length);
      const current = line.getValues()[0];
      const fx = line.getFormulas()[0];
      if (current[col] !== raw[i][col] || current[cols.uuidCol] !== raw[i][cols.uuidCol] || fx[col] || fx[cols.uuidCol]) {
        throw new Error("Users changed. Stop edits and preview again.");
      }
      sheet.getRange(i + 1, col + 1).setValue(value);
    }
    SpreadsheetApp.flush();
    executionCache.allUsersSheetData = null;
    return report;
  });
}
