/**
 * Description: Converts legacy encrypted cells in resumable batches from the Apps Script editor.
 * Created By: Aswanth Kumar S
 * Created Date: 2026-12-29
 * Modified Version: V2.0
 *
 * Version     Date          Modified By        Reason
 * V2.0        2026-12-29    Aswanth Kumar S    Refresh stale previews safely and verify changed sheet identities.
 */
// Temporary editor-only tools. Back up all workbooks and Script Properties first.
// Run prepareDataEncryption_ before and after adding PENDING_DATA_KEY.
function prepareDataEncryption_() {
  return prepareDataSources_(false);
}

// Run only after reviewing a reported move of already activated sources.
function confirmMovedSheets_() {
  return prepareDataSources_(true);
}

function prepareDataSources_(confirmMove) {
  return withScriptLock(() => {
    const props = PropertiesService.getScriptProperties();
    const pending = props.getProperty("PENDING_DATA_KEY");
    const prior = props.getProperty("DATA_ENCRYPTION_KEY");
    const check = props.getProperty("DATA_KEY_CHECK");
    const plan = props.getProperty("DATA_MIGRATION_PLAN");
    const preview = props.getProperty("DATA_SOURCE_PREVIEW");
    const legacy = props.getProperty("encryptKey");
    const groups = ["finance","goldEvents","tasks","other"];
    if (!legacy) throw new Error("Missing original encryptKey. Restore it from backup before continuing.");
    const legacyId = computeSha256Hex(legacy);
    let saved;
    if (plan || preview) {
      try { saved = JSON.parse(plan || preview); } catch (e) {}
      if (!saved || !saved.legacy || groups.some(g => !saved[g])) throw new Error("Invalid saved migration metadata. Check the original backup.");
      if (saved.legacy !== legacyId) throw new Error("Original encryptKey changed. Restore it from backup. Do not generate a replacement.");
    }
    if (plan || prior || check) {
      if (!prior || !check || !/^[0-9a-f]{64}$/.test(prior) || computeSha256Hex(prior) !== check)
        throw new Error("Active data key settings are missing or inconsistent. Restore the original pair.");
      if (pending && prior !== pending) throw new Error("Pending key differs from the active key. Keep the original active key.");
      if (!plan && (!preview || !pending)) throw new Error("Active key without a migration plan. Check the original backup before continuing.");
    }
    if (pending && !/^[0-9a-f]{64}$/.test(pending)) throw new Error("PENDING_DATA_KEY must contain 64 lowercase hexadecimal characters.");
    const sources = {};
    for (const group of groups) {
      const sheets = dataMigrationSheets_(group);
      sources[group] = dataMigrationIdentity_(sheets);
      console.log(JSON.stringify({group, sheets:sheets.map(s => ({
        tab:s.getName(), link:s.getParent().getUrl().split("#")[0] + "#gid=" + s.getSheetId(),
        rowsBelowHeader:Math.max(0,s.getLastRow()-1)
      }))}));
    }
    sources.legacy = legacyId;
    const signature = JSON.stringify(sources);
    const changed = saved ? groups.filter(group => saved[group] !== sources[group]) : [];
    if (confirmMove && (!plan || !changed.length || preview !== signature)) {
      throw new Error("No matching move preview. Run prepareDataEncryption_ and verify the links first.");
    }
    if (plan && changed.length) {
      const busy = changed.filter(g => props.getProperty("DATA_CURSOR_" + g));
      if (busy.length) throw new Error("Changed sources have unfinished batches: " + busy.join(", ") + ". Restore the original locations before resuming.");
      if (!confirmMove) {
        props.setProperty("DATA_SOURCE_PREVIEW", signature);
        console.log("MOVE PREVIEW only. Changed groups: " + changed.join(", ") + ". Verify links and backups, then run confirmMovedSheets_ only if intentional.");
        return "move-preview";
      }
      props.setProperty("DATA_PREVIOUS_PLAN", plan);
      props.setProperty("DATA_MIGRATION_PLAN", signature);
      props.deleteProperty("DATA_SOURCE_PREVIEW");
      console.log("Encryption active. Updated source references only. Recheck groups: " + changed.join(", "));
      return "active";
    }
    if (plan) {
      if (preview) props.deleteProperty("DATA_SOURCE_PREVIEW");
      console.log("Encryption active. Sources verified. Continue the migration groups.");
      return "active";
    }
    if (!pending || !preview || changed.length) {
      if (prior) throw new Error("Interrupted activation with changed sources. Restore the previewed locations.");
      props.setProperty("DATA_SOURCE_PREVIEW", signature);
      const reason = changed.length ? "Changed groups: " + changed.join(", ") + ". " : !preview ? "No saved preview. " : "";
      console.log("PREVIEW only. " + reason + "Verify links and backups. " + (pending ? "Pending key retained. " : "Add PENDING_DATA_KEY. ") + "Run prepareDataEncryption_ again to activate.");
      return "preview";
    }
    const key = pending;
    props.setProperties({DATA_ENCRYPTION_KEY:key, DATA_KEY_CHECK:computeSha256Hex(key)});
    delete executionCache.dataCipherKey;
    const probe = "SA Groups encryption check";
    if (openDataCell_(sealDataCell_(probe, dataCipherKey_(true))) !== probe) throw new Error("Encryption self-test failed.");
    props.setProperty("DATA_MIGRATION_PLAN", signature);
    props.deleteProperty("PENDING_DATA_KEY");
    props.deleteProperty("DATA_SOURCE_PREVIEW");
    console.log("Encryption active. Retain DataEncryption.gs, the original encryptKey, DATA_ENCRYPTION_KEY and DATA_KEY_CHECK.");
    return "active";
  });
}

function migrateFinance_() { return migrateEncryptedGroup_("finance"); }
function migrateGoldAndEvents_() { return migrateEncryptedGroup_("goldEvents"); }
function migrateTasks_() { return migrateEncryptedGroup_("tasks"); }
function migrateOtherSheets_() { return migrateEncryptedGroup_("other"); }

function dataMigrationSheets_(group) {
  const b = backendServices;
  let list;
  if (group === "finance") {
    const book = b.getSpreadsheet();
    list = Object.values(FIN_TABS).map(name => book.getSheetByName(name));
  } else if (group === "goldEvents") {
    list = [b.getGoldSheet(), b.getEventSheet(false)];
  } else if (group === "tasks") {
    list = [b.getTasksSheet(false)];
  } else if (group === "other") {
    const users = b.getUsersSheet();
    const settings = b.findAppDetailsSheet(b.getAppDetailsWorkbook());
    if (!users || !settings) throw new Error("Missing Users or App Details.");
    list = [users, users.getParent().getSheetByName("OTP History"), settings];
  } else throw new Error("Unknown group.");
  if (list.some(s => !s)) console.log("Some optional tabs are absent in " + group + ". Check the links before activation.");
  return list.filter(Boolean);
}

function dataMigrationIdentity_(sheets) {
  return computeSha256Hex(JSON.stringify(sheets.map(s => [s.getParent().getId(), s.getSheetId(), s.getName()])));
}

function migrateEncryptedGroup_(group) {
  const deadline = Date.now() + 60000;
  return withScriptLock(() => {
    const key = dataCipherKey_(true);
    const props = PropertiesService.getScriptProperties();
    const plan = JSON.parse(props.getProperty("DATA_MIGRATION_PLAN") || "{}");
    const sheets = dataMigrationSheets_(group);
    if (!plan[group] || plan[group] !== dataMigrationIdentity_(sheets) || plan.legacy !== computeSha256Hex(props.getProperty("encryptKey") || "")) {
      throw new Error("Source or legacy key changed. Verify the preview before continuing.");
    }
    const cursorName = "DATA_CURSOR_" + group;
    const cursor = JSON.parse(props.getProperty(cursorName) || '{"index":0,"row":2}');
    let updated = 0, checked = 0, blocks = 0;
    while (cursor.index < sheets.length && Date.now() < deadline && blocks < 12) {
      const sheet = sheets[cursor.index];
      const width = sheet.getLastColumn();
      const last = sheet.getLastRow();
      if (!width || cursor.row > last) {
        cursor.index++;
        cursor.row = 2;
        continue;
      }
      const isUsers = group === "other" && cursor.index === 0;
      const cols = isUsers ? getUsersColumnIndices(sheet.getRange(1,1,1,width).getValues()[0]) : {};
      const count = Math.min(last - cursor.row + 1, Math.max(1, Math.floor(200 / width)));
      const range = sheet.getRange(cursor.row, 1, count, width);
      const raw = range.getValues(), formulas = range.getFormulas();
      const writes = [];
      for (let i = 0; i < count; i++) {
        let run = null;
        for (let j = 0; j < width; j++) {
          const original = raw[i][j];
          if (formulas[i][j] || typeof original !== "string" || j === cols.pinCol) continue;
          const shared = j === cols.uuidCol && original.startsWith("shared:ENC_");
          if (j === cols.uuidCol && !shared) continue;
          const cell = shared ? original.slice(7) : original;
          if (!cell.startsWith("ENC_")) continue;
          const location = sheet.getName() + " R" + (cursor.row+i) + "C" + (j+1);
          if (cell.startsWith("ENC_GCM:")) {
            openDataCell_(cell);
            checked++;
            continue;
          }
          if (!/^ENC_[A-Za-z0-9+/]+={0,2}$/.test(cell) || Utilities.base64Encode(Utilities.base64Decode(cell.slice(4))) !== cell.slice(4)) {
            throw new Error("Review unrecognized data at " + location);
          }
          const plain = backendServices.decryptValue(cell);
          if (!plain || plain === cell || /[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(plain)) throw new Error("Verify legacy data at " + location);
          if (shared) backendServices.readSharedUserIdentity(original);
          const sealed = sealDataCell_(plain,key);
          if (openDataCell_(sealed) !== plain) throw new Error("Verification failed at " + location);
          if (!run || run.col + run.values.length !== j) {
            run = {row:i,col:j,values:[]};
            writes.push(run);
          }
          run.values.push((shared ? "shared:" : "") + sealed);
        }
      }
      if (writes.length) {
        const latest = range.getValues(), fx = range.getFormulas();
        for (const w of writes) {
          if (w.values.some((_,k) => fx[w.row][w.col+k] || latest[w.row][w.col+k] !== raw[w.row][w.col+k])) {
            throw new Error("Concurrent change detected. Pause edits and rerun.");
          }
        }
        for (let n = 0; n < writes.length;) {
          if (Date.now() >= deadline) {
            SpreadsheetApp.flush();
            console.log("MORE " + group + ". Run the same function again.");
            return "MORE";
          }
          const w = writes[n++];
          const data = [w.values];
          while (n < writes.length && writes[n].row === w.row + data.length && writes[n].col === w.col && writes[n].values.length === w.values.length) {
            data.push(writes[n++].values);
          }
          sheet.getRange(cursor.row+w.row,w.col+1,data.length,w.values.length).setValues(data);
        }
        SpreadsheetApp.flush();
        const saved = range.getValues();
        for (const w of writes) {
          if (w.values.some((v,k) => saved[w.row][w.col+k] !== v)) throw new Error("Write verification failed. Check backups and rerun.");
          updated += w.values.length;
        }
      }
      cursor.row += count;
      if (cursor.row > last) { cursor.index++; cursor.row = 2; }
      props.setProperty(cursorName, JSON.stringify(cursor));
      blocks++;
    }
    const done = cursor.index >= sheets.length;
    if (done) props.deleteProperty(cursorName);
    if (updated) clearAppDetailsCache_();
    const status = done ? (sheets.length ? "DONE" : "NO SHEETS") : "MORE";
    console.log(JSON.stringify({group,status,updated,alreadyProtected:checked}));
    return status;
  });
}
