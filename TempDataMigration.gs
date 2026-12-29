/**
 * Description: Converts legacy encrypted cells in resumable batches from the Apps Script editor.
 * Created By: Aswanth Kumar S
 * Created Date: 2026-12-29
 * Modified Version: V2.0
 *
 * Version     Date          Modified By        Reason
 * V2.0        2026-12-29    Aswanth Kumar S    Document the temporary data conversion tool.
 */
// Temporary editor-only tools. Back up all workbooks and Script Properties first.
// Run prepareDataEncryption_ before and after adding PENDING_DATA_KEY.
function prepareDataEncryption_() {
  return withScriptLock(() => {
    const props = PropertiesService.getScriptProperties();
    const groups = ["finance","goldEvents","tasks","other"];
    const sources = {};
    for (const group of groups) {
      const sheets = dataMigrationSheets_(group);
      sources[group] = dataMigrationIdentity_(sheets);
      console.log(JSON.stringify({group, sheets:sheets.map(s => ({
        tab:s.getName(), link:s.getParent().getUrl().split("#")[0] + "#gid=" + s.getSheetId(),
        rowsBelowHeader:Math.max(0,s.getLastRow()-1)
      }))}));
    }
    const pending = props.getProperty("PENDING_DATA_KEY");
    const prior = props.getProperty("DATA_ENCRYPTION_KEY");
    const check = props.getProperty("DATA_KEY_CHECK");
    const plan = props.getProperty("DATA_MIGRATION_PLAN");
    const legacy = props.getProperty("encryptKey");
    if (!legacy) throw new Error("Verify the original encryptKey before activation.");
    sources.legacy = computeSha256Hex(legacy);
    const signature = JSON.stringify(sources);
    if (!pending && !prior && !check && !plan) {
      props.setProperty("DATA_SOURCE_PREVIEW", signature);
      console.log("Preview only. Verify the links, back up all data and add PENDING_DATA_KEY before running again.");
      return "preview";
    }
    if (signature !== (plan || props.getProperty("DATA_SOURCE_PREVIEW"))) {
      throw new Error("Sources changed or preview missing. Check all workbook links and the original encryptKey.");
    }
    if ((plan && (!prior || !check)) || (prior && pending && prior !== pending)) throw new Error("Restore the original data key settings.");
    const key = prior || pending;
    if (!/^[0-9a-f]{64}$/.test(key || "") || (check && computeSha256Hex(key) !== check)) {
      throw new Error("Invalid or mismatched data key.");
    }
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
