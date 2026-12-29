/**
 * Description: Provides temporary editor actions for Core Vault routing, migration cleanup and hidden Finance tabs.
 * Created By: Aswanth Kumar S
 * Created Date: 2026-12-29
 */
function renameCoreVaultKey() {
  if (!SpreadsheetApp.getActiveSpreadsheet()) throw new Error("Run from the Apps Script project bound to Finance.");
  return withScriptLock(() => {
    const b = backendServices;
    const sheet = b.getSpreadsheet().getSheetByName("App Details");
    if (!sheet) throw new Error("Finance App Details is missing.");
    const data = sheet.getDataRange().getValues();
    const headers = data[0].map(v => b.decryptValue(v).trim().toLowerCase());
    const column = name => {
      const i = headers.indexOf(name);
      if (i < 0 || i !== headers.lastIndexOf(name)) throw new Error("Check App Details header: " + name);
      return i;
    };
    const k = column("key"), v = column("value");
    const oldName = "appDataAndOtherContributionsSpreadsheetUrl";
    const newName = "coreVaultSpreadsheetUrl";
    const matches = [];
    for (let i = 1; i < data.length; i++) {
      const name = b.decryptValue(data[i][k]).trim().toLowerCase();
      if (name === oldName.toLowerCase() || name === newName.toLowerCase()) matches.push(i);
    }
    if (matches.length !== 1) throw new Error("Expected exactly one old or new Core Vault setting. No change made.");
    const i = matches[0];
    const url = b.decryptValue(data[i][v]).trim();
    const vault = SpreadsheetApp.openByUrl(url);
    if (vault.getId() === sheet.getParent().getId() || !vault.getSheetByName("Users") || !vault.getSheetByName("Gold")) {
      throw new Error("Expected a separate Core Vault with Users and Gold. No change made.");
    }
    const cell = sheet.getRange(i+1,k+1);
    const value = sheet.getRange(i+1,v+1);
    if (cell.getFormula() || cell.getValue() !== data[i][k] || value.getValue() !== data[i][v]) {
      throw new Error("Key contains a formula or the row changed. Review App Details.");
    }
    if (b.decryptValue(data[i][k]) !== newName) {
      const encoded = b.encryptValue(newName);
      if (!encoded.startsWith("ENC_GCM:") || b.decryptValue(encoded) !== newName) throw new Error("Verify AES setup first.");
      cell.setValue(encoded);
      SpreadsheetApp.flush();
      clearAppDetailsCache_(true);
      if (b.decryptValue(cell.getValue()) !== newName || value.getValue() !== data[i][v]) throw new Error("Review the saved Core Vault row.");
    }
    console.log("Core Vault setting verified. URL and description preserved.");
    return newName;
  });
}

function cleanupMigrationProperties() {
  if (!SpreadsheetApp.getActiveSpreadsheet()) throw new Error("Run from the Apps Script project bound to Finance.");
  return withScriptLock(() => {
    if (typeof backendServices.getEncryptKey === "function" || typeof backendServices.getCoreVaultSpreadsheetUrl !== "function")
      throw new Error("Install the updated backend first.");
    if (verifyDataEncryption().status !== "PASS") throw new Error("Review encryption before cleanup.");
    const props = PropertiesService.getScriptProperties();
    const obsolete = ["DATA_SOURCE_PREVIEW","DATA_PREVIOUS_PLAN","DATA_MIGRATION_PLAN","encryptKey"];
    for (const name of obsolete) props.deleteProperty(name);
    console.log("Migration properties cleared. Active credentials preserved.");
  });
}

function deleteHiddenFinanceSheets() {
  const confirmation = "";
  const book = SpreadsheetApp.getActiveSpreadsheet();
  const required = [...Object.values(FIN_TABS), "App Details"];
  if (!book || book.getId() !== backendServices.getSpreadsheet().getId() || required.some(name => !book.getSheetByName(name))) {
    throw new Error("Open the bound Finance workbook first.");
  }
  const candidates = () => book.getSheets().filter(sheet =>
    sheet.isSheetHidden() && !required.includes(sheet.getName()));
  const snapshot = sheets => JSON.stringify(sheets.map(s => [s.getSheetId(),s.getName()]));
  const hidden = candidates();
  if (!hidden.length) {
    console.log("No eligible hidden Finance tabs.");
    return 0;
  }
  const expected = snapshot(hidden);
  const code = "DELETE-" + computeSha256Hex(book.getId() + "|" + expected).slice(0,16);
  if (confirmation !== code) {
    console.log("PREVIEW ONLY. No sheets deleted. Workbook: " + book.getName());
    hidden.forEach((sheet,i) => console.log((i+1) + ". " + sheet.getName()));
    console.log("Check dependencies before removing all " + hidden.length + " listed tabs. To proceed, replace the confirmation line and run again:");
    console.log('const confirmation = "' + code + '";');
    return 0;
  }
  return withScriptLock(() => {
    if (verifyDataEncryption().status !== "PASS") throw new Error("Resolve migration issues first.");
    if (snapshot(candidates()) !== expected) throw new Error("Hidden tabs changed. Review again.");
    const backup = book.copy(book.getName() + " before hidden tab cleanup " + new Date().toISOString());
    if (!backup || backup.getId() === book.getId() || hidden.some(s => !backup.getSheetByName(s.getName()))) {
      throw new Error("Could not verify backup. No tabs removed.");
    }
    console.log("Finance backup created: " + backup.getName());
    for (const sheet of hidden) {
      if (!sheet.isSheetHidden() || required.includes(sheet.getName()) ||
          !JSON.parse(expected).some(([id,name]) => id === sheet.getSheetId() && name === sheet.getName())) {
        throw new Error("Tab changed. Check the backup before continuing.");
      }
      book.deleteSheet(sheet);
    }
    console.log("Deleted " + hidden.length + " hidden Finance tabs. Clear the confirmation line.");
    return hidden.length;
  });
}
