/**
 * Description: Renames the Core Vault URL setting in Finance App Details once.
 * Created By: Aswanth Kumar S
 * Created Date: 2026-12-29
 * Modified Version: V2.0
 *
 * Version     Date          Modified By        Reason
 * V2.0        2026-12-29                       Preserve the existing URL when changing the setting name.
 */
function renameCoreVaultKey_() {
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

function cleanupMigrationProperties_() {
  return withScriptLock(() => {
    if (typeof backendServices.getEncryptKey === "function" || typeof backendServices.getCoreVaultSpreadsheetUrl !== "function")
      throw new Error("Install the updated backend first.");
    if (verifyDataEncryption_().status !== "PASS") throw new Error("Review encryption before cleanup.");
    const props = PropertiesService.getScriptProperties();
    const obsolete = ["DATA_SOURCE_PREVIEW","DATA_PREVIOUS_PLAN","DATA_MIGRATION_PLAN","encryptKey"];
    for (const name of obsolete) props.deleteProperty(name);
    console.log("Migration properties cleared. Active credentials preserved.");
  });
}
