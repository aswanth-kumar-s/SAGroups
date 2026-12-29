/**
 * Description: Preview, copy and verify selected app properties in the bound Finance editor.
 * Created By: Ashok Aswanth
 * Created Date: 2026-12-29
 */
function previewAppProperties() {
  const report = backendServices.transferAppProperties("preview");
  backendServices.checkProfitHistory([]);
  return report;
}

function migrateAppProperties() {
  return backendServices.transferAppProperties("copy");
}

function setupAppColumns() {
  const book = SpreadsheetApp.getActiveSpreadsheet();
  const b = backendServices;
  if (!book || book.getId() !== b.getSpreadsheet().getId() || !book.getSheetByName("App Details"))
    throw new Error("Run from the bound Finance editor.");
  return withScriptLock(() => {
    const targets = [
      [b.getUsersSheet(),"Milestone Levels",false],
      [book.getSheetByName(FIN_TABS.NON_AUCTION),"Chit Metadata",true],
      [book.getSheetByName(FIN_TABS.CHIT),"Profit Mail State",true]
    ].map(([sheet,name,last]) => {
      if (!sheet || sheet.getLastColumn() < 3) throw new Error("Missing sheet or header for " + name);
      const width = sheet.getLastColumn();
      const headers = sheet.getRange(1,1,1,width).getValues()[0];
      const col = b.stateColumn(headers,name);
      if ((last && col < width-1) || headers.some(h=>h!==name && String(h).trim().toLowerCase()===name.toLowerCase()))
        throw new Error("Check column position or spelling for " + name);
      if (name==="Chit Metadata" && b.nonAucCols([],headers).id!==0) throw new Error("Check Non Auction Id header.");
      if (name==="Milestone Levels" && !headers.some(h=>/^(email|email id|email address|user email|e mail|mail)$/i.test(String(h).trim())))
        throw new Error("Check Users email header.");
      return {sheet,name,width,col};
    });
    for (const {sheet,name,width,col} of targets) {
      if (col === width) {
        if (sheet.getMaxColumns && sheet.getMaxColumns() === width) sheet.insertColumnAfter(width);
        const cell = sheet.getRange(1,width+1);
        if (sheet.getLastColumn() !== width || (cell.getFormula && cell.getFormula())) throw new Error("Columns changed. Review first.");
        cell.setValue(name);
        SpreadsheetApp.flush();
      }
      if (sheet.getRange(1,1,1,col+1).getValues()[0][col] !== name) throw new Error("Check " + name);
      console.log(name + " verified in column " + (col+1));
    }
    console.log("DONE - all three columns verified. No records changed or mail sent.");
    return "DONE";
  });
}

function cleanupAppProperties() {
  return backendServices.transferAppProperties("cleanup");
}

backendServices.transferAppProperties = function transferAppProperties(mode) {
  const book = SpreadsheetApp.getActiveSpreadsheet();
  const b = backendServices;
  if (!book || book.getId() !== b.getSpreadsheet().getId() || !book.getSheetByName("App Details"))
    throw new Error("Run from the bound Finance editor.");
  return withScriptLock(() => {
    const props = PropertiesService.getScriptProperties();
    const old = props.getProperties();
    const pin = old.PIN_PEPPER || old.PIN_PEPPER_V2;
    const check = old.PIN_KEY_CHECK || old.PIN_KEY_CHECK_V2;
    if (!pin || !check || computeSha256Hex(pin) !== check ||
        (old.PIN_PEPPER_V2 && pin !== old.PIN_PEPPER_V2) ||
        (old.PIN_KEY_CHECK_V2 && check !== old.PIN_KEY_CHECK_V2))
      throw new Error("Missing or conflicting PIN settings. Keep the original properties.");
    const removals = ["PIN_KEY_CHECK_V2","PIN_PEPPER_V2","AUTO_DISCOVERED_APP_DETAILS_URL","AUTO_DISCOVERED_OTP_SHEET_LOC"];
    const report = {mode,users:0,milestones:0,chits:0,unmatched:0,conflicts:0,changes:0};
    const users = b.getUsersSheet();
    const chits = book.getSheetByName(FIN_TABS.NON_AUCTION);
    const changes = [];
    const verify = [];
    const read = (sheet,header) => {
      const values = sheet.getDataRange().getValues();
      const col = b.stateColumn(values[0],header);
      return {sheet,header,values,col};
    };
    const u = read(users,"Milestone Levels");
    const n = read(chits,"Chit Metadata");
    const cols = getUsersColumnIndices(u.values[0]);
    if (b.nonAucCols([],n.values[0]).id !== 0) throw new Error("Check Non Auction Id header.");
    const copy = (table,i,fields) => {
      const raw = table.values[i][table.col];
      const state = b.readState(raw);
      let changed = false;
      for (const [key,value] of Object.entries(fields)) {
        if (Object.prototype.hasOwnProperty.call(state,key)) {
          if (JSON.stringify(state[key]) !== JSON.stringify(value)) report.conflicts++;
        } else { state[key]=value; changed=true; }
      }
      if (!raw || changed) changes.push({table,i,state});
      verify.push({table,i,state});
    };
    const grouped = new Map();
    for (const [name,value] of Object.entries(old)) {
      if (name.startsWith("maint_dismissed_") && value === "1" && /_[a-f0-9]{12}$/.test(name)) removals.push(name);
      if (!name.startsWith("milestone_level_")) continue;
      const parts = /^milestone_level_(.+)_(personal|team)_(principal|gold)$/.exec(name);
      if (!parts || !String(value).trim() || !Number.isFinite(Number(value)) || Number(value)<0) { report.unmatched++; continue; }
      const email = parts[1].trim().toLowerCase();
      const matches = u.values.map((row,i)=>i && b.readUserIdentityEmail(row,cols) === email ? i : -1).filter(i=>i>0);
      if (matches.length!==1) { report.unmatched++; continue; }
      const i = matches[0], key = parts[2]+"_"+parts[3];
      if (!grouped.has(i)) grouped.set(i,{});
      if (key in grouped.get(i)) report.conflicts++;
      grouped.get(i)[key]=Number(value);
      removals.push(name);
      report.milestones++;
    }
    for (const [i,fields] of grouped) copy(u,i,fields);
    report.users=grouped.size;
    const meta = b.readState(old.nonauc_chit_meta);
    let orphan = false;
    for (const [id,fields] of Object.entries(meta)) {
      const matches = n.values.map((row,i)=>i && b.decryptValue(row[0])===id ? i : -1).filter(i=>i>0);
      if (matches.length!==1 || !id || !fields || typeof fields!=="object" || Array.isArray(fields)) {
        report.unmatched++; orphan=true; continue;
      }
      copy(n,matches[0],fields);
      report.chits++;
    }
    if (!orphan) removals.push("nonauc_chit_meta");
    const needPin = !old.PIN_PEPPER || !old.PIN_KEY_CHECK;
    report.changes=changes.length + Number(needPin);
    report.status=report.conflicts || report.unmatched ? "REVIEW" : "OK";
    console.log(JSON.stringify(report));
    if (mode==="preview") return report;
    if (report.conflicts) throw new Error("Conflicts found. No changes made.");
    if (mode==="cleanup" && report.changes) throw new Error("Copy and verify the missing settings first.");
    if (mode==="copy") {
      setupAppColumns();
      for (const table of [u,n]) table.values[0] = table.sheet.getRange(1,1,1,table.sheet.getLastColumn()).getValues()[0];
      if (needPin) props.setProperties({PIN_PEPPER:pin,PIN_KEY_CHECK:check});
      for (const {table,i,state} of changes) b.writeState(table.sheet,table.values,i,table.header,state);
      SpreadsheetApp.flush();
    }
    if (props.getProperty("PIN_PEPPER")!==pin || props.getProperty("PIN_KEY_CHECK")!==check)
      throw new Error("PIN property verification failed.");
    for (const table of [u,n]) {
      const fresh = table.sheet.getDataRange().getValues();
      for (const item of verify.filter(v=>v.table===table)) {
        const i = item.i;
        const idCol = table===u ? cols.emailCol : 0;
        if (!fresh[i] || fresh[i][idCol]!==table.values[i][idCol] || fresh[0][table.col]!==table.header ||
            !String(fresh[i][table.col]).startsWith("ENC_GCM:") ||
            JSON.stringify(b.readState(fresh[i][table.col]))!==JSON.stringify(item.state))
          throw new Error("Sheet verification failed. Original properties retained.");
      }
    }
    if (mode==="cleanup") {
      const names = removals.filter(k=>k in old);
      if (names.some(k=>props.getProperty(k)!==old[k])) throw new Error("Properties changed. Preview again.");
      for (const key of names) props.deleteProperty(key);
      report.removed=names.length;
    }
    console.log("Verified " + mode + ". Unmatched sources retained: " + report.unmatched);
    return report;
  });
};

function reviewPreviousProfitMail() {
  const alreadySent = [];
  return backendServices.checkProfitHistory(alreadySent);
}

backendServices.checkProfitHistory = function checkProfitHistory(alreadySent) {
  const book = SpreadsheetApp.getActiveSpreadsheet();
  if (!book || book.getId() !== backendServices.getSpreadsheet().getId()) throw new Error("Run from the Finance editor.");
  return withScriptLock(() => {
    const sheet = book.getSheetByName(FIN_TABS.CHIT);
    if (!sheet) throw new Error("Missing ChitOverview.");
    const data = sheet.getDataRange().getValues();
    const name = "Profit Mail State";
    const col = backendServices.stateColumn(data[0],name);
    if (col < data[0].length-1 || (alreadySent.length && col === data[0].length)) throw new Error("Run setupAppColumns first.");
    const receipts = backendServices.profitReceipts(sheet);
    const parties = book.getSheetByName(FIN_TABS.PARTIES).getDataRange().getValues().slice(1).map(r=>r.map(v=>backendServices.decryptValue(v)));
    const candidates = new Map();
    for (let i=1; i<data.length; i++) {
      const row = data[i], id = backendServices.decryptValue(row[0]);
      if (row[col] || !id || receipts.has(id)) continue;
      const party = backendServices.matchParty(parties,id,"");
      const declared = party && Number(party[backendServices.partyCols(party).totalChitTerms]);
      const terms = row.slice(3,col).map(v=>backendServices.decryptValue(v));
      while (terms.length && terms[terms.length-1]==="") terms.pop();
      const count = Number.isInteger(declared) && declared>0 ? declared : Math.max(20,terms.length);
      if (terms.length<count || terms.slice(0,count).includes("")) continue;
      const token = computeSha256Hex(JSON.stringify([book.getId(),sheet.getSheetId(),i, row.slice(0,col)])).slice(0,16);
      console.log("Check Sent mail for ChitOverview row " + (i+1) + ". Confirmation code: " + token);
      candidates.set(token,i);
    }
    if (alreadySent.some(code=>!candidates.has(code))) throw new Error("Review the current rows. No changes made.");
    for (const code of new Set(alreadySent)) {
      receipts.remember(backendServices.decryptValue(data[candidates.get(code)][0]));
      backendServices.writeState(sheet,data,candidates.get(code),name,{status:"sent",source:"confirmed history",at:new Date().toISOString()});
    }
    if (alreadySent.length) SpreadsheetApp.flush();
    console.log("Previously sent reports marked: " + new Set(alreadySent).size);
    return candidates.size;
  });
};
