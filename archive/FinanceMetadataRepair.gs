function previewFinanceMetadataRepair_() {
  return financeMetadataRepair_(true);
}

function applyFinanceMetadataRepair_() {
  return withScriptLock(() => financeMetadataRepair_(false));
}

function financeMetadataRepair_(dryRun) {
  const wb = backendServices.getSpreadsheet();
  const read = name => {
    if (!wb.getSheetByName(name)) throw new Error("Missing migration destination: " + name);
    return backendServices.readDecryptedFinTab(name, null, true);
  };
  const partyTab = read(FIN_TABS.PARTIES);
  const naTab = read(FIN_TABS.NON_AUCTION);
  const header = value => String(value || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  if (partyTab.headers.length < 15 || header(partyTab.headers[6]) !== "interesttype" ||
      !/^commission(pct|percentage)$/.test(header(partyTab.headers[9])) ||
      header(naTab.headers[0]) !== "nonauctionid" || header(naTab.headers[3]) !== "term1") {
    throw new Error("Repair requires the v2 Parties and NonAuctionChits headers.");
  }
  const parties = partyTab.rows.map(r => r.slice());
  const entries = naTab.rows.map(r => r.slice());
  const repair = mergeLegacyFinanceMetadata_(wb, parties, entries);
  if (!dryRun) {
    if (repair.summary.nonAuctionRowsChanged) backendServices.writeFinTabRows(FIN_TABS.NON_AUCTION, entries);
    if (repair.summary.partiesChanged) backendServices.writeFinTabRows(FIN_TABS.PARTIES, parties);
    repair.saveMetadata();
  }
  const result = { dryRun, ...repair.summary };
  Logger.log(JSON.stringify(result));
  return result;
}

function mergeLegacyFinanceMetadata_(wb, parties, entries) {
  const summary = { partiesChanged: 0, nonAuctionAdded: 0, nonAuctionRowsChanged: 0, metadataChanged: 0, conflicts: 0, skippedColumns: [] };
  const props = PropertiesService.getScriptProperties();
  const raw = props.getProperty("nonauc_chit_meta");
  const metadata = raw ? JSON.parse(backendServices.decryptValue(raw)) : {};
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) throw new Error("Invalid non-auction metadata.");
  const text = v => String(v ?? "").trim().replace(/^'/, "");
  const key = v => text(v).toLowerCase().replace(/\s+/g, " ");
  const label = v => key(v).replace(/[^a-z0-9%]/g, "");
  const phone = v => {
    const digits = text(v).replace(/\D/g, "");
    return /^[+\d][\d ()-]+$/.test(text(v)) && digits.length >= 10 && digits.length <= 15 && !/^0+$/.test(digits) ? text(v) : "";
  };
  const email = v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(text(v)) ? key(v) : "";
  const interest = v => key(v) === "monthly" ? "Monthly" : key(v) === "yearly" ? "Yearly" : "";
  const pct = v => {
    const s = text(v).replace(/%$/, "").trim();
    return s && Number(s) >= 0 && Number(s) <= 100 ? Number(s) : "";
  };
  const put = (obj, field, source, normalize) => {
    const value = normalize(source);
    if (value === "") return;
    const current = normalize(obj[field]);
    if (current === "") obj[field] = value;
    else if (current !== value) summary.conflicts++;
  };
  const readGrid = (sheet, party = false) => {
    const range = party && sheet.getRange ? sheet.getRange(1,1,Math.min(19,sheet.getLastRow()),10) : sheet.getDataRange();
    const values = range.getValues();
    const display = range.getDisplayValues ? range.getDisplayValues() : values;
    return (r, c) => {
      const shown = text(display[r]?.[c]);
      return shown.endsWith("%") ? shown : values[r]?.[c] ?? "";
    };
  };
  const source = wb.getSheetByName("Omit Non-Auction Chit Overview") || wb.getSheetByName("Non-Auction") ||
    wb.getSheets().find(sh => sh.getName() !== FIN_TABS.NON_AUCTION && /non[-\s]*auction.*overview/i.test(sh.getName()));
  const seen = new Set();
  if (source) {
    const cell = readGrid(source);
    const columns = source.getLastColumn();
    const labels = Array.from({length: source.getLastRow()}, (_,r) => label(cell(r,0)));
    const find = re => labels.findIndex(s => re.test(s));
    const idRow = find(/^(nonauction|chit|nonauctionchit)id$/);
    const valRow = find(/^chit(value|type)$/);
    const commRow = find(/^comm?iss?ion(percentage|pct|%)?$/);
    const contactRow = find(/contact|phone|mobile/);
    const emailRow = find(/email/);
    const countRow = find(/^total(chit)?terms$/);
    const termRows = [];
    labels.forEach((name,r) => {
      const match = name.match(/^(?:chit)?(?:term)?(\d+)$/);
      if (match && +match[1] > 0 && +match[1] <= 120) termRows[+match[1]-1] = r;
    });
    const start = Math.max(commRow === 2 ? 4 : 1, commRow, contactRow, emailRow, countRow, idRow, valRow) + 1;
    for (let col = 1; col < columns; col++) {
      const org = text(cell(0,col));
      const value = Number(text(cell(valRow < 0 ? 1 : valRow,col)).replace(/[,\s\u20b9]/g,""));
      if (!org && !value) continue;
      if (!org || !(value > 0) || /^(grand )?total$/i.test(org)) {
        summary.skippedColumns.push(col + 1);
        continue;
      }
      const sourceId = text(cell(idRow,col));
      if (sourceId && Object.prototype.hasOwnProperty.call(Object.prototype,sourceId)) throw new Error("Invalid non-auction ID in column " + (col + 1));
      const declared = Number(cell(countRow,col));
      const count = declared > 0 && declared <= 120 && Number.isInteger(declared) ? declared : Math.max(20, termRows.length);
      const matches = entries.filter(r => !seen.has(r) && key(r[1]) === key(org) && Number(r[2]) === value);
      let row = sourceId ? entries.find(r => text(r[0]) === sourceId) || matches.find(r => !text(r[0])) : matches[0];
      if (row && (seen.has(row) || key(row[1]) !== key(org) || Number(row[2]) !== value)) {
        summary.skippedColumns.push(col + 1);
        continue;
      }
      const before = JSON.stringify(row);
      if (!row) {
        row = ["", org, value, ...new Array(Math.max(20,count)).fill("")];
        entries.push(row);
        summary.nonAuctionAdded++;
      }
      seen.add(row);
      if (!text(row[0])) row[0] = sourceId || backendServices.generateNonAuctionId(org,count,value,entries,FIN_HEADERS.NonAuctionChits);
      for (let t = 0; t < count; t++) {
        const r = termRows.length ? termRows[t] : start + t;
        if (r === undefined || text(row[3+t]) !== "") continue;
        const amount = text(cell(r,col)).replace(/[,\s\u20b9]/g,"");
        if (amount && Number.isFinite(Number(amount))) row[3+t] = Number(amount);
      }
      if (before !== JSON.stringify(row)) summary.nonAuctionRowsChanged++;
      const meta = {...metadata[row[0]]};
      const old = JSON.stringify(meta);
      put(meta,"commissionPercentage",cell(commRow,col),pct);
      put(meta,"contactNumber",cell(contactRow < 0 && commRow === 2 ? 3 : contactRow,col),phone);
      put(meta,"email",cell(emailRow < 0 && commRow === 2 ? 4 : emailRow,col),email);
      if (old !== JSON.stringify(meta)) {
        metadata[row[0]] = meta;
        summary.metadataChanged++;
      }
    }
  }
  const byName = new Map(wb.getSheets().map(sh => [key(sh.getName()), sh]));
  const aliases = new Map();
  for (const [name, sheet] of byName) {
    const alias = name.replace(/^(?:omit |closed )+/, "").replace(/\s*[-(]*\s*closed.*$/, "").trim();
    if (alias !== name) aliases.set(alias, aliases.has(alias) ? null : sheet);
  }
  for (const party of parties) {
    const before = JSON.stringify(party);
    const sheet = byName.get(key(party[1])) || aliases.get(key(party[1]));
    if (sheet && sheet !== source && sheet.getLastRow() >= 14) {
      const cell = readGrid(sheet, true);
      if (key(cell(1,0)) === "month") {
        put(party,6,cell(0,9),interest);
        put(party,9,cell(16,8),pct);
        put(party,4,cell(17,8),phone);
        put(party,5,cell(18,8),email);
      }
    }
    if (key(party[7]) === "false" && text(party[14])) {
      const meta = metadata[text(party[14])] || {};
      if (pct(party[9]) === "") put(party,9,meta.commissionPercentage,pct);
      if (!phone(party[4])) put(party,4,meta.contactNumber,phone);
      if (!email(party[5])) put(party,5,meta.email,email);
    }
    if (before !== JSON.stringify(party)) summary.partiesChanged++;
  }
  return {summary, saveMetadata() {
    if (!summary.metadataChanged) return;
    props.setProperty("nonauc_chit_meta",backendServices.encryptValue(JSON.stringify(metadata)));
    backendServices.invalidateFinCache();
  }};
}
