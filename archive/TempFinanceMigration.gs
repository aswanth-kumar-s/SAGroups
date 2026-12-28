/**
 * SA Groups — Temporary Finance Workbook Encrypted v2.0 Migration Utility
 * Purpose: Complete, idempotent migration script tailored to the exact legacy workbook layout
 *          (legacy party tabs with metadata in B1/C1/J1/J16-J19, "Omit Non-Auction Chit Overview"
 *          for Non-Auction terms, "Omit Chit Overview" for ChitOverview, Kaliappan -> Active,
 *          Ramachandran -> Closed, Closed * -> Closed, spaced FIN_HEADERS, PrevBalManualOverride
 *          at index 8, and full encryption via writeFinTabRows).
 *          Safe to delete this file after verifying the migrated data in the app.
 * Created: 2026-12-28 | By: Ashok Aswanth
 * Last Modified: 2026-12-28 | By: Ashok Aswanth
 * Version: V1.0
 */

function assertMigrationLoaded_() {
  if (typeof backendServices === "undefined") {
    throw new Error("Place TempFinanceMigration.gs as its own .gs file AFTER WebPageAndTriggerHandler.gs.");
  }
}

/** Extracts Living Area from C1 header like "Boopathi Palani - 2025" or "Duraisamy(Periyamaaman) Kalipatti - 2025". */
function extractLivingAreaFromTitle_(titleStr, sheetName) {
  const s = String(titleStr || "").replace(/\s*[-–]\s*\d{4}\s*$/, "").trim();
  if (!s) return "";
  const parts = s.split(/\s+/);
  if (parts.length <= 1) return "";
  const baseFirst = String(sheetName || "").replace(/^Closed\s+/i, "").split(/[\s-]/)[0].trim().toLowerCase();
  if (parts.length >= 2 && parts[parts.length - 1].toLowerCase() !== baseFirst) {
    return parts[parts.length - 1];
  }
  return "";
}

/**
 * Normalizes a MonthlyLedger row from old layout (idx 13 = PrevBalManualOverride) to new layout
 * (idx 8 = PrevBalManualOverride, 9 = AmtRec, 10 = ChitTerm, 11 = ChitType, 12 = ChitAmt, 13 = CurBal).
 */
function normalizeLedgerRowIfOldOrder_(r, oldOrderDetected) {
  const row = r.slice();
  while (row.length < 14) row.push("");
  const r8 = String(row[8] || "").trim();
  const r10 = String(row[10] || "").trim();
  const r11 = String(row[11] || "").trim();
  const r13 = String(row[13] || "").trim();
  const isNewAlready = /^(true|false)$/i.test(r8) && (!r11 || /^(auction|non[-\s]*auction)$/i.test(r11) || Number(r11) > 120);
  if (isNewAlready && !oldOrderDetected) return row;
  const looksOldRow = oldOrderDetected ||
    /^(true|false)$/i.test(r13) ||
    /^(auction|non[-\s]*auction)$/i.test(r10) ||
    (Number(row[9]) >= 1 && Number(row[9]) <= 120 && !/^(true|false)$/i.test(r8)) ||
    (r8 !== "" && !/^(true|false)$/i.test(r8));
  if (!looksOldRow) return row;
  return [
    row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7],
    /^(true|false)$/i.test(r13) ? r13.toUpperCase() : "FALSE",
    row[8], row[9], row[10], row[11], row[12]
  ];
}

function enforceSpacedFinanceHeaders_(wb) {
  [FIN_TABS.PARTIES, FIN_TABS.LEDGER, FIN_TABS.CHIT, FIN_TABS.NON_AUCTION].forEach(function (tabName) {
    const sh = backendServices.readDecryptedFinTab(tabName).sheet;
    const hdr = FIN_HEADERS[tabName];
    if (!sh || !hdr || !hdr.length) return;
    if (tabName === FIN_TABS.CHIT && sh.getMaxColumns() > hdr.length + 10) {
      try { sh.deleteColumns(hdr.length + 1, sh.getMaxColumns() - hdr.length); } catch (eDel) {}
    }
    sh.getRange(1, 1, 1, hdr.length).setValues([hdr]);
  });
}

/** Dry-run preview without modifying any sheets. */
function previewMigrateFinanceWorkbookToEncryptedV2() {
  return migrateStep1_PartiesAndNonAuction_(true);
}

/** Step 1 of 3: Sync all legacy party metadata (B1/C1/J1/J16-J19), migrate "Omit Non-Auction Chit Overview", link NonAuctionId, unclose Kaliappan, close Ramachandran. */
function migrateStep1_PartiesAndNonAuction() {
  return withScriptLock(function () {
    return migrateStep1_PartiesAndNonAuction_(false);
  });
}

function migrateStep1_PartiesAndNonAuction_(dryRun) {
  assertMigrationLoaded_();
  const wb = backendServices.getSpreadsheet();
  if (!wb) throw new Error("Finance spreadsheet not found.");

  const systemTabs = new Set([
    FIN_TABS.PARTIES, FIN_TABS.LEDGER, FIN_TABS.CHIT, FIN_TABS.NON_AUCTION,
    "Non-Auction", "Chits Summary", "Omit Chit Overview", "Omit Non-Auction Chit Overview",
    "Omit Template", "Users", "App Details", "Gold", "Gold Transactions", "Events", "Plan My Day"
  ]);
  const monthSet = new Set(monthNames.map(function (m) { return m.toLowerCase(); }));
  const currYear = String((typeof date !== "undefined" ? date : new Date()).getFullYear());

  const existingParties = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map(function (r) { return r.slice(); });
  const ledgerTab = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER);
  const oldOrderDetected = Array.isArray(ledgerTab.headers) &&
    String(ledgerTab.headers[8] || "").toLowerCase().replace(/\s+/g, "") === "amountreceived";
  const existingLedger = ledgerTab.rows.map(function (r) { return normalizeLedgerRowIfOldOrder_(r, oldOrderDetected); });
  const existingNonAuc = backendServices.readDecryptedFinTab(FIN_TABS.NON_AUCTION).rows.map(function (r) { return r.slice(); });

  // 1. Migrate "Omit Non-Auction Chit Overview" (or legacy "Non-Auction") into NonAuctionChits
  const legacyNaSheet = wb.getSheetByName("Omit Non-Auction Chit Overview") || wb.getSheets().find(function (sh) {
    const nm = sh.getName();
    return nm !== FIN_TABS.NON_AUCTION && /non[-\s]*auction/i.test(nm);
  });
  if (legacyNaSheet && legacyNaSheet.getLastRow() >= 6 && existingNonAuc.length === 0) {
    const naVals = legacyNaSheet.getDataRange().getValues();
    const numCols = naVals[0] ? naVals[0].length : 0;
    const isOverviewLayout = String(naVals[0][0] || "").trim().toLowerCase() === "organiser" &&
      String(naVals[2][0] || "").trim().toLowerCase().indexOf("commission") !== -1;
    const termStartRow = isOverviewLayout ? 5 : 2; // Row 6 (idx 5) is Term 1 in Omit Non-Auction Chit Overview
    for (let c = 1; c < numCols; c++) {
      const orgName = String(naVals[0][c] || "").trim();
      const rawVal = String(naVals[1][c] || "").replace(/[₹,\s]/g, "");
      const chitVal = Number(rawVal) || 0;
      if (!orgName && !chitVal) continue;
      const naId = backendServices.generateNonAuctionId(orgName, 20, chitVal, existingNonAuc, FIN_HEADERS.NonAuctionChits);
      const terms = [];
      for (let r = termStartRow; r < Math.min(naVals.length, termStartRow + 20); r++) {
        terms.push(naVals[r][c] !== undefined ? naVals[r][c] : "");
      }
      while (terms.length < 20) terms.push("");
      existingNonAuc.push([naId, orgName, chitVal].concat(terms));
    }
  }

  const partyByName = {};
  existingParties.forEach(function (p) {
    while (p.length < 15) p.push("");
    const clean = String(p[1] || "").trim().toLowerCase();
    if (clean) partyByName[clean] = p;
  });

  // 2. Scan all legacy party sheets and sync/backfill Parties + MonthlyLedger
  const legacyTabsSynced = [];
  wb.getSheets().forEach(function (sheet) {
    const sName = sheet.getName();
    if (systemTabs.has(sName) || /^omit\b/i.test(sName) || sheet.getLastRow() < 15) return;
    const vals = sheet.getDataRange().getValues();
    if (String(vals[1] && vals[1][0] || "").trim().toLowerCase() !== "month") return;

    const cleanSheetName = (/kaliappan/i.test(sName) || /ramachandran/i.test(sName))
      ? sName.replace(/^\s*omit\s+/i, "").replace(/\s*[-–(]*\s*closed.*$/i, "").trim()
      : sName.trim();

    const ownerVal = String(vals[0][1] || "").trim();
    const livingVal = extractLivingAreaFromTitle_(vals[0][2], cleanSheetName);
    const interestTypeVal = String(vals[0][9] || "").trim();
    const isAucRaw = vals[15] && vals[15][9] !== undefined ? String(vals[15][9]).trim().toUpperCase() : "";
    const commVal = vals[16] && vals[16][9] !== undefined ? String(vals[16][9]).trim() : "";
    const contactVal = vals[17] && vals[17][9] !== undefined ? String(vals[17][9]).trim() : "";
    const emailVal = vals[18] && vals[18][9] !== undefined ? String(vals[18][9]).trim() : "";

    let partyRow = partyByName[cleanSheetName.toLowerCase()] || partyByName[sName.toLowerCase()];
    const isNewParty = !partyRow;
    const partyId = partyRow ? String(partyRow[0]) : Utilities.getUuid();
    if (isNewParty) {
      partyRow = new Array(15).fill("");
      partyRow[0] = partyId;
      partyRow[1] = cleanSheetName;
      partyRow[8] = "20";
      existingParties.push(partyRow);
      partyByName[cleanSheetName.toLowerCase()] = partyRow;
    }

    if (!String(partyRow[2] || "").trim() && ownerVal) partyRow[2] = ownerVal;
    if (!String(partyRow[3] || "").trim() && livingVal) partyRow[3] = livingVal;
    if (!String(partyRow[4] || "").trim() && contactVal) partyRow[4] = contactVal;
    if (!String(partyRow[5] || "").trim() && emailVal) partyRow[5] = emailVal;
    if (!String(partyRow[6] || "").trim() && interestTypeVal) partyRow[6] = interestTypeVal;
    if (!String(partyRow[7] || "").trim() && (isAucRaw === "TRUE" || isAucRaw === "FALSE")) partyRow[7] = isAucRaw;
    if (!String(partyRow[8] || "").trim()) partyRow[8] = "20";
    if (!String(partyRow[9] || "").trim() && commVal !== "") partyRow[9] = commVal;
    if (!String(partyRow[11] || "").trim()) {
      partyRow[11] = /kaliappan/i.test(sName) ? "Active" : ((/ramachandran/i.test(sName) || /^closed\b/i.test(sName)) ? "Closed" : "Active");
    }

    // Populate MonthlyLedger rows if missing for this party
    if (!existingLedger.some(function (lr) { return String(lr[0]) === partyId; })) {
      for (let r = 2; r < Math.min(vals.length, 14); r++) {
        const mName = String(vals[r][0] || "").trim();
        if (!monthSet.has(mName.toLowerCase())) continue;
        const txRaw = vals[r][1];
        const txStr = (txRaw instanceof Date && !isNaN(txRaw.getTime()))
          ? Utilities.formatDate(txRaw, "Asia/Kolkata", "yyyy-MM-dd")
          : String(txRaw || "").trim();
        existingLedger.push([
          partyId, currYear, mName, txStr,
          vals[r][2] !== undefined ? vals[r][2] : "", vals[r][3] !== undefined ? vals[r][3] : "",
          vals[r][4] !== undefined ? vals[r][4] : "", vals[r][5] !== undefined ? vals[r][5] : "",
          "FALSE",
          vals[r][6] !== undefined ? vals[r][6] : "", vals[r][7] !== undefined ? vals[r][7] : "",
          vals[r][8] !== undefined ? vals[r][8] : "", vals[r][9] !== undefined ? vals[r][9] : "",
          vals[r][10] !== undefined ? vals[r][10] : ""
        ]);
      }
    }
    legacyTabsSynced.push(cleanSheetName);
  });

  // 3. Enforce Kaliappan -> Active (open), Ramachandran & Closed * -> Closed
  const kaliappanUnclosed = [], ramachandranClosed = [];
  const todayIso = Utilities.formatDate(new Date(), "Asia/Kolkata", "yyyy-MM-dd");
  existingParties.forEach(function (p) {
    const rawName = String(p[1] || "").trim();
    const pc = backendServices.partyCols(p);
    if (/kaliappan/i.test(rawName)) {
      const cleanName = rawName.replace(/^\s*omit\s+/i, "").replace(/\s*[-–(]*\s*closed.*$/i, "").trim() || "Kaliappan";
      p[1] = cleanName;
      if (pc.status >= 0) p[pc.status] = "Active";
      if (pc.closedDate >= 0) p[pc.closedDate] = "";
      if (pc.closureApproved >= 0) p[pc.closureApproved] = "";
      kaliappanUnclosed.push(rawName + " -> " + cleanName + " (Active)");
    } else if (/ramachandran/i.test(rawName) || /^closed\b/i.test(rawName)) {
      const cleanName = /ramachandran/i.test(rawName)
        ? (rawName.replace(/^\s*omit\s+/i, "").replace(/\s*[-–(]*\s*closed.*$/i, "").trim() || "Ramachandran")
        : rawName;
      p[1] = cleanName;
      if (pc.status >= 0) p[pc.status] = "Closed";
      if (pc.closedDate >= 0 && !String(p[pc.closedDate] || "").trim()) p[pc.closedDate] = todayIso;
      if (pc.closureApproved >= 0) p[pc.closureApproved] = "Yes";
      if (/ramachandran/i.test(rawName)) ramachandranClosed.push(rawName + " -> " + cleanName + " (Closed)");
    }
  });

  // 4. Link NonAuctionId in Parties for all Non-Auction parties (IsAuctionChit === FALSE)
  let nonAuctionLinkedCount = 0;
  const existingChitRows = backendServices.readDecryptedFinTab(FIN_TABS.CHIT).rows;
  existingParties.forEach(function (p) {
    if (String(p[7] || "").trim().toUpperCase() !== "FALSE") return;
    const pid = String(p[0] || "");
    const orgName = backendServices.normalizeOrganiserName(p[1]) || String(p[1] || "").trim();
    const totalTerms = Math.max(1, Number(p[8]) || 20);
    const chitRow = existingChitRows.find(function (cr) { return String(cr[0] || "") === pid; });
    const pLed = existingLedger.filter(function (lr) { return String(lr[0] || "") === pid; });
    const ledChitValRow = pLed.find(function (lr) { return Number(lr[11]) > 120; });
    const targetVal = (chitRow && Number(chitRow[2]) > 0)
      ? Number(chitRow[2])
      : (ledChitValRow ? Number(ledChitValRow[11]) : 0);

    const matches = existingNonAuc.filter(function (nr) {
      const nc = backendServices.nonAucCols(nr, FIN_HEADERS.NonAuctionChits);
      return backendServices.normalizeOrganiserName(nr[nc.organiser]) === orgName;
    });
    let matched = (matches.length > 1 && targetVal > 0)
      ? (matches.find(function (nr) {
          const nc = backendServices.nonAucCols(nr, FIN_HEADERS.NonAuctionChits);
          return Number(nr[nc.chitValue]) === targetVal;
        }) || matches[0])
      : matches[0];

    if (!matched && targetVal > 0) {
      const naId = backendServices.generateNonAuctionId(orgName, totalTerms, targetVal, existingNonAuc, FIN_HEADERS.NonAuctionChits);
      const terms = new Array(20).fill("");
      pLed.forEach(function (lr) {
        const t = Number(lr[10]);
        const amt = lr[12];
        if (t >= 1 && t <= 20 && amt !== "" && amt !== null && amt !== undefined && !isNaN(Number(amt))) terms[t - 1] = Number(amt);
      });
      matched = [naId, orgName, targetVal].concat(terms);
      existingNonAuc.push(matched);
    }

    if (matched) {
      const nc = backendServices.nonAucCols(matched, FIN_HEADERS.NonAuctionChits);
      if (nc.id >= 0 && matched[nc.id] && !String(p[14] || "").trim()) {
        p[14] = String(matched[nc.id]);
        nonAuctionLinkedCount++;
      }
    }
  });

  if (!dryRun) {
    enforceSpacedFinanceHeaders_(wb);
    backendServices.writeFinTabRows(FIN_TABS.PARTIES, existingParties);
    if (existingNonAuc.length > 0) backendServices.writeFinTabRows(FIN_TABS.NON_AUCTION, existingNonAuc);
    if (oldOrderDetected || legacyTabsSynced.length > 0) backendServices.writeFinTabRows(FIN_TABS.LEDGER, existingLedger);
    backendServices.invalidateFinCache();
  }

  const summary = {
    step: 1, dryRun: dryRun, partiesCount: existingParties.length, ledgerRowsCount: existingLedger.length,
    nonAuctionRowsCount: existingNonAuc.length, nonAuctionLinkedCount: nonAuctionLinkedCount,
    legacyTabsSynced: legacyTabsSynced, kaliappanUnclosed: kaliappanUnclosed, ramachandranClosed: ramachandranClosed
  };
  Logger.log("Migration Step 1 Summary: " + JSON.stringify(summary));
  return summary;
}

/** Step 2 of 3: Normalize & recalculate all MonthlyLedger rows and write encrypted. */
function migrateStep2_RecalcMonthlyLedger() {
  return withScriptLock(function () {
    assertMigrationLoaded_();
    const wb = backendServices.getSpreadsheet();
    enforceSpacedFinanceHeaders_(wb);
    const parties = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows.map(function (r) { return r.slice(); });
    const ledgerTab = backendServices.readDecryptedFinTab(FIN_TABS.LEDGER);
    const oldOrderDetected = Array.isArray(ledgerTab.headers) &&
      String(ledgerTab.headers[8] || "").toLowerCase().replace(/\s+/g, "") === "amountreceived";
    const rawLedger = ledgerTab.rows.map(function (r) { return normalizeLedgerRowIfOldOrder_(r, oldOrderDetected); });

    const updatedLedger = [];
    const seen = new Set();
    parties.forEach(function (p) {
      const pid = String(p[0] || "");
      if (!pid || seen.has(pid)) return;
      seen.add(pid);
      const pRows = rawLedger.filter(function (r) { return String(r[0] || "") === pid; }).sort(function (a, b) {
        return monthNames.findIndex(function (m) { return m.toLowerCase() === String(a[2] || "").toLowerCase(); }) -
               monthNames.findIndex(function (m) { return m.toLowerCase() === String(b[2] || "").toLowerCase(); });
      });
      if (pRows.length > 0) backendServices.recalcPartyLedger(p, pRows).rows.forEach(function (r) { updatedLedger.push(r); });
    });

    backendServices.writeFinTabRows(FIN_TABS.LEDGER, updatedLedger);
    backendServices.invalidateFinCache();
    const res = { step: 2, recalcLedgerRows: updatedLedger.length };
    Logger.log("Migration Step 2 Summary: " + JSON.stringify(res));
    return res;
  });
}

/** Step 3 of 3: Seed historical terms from "Omit Chit Overview", trim excess columns, and rebuild encrypted ChitOverview. */
function migrateStep3_RebuildChitOverview() {
  return withScriptLock(function () {
    assertMigrationLoaded_();
    const wb = backendServices.getSpreadsheet();
    enforceSpacedFinanceHeaders_(wb);

    // Seed historical terms (e.g., prior-year Terms 1..7) from "Omit Chit Overview" into ChitOverview before refreshChitOverview()
    const legacyChitOverview = wb.getSheetByName("Omit Chit Overview");
    if (legacyChitOverview && legacyChitOverview.getLastRow() >= 8 && legacyChitOverview.getLastColumn() >= 2) {
      const ovVals = legacyChitOverview.getDataRange().getValues();
      const parties = backendServices.readDecryptedFinTab(FIN_TABS.PARTIES).rows;
      const partyByName = new Map();
      parties.forEach(function (p) {
        const nm = String(p[1] || "").trim().toLowerCase();
        if (nm) partyByName.set(nm, p);
      });
      const existingChit = backendServices.readDecryptedFinTab(FIN_TABS.CHIT).rows.map(function (r) { return r.slice(); });
      const chitByName = new Map();
      existingChit.forEach(function (cr, idx) {
        const nm = String(cr[1] || "").trim().toLowerCase();
        if (nm) chitByName.set(nm, idx);
      });

      const hdrCols = ovVals[0] || [];
      for (let c = 1; c < hdrCols.length; c++) {
        const orgName = String(hdrCols[c] || "").trim();
        if (!orgName) continue;
        const party = partyByName.get(orgName.toLowerCase());
        if (!party || backendServices.isClosedFinanceParty(party)) continue;
        const pid = String(party[0] || "");
        const chitVal = Number(ovVals[1] && ovVals[1][c]) || 0;

        let rowArr;
        if (chitByName.has(orgName.toLowerCase())) {
          rowArr = existingChit[chitByName.get(orgName.toLowerCase())];
          while (rowArr.length < 23) rowArr.push("");
          if (!rowArr[0]) rowArr[0] = pid;
          if (!Number(rowArr[2]) && chitVal > 0) rowArr[2] = chitVal;
        } else {
          rowArr = [pid, String(party[1] || orgName), chitVal].concat(new Array(20).fill(""));
          chitByName.set(orgName.toLowerCase(), existingChit.length);
          existingChit.push(rowArr);
        }

        for (let r = 2; r < ovVals.length; r++) {
          const termNum = Number(ovVals[r][0]);
          if (!(termNum >= 1 && termNum <= 20)) continue;
          const cellVal = ovVals[r][c];
          if (cellVal !== "" && cellVal !== null && cellVal !== undefined && !isNaN(Number(cellVal))) {
            rowArr[3 + (termNum - 1)] = Number(cellVal);
          }
        }
      }
      backendServices.writeFinTabRows(FIN_TABS.CHIT, existingChit);
    }

    backendServices.invalidateFinCache();
    backendServices.refreshChitOverview(null);
    const count = backendServices.readDecryptedFinTab(FIN_TABS.CHIT).rows.length;
    const res = { step: 3, chitOverviewCount: count };
    Logger.log("Migration Step 3 Summary: " + JSON.stringify(res));
    return res;
  });
}

/** Single-shot runner executing Steps 1 -> 2 -> 3 sequentially. */
function runMigrateFinanceWorkbookToEncryptedV2() {
  const s1 = migrateStep1_PartiesAndNonAuction();
  const s2 = migrateStep2_RecalcMonthlyLedger();
  const s3 = migrateStep3_RebuildChitOverview();
  const combined = { step1: s1, step2: s2, step3: s3 };
  Logger.log("Full Migration Summary: " + JSON.stringify(combined));
  return combined;
}
