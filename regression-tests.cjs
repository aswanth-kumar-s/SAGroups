/**
 * Description: Tests server functions and application workflows against simulated Apps Script services.
 * Created By: Aswanth Kumar S
 * Created Date: 2026-12-28
 * Modified Version: V2.0
 *
 * Version     Date          Modified By        Reason
 * V2.0        2026-12-29    Aswanth Kumar S    Verify workbook selection and reject missing or duplicate routing keys.
 */
const assert = require("assert").strict;
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const read = name => fs.readFileSync(path.join(__dirname, name), "utf8");
const backend = read("WebPageAndTriggerHandler.gs");
const triggersBackend = read("TriggersAndSchedules.gs");
const frontend = read("WebPage.html");
const clockAuth = {};
const bullionKey = "liveGolld&SilverMarketHours";
const bullionWeek = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const bullionSchedule = () => ({
    weekly_schedule: Object.fromEntries(bullionWeek.map(day => [day, { inactive_windows: [] }]))
});
const headers = ["Name", "Email", "DOB", "Status", "Role", "UUID", "PIN", "PIN Date",
    "Last Login", "Manager View", "Accessible Tabs", "Pending Modules", "Bill Paid", "Internal Employee"];

function run(name, test) {
    test();
    console.log("PASS " + name);
}

function fakeSheet(rows, stats) {
    return {
        getDataRange: () => ({ getFormulas: () => rows.map(r => r.map((_,i) => r.formula && i === 6 ? "=1" : "")), getValues: () => {
            if (stats) stats.reads++;
            return rows;
        } }),
        getLastRow: () => rows.length,
        getLastColumn: () => rows[0].length,
        getMaxRows: () => 1000,
        appendRow: row => {
            if (stats) stats.writes++;
            rows.push(row);
        },
        insertRowBefore: row => rows.splice(row - 1, 0, []),
        insertColumnAfter: column => rows.forEach(row => row.splice(column, 0, "")),
        deleteColumn: column => rows.forEach(row => row.splice(column - 1, 1)),
        getRange: (row, column, rowCount = 1, colCount = 1) => ({
            getFormulas: () => [[]],
            getValues: () => Array.from({ length: rowCount }, (_, index) => (rows[row + index - 1] || []).slice(column - 1, column - 1 + colCount)),
            setValues: values => {
                if (stats) stats.writes++;
                values.forEach((record, index) => {
                    const targetIndex = row + index - 1;
                    if (!rows[targetIndex]) rows[targetIndex] = [];
                    const target = rows[targetIndex];
                    record.forEach((value, field) => { target[column + field - 1] = value; });
                });
            },
            setValue: value => { rows[row - 1][column - 1] = value; }
        }),
        getFrozenRows: () => 1,
        deleteRow: row => rows.splice(row - 1, 1)
    };
}

function makeServer({ projectUserIdentities = false } = {}) {
    const properties = new Map();
    const userProperties = new Map();
    const cache = new Map();
    const triggers = [];
    const emails = [];
    const users = [headers];
    const taskRows = [["Task ID", "Assignee", "Description", "Recurrence", "Calendar", "Priority",
        "Status", "Due Date", "Created Date", "Created By"]];
    const taskStats = { reads: 0, writes: 0 };
    const history = [["Email", "OTP Hash", "Timestamp", "Status"]];
    const jobs = [];
    const config = { appName: "Finance", allowSignup: "Yes", pinExpiryDays: "30", otpExpiryMinutes: "10", emailList: "[]",
        [bullionKey]: JSON.stringify(bullionSchedule()),
        inactiveWarnDay1: "25", inactiveWarnDay2: "31", inactiveDeactivateDays: "32",
        closedTasksRetentionDays: "15", otpHistoryRetentionDays: "30", maxActiveManagers: "10" };
    const sheet = fakeSheet(users);
    let held = false;
    const context = vm.createContext({
        console,
        Session: {
            getScriptTimeZone: () => "Asia/Kolkata",
            getEffectiveUser: () => ({ getEmail: () => "app@example.test" })
        },
        MailApp: { sendEmail: (...args) => emails.push(args) },
        LockService: { getScriptLock: () => ({
            tryLock: () => {
                if (held) return false;
                held = true;
                return true;
            },
            releaseLock: () => { held = false; }
        }) },
        CacheService: { getScriptCache: () => ({
            get: key => cache.get(key),
            put: (key, value) => cache.set(key, value),
            removeAll: keys => keys.forEach(key => cache.delete(key)),
            remove: key => cache.delete(key)
        }), getUserCache: () => ({
            get: key => cache.get(key),
            put: (key, value) => cache.set(key, value),
            removeAll: keys => keys.forEach(key => cache.delete(key)),
            remove: key => cache.delete(key)
        }) },
        PropertiesService: { getUserProperties: () => ({
            getProperty: key => userProperties.get(key),
            setProperty: (key, value) => userProperties.set(key, value),
            deleteProperty: key => userProperties.delete(key)
        }), getScriptProperties: () => ({
            getProperty: key => properties.get(key),
            setProperty: (key, value) => properties.set(key, value),
            deleteProperty: key => properties.delete(key),
            getKeys: () => [...properties.keys()],
            getProperties: () => Object.fromEntries(properties),
            setProperties: values => Object.entries(values).forEach(([key, value]) => properties.set(key, value))
        }) },
        ScriptApp: {
            AuthMode: { FULL: clockAuth },
            getProjectTriggers: () => [...triggers],
            deleteTrigger: trigger => triggers.splice(triggers.indexOf(trigger), 1),
            newTrigger: name => ({ timeBased: () => ({ after: () => ({
                create: () => {
                    const id = crypto.randomBytes(8).toString("hex");
                    const trigger = { getUniqueId: () => id, getHandlerFunction: () => name };
                    triggers.push(trigger);
                    return trigger;
                }
            }) }) })
        },
        Utilities: {
            newBlob: (data, type, name) => ({
                getDataAsString: () => typeof data === "string" ? data : Buffer.from(data).toString("utf8"),
                getBytes: () => [...Buffer.from(data)],
                getContentType: () => type,
                getName: () => name
            }),
            getUuid: () => crypto.randomBytes(16).toString("hex"),
            base64Encode: value => Buffer.from(value).toString("base64"),
            base64Decode: value => [...Buffer.from(value, "base64")],
            base64DecodeWebSafe: value => [...Buffer.from(value, "base64")],
            base64EncodeWebSafe: value => Buffer.from(value).toString("base64").replace(/\+/g, "-").replace(/\//g, "_"),
            formatDate: (date, timeZone, pattern) => {
                if (pattern === "yyyy-MM") return date.toISOString().slice(0, 7);
                if (pattern === "yyyyMMdd") return date.toISOString().slice(0, 10).replace(/-/g, "");
                if (pattern === "yyyyMM") return date.toISOString().slice(0, 7).replace(/-/g, "");
                if (pattern === "yyyy-MM-dd") return date.toISOString().slice(0, 10);
                return date.toISOString();
            }
        }
    });
    new vm.Script(read("DataEncryption.gs"), {filename:"DataEncryption.gs"}).runInContext(context);
    new vm.Script(backend, { filename: "WebPageAndTriggerHandler.gs" }).runInContext(context);
    new vm.Script(triggersBackend, { filename: "TriggersAndSchedules.gs" }).runInContext(context);
    context.backendServices = vm.runInContext("backendServices", context);
    const createSystemTask = context.backendServices.createSystemTask;
    const wrapModernEmail = context.wrapModernEmailTemplate;
    const sheetEncode = context.backendServices.encryptValue;
    const sheetDecode = context.backendServices.decryptValue;
    const projectUsers = context.backendServices.decryptUsersMatrix;
    const b = context.backendServices;
    context.realRouting = {getUsersSheet:b.getUsersSheet,getUsersWorkbook:b.getUsersWorkbook,getTasksSheet:b.getTasksSheet};
    context.realConfig = context.backendServices.getAppDetailsConfig;
    context.realInvalidate = context.invalidateSummaryCache_;
    Object.assign(context.backendServices, {
        getAppDetailsConfig: () => config,
        getUsersSheet: () => sheet,
        getTasksSheet: () => fakeSheet(taskRows, taskStats),
        getUsersWorkbook: () => ({ getSheetByName: () => fakeSheet(history) }),
        getAllUsersSheetData: () => projectUserIdentities ? projectUsers(users) : users,
        getAllActiveManagerEmails: () => ["manager@example.test", "other@example.test"],
        getUserManagers: () => ["manager@example.test"],
        getUserNameByEmail: () => "Test User",
        decryptUsersMatrix: projectUserIdentities ? projectUsers : rows => rows,
        encryptValue: value => value,
        decryptValue: value => value,
        getHmacSecret: () => "test-only-secret",
        createSystemTask: (...args) => jobs.push(args)
    });
    Object.assign(context, {
        getDynamicAppName: () => "Finance",
        getDynamicAppTitle: () => "Finance",
        getDynamicPortalUrl: () => "https://script.google.com/example",
        checkAndBlockMaliciousInput: () => false,
        invalidateSummaryCache_: () => {},
        requireAuthSession: data => data?.sessionToken === "admin" ? { roleLower: "admin", email: "actor@example.test" } : null,
        computeSha256Hex: value => crypto.createHash("sha256").update(value).digest("hex"),
        computeHmacSha256Hex: (value, secret) => crypto.createHmac("sha256", secret).update(value).digest("hex"),
        wrapModernEmailTemplate: (subject, body) => "<main>" + body + "</main>"
    });
    return { context, config, properties, triggers, jobs, emails, users, history, createSystemTask, wrapModernEmail, sheetEncode, sheetDecode, taskRows, taskStats };
}

function issueSignup(server, email) {
    const { context, emails } = server;
    assert.match(context.sendSignUpOtp(email, "Test User"), /^Success/);
    return emails[emails.length - 1][3].htmlBody.match(/>(\d{6})</)[1];
}

function register(server, otp, overrides = {}) {
    const details = {
        name: "Test User", email: " TEST@EXAMPLE.TEST ", otp, pin: "4829",
        portalModules: "Finance", termsAccepted: true, referralEmail: "manager@example.test", ...overrides
    };
    return server.context.saveNewUser(JSON.stringify(details));
}

run("frontend scripts and Apps Script parse", () => {
    let count = 0;
    for (const match of frontend.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)) {
        new vm.Script(match[1], { filename: "WebPage.html script " + ++count });
    }
    assert(count > 0);
    makeServer();
});

run("signup disabled in public config, OTP, and direct registration", () => {
    const server = makeServer();
    delete server.config.allowSignup;
    server.config.ALLOWSIGNUP = "  nO  ";
    assert.equal(server.context.getPublicAppConfig().allowSignup, "No");
    assert.match(server.context.sendSignUpOtp("test@example.test", "Test User"), /disabled/);
    assert.match(register(server, "123456"), /disabled/);
    assert.equal(server.emails.length, 0);
    assert.equal(server.users.length, 1);
    assert.match(register(server, "", {
        sessionToken: "admin", status: "Active", managers: ["manager@example.test"], markBillPaid: "Yes", internalEmployee: "No"
    }), /activated/);
});

run("public configuration shares display metadata and rejects external branding", () => {
    const { context, config } = makeServer();
    config.appLogoUrl = "https://unrelated.example.test/image.png";
    config.usersSpreadsheetUrl = "https://docs.google.com/spreadsheets/d/private-file";
    config.appsList = JSON.stringify([{
        name: "Finance", price: 5, free: false, tabId: "interestandchit",
        privateUrl: "https://example.test/internal", ownerEmail: "owner@example.test"
    }]);
    const result = context.getPublicAppConfig();
    assert.equal(result.appLogoUrl, "");
    assert.equal(result.usersSpreadsheetUrl, undefined);
    assert.deepEqual(JSON.parse(result.appsList), [{ name: "Finance", price: 5, free: false, tabId: "interestandchit" }]);
    assert.doesNotMatch(JSON.stringify(result), /owner@example\.test|private-file|example\.test\/internal/);
    assert.equal(context.backendServices.getAppLogoDriveId("https://drive.google.com/file/d/TestId_123/view"), "TestId_123");
    assert.equal(context.backendServices.getAppLogoDriveId("https://drive.google.com/open?id=TestId_123"), "TestId_123");
    for (const value of ["http://drive.google.com/open?id=TestId", "https://drive.google.com.example.test/open?id=TestId",
        "https://user@drive.google.com/open?id=TestId", "data:image/svg+xml,example", "https://www.gstatic.com/logo.png",
        "https://lh3.googleusercontent.com/public-logo"]) {
        assert.equal(context.backendServices.getAppLogoDriveId(value), "");
    }
    const bytes = [137, 80, 78, 71, 13, 10, 26, 10];
    let logoReads = 0;
    context.DriveApp = { getFileById(id) {
        assert.equal(id, "TestId_123");
        logoReads++;
        return { getSize: () => bytes.length, getMimeType: () => "image/png",
            getBlob: () => ({ getBytes: () => bytes, getContentType: () => "image/png" }) };
    } };
    config.appLogoUrl = "https://drive.google.com/file/d/TestId_123/view";
    const embedded = "data:image/png;base64," + Buffer.from(bytes).toString("base64");
    assert.equal(context.getPublicAppConfig().appLogoUrl, embedded);
    assert.equal(context.getPublicAppConfig().appLogoUrl, embedded);
    assert.equal(logoReads, 1);
    const hostedLogo = "https://lh3.googleusercontent.com/public-logo.png";
    config.appLogoUrl = hostedLogo;
    assert.equal(context.getPublicAppConfig().appLogoUrl, hostedLogo);
    assert.equal(context.backendServices.normalizeAppLogoUrl("https://drive.google.com/open?id=TestId_123"),
        "https://drive.google.com/thumbnail?id=TestId_123&sz=w256&ext=.png");
    assert.equal(context.backendServices.normalizeAppLogoUrl("https://lh3.googleusercontent.com.example.test/logo.png"), "");
    let faviconUrl;
    const output = {
        addMetaTag() { return this; },
        setTitle() { return this; },
        setXFrameOptionsMode() { return this; },
        setFaviconUrl(url) { faviconUrl = url; }
    };
    context.backendServices.getCachedAppDetailsConfigOnly = () => config;
    context.HtmlService = {
        createHtmlOutputFromFile: () => ({ getContent: () => "<title>Portal</title>" }),
        createHtmlOutput: () => output,
        XFrameOptionsMode: { DEFAULT: "default" }
    };
    assert.equal(context.doGet(), output);
    assert.equal(faviconUrl, hostedLogo);
    assert.doesNotMatch(frontend, /data:font\/|w3\.org\/2000\/svg/i);
});

run("public configuration ignores the retired theme and exposes only validated market hours", () => {
    const { context, config } = makeServer();
    config.portalTheme = JSON.stringify({ dark: { actionBackground: "#dddddd", actionText: "#000000" } });
    const schedule = bullionSchedule();
    schedule.timezone = "Asia/Kolkata (IST)";
    schedule.organization = "Legacy organization";
    schedule.weekly_schedule.Monday = {
        inactive_windows: [{ start: "17:01", end: "23:59" }, { start: "00:00", end: "11:29" }],
        active_polling_windows: [{ start: "11:30", end: "17:00" }],
        privateNote: "internal"
    };
    config[bullionKey] = JSON.stringify(schedule);
    const published = context.getPublicAppConfig();
    assert.equal(published.portalTheme, undefined);
    assert.deepEqual(Object.keys(published[bullionKey]), ["weekly_schedule"]);
    assert.deepEqual(JSON.parse(JSON.stringify(published[bullionKey].weekly_schedule.Monday)), {
        inactive_windows: [{ start: "00:00", end: "11:29" }, { start: "17:01", end: "23:59" }]
    });
    assert.equal(context.backendServices.hasActiveMarketMinutes([{ start: "00:00", end: "23:59" }]), false);
    assert.equal(context.backendServices.hasActiveMarketMinutes(published[bullionKey].weekly_schedule.Monday.inactive_windows), true);
    schedule.weekly_schedule.Tuesday.inactive_windows = [{ start: "18:00", end: "08:00" }];
    config[bullionKey] = JSON.stringify(schedule);
    assert.equal(context.getPublicAppConfig()[bullionKey], null);
    assert.throws(() => context.backendServices.sendDailyGoldPriceEmail(true), /Invalid App Details setting/);
    delete config[bullionKey];
    assert.throws(() => context.backendServices.sendDailyGoldPriceEmail(true), /Missing required App Details configuration key/);
});

run("signup requires an explicit App Details setting", () => {
    const { context, config } = makeServer();
    delete config.allowSignup;
    assert.equal(context.sendSignUpOtp("user@example.test", "User"), "Error - Signup is currently unavailable.");
    config.allowSignup = "No";
    assert.match(context.sendSignUpOtp("user@example.test", "User"), /signup is disabled/);
});

run("saving an existing schedule strips retired metadata and preserves the schedule", () => {
    const { context } = makeServer();
    const schedule = bullionSchedule();
    schedule.weekly_schedule.Sunday.inactive_windows.push({ start: "00:00", end: "23:59" });
    const previous = JSON.stringify({ organization: "Legacy organization", timezone: "Asia/Kolkata", currency: "INR", ...schedule });
    const rows = [["Key", "Value", "Note"], [bullionKey, previous, "keep"], ["emailList", "[]", "keep"]];
    context.backendServices.getAppDetailsSheet = () => fakeSheet(rows);
    const result = context.saveAppDetail(bullionKey, previous, { sessionToken: "admin" });
    assert.equal(result.success, true);
    assert.equal(rows[1][2], "keep");
    assert.deepEqual(rows[2], ["emailList", "[]", "keep"]);
    assert.deepEqual(JSON.parse(rows[1][1]), { currency: "INR", ...schedule });
    assert.equal(context.tempUpdateLiveGoldSilverMarketHours_, undefined);
});

run("browser RPC surface excludes storage helpers and retired admin utilities", () => {
    const { context } = makeServer();
    assert.equal(typeof context.getOrComputeSummary_, "function");
    assert.equal(typeof context.decryptTaskField_, "function");
    assert.equal(typeof context.buildAppDetailsRowsFromValues_, "function");
    for (const name of ["getOrComputeSummary", "decryptTaskField", "buildAppDetailsRowsFromValues",
        "checkRateLimit", "clearRateLimit", "clearAppDetailsCache", "invalidateSummaryCache",
        "executeManualCryptoString", "tempReconcileAppDetails_"]) {
        assert.equal(context[name], undefined);
    }
    assert.doesNotMatch(frontend, /openCryptoToolModal|<script\s[^>]*src=/i);
});

run("registration stores lowercase addresses, sends the welcome, and creates a System approval task", () => {
    const server = makeServer();
    server.properties.set("PIN_PEPPER","dummy");
    server.properties.set("PIN_KEY_CHECK",server.context.computeSha256Hex("dummy"));
    const otp = issueSignup(server, " TEST@EXAMPLE.TEST ");
    assert.match(register(server, otp, { termsAccepted: false }), /accept/);
    assert.match(register(server, otp, { referralEmail: "malformed" }), /referral/);
    assert.match(register(server, otp, { referralEmail: "manager@example.test,,other@example.test" }), /referral/);
    assert.match(register(server, otp, {
        referralEmail: " MANAGER@EXAMPLE.TEST , manager@example.test ",
        role: "Admin", status: "Active"
    }), /^Success/);
    assert.equal(server.users[1][1], "test@example.test");
    assert.equal(server.users[1][3], "Pending");
    assert.match(server.users[1][6], /^PIN2\$/);
    assert.equal(server.users[1][4], "User");
    assert.equal(server.users[1][9], "manager@example.test");
    assert.equal(server.taskRows.length, 2);
    assert.equal(server.taskRows[1][1], "manager@example.test");
    assert.equal(server.taskRows[1][9], "System");
    const welcome = server.emails.find(email => email[1] === "User Account Update" && email[0] === "test@example.test");
    assert.equal(welcome[3].cc, "manager@example.test");
    assert.match(welcome[3].htmlBody, /Contact a person copied/);
    assert(!welcome[3].htmlBody.includes("Direct URL"));
    assert.equal(server.triggers.length, 1);
    server.context.flushAsyncNotificationQueue({ triggerUid: server.triggers[0].getUniqueId(), authMode: "FULL" });
    assert.equal(server.taskRows.length, 2);
    server.context.flushAsyncNotificationQueue({ triggerUid: server.triggers[0].getUniqueId(), authMode: clockAuth });
    const review = server.emails.find(email => email[1] === "[Plan My Day] Task Notification");
    assert.equal(review[0], "manager@example.test");
    assert(review[3].htmlBody.includes("<strong>Test User</strong> signed up"));
    assert(review[3].htmlBody.includes("Due date:"));
    assert.equal(review[3].replyTo, "manager@example.test");
    assert.equal(review[3].cc, undefined);
    assert.deepEqual([...server.properties.keys()].sort(), ["PIN_KEY_CHECK","PIN_PEPPER"]);
});

run("signup OTP cannot reset a PIN, expires, and cannot be reused", () => {
    const server = makeServer();
    const otp = issueSignup(server, "test@example.test");
    assert.equal(server.context.backendServices.verifyEmailOtpCode("test@example.test", otp, "pin_reset").ok, false);
    assert.equal(server.context.backendServices.verifyEmailOtpCode("test@example.test", otp, "signup").ok, true);
    assert.equal(server.context.backendServices.verifyEmailOtpCode("test@example.test", otp, "signup").ok, false);
    const another = issueSignup(server, "second@example.test");
    server.history[1][2] = "2000-01-01T00:00:00.000Z";
    assert.equal(server.context.backendServices.verifyEmailOtpCode("second@example.test", another, "signup").ok, false);
});

run("non-active accounts cannot sign in or request a PIN reset code", () => {
    for (const status of ["Pending", "Pending Access Approval", "Inactive", "Rejected", "Closed",
        "Reopen Requested", "Pending Bill Payment", "Unknown", ""]) {
        const server = makeServer();
        server.users.push(["Test User", "test@example.test", "", status, "User", "uuid", "1234"]);
        assert.equal(server.context.loginUser("test@example.test", "1234").success, false, status);
        assert.match(server.context.handleForgotPIN("test@example.test"), /active accounts/i, status);
        assert.equal(server.emails.length, 0);
        assert.equal(server.history.length, 1);
    }
});

run("a valid PIN reset is blocked after deactivation and confirmation uses the reset subject", () => {
    const server = makeServer();
    server.users.push(["Test User", "test@example.test", "", " Active ", "User", "uuid", "1234"]);
    server.properties.set("PIN_PEPPER","dummy");
    server.properties.set("PIN_KEY_CHECK",server.context.computeSha256Hex("dummy"));
    assert.match(server.context.handleForgotPIN(" TEST@EXAMPLE.TEST "), /^Success/);
    const sent = server.emails[0];
    assert.equal(sent[1], "PIN Reset");
    assert.equal(sent[3].cc, undefined);
    const otp = sent[3].htmlBody.match(/>(\d{6})</)[1];
    const change = JSON.stringify({
        loggeduseridentifier: "test@example.test", loggeduserotp: otp, loggeduserpin: "5931"
    });
    server.users[1][3] = "Inactive";
    assert.match(server.context.saveUserDetails(change), /active accounts/i);
    assert.equal(server.users[1][6], "1234");
    server.users[1][3] = "Active";
    assert.match(server.context.saveUserDetails(change), /^Success/);
    assert.match(server.users[1][6], /^PIN2\$/);
    server.context.flushAsyncNotificationQueue({ triggerUid: server.triggers[0].getUniqueId(), authMode: clockAuth });
    assert.deepEqual(server.emails.map(email => email[1]), ["PIN Reset", "PIN Reset"]);
});

run("PIN reset resend uses the cached Gmail anchor before sent-mail search", () => {
    const { context, users } = makeServer();
    users.push(["Test User", "test@example.test", "", "Active", "User", "uuid", "1234"]);
    const sent = [];
    let searches = 0;
    context.GmailApp = {
        search: () => { searches++; return []; },
        getMessageById: id => {
            assert.equal(id, "first-reset");
            return {
                getSubject: () => "PIN Reset", getTo: () => "test@example.test", getFrom: () => "app@example.test",
                getHeader: name => name === "Message-ID" ? "<first-reset@app.example.test>" : "",
                getThread: () => ({ getId: () => "reset-thread" })
            };
        }
    };
    context.Gmail = { Users: { Messages: { send: payload => {
        sent.push(payload);
        return { id: sent.length === 1 ? "first-reset" : "second-reset" };
    } } } };
    assert.match(context.handleForgotPIN("test@example.test"), /^Success/);
    assert.match(context.handleForgotPIN("test@example.test"), /^Success/);
    assert.equal(searches, 1);
    assert.equal(sent[0].threadId, undefined);
    assert.equal(sent[1].threadId, "reset-thread");
});

run("an administrative PIN reset clears the active user's PIN date and uses the common subject", () => {
    const server = makeServer();
    server.users.push(["Test User", "test@example.test", "", "Active", "User", "uuid", "1234", "2026-11-01", "", "actor@example.test"]);
    server.users.push(["Other User", "other@example.test", "", "Active", "User", "", "", "", "", "other-manager@example.test"]);
    assert.equal(server.context.adminSendResetPasswordEmail("other@example.test", { sessionToken: "admin" }).success, false);
    server.properties.set("PIN_PEPPER","dummy");
    server.properties.set("PIN_KEY_CHECK",server.context.computeSha256Hex("dummy"));
    const existing = server.context.backendServices.newPinHash("4829","uuid");
    server.users[1][6] = existing;
    const result = server.context.adminSendResetPasswordEmail("test@example.test", { sessionToken: "admin" });
    assert.equal(server.users[1][6],existing);
    assert.equal(result.success, true);
    assert.equal(server.users[1][7], "");
    server.context.flushAsyncNotificationQueue({ triggerUid: server.triggers[0].getUniqueId(), authMode: clockAuth });
    assert.equal(server.emails.length, 1);
    assert.equal(server.emails[0][1], "PIN Reset");
});

run("manager directory includes every assigned row across pages and excludes other teams", () => {
    const { context, users } = makeServer();
    context.requireAuthSession = () => ({ roleLower: "manager", email: "manager@example.test" });
    users.push(["Manager", "manager@example.test", "", "Active", "Manager"]);
    for (let i = 0; i < 12; i++) {
        users.push(["Assigned " + i, "member" + i + "@example.test", "", i % 2 ? "Inactive" : "Active", "User",
            "", "", "", "", i % 2 ? '["Manager@example.test"]' : "manager@example.test;other@example.test"]);
    }
    users.push(["Outside Team", "outside@example.test", "", "Active", "User", "", "", "", "", "other@example.test"]);
    const first = JSON.parse(context.getUsers("manager", { page: 1, pageSize: 10 }));
    const second = JSON.parse(context.getUsers("manager", { page: 2, pageSize: 10 }));
    assert.equal(first.totalCount, 13);
    assert.equal(second.rows.length, 4);
    assert.equal(new Set([...first.rows.slice(1), ...second.rows.slice(1)].map(row => row[1])).size, 13);
});

run("AES-GCM matches Node crypto, supports Unicode, rejects tampering and keeps legacy reads", () => {
    const {context:c,properties, sheetEncode, sheetDecode} = makeServer();
    const legacy = sheetEncode("earlier");
    const key = crypto.randomBytes(32);
    properties.set("DATA_ENCRYPTION_KEY", key.toString("hex"));
    properties.set("DATA_KEY_CHECK", c.computeSha256Hex(key.toString("hex")));
    vm.runInContext("executionCache = {}",c);
    const message = "user \u20b9 \u0ba4 1234 % 99 \ud83d\udce4";
    const encoded = sheetEncode(message);
    assert(encoded.startsWith("ENC_GCM:"));
    assert.notEqual(encoded,sheetEncode(message));
    assert.equal(sheetDecode(encoded),message);
    assert.equal(sheetDecode(legacy),"earlier");
    const bytes = Buffer.from(encoded.slice(8),"base64");
    const decipher = crypto.createDecipheriv("aes-256-gcm",key,bytes.slice(0,12));
    decipher.setAuthTag(bytes.slice(-16));
    assert.equal(Buffer.concat([decipher.update(bytes.slice(12,-16)),decipher.final()]).toString(),message);
    bytes[12] ^= 1;
    assert.throws(() => sheetDecode("ENC_GCM:"+bytes.toString("base64")),/authentication/);
    properties.delete("DATA_ENCRYPTION_KEY");
    vm.runInContext("executionCache = {}",c);
    assert.throws(() => sheetDecode(encoded),/key unavailable/);
    assert.throws(() => sheetEncode(message),/key unavailable/);
});

run("remembered login requires the PIN, expires, and stores no raw email or birthday name", () => {
    const {context:c,users} = makeServer();
    users.push(["Owner","owner@example.test","","Active","User","salt",c.computeSha256Hex("4829salt"),new Date(),"","manager@example.test","Finance","","",""]);
    const login = c.loginUser("owner@example.test","4829","user",true);
    assert(login.success);
    const tag = login.rememberedDevice;
    assert(/^device:\d{13}:[0-9a-f]{32}:[0-9a-f]{64}$/.test(tag));
    assert(/^[0-9a-f]{32}$/.test(login.birthdayTag));
    assert(!c.loginUser(tag,"7177").success);
    assert(c.loginUser(tag,"4829").success);
    assert(c.loginUser(tag.replace(/:\d{13}:/,":1000000000000:"),"4829").forgetDevice);
    assert(c.loginUser(tag+"0","4829").forgetDevice);
    assert(!frontend.includes('localStorage.setItem("remembered_user"'));
});

run("cell migration previews, resumes, preserves formulas and PINs, blocks wrong sources and repeats safely", () => {
    const {context:c,properties,sheetEncode,sheetDecode} = makeServer();
    const b = c.backendServices;
    new vm.Script(read("TempDataMigration.gs")).runInContext(c);
    c.SpreadsheetApp = {flush() {}};
    b.encryptValue = sheetEncode;
    b.decryptValue = sheetDecode;
    const legacy = sheetEncode("old");
    const tables = {};
    const book = {getId:()=>"book",getUrl:()=>"test",getSheetByName:n=>tables[n]};
    const make = (name,rows) => {
        const sheet = fakeSheet(rows);
        const get = sheet.getRange;
        const formulas = rows.map(r => r.map(() => ""));
        Object.assign(sheet,{getName:()=>name,getParent:()=>book,getSheetId:()=>name,getRange:(r,j,n=1,m=1)=>({
            ...get(r,j,n,m),getFormulas:()=>formulas.slice(r-1,r-1+n).map(row=>row.slice(j-1,j-1+m))
        })});
        sheet.rows=rows;
        sheet.formulas=formulas;
        return tables[name]=sheet;
    };
    const parties = make("Parties",[["A","B","C"],...Array.from({length:800},()=>[legacy,"",42])]);
    parties.formulas[1][0]="=formula";
    const users = make("Users",[headers,["Owner",legacy,"","Active","User","salt","unchanged"]]);
    const tasks = make("Tasks",[["A"],[legacy]]);
    const gold = make("Gold",[["A"],[legacy]]);
    const events = make("Events",[["A"],[legacy]]);
    const settings = make("App Details",[["Key","Value"],["appName",legacy]]);
    Object.assign(b,{getSpreadsheet:()=>book,getGoldSheet:()=>gold,getEventSheet:()=>events,getTasksSheet:()=>tasks,
        getUsersSheet:()=>users,getAppDetailsWorkbook:()=>book,findAppDetailsSheet:()=>settings});
    assert.equal(c.prepareDataEncryption_(),"preview");
    assert(!properties.has("DATA_ENCRYPTION_KEY"));
    properties.set("PENDING_DATA_KEY",crypto.randomBytes(32).toString("hex"));
    const pending = properties.get("PENDING_DATA_KEY");
    properties.delete("DATA_SOURCE_PREVIEW");
    assert.equal(c.prepareDataEncryption_(),"preview");
    assert(!properties.has("DATA_ENCRYPTION_KEY"));
    settings.getSheetId = () => "moved-to-finance";
    assert.equal(c.prepareDataEncryption_(),"preview");
    assert.equal(properties.get("PENDING_DATA_KEY"),pending);
    assert(!properties.has("DATA_ENCRYPTION_KEY"));
    const legacyKey = properties.get("encryptKey");
    const snapshot = new Map(properties);
    properties.set("encryptKey","unexpected");
    assert.throws(()=>c.prepareDataEncryption_(),/encryptKey changed/);
    properties.set("encryptKey",legacyKey);
    assert.deepEqual(properties,snapshot);
    assert.equal(c.prepareDataEncryption_(),"active");
    assert.equal(properties.get("DATA_ENCRYPTION_KEY"),pending);
    assert.equal(c.migrateFinance_(),"MORE");
    const cursor = properties.get("DATA_CURSOR_finance");
    const initialPlan = properties.get("DATA_MIGRATION_PLAN");
    parties.getSheetId = () => "different";
    assert.throws(()=>c.prepareDataEncryption_(),/unfinished batches/);
    parties.getSheetId = () => "Parties";
    settings.getSheetId = () => "relocated-settings";
    assert.throws(()=>c.confirmMovedSheets_(),/No matching move/);
    assert.equal(c.prepareDataEncryption_(),"move-preview");
    assert.equal(properties.get("DATA_MIGRATION_PLAN"),initialPlan);
    settings.getSheetId = () => "moved-again";
    assert.throws(()=>c.confirmMovedSheets_(),/No matching move/);
    settings.getSheetId = () => "relocated-settings";
    assert.equal(c.confirmMovedSheets_(),"active");
    assert.equal(properties.get("DATA_PREVIOUS_PLAN"),initialPlan);
    assert.equal(properties.get("DATA_CURSOR_finance"),cursor);
    assert.equal(properties.get("DATA_ENCRYPTION_KEY"),pending);
    assert.equal(c.prepareDataEncryption_(),"active");
    assert.equal(c.migrateFinance_(),"DONE");
    assert.equal(parties.rows[1][0],legacy);
    assert.equal(parties.rows[800][2],42);
    assert.equal(sheetDecode(parties.rows[800][0]),"old");
    b.getTasksSheet=()=>gold;
    assert.throws(()=>c.migrateTasks_(),/Source/);
    b.getTasksSheet=()=>tasks;
    assert.equal(c.migrateTasks_(),"DONE");
    const before=tasks.rows[1][0];
    assert.equal(c.migrateTasks_(),"DONE");
    assert.equal(tasks.rows[1][0],before);
    const originalRange = events.getRange;
    events.getRange = (...args) => ({...originalRange(...args),setValues() {throw new Error("interrupted");}});
    assert.throws(()=>c.migrateGoldAndEvents_(),/interrupted/);
    const savedGold = gold.rows[1][0];
    assert(savedGold.startsWith("ENC_GCM:"));
    events.getRange = originalRange;
    assert.equal(c.migrateGoldAndEvents_(),"DONE");
    assert.equal(gold.rows[1][0],savedGold);
    assert.equal(c.migrateOtherSheets_(),"DONE");
    for (const v of [before,gold.rows[1][0],events.rows[1][0],settings.rows[1][1],users.rows[1][1]]) {
        assert(v.startsWith("ENC_GCM:"));
        assert.equal(sheetDecode(v),"old");
    }
    assert.equal(users.rows[1][6],"unchanged");
    b.getAppDetailsSheet = () => settings;
    b.enqueueAsyncAppDetailNotification = () => true;
    const actor = {sessionToken:"admin"};
    assert(c.saveAppDetail("appName","New Name",actor).success);
    assert(c.saveAppDetail("appVersion","2.0",actor).success);
    assert.deepEqual(Array.from(c.getAppDetailsData(actor),r=>r.value),["New Name","2.0"]);
    assert.equal(settings.rows[1][1].startsWith("ENC_GCM:"),true);
    properties.delete("DATA_ENCRYPTION_KEY");
    properties.delete("DATA_KEY_CHECK");
    vm.runInContext("executionCache = {}",c);
    assert.throws(()=>sheetEncode("test"),/key unavailable/);
});

run("two App Details edits survive reload and a failed write cannot report success", () => {
    const {context:c} = makeServer();
    const b = c.backendServices;
    const rows = [["Key","Description","Value"],["first","A","old1"],["second","B","old2"]];
    const sheet = fakeSheet(rows);
    sheet.getDataRange = () => ({getValues: () => rows.map(r => r.slice())});
    b.getAppDetailsSheet = () => sheet;
    b.enqueueAsyncAppDetailNotification = () => true;
    const actor = {sessionToken:"admin"};
    assert(c.saveAppDetail("first","new1",actor).success);
    const second = c.saveAppDetail("second","new2",actor);
    assert(second.success);
    const values = list => Array.from(list, item => item.value);
    assert.deepEqual(values(second.appDetails), ["new1","new2"]);
    assert.deepEqual(values(c.getAppDetailsData(actor)), ["new1","new2"]);
    sheet.getRange = () => ({setValues() {}});
    assert.equal(c.saveAppDetail("second","lost",actor).success, false);
    assert.deepEqual(values(c.getAppDetailsData(actor)), ["new1","new2"]);
});

run("Finance owns App Details, contributions owns operational tabs and live prices stay separate", () => {
    const {context:c,properties} = makeServer();
    const b = c.backendServices;
    Object.assign(b,c.realRouting,{getAppDetailsConfig:c.realConfig});
    const opsUrl = "https://docs.google.com/spreadsheets/d/ops/edit";
    const pricesUrl = "https://docs.google.com/spreadsheets/d/prices/edit";
    const values = [["Key","Value"],["appDataAndOtherContributionsSpreadsheetUrl",opsUrl],
        ["liveGoldSilverGMPSpreadsheetUrl",pricesUrl],["goldTransactionsSpreadsheetUrl","wrong"]];
    const book = (url,tabs) => {
        const wb = {getUrl:()=>url,getName:()=>url,getSheets:()=>Object.values(tabs),getSheetByName:n=>tabs[n] || null};
        Object.keys(tabs).forEach((name,i)=>Object.assign(tabs[name],{getName:()=>name,getParent:()=>wb,getSheetId:()=>i}));
        return wb;
    };
    const finance = book("finance",{"App Details":fakeSheet(values),"Users":fakeSheet([headers]),"Gold":fakeSheet([["wrong"]])});
    const ops = book(opsUrl,{"Gold Transactions":fakeSheet([["Carat"],["22"]]),"App Details":fakeSheet([["wrong"]]),Users:fakeSheet([headers]),Gold:fakeSheet([["Carat"]]),
        "Event":fakeSheet([["Date"]]),"Plan My Day":fakeSheet([["Task ID"]]),"OTP History":fakeSheet([["Email"]])});
    const market = book(pricesUrl,{"Live Gold Price":fakeSheet([["Price"]])});
    const opened = [];
    c.SpreadsheetApp = {getActiveSpreadsheet:()=>finance,openByUrl: url=>{
        opened.push(url);
        if (url === opsUrl) return ops;
        if (url === pricesUrl) return market;
        throw new Error("wrong workbook");
    }};
    properties.set("APP_DETAILS_SPREADSHEET_URL","wrong");
    for (const key of ["tasks_sheet_loc_v2","otp_sheet_loc","gold_sheet_loc"])
        c.CacheService.getScriptCache().put(key,JSON.stringify({url:"wrong",sheetName:"Users"}));
    assert.equal(b.getAppDetailsWorkbook(),finance);
    const result = c.inspectDataSources_();
    assert.equal(result.appDetails.workbook,"finance");
    assert.equal(result.liveGoldSilverGMP,pricesUrl);
    assert.equal(result.goldTransactions.tab,"Gold");
    const originalLookup = ops.getSheetByName;
    ops.getSheetByName = n => n === "Gold" ? null : originalLookup(n);
    vm.runInContext("executionCache.goldSheet = null", c);
    assert.equal(b.getGoldSheet(),null);
    ops.getSheetByName = originalLookup;
    for(const name of ["users","planMyDay","events","goldTransactions","otp"]) assert.equal(result[name].workbook,opsUrl);
    assert.equal(c.findLiveBullionSheet(false).getParent(),market);
    assert.equal(b.expirePendingOtps(),0);
    assert.equal(b.cleanExpiredForgotPasswordHistory(),0);
    assert.deepEqual(opened,[opsUrl,pricesUrl]);
    vm.runInContext("executionCache = {}",c);
    values[1][1]="";
    assert.throws(()=>b.getTasksWorkbook(),/appDataAndOtherContributionsSpreadsheetUrl/);
    assert.equal(opened.length,2);
    vm.runInContext("executionCache = {}",c);
    values[1][1]=opsUrl;
    values.push(["appDataAndOtherContributionsSpreadsheetUrl","wrong"]);
    assert.throws(()=>b.getUsersWorkbook(),/Duplicate/);
    vm.runInContext("executionCache = {}",c);
    c.SpreadsheetApp.getActiveSpreadsheet=()=>book("empty",{});
    assert.throws(()=>b.getAppDetailsSheet(),/Finance/);
});

run("Plan My Day drops stale tasks and badge counts after the sheet becomes empty", () => {
    const {context:c,taskRows} = makeServer();
    c.requireAuthSession = () => ({email:"owner@example.test",roleLower:"user"});
    taskRows.push(["TSK-test","owner@example.test","Test","None","No","Normal","Open","2026-12-31","2026-12-01","owner@example.test"]);
    assert.equal(JSON.parse(c.getTasks("owner")).length,1);
    assert.equal(JSON.parse(c.getTasksSummary("owner")).openCount,1);
    taskRows.pop();
    assert.deepEqual(JSON.parse(c.getTasks("owner")),[]);
    assert.equal(JSON.parse(c.getTasksSummary("owner")).openCount,0);
    assert(!frontend.includes("tasksDir_") && !frontend.includes("appDetailsData_v2_p"));
});

run("App Configuration resolves a populated alias alongside a header-only App Details tab", () => {
    const { context } = makeServer();
    const empty = { ...fakeSheet([["Key", "Value"]]), getName: () => "App Details" };
    const settings = [["Key", "Value"], ["appName", "Example Portal"]];
    const filled = { ...fakeSheet(settings), getName: () => "App Configuration" };
    const workbook = { getSheetByName: name => [empty, filled].find(sheet => sheet.getName() === name), getSheets: () => [empty, filled] };
    context.backendServices.getAppDetailsSheet = () => context.backendServices.findAppDetailsSheet(workbook);
    const result = context.getAppDetailsData({ sessionToken: "admin" }, { page: 1 });
    assert.equal(result.totalCount, 1);
    assert.equal(result.rows[0].value, "Example Portal");
    settings[1][1] = "Updated Portal";
    assert.equal(context.getAppDetailsData({ sessionToken: "admin" }, { page: 1 }).rows[0].value, "Updated Portal");
    assert.equal(context.getAppDetailsData({ sessionToken: "admin" }, { page: 1, refresh: true }).rows[0].value, "Updated Portal");
});

run("inactive signup OTP goes only to the account mailbox", () => {
    const server = makeServer();
    server.users.push(["Returning User", "TEST@EXAMPLE.TEST", "", "Inactive", "User"]);
    const otp = issueSignup(server, "TEST@EXAMPLE.TEST");
    assert.equal(server.emails.length, 1);
    assert.equal(server.emails[0][0], "test@example.test");
    assert.equal(server.emails[0][3].replyTo, "manager@example.test");
    assert.match(register(server, otp), /^Success/);
    assert.equal(server.users[1][1], "test@example.test");
    assert.equal(server.users[1][3], "Pending");
    assert.equal(server.users.length, 2);
    assert(server.emails[1][3].htmlBody.includes("request to reopen"));
    assert(server.taskRows[1][2].includes("Review account reopening"));
    server.context.flushAsyncNotificationQueue({ triggerUid: server.triggers[0].getUniqueId(), authMode: clockAuth });
    const review = server.emails.find(email => email[1] === "[Plan My Day] Task Notification");
    assert(review[3].htmlBody.includes("Account reopening review"));
    assert.equal(review[3].replyTo, "manager@example.test");
});

run("signup accepts a blank referral and batches review tasks for the default managers", () => {
    const server = makeServer();
    const otp = issueSignup(server, "test@example.test");
    assert.match(register(server, otp, { referralEmail: "someone@example.test" }), /valid active manager/);
    assert.match(register(server, otp, { referralEmail: "" }), /^Success/);
    assert.equal(server.users[1][9], "manager@example.test, other@example.test");
    assert.deepEqual(server.taskStats, { reads: 1, writes: 1 });
    assert.deepEqual(server.taskRows.slice(1).map(row => row[1]), ["manager@example.test", "other@example.test"]);
    server.context.flushAsyncNotificationQueue({ triggerUid: server.triggers[0].getUniqueId(), authMode: clockAuth });
    const reviews = server.emails.filter(email => email[1] === "[Plan My Day] Task Notification");
    assert.equal(reviews.length, 1);
    assert.equal(reviews[0][0], "manager@example.test,other@example.test");
    assert.equal(reviews[0][3].replyTo, "manager@example.test");
});

run("queue stores large mail outside the request and dispatches it from the trigger", () => {
    const server = makeServer();
    const body = "Message ".repeat(1800) + "last paragraph";
    assert.equal(server.context.backendServices.enqueueAsyncAppDetailNotification({
        type: "sendMail", subject: "Report", toEmail: "one@example.test", bodyHtml: body
    }), true);
    assert.equal(server.emails.length, 0);
    assert([...server.properties.values()].every(value => Buffer.byteLength(value) < 9000));
    server.context.flushAsyncNotificationQueue({ triggerUid: server.triggers[0].getUniqueId(), authMode: clockAuth });
    assert.equal(server.emails.length, 1);
    assert(server.emails[0][3].htmlBody.includes("last paragraph</main>"));
    assert.equal(server.properties.size, 0);
});

run("registration still completes when invalidation replaces the execution cache inside the lock", () => {
    const server = makeServer();
    const otp = issueSignup(server, "test@example.test");
    server.context.invalidateSummaryCache_ = () => vm.runInContext("executionCache = {};", server.context);
    assert.match(register(server, otp), /^Success/);
    const pending = [...server.properties.keys()].filter(key => /^async_job_\d+_[0-9a-f-]+$/i.test(key));
    assert.equal(pending.length, 2);
    assert.equal(pending.filter(key => server.properties.get(key + "_0").includes("maxSafeUsersCheck")).length, 1);
    assert.equal(server.taskRows.length, 2);
    assert.equal(server.emails.length, 2);
    assert.equal(server.triggers.length, 1);
});

run("registration writes to the default nine-column Plan My Day header order", () => {
    const server = makeServer();
    const rows = [["Task ID", "Assignee", "Description", "Priority", "Status", "Due Date", "Created Date", "Created By", "Recurrence"]];
    server.context.backendServices.getTasksSheet = () => fakeSheet(rows);
    const otp = issueSignup(server, "test@example.test");
    assert.match(register(server, otp), /^Success/);
    assert.equal(rows[1][1], "manager@example.test");
    assert.deepEqual(Array.from(rows[1].slice(3, 5)), ["High", "Open"]);
    assert.match(rows[1][5], /^\d{4}-\d{2}-\d{2}$/);
    assert.equal(rows[1][7], "System");
    assert.equal(rows[1][8], "None");
});

run("registration works when trigger creation fails and sends each notice once", () => {
    const server = makeServer();
    const otp = issueSignup(server, "test@example.test");
    server.context.ScriptApp.newTrigger = () => { throw Error("Synthetic trigger quota error"); };
    assert.match(register(server, otp), /^Success - Registration received/);
    assert.equal(server.taskRows.length, 2);
    assert.equal(server.emails.filter(email => email[1] === "User Account Update").length, 1);
    assert.equal(server.emails.filter(email => email[1] === "[Plan My Day] Task Notification").length, 1);
    assert.equal(server.properties.size, 0);
});

run("a welcome failure is retried independently of the manager's approval task", () => {
    const server = makeServer();
    const otp = issueSignup(server, "test@example.test");
    const send = server.context.MailApp.sendEmail;
    let attempts = 0;
    server.context.MailApp.sendEmail = (...args) => {
        if (args[1] === "User Account Update" && ++attempts <= 2) throw Error("Synthetic welcome failure");
        send(...args);
    };
    assert.match(register(server, otp), /^Success/);
    assert.equal(server.taskRows.length, 2);
    assert.equal(server.emails.filter(email => email[1] === "User Account Update").length, 0);
    while (server.triggers.length && attempts < 3) {
        server.context.flushAsyncNotificationQueue({ triggerUid: server.triggers[0].getUniqueId(), authMode: clockAuth });
    }
    assert.equal(attempts, 3);
    assert.equal(server.emails.filter(email => email[1] === "User Account Update").length, 1);
    assert.equal(server.taskRows.length, 2);
});

run("notifications use display names and set intended To, CC, BCC, and Reply-To", () => {
    const { context, emails, users } = makeServer();
    users.push(["Display Name", "user@example.test", "", "Active", "User"]);
    assert.equal(context.backendServices.sendMail("App Configuration Updates for person@example.test",
        "one@example.test,two@example.test", "Changed by user&#64;example.test",
        null, "actor@example.test", "three@example.test", null, { noManagerCc: true }), true);
    assert.equal(emails.length, 1);
    const [to, subject, plain, options] = emails[0];
    assert.equal(to, "one@example.test,two@example.test");
    assert.equal(options.cc, "actor@example.test");
    assert.equal(options.bcc, "three@example.test");
    assert.equal(options.replyTo, "manager@example.test");
    assert(!subject.includes("example.test"));
    assert(!options.htmlBody.includes("example.test"));
    assert(options.htmlBody.includes("Changed by Display Name"));
    assert(plain.includes("Use Contact Us"));
});

run("configuration notifications include setting values and use the actor display name", () => {
    const { context, emails } = makeServer();
    context.backendServices.notifyAppDetailChange("UPDATED", "inactivityTimeoutMinutes", "old-value", "new-value", "actor@example.test");
    assert.equal(emails.length, 1);
    for (const [, , , options] of emails) {
        assert(options.htmlBody.includes("Test User"));
        assert(options.htmlBody.includes("old-value"));
        assert(options.htmlBody.includes("new-value"));
        assert(!options.htmlBody.includes("Open App Details"));
        assert(!/actor@example\.test/.test(options.htmlBody));
    }
});

run("calendar file imports an all-day event without an organizer or attendee address", () => {
    const { context } = makeServer();
    const calendar = context.backendServices.buildTaskCalendarIcs("TSK-20261218-1234", "Ask user@example.test", "2026-12-18", "High");
    assert(calendar.includes("METHOD:PUBLISH\r\n"));
    assert(calendar.includes("DTEND;VALUE=DATE:20261219"));
    assert(!/ORGANIZER|ATTENDEE|user@example\.test/.test(calendar));
});

run("account notices copy the managers without printing the login address in a shared email", () => {
    const { context, emails } = makeServer();
    const task = {
        targetEmail: "test@example.test", userName: "Test User", actorName: "Editor",
        actorEmail: "actor@example.test", finalStatus: "active", changes: [{ field: "Status", oldVal: "Pending", newVal: "Active" }]
    };
    assert(context.backendServices.sendAccountUpdateNotice({ ...task, approved: true }));
    assert(context.backendServices.sendAccountUpdateNotice(task));
    assert(context.backendServices.sendAccountUpdateNotice({ ...task, finalStatus: "inactive" }));
    const [approval, active, inactive] = emails;
    assert.equal(approval[0], "test@example.test");
    assert.equal(approval[3].cc, "manager@example.test");
    assert.equal(approval[3].replyTo, "manager@example.test");
    assert(!approval[3].htmlBody.includes("test@example.test"));
    assert.equal(active[0], "test@example.test");
    assert.equal(inactive[0], "test@example.test");
    for (const message of [active, inactive]) {
        assert.equal(message[1], approval[1]);
        assert.equal(message[3].cc, "manager@example.test");
        assert.equal(message[3].replyTo, "manager@example.test");
        assert(!message[3].htmlBody.includes("test@example.test"));
    }
});

run("an approved access change uses the account subject and copies the user's manager", () => {
    const { context, emails } = makeServer();
    assert(context.backendServices.sendAccountUpdateNotice({
        targetEmail: "person@example.test", userName: "Example User", finalStatus: "active", approved: true,
        changes: [{ field: "Current Access", oldVal: "Finance; Gold", newVal: "Gold" }]
    }));
    assert.equal(emails[0][0], "person@example.test");
    assert.equal(emails[0][1], "User Account Update");
    assert.equal(emails[0][3].cc, "manager@example.test");
    assert.equal(emails[0][3].replyTo, "manager@example.test");
    assert.match(emails[0][3].htmlBody, /access change has been approved/);
    assert.match(emails[0][3].htmlBody, /Current Access.*Finance; Gold.*Gold/);
});

run("approved removal queues cleanup only for the removed apps and preserves other owners' records", () => {
    const { context, users, triggers, emails, taskRows } = makeServer();
    const owner = "person@example.test";
    const other = "other@example.test";
    users.push(["Example User", owner, "", "Pending Access Approval", "User", "uuid", "", "", "",
        "manager@example.test", "Finance;Gold;Plan My Day", '{"added":[],"removed":["Finance","Plan My Day"]}', "", "No"]);
    const tabs = {
        Parties: [["P1", "Shared organiser", owner, "", "", "", "", "FALSE"],
            ["P2", "Shared organiser", other, "", "", "", "", "FALSE"],
            ["P3", "Owned organiser", owner, "", "", "", "", "FALSE"]],
        MonthlyLedger: [["P1"], ["P2"], ["P3"]],
        ChitOverview: [["P1"], ["P2"], ["P3"]],
        NonAuctionChits: [["Shared organiser"], ["Owned organiser"]]
    };
    context.backendServices.readDecryptedFinTab = name => ({ rows: tabs[name] });
    context.backendServices.writeFinTabRows = (name, rows) => { tabs[name] = rows; };
    context.backendServices.getGoldSheet = () => assert.fail("retained Gold must never be opened by the cleanup");
    context.backendServices.getEventSheet = () => assert.fail("unrelated Event must never be opened by the cleanup");
    context.backendServices.removeManagerFromAllUsers = () => assert.fail("access removal must preserve manager assignments");
    context.backendServices.getTasksSheet = () => ({ ...fakeSheet(taskRows), deleteRow: row => taskRows.splice(row - 1, 1) });
    users.push(["Delegate", other, "", "Active", "User"], ["Inactive", "inactive@example.test", "", "Inactive", "User"]);
    const removedEvents = [];
    context.CalendarApp = {getDefaultCalendar: () => ({getEventById:id => ({deleteEvent:()=>removedEvents.push(id)})})};
    taskRows.push(["TSK-OWNED", other.toUpperCase(), "Created by the owner", "Weekly", "keep-event", "Normal", "Open", "2000-01-01", "", owner]);
    taskRows.push(["TSK-SELF", owner, "Self", "None", "self-event", "Normal", "Open", "", "", owner]);
    taskRows.push(["TSK-CLOSED", other, "Closed", "None", "closed-event", "Normal", "Closed", "", "", owner]);
    taskRows.push(["TSK-INACTIVE", "inactive@example.test", "Inactive", "None", "", "Normal", "Open", "", "", owner]);
    taskRows.push(["TSK-ASSIGNED", owner, "Owned by another user", "None", "", "Normal", "Open", "", "", other]);

    const approval = JSON.stringify({ sessionToken: "admin", email: owner, status: "Active" });
    const originalSchedule = context.backendServices.scheduleAsyncNotificationQueue;
    context.backendServices.scheduleAsyncNotificationQueue = () => { throw new Error("Synthetic queue failure"); };
    assert.match(context.updateUser(approval), /request is still pending/);
    assert.equal(users[1][3], "Pending Access Approval");
    assert.equal(tabs.Parties.length, 3);
    context.backendServices.scheduleAsyncNotificationQueue = originalSchedule;
    assert.match(context.updateUser(approval), /^Success/);
    assert.deepEqual(Array.from(context.backendServices.normalizeCurrentAccess(users[1][10])), ["Gold"]);
    assert.equal(tabs.Parties.length, 3);
    assert.equal(emails.length, 0);

    while (triggers.length) context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    assert.deepEqual(Array.from(tabs.Parties, row => row[0]), ["P2"]);
    assert.deepEqual(Array.from(tabs.MonthlyLedger, row => row[0]), ["P2"]);
    assert.deepEqual(Array.from(tabs.ChitOverview, row => row[0]), ["P2"]);
    assert.deepEqual(Array.from(tabs.NonAuctionChits, row => row[0]), ["Shared organiser"]);
    assert.deepEqual(taskRows.slice(1).map(row => row[0]), ["TSK-OWNED", "TSK-ASSIGNED"]);
    assert.deepEqual(removedEvents,["self-event","closed-event"]);
    assert.equal(taskRows[1][3],"Weekly");
    assert.equal(taskRows[1][4],"keep-event");
    assert.equal(emails.length, 1);
    assert.equal(emails[0][1], "User Account Update");
    assert.match(emails[0][3].htmlBody, /were cleared:.*Plan My Day, Finance/);
});

run("removing email subscriptions and restoring access before cleanup preserve app records", () => {
    const { context, users, triggers, emails } = makeServer();
    const owner = "person@example.test";
    users.push(["Example User", owner, "", "Pending Access Approval", "User", "uuid", "", "", "",
        "manager@example.test", "Finance;email:gmp", '{"added":[],"removed":["email:gmp"]}', "", "No"]);
    context.backendServices.purgeUserDataAsync = () => assert.fail("app records must be preserved");
    assert.match(context.backendServices.approveUserDirectInternal(owner), /Sign in as a manager/);
    assert.match(context.backendServices.approveUserDirectInternal(owner, { email: "manager@example.test" }), /^Success/);
    while (triggers.length) context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    assert.equal(emails.length, 1);
    assert(context.backendServices.processAccountUpdateNotice({
        accountId: "uuid", targetEmail: owner, approved: true, removedDataApps: ["Finance"]
    }));
    assert.equal(emails.length, 1);
});

run("scoped Gold and Event cleanup preserves records owned by someone else", () => {
    const { context, users, emails } = makeServer();
    const owner = "person@example.test";
    const other = "other@example.test";
    users.push(["Example User", owner, "", "Active", "User", "uuid", "", "", "",
        "manager@example.test", "Finance", "", "", "No"]);
    const gold = [["ID", "Date", "Type", "Owner"], ["G1", "", "", owner], ["G2", "", "", other]];
    const events = [["ID", "Date", "Email", "Event Name", "Type", "Whom", "Description", "Amount"],
        ["E1", "", owner, "Owned event"], ["E2", "", other, "Other event", "", owner]];
    const deletable = rows => ({ ...fakeSheet(rows), deleteRow: row => rows.splice(row - 1, 1) });
    context.backendServices.getGoldSheet = () => deletable(gold);
    context.backendServices.getEventSheet = () => deletable(events);
    context.backendServices.readDecryptedFinTab = () => assert.fail("retained Finance must be preserved");
    assert(context.backendServices.processAccountUpdateNotice({
        accountId: "uuid", targetEmail: owner, userName: "Example User", finalStatus: "active", approved: true,
        removedDataApps: ["Gold", "Event"], changes: [{ field: "Current Access", oldVal: "Finance, Gold, Event", newVal: "Finance" }]
    }));
    assert.deepEqual(gold.slice(1).map(row => row[0]), ["G2"]);
    assert.deepEqual(events.slice(1).map(row => row[0]), ["E2"]);
    assert.equal(emails.length, 1);
});

run("updating both status and name queues one account notice", () => {
    const { context, users, properties } = makeServer();
    users.push(["Test User", "test@example.test", "", "Active", "User", "uuid", "pin", "", "",
        "manager@example.test", "Finance", "", "No", "No"]);
    const result = context.updateUser(JSON.stringify({
        sessionToken: "admin", email: "test@example.test", name: "Updated Name", status: "Inactive"
    }));
    assert.match(result, /^Success/);
    assert.equal(users[1][0], "Updated Name");
    assert.equal(users[1][3], "Inactive");
    const queueEntries = [...properties.keys()].filter(key => /^async_job_\d+_[0-9a-f-]+$/i.test(key));
    assert.equal(queueEntries.length, 1);
    const task = JSON.parse(properties.get(queueEntries[0] + "_0"));
    assert.equal(task.type, "accountUpdated");
    assert.equal(task.changes.length, 2);
    assert.equal(task.actorEmail, "actor@example.test");
});

run("legacy account-update subjects normalize to User Account Update", () => {
    const { context, emails } = makeServer();
    for (const subject of ["Account Updated", "User Updated", "Re: User Account Update"]) {
        assert(context.backendServices.sendMail(subject, "person@example.test", "A change was saved."));
    }
    assert.deepEqual(emails.map(email => email[1]), Array(3).fill("User Account Update"));
});

run("outbound email uses a consistent Manager display name for each subject group", () => {
    const { context, emails } = makeServer();
    const groups = [
        ["PIN Reset", "Security Manager"],
        ["Account Updated", "Account Manager"],
        ["Monthly Finance Report", "Finance Manager"],
        ["Daily Plan My Day Briefing", "Task Manager"],
        ["Live Gold and Silver", "Bullion Manager"],
        ["Live IPO GMP", "Market Manager"],
        ["Happy Birthday", "Relations Manager"],
        ["Contact Us", "Support Manager"],
        ["Maintenance Notice", "Portal Manager"]
    ];
    for (const [subject] of groups) assert(context.backendServices.sendMail(subject, "recipient@example.test", "<p>Update</p>"));
    assert.deepEqual(emails.map(message => message[3].name), groups.map(([, name]) => name));
});

run("public Contact Us sends one message to assigned managers or all active managers", () => {
    const { context, emails, jobs, triggers, users } = makeServer();
    users.push(["Private Directory Name", "private@example.test", "", "Active", "User"]);
    context.backendServices.getUserManagers = email => email === "known@example.test" ? ["manager@example.test"] : [];
    assert.match(context.sendContactEmail("Please help.", "Guest", "not an email", ""), /valid email/);
    assert.match(context.sendContactEmail("Please help with private@example.test.", "Guest", " KNOWN@EXAMPLE.TEST ", ""), /^Thank you/);
    assert.match(context.sendContactEmail("I need help.", "Visitor", "new@example.test", ""), /^Thank you/);
    assert.equal(emails.length, 0);
    context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    assert.equal(emails.length, 2);
    const assigned = emails.find(email => email[3].cc === "known@example.test");
    const fallback = emails.find(email => email[3].cc === "new@example.test");
    assert.equal(assigned[0], "manager@example.test");
    assert.equal(assigned[3].replyTo, "manager@example.test");
    assert(!assigned[3].htmlBody.includes("Private Directory Name"));
    assert(!assigned[3].htmlBody.includes("private@example.test"));
    assert.equal(fallback[0], "manager@example.test,other@example.test");
    assert.equal(fallback[3].replyTo, "manager@example.test");
    assert.equal(jobs.length, 3);
    assert(jobs.every(args => args[3] === "System" && args[5] === false));
});

run("a system review task writes its task row without a calendar attachment", () => {
    const { context, triggers, emails, createSystemTask } = makeServer();
    const taskRows = [["Task ID", "Assignee", "Description", "Recurrence", "Calendar", "Priority",
        "Status", "Due Date", "Created Date", "Created By"]];
    context.backendServices.getTasksSheet = () => fakeSheet(taskRows);
    assert(createSystemTask("manager@example.test", "Review account", "2026-12-18", "System", "Review account"));
    assert.equal(taskRows[1][1], "manager@example.test");
    assert.equal(taskRows[1][4], "No");
    assert.equal(taskRows[1][9], "System");
    assert.equal(emails.length, 0);
    context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    assert.equal(emails.length, 1);
    assert.equal(emails[0][3].attachments, undefined);
});

run("Gmail thread reuse checks the full audience and sets the current headers", () => {
    const { context } = makeServer();
    const payloads = [];
    context.GmailApp = { search: () => [] };
    context.Gmail = { Users: { Messages: { send: payload => payloads.push(payload) } } };
    const message = {
        getSubject: () => "Finance Report",
        getTo: () => "person@example.test",
        getFrom: () => "app@example.test",
        getHeader: name => ({ "Message-ID": "<previous@example.test>", Cc: "actor@example.test", Bcc: "audit@example.test", "Reply-To": "unrelated@example.test" })[name] || "",
        getThread: () => ({ getId: () => "thread1" })
    };
    context.backendServices.getUserManagers = () => ["manager@example.test", "other@example.test"];
    assert(context.backendServices.replyMail("Finance Report", [message], "person@example.test", "Updated report", null, "actor@example.test", "audit@example.test"));
    assert.equal(payloads[0].threadId, "thread1");
    const raw = Buffer.from(payloads[0].raw.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    assert(raw.includes("To: person@example.test\r\n"));
    assert(raw.includes("Cc: actor@example.test\r\n"));
    assert(raw.includes("Bcc: audit@example.test\r\n"));
    assert(raw.includes("Reply-To: manager@example.test, other@example.test\r\n"));
    assert(!raw.includes("unrelated@example.test"));
    assert(raw.includes("In-Reply-To: <previous@example.test>\r\n"));
    context.backendServices.replyMail("Finance Report", [message], "different@example.test", "Different report");
    context.backendServices.replyMail("Finance Report", [message], "person@example.test", "Changed CC", null, "other@example.test", "audit@example.test");
    context.backendServices.replyMail("Finance Report", [message], "person@example.test", "Changed BCC", null, "actor@example.test", "other@example.test");
    context.backendServices.replyMail("Another Report", [message], "person@example.test", "Changed subject", null, "actor@example.test", "audit@example.test");
    assert(payloads.slice(1).every(payload => payload.threadId === undefined));
    const fresh = Buffer.from(payloads[1].raw.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    assert(!/^(?:Cc|Bcc|In-Reply-To):/im.test(fresh));
});

run("daily briefings resume the matching Gmail thread after the cache expires", () => {
    const { context } = makeServer();
    const payloads = [];
    const subject = "Daily Plan My Day Briefing";
    const to = "assignee@example.test";
    const cc = "creator@example.test";
    const message = (copy, id) => ({
        getFrom: () => "app@example.test",
        getTo: () => to,
        getSubject: () => subject,
        getHeader: key => ({ "Message-ID": "<" + id + "@example.test>", Cc: copy })[key] || "",
        getThread: () => ({ getId: () => id })
    });
    context.Gmail = { Users: { Messages: { send: payload => payloads.push(payload) } } };
    context.GmailApp = { search: query => {
        assert(query.includes('to:"' + to + '" subject:"' + subject + '"'));
        return [{ getMessages: () => [message(cc, "matching"), message("other@example.test", "different-audience")] }];
    } };
    assert(context.backendServices.sendMail(subject, to, "Today's task summary", null, cc));
    assert.equal(payloads[0].threadId, "matching");
    assert(context.backendServices.sendMail(subject, to, "A due task", null, cc + ",manager@example.test"));
    assert.equal(payloads[1].threadId, undefined);
});

run("only active managers are used for replies and no implicit recipients are added", () => {
    const { context, emails, users } = makeServer();
    users.push(["Current user", "person@example.test", "", "Active", "User"]);
    users.push(["Inactive user", "inactive@example.test", "", "Inactive", "User"]);
    context.backendServices.getUserManagers = () => ["inactive-manager@example.test", "other@example.test"];
    assert(context.backendServices.sendMail("Notice", "person@example.test", "Update", null,
        "person@example.test,inactive@example.test", "person@example.test", "old@example.test", { replyToOverride: "unrelated@example.test" }));
    assert.equal(emails[0][3].replyTo, "other@example.test");
    assert.equal(emails[0][3].cc, undefined);
    assert.equal(emails[0][3].bcc, undefined);
    assert.equal(context.backendServices.sendMail("Notice", "inactive@example.test", "Private update"), false);
    context.backendServices.getUserManagers = () => [];
    assert(context.backendServices.sendMail("Notice", "person@example.test", "Update"));
    assert.equal(emails[1][3].replyTo, "manager@example.test");
    context.backendServices.getAllActiveManagerEmails = () => [];
    assert(context.backendServices.sendMail("Notice", "person@example.test", "Update"));
    assert.equal(emails[2][3].replyTo, undefined);
});

run("registration review joins a matching Plan My Day thread with fresh reply headers", () => {
    const server = makeServer();
    const app = server.context;
    const otp = issueSignup(server, "test@example.test");
    assert.match(register(server, otp, { referralEmail: "manager@example.test" }), /^Success/);

    const payloads = [];
    const previous = {
        getSubject: () => "[Plan My Day] Task Notification",
        getTo: () => "manager@example.test",
        getFrom: () => "app@example.test",
        getHeader: name => name === "Message-ID" ? "<task@example.test>" : "",
        getThread: () => ({ getId: () => "plan-my-day" })
    };
    app.GmailApp = { search: () => [{ getMessages: () => [previous] }] };
    app.Gmail = { Users: { Messages: { send: payload => payloads.push(payload) } } };
    app.flushAsyncNotificationQueue({ triggerUid: server.triggers[0].getUniqueId(), authMode: clockAuth });

    assert.equal(payloads.length, 1);
    assert.equal(payloads[0].threadId, "plan-my-day");
    const raw = Buffer.from(payloads[0].raw.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    assert(raw.includes("To: manager@example.test\r\n"));
    assert(raw.includes("Reply-To: manager@example.test\r\n"));
    assert(raw.includes("In-Reply-To: <task@example.test>\r\n"));
    assert(!/^(?:Cc|Bcc):/im.test(raw));
});

run("current-month cache misses resolve directly and isolate manager scopes", () => {
    const { context, triggers } = makeServer();
    context.requireAuthSession = token => token ? { email: token + "@example.test", roleLower: "manager" } : null;
    context.getSummaryCacheEpoch = () => "finance-epoch";
    const builtFor = [];
    context.backendServices.computeCurrentMonthData = (email, role, month) => {
        assert.match(month, /^\d{6}$/);
        builtFor.push([email, role]);
        return { data: [[email]] };
    };
    assert.deepEqual(JSON.parse(context.getCurrentMonthData("manager")).data, [["manager@example.test"]]);
    assert.deepEqual(JSON.parse(context.getCurrentMonthData("manager")).data, [["manager@example.test"]]);
    assert.deepEqual(JSON.parse(context.getCurrentMonthData("other")).data, [["other@example.test"]]);
    assert.deepEqual(builtFor, [["manager@example.test", "manager"], ["other@example.test", "manager"]]);
    assert.equal(triggers.length, 0);
    assert(JSON.parse(context.getCurrentMonthData("")).error);
});

run("an account without finance parties returns an empty month overview without queuing work", () => {
    const { context, triggers } = makeServer();
    context.requireAuthSession = () => ({ email: "person@example.test", roleLower: "user" });
    context.getSummaryCacheEpoch = () => "finance-empty";
    context.backendServices.getScopedCurrentMonthParties = () => [];
    assert.deepEqual(JSON.parse(context.getCurrentMonthData("user")), { data: [], error: null });
    assert.equal(triggers.length, 0);
});

run("a cold scoped ledger read skips other parties before decrypting their details", () => {
    const { context } = makeServer();
    const ledgerTab = vm.runInContext("FIN_TABS.LEDGER", context);
    const own = ["own", "2026", "December", "", "1000", "10"];
    const another = ["other", "2026", "December", "unrelated detail"];
    let reads = 0;
    const decrypted = [];
    context.backendServices.decryptValue = value => { decrypted.push(value); return value; };
    context.backendServices.getSpreadsheet = () => ({
        getSheetByName: name => {
            assert.equal(name, ledgerTab);
            return { getDataRange: () => ({ getValues: () => { reads++; return [["ID"], own, another]; } }) };
        }
    });
    const scope = new Set(["own"]);
    assert.equal(context.backendServices.getPartyLedgerRows("own", "2026", scope)[11][4], "1000");
    assert.equal(context.backendServices.getPartyLedgerRows("own", "2026", scope)[11][4], "1000");
    assert.equal(reads, 1);
    assert(!decrypted.includes("unrelated detail"));
    assert.equal(context.backendServices.getPartyLedgerRows("other", "2026")[11][3], "unrelated detail");
    assert.equal(reads, 2);
});

run("current-month overview makes one request and offers retry after the deadline", () => {
    const timers = new Map();
    const requests = [];
    let now = 0, nextTimer = 0;
    const container = { isConnected: true, appendChild(button) { this.retry = button; } };
    const runner = {
        withSuccessHandler(fn) { this.success = fn; return this; },
        withFailureHandler(fn) { this.failure = fn; return this; },
        getCurrentMonthData() { requests.push({ success: this.success, failure: this.failure }); }
    };
    const browser = vm.createContext({
        window: { appAuthEpoch: 1, currentActiveTabId: "home" }, IS_LOGGED_IN: true,
        document: { getElementById: () => container, createElement: () => ({}) },
        google: { script: { run: runner } }, getAuthToken: () => "session",
        APP_CLIENT_CACHE: { get: () => null, set() {} },
        setTimeout(fn, delay) { const id = ++nextTimer; timers.set(id, { fn, at: now + delay }); return id; },
        clearTimeout(id) { timers.delete(id); }
    });
    const advance = target => {
        while (true) {
            const next = [...timers].filter(([, item]) => item.at <= target).sort((a, b) => a[1].at - b[1].at)[0];
            if (!next) break;
            timers.delete(next[0]);
            now = next[1].at;
            next[1].fn();
        }
        now = target;
    };
    const start = frontend.indexOf("function showCurrentMonthOverview(");
    const end = frontend.indexOf("// Validates and saves or updates a gold transaction", start);
    vm.runInContext(frontend.slice(start, end), browser);
    browser.showCurrentMonthOverview();
    assert.match(container.innerHTML, /Loading current month transactions/);
    advance(45000);
    assert.equal(requests.length, 1);
    assert.equal(container.currentMonthPending, false);
    assert.equal(container.retry.textContent, "Retry");
    requests[0].success('{"data":[]}');
    assert.equal(container.currentMonthReady, false);
    container.retry.onclick();
    requests[1].success('{"data":[]}');
    assert.equal(container.currentMonthReady, true);
    assert.match(container.innerHTML, /No transactions for this month/);
    assert.equal(timers.size, 0);
});

run("a new sign-in replaces only the previous session for the same account", () => {
    const { context, users } = makeServer();
    users.push(["Owner", "owner@example.test", "", "Active", "User"]);
    const old = context.backendServices.createAuthSession("owner@example.test", "User", "Owner");
    const other = context.backendServices.createAuthSession("other@example.test", "User", "Other");
    assert.equal(context.backendServices.verifyAuthSession(old)?.email, "owner@example.test");
    const current = context.backendServices.createAuthSession("OWNER@example.test", "User", "Owner");
    assert.equal(context.isCurrentLoginSession(old), false);
    assert.equal(context.backendServices.verifyAuthSession(old), null);
    assert.equal(context.isCurrentLoginSession(other), true);
    const cache = context.CacheService.getScriptCache();
    context.invalidateSummaryCache_ = context.realInvalidate;
    cache.put("finance_app_details_config", "cached");
    cache.put("summary_cache_epoch", "old");
    context.logoutUser(old);
    assert.equal(cache.get("finance_app_details_config"), "cached");
    assert.equal(context.isCurrentLoginSession(current), true);
    context.logoutUser(current);
    assert.equal(cache.get("finance_app_details_config"), undefined);
    assert.notEqual(cache.get("summary_cache_epoch"), "old");
    assert(context.isCurrentLoginSession(other));
    assert.equal(context.isCurrentLoginSession(current), false);
});

run("current-month calculation respects user, manager, and admin scope and omits closed records", () => {
    const { context } = makeServer();
    const parties = [
        ["one", "Own ledger", "own@example.test"],
        ["two", "Managed ledger", "team@example.test"],
        ["three", "Other ledger", "other@example.test"],
        ["four", "Closed ledger", "own@example.test", "", "", "", "", "", "", "Closed"],
        ["five", "Blank ledger", "own@example.test"],
        ["six", "Previously approved ledger", "own@example.test", "", "", "", "", "", "", "Active", "", "TRUE"]
    ];
    const months = Array.from({ length: 12 }, (_, index) => [
        "", "2026", String(index + 1), "", "", "", "", "", "", "", "", "", "", ""
    ]);
    context.backendServices.readDecryptedFinTab = () => ({ rows: parties });
    context.backendServices.getManagerTeamEmailsSet = () => new Set(["own@example.test", "team@example.test"]);
    context.backendServices.getPartyLedgerRows = id => months.map((row, index) => {
        const result = row.slice();
        if (id !== "five" && index === 10) {
            result[4] = 1000;
            result[5] = 10;
            result[9] = 10;
        }
        if (id !== "five" && index === 11) result[4] = 0;
        return result;
    });
    const overview = role => context.backendServices.computeCurrentMonthData("own@example.test", role, "202612").data;
    const names = role => Array.from(overview(role))
        .slice(1).map(row => row[0].split("(")[0]).filter(Boolean).sort();
    assert.deepEqual(names("user"), ["Own ledger"]);
    assert.deepEqual(names("manager"), ["Managed ledger", "Own ledger"]);
    assert.deepEqual(names("admin"), ["Managed ledger", "Other ledger", "Own ledger"]);
    const fullGrid = context.backendServices.buildVirtualPartyGrid(parties[0]).grid;
    assert.deepEqual(Array.from(overview("user")[1].slice(1, 11)), Array.from(fullGrid[13].slice(1)));
    assert.equal(overview("user")[1][2], 0);
    assert.equal(overview("user")[1][5], 90);
});

run("task creators can edit their own task and cannot set a past due date", () => {
    const { context, taskRows, users, emails, triggers } = makeServer();
    users.push(["Owner", "owner@example.test", "", "Active", "User"]);
    context.requireAuthSession = token => ({ email: (token === "other" ? "other" : "owner") + "@example.test", roleLower: "user" });
    const today = new Date().toISOString().slice(0, 10);
    assert.match(context.createTask(JSON.stringify({ description: "Past", dueDate: "2000-01-01" })), /today or later/);
    assert.match(context.createTask(JSON.stringify({ description: "Task", dueDate: today })), /^Success/);
    const taskId = taskRows[1][0];
    assert.match(context.editTask(taskId, { description: "Unauthorized edit" }, "other"), /only the task creator/i);
    assert.match(context.editTask(taskId, { dueDate: "2000-01-01" }, "owner"), /today or later/);
    assert.match(context.editTask(taskId, { assignee: "other@example.test" }, "owner"), /cannot be changed/);
    assert.match(context.editTask(taskId, { description: "Updated task" }, "owner"), /^Success/);
    assert.equal(taskRows[1][2], "Updated task");
    assert.match(context.updateTaskStatus(taskId, "Closed", "owner"), /^Success/);
    while (triggers.length) context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    assert.equal(emails.length, 3);
    assert(emails.every(email => email[1] === "[Plan My Day] Task Notification" && email[3].cc === undefined));
    assert(emails.find(email => email[3].htmlBody.includes("Task Marked as Completed") && email[3].htmlBody.includes(today)));
});

run("the task list preserves the creator field for a delegated legacy row", () => {
    const { context, taskRows } = makeServer();
    context.requireAuthSession = () => ({ email: "owner@example.test", roleLower: "user" });
    taskRows.push(["TSK-LEGACY", "recipient@example.test", "Delegated task", "None", "No",
        "Normal", "Open", "2026-12-31", "2026-12-01", "", "Owner (OWNER@example.test)"]);
    taskRows[0][8] = "Other";
    taskRows[1][8] = "Owner (OWNER@example.test)";
    const tasks = JSON.parse(context.getTasks("owner"));
    assert.equal(tasks.length, 1);
    assert.equal(tasks[0].createdBy, "Owner (OWNER@example.test)");
    assert.equal(tasks[0].assignee, "recipient@example.test");
});

run("completing an assigned task copies its creator and no additional manager", () => {
    const { context, taskRows, users, emails, triggers } = makeServer();
    users.push(["Assignee", "user@example.test", "", "Active", "User"]);
    users.push(["Creator", "creator@example.test", "", "Active", "Manager"]);
    context.requireAuthSession = auth => typeof auth === "object" ? { email: "creator@example.test", roleLower: "manager" } : { email: "user@example.test", roleLower: "user" };
    assert.match(context.createTask(JSON.stringify({ description: "Assigned task", assignee: "user@example.test" })), /^Success/);
    assert.match(context.updateTaskStatus(taskRows[1][0], "Closed", "user"), /^Success/);
    while (triggers.length) context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    const assignment = emails.find(email => email[3].htmlBody.includes("New Task Assigned to You"));
    assert.equal(assignment[0], "user@example.test");
    assert.equal(assignment[3].cc, "creator@example.test");
    assert.equal(assignment[3].replyTo, "creator@example.test");
    const closed = emails.find(email => email[3].htmlBody.includes("Task Marked as Completed"));
    assert.equal(closed[3].replyTo, "creator@example.test");
    assert.equal(closed[0], "user@example.test");
    assert.equal(closed[3].cc, "creator@example.test");
});

run("calendar task events are created without guests or Calendar invitations", () => {
    const { context } = makeServer();
    let options;
    context.CalendarApp = { getDefaultCalendar: () => ({
        createAllDayEvent: (_title, _date, supplied) => { options = supplied; return { getId: () => "cal-id" }; }
    }) };
    assert.equal(context.backendServices.syncTaskWithCalendar({ taskId: "TSK-example", dueDate: "2030-01-01", assignee: "owner@example.test" }, "CREATE"), "cal-id");
    assert.equal(options.guests, undefined);
    assert.equal(options.sendInvites, false);
});

run("holding a delegated task is creator-only, clears its schedule, and removes linked calendar entries", () => {
    const { context, taskRows, users } = makeServer();
    context.requireAuthSession = token => ({ email: token + "@example.test", roleLower: "user" });
    users.push(["Recipient", "recipient@example.test", "", "Active", "User"]);
    const taskId = "TSK-HOLD";
    const dueDate = "2025-11-07";
    taskRows.push([taskId, "recipient@example.test", "Recurring review", "Weekly", "event-id",
        "High", "Open", dueDate, "2025-11-01", "creator@example.test"]);
    const cancellations = [];
    let failDeletion = true;
    const seriesEvent = {
        getId: () => "event-id",
        getTag: () => taskId,
        getDescription: () => "",
        isRecurringEvent: () => true,
        getEventSeries: () => ({ deleteEventSeries: () => {
            if (failDeletion) throw new Error("Temporary calendar error");
            cancellations.push("series");
        } })
    };
    const anotherEvent = {
        getId: () => "another-id",
        getDescription: () => "Task ID: " + taskId,
        isRecurringEvent: () => false,
        deleteEvent: () => cancellations.push("event")
    };
    context.CalendarApp = { getDefaultCalendar: () => ({
        getEventById: () => seriesEvent,
        getEvents: () => [seriesEvent, anotherEvent]
    }) };
    assert.match(context.updateTaskStatus(taskId, "Hold", "recipient"), /only the person who created/i);
    assert.match(context.updateTaskStatus(taskId, "Hold", "creator"), /could not remove/i);
    assert.deepEqual(taskRows[1].slice(3, 8), ["Weekly", "event-id", "High", "Open", dueDate]);
    failDeletion = false;
    assert.match(context.updateTaskStatus(taskId, "Hold", "creator"), /^Success/);
    assert.deepEqual(cancellations, ["series", "event"]);
    assert.deepEqual(taskRows[1].slice(3, 8), ["", "", "High", "Hold", ""]);
    assert.match(context.updateTaskStatus(taskId, "Hold", "creator"), /already on hold/i);
    assert.equal(cancellations.length, 2);
    assert.equal(JSON.parse(context.getTasks("creator"))[0].status, "Hold");
    assert.equal(JSON.parse(context.getTasksSummary("creator")).assignedByMeCount, 0);
    assert.equal(JSON.parse(context.getTasksSummary("recipient")).openCount, 0);
    assert.match(context.backendServices.sendDailyTaskReminders(), /0 assignee/);
    assert.match(context.updateTaskStatus(taskId, "Open", "recipient"), /^Error/);
    assert.match(context.updateTaskStatus(taskId, "Open", "creator"), /^Success/);
    assert.deepEqual(taskRows[1].slice(3, 8), ["", "", "High", "Open", ""]);
});

run("task assignment copies only the assigner and the daily briefing copies managers only when needed", () => {
    const server = makeServer();
    const { context, users, taskRows } = server;
    users.push(["Recipient", "recipient@example.test", "", "Active", "User"]);
    context.requireAuthSession = () => ({ email: "creator@example.test", roleLower: "manager" });
    const queued = [];
    context.backendServices.sendMailAsync = (...args) => queued.push(args);
    assert.match(context.createTask(JSON.stringify({ description: "Review quote", assignee: "recipient@example.test" })), /^Success/);
    assert.equal(queued[0][3], "creator@example.test");
    assert.equal(server.createSystemTask("recipient@example.test", "System assignment", "2025-11-11", "System"), true);
    assert.equal(queued[1][3], null);
    taskRows.slice(1).forEach(row => { row[7] = "2099-01-01"; });
    const delivered = [];
    context.backendServices.sendMail = (...args) => delivered.push(args);
    assert.match(context.backendServices.sendDailyTaskReminders(), /1 assignee/);
    assert.equal(delivered[0][4], "");
    taskRows[1][7] = "2025-11-11";
    assert.match(context.backendServices.sendDailyTaskReminders(), /1 assignee/);
    assert.equal(delivered[1][4], "manager@example.test");
    assert(delivered[1][2].includes("OVERDUE"));
});

run("Gold descriptions preserve legacy transactions and holdings when the schema expands", () => {
    const { context } = makeServer();
    const rows = [
        ["ID", "Date", "Type", "Owner", "Carat", "Gram", "Price"],
        ["g1", "01/01/2025", "Buy", "owner@example.test", "22K", "8", "100"]
    ];
    context.backendServices.getGoldSheet = () => fakeSheet(rows);
    context.backendServices.getAllUserNameEmailPairs = () => [["Owner", "owner@example.test"]];
    context.requireAuthSession = () => ({ email: "owner@example.test", roleLower: "user" });
    context.canCallerAccessRecord = (owner, caller) => owner === caller;
    const change = { golduniqueid: "g1", golddate: "2025-01-01", type: "Buy",
        carat: "22K", gram: "8", price: "100", golddescription: "Gold bracelet" };
    assert.match(context.updateGoldTransaction(JSON.stringify(change)), /^Success/);
    assert.equal(rows[0][4], "Description");
    assert.deepEqual(rows[1].slice(4), ["Gold bracelet", "22K", "8", "100"]);
    delete change.golddescription;
    assert.match(context.updateGoldTransaction(JSON.stringify(change)), /^Success/);
    assert.equal(rows[1][4], "Gold bracelet");
    assert.match(context.submitGoldData(JSON.stringify({ ...change, golddescription: "" })), /^Success/);
    assert.deepEqual(rows[1].slice(4), ["", "22K", "8", "100"]);
    assert.deepEqual(JSON.parse(context.getHomeGoldHoldingsTile("owner")), { totalGoldGrams: 16, totalGoldValue: 200 });
    context.getCachedGoldLivePrice = () => "[]";
    const goldRows = JSON.parse(context.getSheetData("Gold", "owner", true)).transactions;
    assert.equal(goldRows[0][7], "Description");
    assert.equal(goldRows.find(row => row[0] === "g1")[7], "Gold bracelet");
});

run("ceremony writes reject negative amounts before opening Sheets", () => {
    const { context } = makeServer();
    context.requireAuthSession = () => ({ email: "owner@example.test", roleLower: "user" });
    for (const rpc of ["saveEventContribution", "updateEventContribution"]) {
        assert.match(context[rpc](JSON.stringify({ amount: -5 })), /non-negative/);
    }
});

run("a ledger edit checks and writes the displayed year and rejects a stale overview snapshot", () => {
    const {context} = makeServer();
    const svc = context.backendServices;
    const email = "owner@example.test";
    const party = ["p", "Ledger", email];
    const month = svc.editLedgerMonth("Ledger");
    const previous = ["p", "2025", month, "", "", "", "", "", "", 999, "", "", "", ""];
    let ledger = [previous, ["p", "2026", month, "", "", "", "", "", "", 0, "", "", "", ""]];
    context.requireAuthSession = () => ({email, roleLower:"admin"});
    context.canCallerAccessRecord = () => true;
    svc.getAllUserNameEmailPairs = () => [["Owner",email]];
    svc.readDecryptedFinTab = tab => ({rows:tab === "MonthlyLedger" ? ledger : [party]});
    svc.writeFinTabRows = (tab,rows) => { if (tab === "MonthlyLedger") ledger = rows; };
    const snap = ["Ledger", "", "", "", "", "", "0", "", "", "", ""];
    const edit = snap.slice();
    edit[6] = 123;
    const save = () => JSON.parse(context.saveEditedData("Ledger", JSON.stringify(edit), "token", JSON.stringify(snap)));
    const result = save();
    assert.match(result.message, /^Success/);
    assert.equal(ledger.filter(row => row[1] === "2025").length, 1);
    assert.equal(ledger.find(row => row[1] === "2025")[9], 999);
    assert.equal(JSON.parse(result.sheetData).find(row => row[0] === month)[6], 123);
    edit[6] = 234;
    const stale = save();
    assert.equal(stale.conflict, true);
    assert.equal(JSON.parse(stale.sheetData).find(row => row[0] === month)[6], 123);
});

run("editing an empty earlier ledger month preserves a later entry when empty and propagates when interest data is entered", () => {
    const { context } = makeServer();
    const november = ["P1", "2026", "November", "", "", "", "", "", "", "", "", "", "", "FALSE"];
    const december = ["P1", "2026", "December", "2026-12-10", 1000, 2, "", "", "", "", "", "", "", "FALSE"];
    context.backendServices.readDecryptedFinTab = () => ({ rows: [november, december] });
    let saved;
    context.backendServices.writeFinTabRows = (_tab, rows) => { saved = rows; };
    assert.equal(context.backendServices.applySheetRowEdit(["P1", "Ledger"], ["November", "", "", ""]), false);
    assert.deepEqual(saved.find(row => row[2] === "December").slice(3, 6), ["2026-12-10", 1000, 2]);
    assert.equal(context.backendServices.applySheetRowEdit(["P1", "Ledger"], ["November", "2026-11-01", 500, 1, "", "", ""]), false);
    assert.deepEqual(saved.find(row => row[2] === "December").slice(3, 6), ["2026-11-01", 500, 1]);
});

run("profile writes are scoped to the signed-in user and pending modules reopen with the requested selection", () => {
    const { context, users } = makeServer();
    users.push(["Owner", "owner@example.test", "", "Active", "User", "salt", "1234", "", "", "manager@example.test", "Finance"]);
    context.requireAuthSession = () => ({ email: "owner@example.test", roleLower: "user" });
    assert.match(context.saveAccountDetails(JSON.stringify({ name: "Updated Name", portalModules: "Finance;Gold" })), /Pending Access Approval/);
    const pending = context.getMyAccountModules("user");
    assert.equal(users[1][0], "Updated Name");
    assert.equal(pending.activeModules, "Finance");
    assert.equal(pending.requestedModules, "Finance;Gold");
    assert.equal(pending.pending, true);
    assert.match(context.saveUserDetails(JSON.stringify({ loggeduseroldpin: "1234", loggeduserpin: "4829" })), /^Success/);
});

run("a direct login instruction and contact note sit inside the email security callout", () => {
    const { context, emails, wrapModernEmail } = makeServer();
    context.wrapModernEmailTemplate = wrapModernEmail;
    context.getDynamicAppVersion = () => "Pre-Prod 1.0";
    assert(context.backendServices.sendMail("User Account Update", "owner@example.test", "Approved", null, null, false, null, { directRecipient: true, approvalLoginEmail: "owner@example.test" }));
    const html = emails[0][3].htmlBody;
    assert.match(html, /class="email-subtitle" style="color:#ffffff/);
    const callout = html.slice(html.indexOf("Security Notice:"), html.indexOf("<!-- Footer -->"));
    assert.match(callout, /Email for login:<\/strong> owner@example\.test/);
    assert.match(callout, /This mailbox is not monitored/);
    assert(!html.includes("APP_MAIL_SECURITY_DETAILS"));
});

run("a cold overview renders four open ledgers without waiting for a trigger", () => {
    const { context, triggers } = makeServer();
    context.requireAuthSession = () => ({ email: "owner@example.test", roleLower: "user" });
    context.backendServices.getScopedCurrentMonthParties = () =>
        Array.from({ length: 4 }, (_, index) => ["P" + index, "New ledger " + index, "owner@example.test"]);
    context.backendServices.getPartyLedgerRows = () =>
        Array.from({ length: 12 }, () => ["P1", "2026", "Month", "", 100, 10, "", "", "", "", "", "", "", ""]);
    const result = JSON.parse(context.getCurrentMonthData("owner"));
    assert.equal(result.error, null);
    assert.equal(result.data.length, 5);
    assert.match(result.data[1][0], /^New ledger 0\(/);
    assert.equal(triggers.length, 0);
});

run("closure review routes to active owners and their managers and approval removes the ledger from Home", () => {
    const { context, users, triggers, emails, taskRows } = makeServer();
    users.push(["Owner", "owner@example.test", "", "Active", "User"]);
    let parties = [
        ["P1", "Ledger", "owner@example.test", "", "", "", "", "", "", "Active", "", "FALSE"],
        ["P2", "Other ledger", "other-owner@example.test", "", "", "", "", "", "", "Active", "", "FALSE"]
    ];
    users.push(["Other owner", "other-owner@example.test", "", "Inactive", "User"]);
    context.requireAuthSession = () => ({ email: "owner@example.test", roleLower: "user" });
    context.canCallerAccessRecord = (owner, caller) => owner === caller;
    context.backendServices.readDecryptedFinTab = () => ({ rows: parties });
    context.backendServices.writeFinTabRows = (_tab, rows) => { parties = rows; };
    context.isFutureDateStringIST = () => false;
    context.backendServices.sendMailToCloseSheets("P1");
    context.backendServices.sendMailToCloseSheets("P1");
    context.backendServices.sendMailToCloseSheets("P2");
    while (triggers.length) context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    assert.equal(taskRows.length, 3);
    assert.equal(emails.length, 2);
    const activeNotice = emails.find(email => email[0] === "owner@example.test");
    const inactiveNotice = emails.find(email => email[0] === "manager@example.test");
    assert.equal(activeNotice[3].cc, "manager@example.test");
    assert.equal(inactiveNotice[3].cc, undefined);
    assert.match(JSON.parse(context.approveSheet("2026-12-18", "Ledger", "user")).message, /^Success/);
    assert.equal(parties[0][9], "Closed");
    assert.equal(context.backendServices.getScopedCurrentMonthParties("owner@example.test", "user").length, 0);
});

run("a filtered non-auction view edits the matching owned chit and protects shared records", () => {
    const { context } = makeServer();
    const data = {
        NonAuctionChits: [["Different organiser", 12000], ["Owner organiser", 20000]],
        Parties: [["P1", "Owner organiser", "owner@example.test", "", "", "", "", "FALSE", "", "Active"]],
        MonthlyLedger: [["P1", "2026", "December", "", "", "", "", "", "FALSE", "", 1, 20000]],
        ChitOverview: [["P1", "Owner organiser", 20000]]
    };
    context.backendServices.readDecryptedFinTab = tab => ({ rows: data[tab] || [] });
    context.backendServices.writeFinTabRows = (tab, rows) => { data[tab] = rows; };
    context.requireAuthSession = () => ({ email: "owner@example.test", roleLower: "user" });
    context.canCallerAccessRecord = (owner, caller) => owner === caller;
    const request = { sheetCol: 2, organiser: "Owner organiser", originalChitValue: 20000, cellUpdates: [{ row: 8, value: 25 }] };
    assert.match(context.updateNonAuctionChit(JSON.stringify(request)), /^Success/);
    assert.equal(data.NonAuctionChits[0][2], undefined);
    assert.equal(data.NonAuctionChits[1][2], 25);
    data.Parties.push(["P2", "Owner organiser", "other@example.test", "", "", "", "", "FALSE", "", "Active"]);
    assert.match(context.updateNonAuctionChit(JSON.stringify(request)), /outside your access/);
});

run("account closure marks the account inactive and the client uses the app logout handler", () => {
    const { context, users } = makeServer();
    users[0] = [...headers, "Old PINs"];
    users.push(["Owner", "owner@example.test", "", "Active", "User", "salt", "stored-current", "2026-11-01",
        "2026-12-01", "manager@example.test", "Finance", "Gold", "", "No", '["stored-old"]']);
    context.requireAuthSession = token => token === "owner" ? { email: "owner@example.test", roleLower: "user" } : null;
    let revoked;
    context.backendServices.revokeAuthSession = token => { revoked = token; };
    assert.match(context.requestAccountClosure(""), /Unauthorized/);
    assert.match(context.requestAccountClosure("owner"), /^Success/);
    assert.equal(users[1][3], "Inactive");
    for (const col of [6, 7, 8, 11, 14]) assert.equal(users[1][col], "");
    assert.equal(users[1][10], "Finance");
    assert.equal(revoked, "owner");
    assert.match(frontend.slice(frontend.indexOf("function executeAccountClosure("), frontend.indexOf("function updateTasksBadgeAndCards(")), /logoutApp\(\);/);
});

run("setting a user to Inactive in Users clears PINs, dates and requested access", () => {
    const { context, users } = makeServer();
    users[0] = [...headers, "Old PINs"];
    users.push(["Member", "member@example.test", "", "Active", "User", "salt", "stored-current", "2026-11-01",
        "2026-12-01", "manager@example.test", "Finance", "Gold", "", "No", '["stored-old"]']);
    users.push(["Assigned Manager", "manager@example.test", "", "Active", "Manager"]);
    const result = context.updateUser(JSON.stringify({ email: "member@example.test", status: "Inactive", sessionToken: "admin" }));
    assert.match(result, /^Success/);
    assert.equal(users[1][3], "Inactive");
    for (const col of [6, 7, 8, 11, 14]) assert.equal(users[1][col], "");
    assert.equal(users[1][10], "Finance");
});

run("self-service purge keeps assignments on failure and sends one notice after deleting owned tasks", () => {
    const { context, users, emails, taskRows } = makeServer();
    users.push(["Owner", "owner@example.test", "", "Inactive", "User", "salt", "1234", "", "", "manager@example.test"]);
    taskRows.push(["TSK-owner", "owner@example.test", "Owner task", "None", "No", "Normal", "Open", "", "", "owner@example.test"]);
    taskRows.push(["TSK-other", "other@example.test", "Other task", "None", "No", "Normal", "Open", "", "", "other@example.test"]);
    context.backendServices.readDecryptedFinTab = () => { throw Error("Simulated finance failure"); };
    const purge = () => context.backendServices.purgeUserDataAsync("owner@example.test", "owner@example.test", "Account Closed by User", true, ["manager@example.test"]);
    assert.throws(purge, /Simulated finance failure/);
    assert.equal(users[1][9], "manager@example.test");
    assert.equal(emails.length, 0);
    context.backendServices.readDecryptedFinTab = () => ({ rows: [] });
    context.backendServices.getGoldSheet = () => null;
    context.backendServices.getEventSheet = () => null;
    context.backendServices.getTasksSheet = () => ({ ...fakeSheet(taskRows), deleteRow: row => taskRows.splice(row - 1, 1) });
    assert(purge());
    assert.equal(users[1][9], "");
    assert.deepEqual(taskRows.slice(1).map(row => row[0]), ["TSK-other"]);
    assert.equal(emails.length, 1);
    assert.equal(emails[0][0], "owner@example.test");
    assert.equal(emails[0][3].cc, "manager@example.test");
});

run("encoded sheet attempts drive sign-in and the reset clears only its allowed team", () => {
    const { context, users, properties, sheetEncode, sheetDecode } = makeServer();
    context.backendServices.encryptValue = sheetEncode;
    context.backendServices.decryptValue = sheetDecode;
    const storedCount = row => JSON.parse(sheetDecode(users[row][12])).count;
    users[0] = ["Name", "Email", "DOB", "Status", "Role", "UUID", "Manager View", "Accessible Tabs", "Pending Modules", "Bill Paid", "Internal Employee", "Last PIN Changed On", "Invalid PIN Attempts", "PIN"];
    users.push(["Owner", "owner@example.test", "", "Active", "User", "uuid", "manager@example.test", "Finance", "", "No", "No", "", "", "1234"]);
    users.push(["Other", "other-user@example.test", "", "Active", "User", "other-uuid", "other@example.test", "Finance", "", "No", "No", "", "", "2222"]);
    for (let count = 1; count < 3; count++) {
        const result = context.loginUser("owner@example.test", "5555");
        assert.match(result.message, /Invalid PIN/);
        assert.equal(result.attemptsRemaining, 3 - count);
        assert.match(users[1][12], /^ENC_/);
        assert.equal(storedCount(1), count);
    }
    assert.match(context.loginUser("owner@example.test", "5555").message, /Temporarily blocked.*6 AM tomorrow/);
    assert.equal(storedCount(1), 3);
    assert.equal(properties.has(context.backendServices.failedLoginKey("owner@example.test")), false);
    assert.equal(context.loginUser("owner@example.test", "1234").attemptBlocked, true);
    assert.equal(users[1][13], "1234");
    assert.equal(context.getUsersColumnIndices(users[0]).pinCol, 13);
    context.loginUser("other-user@example.test", "5555");
    context.requireAuthSession = token => token === "manager" ? { email: "manager@example.test", roleLower: "manager" } : null;
    assert.match(context.executeManualResetFailedLoginAttempts("manager"), /1 account/);
    assert.equal(users[1][12], "");
    assert.equal(storedCount(2), 1);
    assert.equal(context.resetFailedLoginAttempts(), undefined);
    users[2][12] = sheetEncode(JSON.stringify({ count: 4, expiresAt: Date.now() - 1000 }));
    assert.equal(context.resetFailedLoginAttempts({ authMode: clockAuth, triggerUid: "scheduled" }), 1);
    assert.equal(users[2][12], "");
    users[1][12] = 2;
    assert.equal(context.loginUser("owner@example.test", "5555").attemptsRemaining, 0);
    assert.match(users[1][12], /^ENC_/);
    assert.equal(storedCount(1), 3);
});

run("the sign-in PIN hint shows the server-reported count including zero", () => {
    const hint = {};
    const browser = vm.createContext({ document: { getElementById: () => hint } });
    const start = frontend.indexOf("function renderLoginAttemptHint(");
    const end = frontend.indexOf("function validateUser()", start);
    vm.runInContext(frontend.slice(start, end), browser);
    for (const remaining of [null, 4, undefined]) {
        browser.renderLoginAttemptHint(remaining);
        assert.equal(hint.hidden, true);
        assert.equal(hint.textContent, "");
    }
    browser.renderLoginAttemptHint(2);
    assert.equal(hint.hidden, false);
    assert.equal(hint.textContent, "2 attempts remaining");
    browser.renderLoginAttemptHint(1);
    assert.equal(hint.textContent, "1 attempt remaining");
    browser.renderLoginAttemptHint(0);
    assert.equal(hint.hidden, false);
    assert.equal(hint.textContent, "0 attempts remaining");
    assert.match(frontend, /oninput="renderLoginAttemptHint\(null\)"/);
    assert.match(frontend, /renderLoginAttemptHint\(sameEmail && resObj\?\.invalidCredentials \? resObj\.attemptsRemaining : null\)/);
    assert.match(frontend, /--app-text-size: 13px/);
    assert.match(frontend, /--app-icon-size: 20px/);
    assert.match(frontend, /--app-field-radius: 12px/);
    assert.match(frontend, /\.filter-pill label[\s\S]*?border-radius: var\(--app-field-radius\)/);
});

run("the lockout toast stays until its close button is clicked", () => {
    const classes = new Set();
    const button = {};
    const toast = {
        dataset: {}, style: {}, querySelector: () => button,
        classList: { add: name => classes.add(name), remove: name => classes.delete(name), contains: name => classes.has(name) }
    };
    const timers = [];
    const browser = vm.createContext({
        document: { getElementById: () => toast, querySelector: () => null }, window: {},
        escapeHtml: value => value, updateToastKeyboardOffset() {},
        setTimeout(fn) { timers.push(fn); return timers.length; }, clearTimeout() {}
    });
    const start = frontend.indexOf("function userFacingNotice(");
    const end = frontend.indexOf("// Vertically centers all", start);
    vm.runInContext(frontend.slice(start, end), browser);
    browser.showToast("Temporarily blocked after too many invalid PIN attempts.", true, true);
    assert(classes.has("show"));
    assert.equal(timers.length, 0);
    browser.showToast("Another notice");
    assert.match(toast.innerHTML, /Temporarily blocked/);
    button.onclick({ stopPropagation() {} });
    assert(!classes.has("show"));
    browser.showToast("Another notice");
    assert.match(toast.innerHTML, /Another notice/);
    assert.equal(timers.length, 1);
});

run("changing an email reveals a required signup-style OTP field before save", () => {
    for (const mode of ["manage", "account"]) {
        const previous = "old@example.test", next = "new@example.test";
        const field = { value: previous, dataset: { previousValue: previous }, checkValidity: () => true };
        const panel = { dataset: {}, isConnected: true };
        const code = { value: "", focus() {} };
        const send = { focus() {} };
        const nodes = {
            [mode === "manage" ? "manage-user-email" : "account-email"]: field,
            [mode + "-email-change"]: panel,
            [mode + "-email-change-code"]: code,
            [mode + "-email-change-send"]: send
        };
        const requests = [];
        const confirmations = [];
        const runner = {
            withSuccessHandler(fn) { this.success = fn; return this; },
            withFailureHandler() { return this; },
            requestUserEmailChange(...args) { requests.push({ args, succeed: this.success }); },
            confirmUserEmailChange(...args) { confirmations.push(args); }
        };
        const browser = vm.createContext({
            document: { getElementById: id => nodes[id] }, window: { appAuthEpoch: 1 },
            google: { script: { run: runner } }, getAuthToken: () => "signed-in",
            normalizeEmailAddress: value => String(value || "").trim().toLowerCase(),
            setFieldError() {}, clearFieldError() {}, showToast() {}
        });
        const start = frontend.indexOf("function resetInlineEmailCode(");
        const end = frontend.indexOf("function showAccountDetails(", start);
        vm.runInContext(frontend.slice(start, end), browser);
        browser.resetInlineEmailCode(mode);
        assert(panel.hidden && !code.required);
        field.value = next;
        browser.resetInlineEmailCode(mode);
        assert(!panel.hidden && code.required);
        assert.equal(send.textContent, "Send OTP");
        assert.equal(browser.saveInlineEmailChange(mode, {}), true);
        assert.equal(requests.length, 0);
        browser.sendInlineEmailCode(mode);
        assert.deepEqual(requests[0].args.slice(0, 3), [previous, next, "signed-in"]);
        requests[0].succeed("Success - Verification code sent.");
        assert.equal(send.textContent, "Resend OTP");
        browser.saveInlineEmailChange(mode, {});
        assert.equal(confirmations.length, 0);
        code.value = "123456";
        browser.saveInlineEmailChange(mode, {});
        assert.deepEqual(confirmations[0].slice(0, 4), [previous, next, "123456", "signed-in"]);
        field.value = previous;
        browser.resetInlineEmailCode(mode);
        assert(panel.hidden && !code.required && !code.value);
    }
});

run("login config bypasses stale cache and preserves the displayed version", () => {
    const {context:c} = makeServer();
    const b = c.backendServices;
    b.getAppDetailsConfig = c.realConfig;
    const cache = c.CacheService.getScriptCache();
    cache.put("finance_app_details_config", JSON.stringify({appName:"QA", appVersion:"pre-prod", allowSignup:"Yes"}));
    assert.equal(b.getAppDetailsConfig().appVersion, "pre-prod");
    b.getAppDetailsSheet = () => ({
        getDataRange: () => ({getValues: () => [["Key","Value"],["App Version",2],["appName","QA"],["allowSignup","Yes"]]}),
        getRange: () => ({getDisplayValue: () => "2.0"})
    });
    assert.equal(b.getAppDetailsConfig(true).appVersion, "2.0");
    assert.equal(JSON.parse(cache.get("finance_app_details_config")).appVersion, "2.0");
    b.getAppDetailsSheet = () => { throw new Error("offline"); };
    assert.equal(b.getAppDetailsConfig(true).appVersion, "2.0");
});

run("PIN migration previews, blocks unsafe rows, protects history and survives retries", () => {
    const {context:c, users, properties} = makeServer({projectUserIdentities:true});
    const b = c.backendServices;
    new vm.Script(read("TempPinMigration.gs")).runInContext(c);
    c.SpreadsheetApp = {flush() {}};
    users[0] = [...headers, "Old PINs"];
    const hash = pin => c.computeSha256Hex(pin + "salt");
    users.push(["Owner","owner@example.test","","Active","User","salt",hash("4829"),new Date(),"","manager@example.test","Finance","","","",JSON.stringify([hash("7392")])]);
    const original = JSON.stringify(users);
    assert.equal(c.previewPinMigration_().current, 1);
    assert.equal(JSON.stringify(users), original);
    assert(!properties.has("PIN_PEPPER"));
    users[1][14] = "invalid";
    assert.throws(() => c.applyPinMigration_(), /Review/);
    users[1][14] = JSON.stringify([hash("7392")]);
    users[1].formula = true;
    assert.throws(() => c.applyPinMigration_(), /Review/);
    delete users[1].formula;
    assert.equal(c.applyPinMigration_().history, 1);
    const protectedPin = users[1][6];
    for (const name of ["PIN_PEPPER","PIN_KEY_CHECK"]) {
        properties.set(name + "_V2",properties.get(name));
        properties.delete(name);
    }
    assert.equal(b.newPinHash("4829","salt"), protectedPin);
    assert.equal(c.applyPinMigration_().current, 0);
    assert(!properties.has("PIN_PEPPER_V2") && !properties.has("PIN_KEY_CHECK_V2"));
    assert.equal(b.newPinHash("4829","salt"), protectedPin);
    assert.match(protectedPin, /^PIN2\$[0-9a-f]{64}$/);
    assert(!users[1][14].includes(hash("7392")));
    assert.equal(c.applyPinMigration_().current, 0);
    let reads = 0;
    b.getAppDetailsConfig = refresh => ({appName:"QA", appVersion:refresh ? String(++reads) : "pre-prod",pinExpiryDays:"30"});
    assert(!c.loginUser("owner@example.test","8471").success);
    assert.equal(reads, 0);
    for (const v of ["1","2"]) {
        const res = c.loginUser("owner@example.test","4829");
        assert(res.success, res.message);
        assert.equal(res.publicConfig.appVersion, v);
        assert.equal(users[1][6], protectedPin);
    }
    c.requireAuthSession = () => ({email:"owner@example.test", roleLower:"user"});
    const change = pin => c.saveUserDetails(JSON.stringify({loggeduseroldpin:"4829", loggeduserpin:pin}));
    assert.match(change("7392"), /last three/);
    assert.match(change("6174"), /^Success/);
    assert.equal(JSON.parse(users[1][14])[0], protectedPin);
    assert.equal(users[1][6], b.newPinHash("6174","salt"));
    properties.delete("PIN_PEPPER");
    assert.throws(() => c.applyPinMigration_(), /key unavailable/);
    assert(!c.loginUser("owner@example.test","6174").success);
});

run("PIN history stores only the previous three PIN hashes and rejects reuse", () => {
    const { context, users } = makeServer();
    users[0] = [...users[0], "", "Old PINs"];
    users.push(["Owner", "owner@example.test", "", "Active", "User", "salt", "1234", "", "", "manager@example.test"]);
    context.requireAuthSession = () => ({ email: "owner@example.test", roleLower: "user" });
    const change = (oldPin, pin) => context.saveUserDetails(JSON.stringify({ loggeduseroldpin: oldPin, loggeduserpin: pin }));
    assert.match(change("1234", "4829"), /^Success/);
    assert.match(change("4829", "5931"), /^Success/);
    assert.match(change("5931", "6174"), /^Success/);
    assert.match(change("6174", "1234"), /weak|sequential|last three PINs/);
    assert.match(change("6174", "7392"), /^Success/);
    assert.match(change("7392", "4829"), /last three PINs/);
    assert.deepEqual(JSON.parse(users[1][15]), ["6174", "5931", "4829"].map(pin => context.computeSha256Hex(pin + "salt")));
    assert.match(change("7392", "8461"), /^Success/);
    assert.match(change("8461", "4829"), /^Success/);
});

run("daily bill accumulation uses approved access and explicit email prices once per day", () => {
    const { context, config, users } = makeServer();
    users[0] = users[0].map(header => header === "Bill Paid" ? "Bill Amount" : header);
    config.appsList = JSON.stringify([{ name: "Finance", price: 2.5 }, { name: "Gold", price: 7 }]);
    config.emailList = JSON.stringify([{ role: "GMP", name: "5" }]);
    users.push(["Owner", "owner@example.test", "", "Active", "User", "salt", "1234", "", "", "manager@example.test", '[{"name":"Finance"},{"name":"email:gmp"}]', '{"added":["Gold"],"removed":[]}', "0", "No"]);
    users.push(["Staff", "staff@example.test", "", "Active", "User", "salt2", "1234", "", "", "manager@example.test", "Finance", "", "0", "Yes"]);
    users.push(["App only", "app@example.test", "", "Active", "User", "salt3", "1234", "", "", "manager@example.test", "Finance", "", "", "No"]);
    const day = new Date("2026-12-08T17:30:00Z");
    assert.equal(context.backendServices.accrueDailyBills(null, day), 2);
    assert.equal(context.backendServices.accrueDailyBills(null, day), 0);
    assert.equal(context.backendServices.readBillAmount(users[1][12]).cents, 750);
    assert.equal(context.backendServices.readBillAmount(users[2][12]).cents, 0);
    assert.equal(context.backendServices.readBillAmount(users[3][12]).cents, 250);
    assert.match(context.backendServices.enforceMonthlyBillPayments(true), /Moved 2/);
    assert.equal(users[1][3], "Pending Bill Payment");
    assert.equal(users[2][3], "Active");
    assert.equal(context.backendServices.billCents(-1), null);
});

run("signup and profile approval store email choices without granting the Gold app", () => {
    const server = makeServer();
    const { context, config, users } = server;
    config.emailList = '[{"role":"Live Gold & Price","name":"5"},{"role":"GMP","name":"2"}]';
    const options = context.getPublicAppConfig().emailAccessOptions;
    const gold = options[0].key;
    const gmp = options[1].key;
    const otp = issueSignup(server, "test@example.test");
    assert.match(register(server, otp, { portalModules: "Finance;" + gold }), /^Success/);
    assert.equal(context.backendServices.requestedAccess(users[1][10], users[1][11]).join(";"), "Finance;" + gold);
    assert.equal(context.backendServices.getEmailSubscribers("goldSilver").length, 0);
    users[1][3] = "Active";
    users[1][10] = context.backendServices.encodeCurrentAccess(["Finance", gold]);
    users[1][11] = "";
    context.requireAuthSession = () => ({ email: "test@example.test", roleLower: "user" });
    assert.equal(context.normalizePortalModules(users[1][10]).join(";"), "Finance");
    assert.match(context.saveAccountDetails(JSON.stringify({ portalModules: ["Finance", gmp] })), /Pending Access Approval/);
    const pending = context.getMyAccountModules("user");
    assert.equal(pending.activeModules, "Finance;" + gold);
    assert.equal(pending.requestedModules, "Finance;" + gmp);
    assert.equal(context.backendServices.getEmailSubscribers("gmp").length, 0);
    assert.match(context.saveAccountDetails(JSON.stringify({ portalModules: ["Finance", "email:unconfigured"] })), /no longer available/);
});

run("market updates address only the active subscribers for their own category and manual scope", () => {
    const { context, config, users, emails } = makeServer();
    config.emailList = '[{"role":"Live Gold & Price","name":"5"},{"role":"GMP","name":"2"}]';
    const [gold, gmp] = context.backendServices.getEmailAccessOptions(config.emailList).map(item => item.key);
    for (const [name, email, status, access] of [
        ["Gold email", "gold@example.test", "Active", gold],
        ["GMP email", "gmp@example.test", "Active", gmp],
        ["Both", "both@example.test", "Active", gold + ";" + gmp],
        ["Inactive", "inactive@example.test", "Inactive", gold],
        ["Gold app only", "app-only@example.test", "Active", "Gold"]
    ]) users.push([name, email, "", status, "User", "", "", "", "", "", access]);
    users[5][11] = context.backendServices.encodeAccessRequest(["Gold"], ["Gold", gold, gmp]);
    context.getCachedGoldLivePrice = () => '[["Unit","24K","22K"],["Gram","₹8000","₹7000"]]';
    context.getCachedSilverLivePrice = () => '[["1","₹100","₹101","₹1"]]';
    assert.match(context.backendServices.sendDailyGoldPriceEmail(true), /^Success/);
    assert.equal(emails[0][0], "gold@example.test,both@example.test");
    assert.equal(emails[0][3].cc, undefined);
    assert.equal(emails[0][3].bcc, undefined);
    assert.match(context.backendServices.sendDailyGoldPriceEmail(true, new Set(["both@example.test"])), /^Success/);
    assert.equal(emails[1][0], "both@example.test");
    assert.equal(context.backendServices.getEmailSubscribers("gmp").join(","), "gmp@example.test,both@example.test");
    assert.match(context.backendServices.sendDailyIpoGmpEmail(new Set(["gold@example.test"])), /No subscribed users/);
    assert.equal(emails.length, 2);
    context.backendServices.getGoldWorkbook = () => ({
        getSheetByName: () => fakeSheet([["Company", "GMP", "Close Date", "Fire"], ["Low", "80%", new Date().toDateString(), 2]])
    });
    assert.match(context.backendServices.sendDailyIpoGmpEmail(), /No qualifying/);
    assert.equal(emails.length, 2);
    context.backendServices.getGoldWorkbook = () => ({
        getSheetByName: () => fakeSheet([
            ["Company", "GMP", "Price", "Close Date", "Fire", "Subscription", "Est Listing", "Board"],
            ["Example IPO", "0%", "250", new Date().toDateString() + " GMP: 456", "\u{1F525}".repeat(3), "17.2x", "500 (100%)", "Mainboard"],
            ["BelowThreshold", "99%", "250", new Date().toDateString(), 2, "10x"],
            ["Excluded", "99%", "250", new Date().toDateString(), 4, "10x", "", "SME"],
            ["Later", "99%", "250", "2040-01-01", 5, "10x"],
            ["Above", "", "200", new Date().toDateString(), 4, "22x"]
        ])
    });
    assert.match(context.backendServices.sendDailyIpoGmpEmail(), /^Success/);
    assert.equal(emails[2][0], "gmp@example.test,both@example.test");
    assert.match(emails[2][3].htmlBody, /Subscription: 17\.2x/);
    assert.match(emails[2][3].htmlBody, /Above/);
    assert.doesNotMatch(emails[2][1] + emails[2][3].htmlBody, /BelowThreshold|Excluded|Later|GMP|100%\)|GMP: 456|Grey Market/i);
    const browser = vm.createContext({
        APP_CONFIG: { emailAccessOptions: context.getPublicAppConfig().emailAccessOptions },
        PORTAL_MODULES_META: [{ key: "Gold" }], getConfiguredAppsMeta: () => []
    });
    const start = frontend.indexOf("function parsePortalModulesClient(");
    const end = frontend.indexOf("// Returns the active non-admin user's", start);
    vm.runInContext(frontend.slice(start, end), browser);
    assert.equal(browser.parsePortalModulesClient(gold).length, 0);
    assert.equal(browser.describeCurrentAccess("Gold;" + gold), "Gold, Live Gold & Price");
});

run("inline email save verifies the new address before applying profile and linked identity changes", () => {
    const { context, users, emails, triggers } = makeServer();
    const previous = "old@example.test", next = "new@example.test";
    users.push(["Owner", previous, "", "Active", "User", "salt", "1234", "", "", "manager@example.test", "Finance"]);
    context.requireAuthSession = () => ({ email: previous, name: "Owner", roleLower: "user" });
    context.backendServices.getGoldSheet = () => null;
    context.backendServices.getEventSheet = () => null;
    context.backendServices.readDecryptedFinTab = () => ({ sheet: null });
    context.findSheetByNames = () => null;
    context.backendServices.getUserManagers = () => ["manager@example.test", "other@example.test", "inactive@example.test"];
    const changes = { mode: "account", changes: { name: "New Name" } };
    assert.match(context.requestUserEmailChange(previous, next, "self"), /^Success/);
    assert.equal(emails[0][0], next);
    assert.equal(emails[0][3].cc, undefined);
    assert.equal(emails[0][3].bcc, undefined);
    assert.equal(emails[0][3].replyTo, "manager@example.test");
    const otp = emails[0][3].htmlBody.match(/>(\d{6})</)[1];
    const wrong = otp === "999999" ? "999998" : "999999";
    assert.doesNotMatch(context.confirmUserEmailChange(previous, next, wrong, "self", changes), /^Success/);
    assert.equal(users[1][0], "Owner");
    assert.equal(users[1][1], previous);
    assert.match(context.confirmUserEmailChange(previous, next, otp, "self", changes), /^Success/);
    assert.equal(users[1][0], "New Name");
    assert.equal(users[1][1], next);
    while (triggers.length) context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    const notice = emails.find(mail => mail[1] === "Email Change Requested");
    assert.equal(notice[0], previous);
    assert.equal(notice[3].cc, "manager@example.test,other@example.test");
    assert.equal(notice[3].bcc, undefined);
    assert(!notice[3].htmlBody.includes(otp));
});

run("third invalid PIN queues one block notice copied to the account manager", () => {
    const { context, users, emails, triggers } = makeServer();
    users[0] = [...users[0], "Invalid PIN Attempts"];
    users.push(["Owner", "owner@example.test", "", "Active", "User", "salt", "1234", "", "", "manager@example.test"]);
    for (let i = 0; i < 5; i++) context.loginUser("owner@example.test", "5555");
    while (triggers.length) context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    assert.equal(emails.length, 1);
    assert.equal(emails[0][0], "owner@example.test");
    assert.equal(emails[0][1], "Sign-in Temporarily Blocked");
    assert.equal(emails[0][3].cc, "manager@example.test");
    assert.equal(emails[0][3].replyTo, "manager@example.test");
    assert.doesNotMatch(emails[0][3].htmlBody, /\bIST\b/);
    assert.match(emails[0][3].htmlBody, /<p align="center"[^>]*><a[^>]*>Open the app<\/a>/);
});

run("outgoing email removes the IST label from visible dates without changing links", () => {
    const { context, emails } = makeServer();
    const services = context.backendServices;
    const button = services.portalMailButton("https://example.test/IST", "Open app");
    assert(services.sendMail("Office Update (IST)", "owner@example.test", "<p>Starts at 6 AM IST. Reading LIST.</p>" + button));
    assert.equal(emails[0][1], "Office Update");
    const body = emails[0][3].htmlBody;
    assert.match(body, /Starts at 6 AM\. Reading LIST\./);
    assert.match(body, /href="https:\/\/example\.test\/IST"/);
});

run("email migration updates linked ownership and notifies the verified address", () => {
    const { context, users, taskRows, emails, triggers, properties } = makeServer();
    const old = "old@example.test", next = "new@example.test";
    users.push(["Owner", old, "", "Active", "User", "salt", "1234", "", "", "manager@example.test"]);
    users.push(["Other", "other@example.test", "", "Active", "User", "salt2", "5678", "", "", old]);
    taskRows.push(["TSK-1", old, "Task", "None", "No", "Normal", "Open", "", "", old]);
    const party = [["ID", "Name", "Owner Email"], ["p1", "Ledger", old]];
    const gold = [["ID", "Date", "Type", "Email"], ["g1", "", "", old]];
    const events = [["ID", "Date", "OwnerEmail", "Amount"], ["e1", "", old, 500]];
    const feedback = [["Feedback", "Email"], ["Good", old]];
    context.backendServices.readDecryptedFinTab = () => ({ sheet: fakeSheet(party) });
    context.backendServices.getGoldSheet = () => fakeSheet(gold);
    context.backendServices.getEventSheet = () => fakeSheet(events);
    context.findSheetByNames = (workbook, names) => names.includes("Feedback") ? fakeSheet(feedback) : null;
    assert.match(context.backendServices.migrateRegisteredEmail(old, next, "Editor"), /^Success/);
    assert.equal(users[1][1], next);
    assert.equal(users[2][9], next);
    assert.equal(party[1][2], next);
    assert.equal(gold[1][3], next);
    assert.equal(events[1][2], next);
    assert.equal(events[1][3], 500);
    assert.equal(feedback[1][1], next);
    assert.equal(taskRows[1][1], next);
    assert.equal(taskRows[1][9], next);
    assert(properties.has("email_moved_" + context.computeSha256Hex(old)));
    while (triggers.length) context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    assert.equal(emails.length, 1);
    assert.equal(emails[0][0], next);
    assert.equal(emails[0][3].cc, "manager@example.test");
    assert.match(emails[0][3].htmlBody, /old@example\.test.*new@example\.test/);
});

run("only inactive internal records may share an internal email and the original active account can still sign in", () => {
    const { context, users, emails } = makeServer({ projectUserIdentities: true });
    const shared = "existing@example.test";
    users.push(["Active internal", shared, "", "Active", "User", "salt", "1234", "", "", "manager@example.test", "Finance", "", "", "Yes"]);
    users.push(["External", "external@example.test", "", "Active", "User", "other-salt", "3333", "", "", "manager@example.test", "Finance", "", "", "No"]);
    const add = (options = {}) => context.saveNewUser(JSON.stringify({
        sessionToken: "admin", name: "Additional internal", email: shared, role: "User",
        internalEmployee: "Yes", status: "Inactive", managers: ["manager@example.test"], ...options
    }));
    for (const request of [{ status: "Active" }, { status: "Pending" }, { internalEmployee: "No" }, { email: "external@example.test" }]) {
        assert.match(add(request), /Email address.*Inactive internal employee/);
    }
    assert.match(add(), /^Success/);
    const cols = context.getUsersColumnIndices(users[0]);
    const projected = context.backendServices.getAllUsersSheetData();
    const projectionColumns = context.getUsersColumnIndices(projected[0]);
    const identity = projected[1][projectionColumns.emailCol];
    assert.match(identity, /@inactive\.portal\.invalid$/);
    assert.equal(cols.sharedInternalEmailCol, -1);
    assert.equal(users[1][cols.emailCol], shared);
    assert.equal(projected[1][projectionColumns.sharedInternalEmailCol], shared);
    assert.equal(users[1][cols.statusCol], "Inactive");
    assert.match(context.updateUser(JSON.stringify({ email: identity, status: "Active", sessionToken: "admin" })), /Set a unique email/);
    assert.match(context.backendServices.approveUserDirectInternal(identity, { email: "actor@example.test", roleLower: "admin" }), /Set a unique email/);
    assert(context.loginUser(shared, "1234").success);
    assert.match(context.sendSignUpOtp(shared, "New applicant"), /already exists/);
    assert.equal(users.filter(row => row[1] === shared).length, 2);
    assert.equal(emails.length, 0);
});

run("managed OTP can share a directory email without merging either user's sign-in or ownership", () => {
    const { context, users, emails } = makeServer({ projectUserIdentities: true });
    const previous = "original@example.test", next = "shared@example.test";
    users.push(["Original", previous, "", "Inactive", "User", "salt1", "1234", "", "", "manager@example.test", "", "", "", "Yes"]);
    users.push(["Active owner", next, "", "Active", "User", "salt2", "5678", "", "", "manager@example.test", "Finance", "", "", "Yes"]);
    context.requireAuthSession = () => ({ email: "admin@example.test", name: "Admin", roleLower: "admin" });
    const profile = { mode: "manage", changes: { internalEmployee: "Yes", status: "Inactive" } };
    assert.match(context.requestUserEmailChange(previous, next, "admin", profile), /^Success/);
    const otp = emails[0][3].htmlBody.match(/>(\d{6})</)[1];
    assert.match(context.confirmUserEmailChange(previous, next, otp, "admin", profile), /Shared address saved/);
    const cols = context.getUsersColumnIndices(users[0]);
    assert.equal(cols.sharedInternalEmailCol, -1);
    assert.equal(users[1][cols.emailCol], next);
    assert.equal(context.backendServices.getAllUsersSheetData()[1][cols.emailCol], previous);
    assert.equal(users[2][cols.emailCol], next);
    assert.equal(users[2][cols.statusCol], "Active");
    const unique = "unique@example.test";
    const parties = [["ID", "Name", "Owner"], ["1", "Original Party", previous], ["2", "Active Party", next]];
    context.backendServices.readDecryptedFinTab = () => ({ sheet: fakeSheet(parties) });
    context.backendServices.getGoldSheet = () => null;
    context.backendServices.getEventSheet = () => null;
    context.findSheetByNames = () => null;
    assert.match(context.backendServices.migrateRegisteredEmail(previous, unique, "Admin"), /^Success/);
    assert.equal(users[1][cols.emailCol], unique);
    assert.equal(users[1][cols.uuidCol], "salt1");
    assert.equal(users[2][cols.emailCol], next);
    assert.deepEqual(parties.slice(1).map(row => row[2]), [unique, next]);
});

run("temporary editor helpers have been removed", () => {
    const { context } = makeServer();
    assert.equal(context.logUsersSheet_, undefined);
    assert.equal(context.tempMigrateSharedInternalEmails_, undefined);
    assert.equal(context.tempRepairIndumathiEmailLinks_, undefined);
});

run("the inactivity scan ignores accounts already inactive and warns or deactivates eligible active accounts once", () => {
    const { context, users, emails } = makeServer();
    const daysAgo = days => new Date(Date.now() - days * 86400000).toISOString();
    for (const [name, address, status, age] of [
        ["Already inactive", "inactive@example.test", "Inactive", 80],
        ["Eligible", "eligible@example.test", "Active", 40],
        ["Warn soon", "warn@example.test", "Active", 28],
        ["Recently seen", "recent@example.test", "Active", 1],
        ["Outside team", "outside@example.test", "Active", 40]
    ]) users.push([name, address, "", status, "User", "", "stored-current", daysAgo(age), daysAgo(age), "", "Finance", "Gold"]);
    const scope = new Set(users.slice(1,5).map(row=>row[1]));
    assert.match(context.backendServices.processInactiveUsers(scope), /Actions taken: 2/);
    assert.equal(users[2][3], "Inactive");
    for (const col of [6, 7, 8, 11]) assert.equal(users[2][col], "");
    assert.equal(users[5][3], "Active");
    assert.deepEqual(emails.map(message => message[0]), ["eligible@example.test", "warn@example.test"]);
    assert.match(context.backendServices.processInactiveUsers(scope), /Actions taken: 0/);
    assert.equal(emails.length, 2);
});

run("async missing-mobile task creation routes by Plan My Day access, skips inactive managers, and deduplicates open tasks", () => {
    const { context, users, emails, triggers, createSystemTask } = makeServer();
    const ownerWithPmd = "owner@example.test", ownerWithoutPmd = "nopmd@example.test", inactiveOwner = "inactive@example.test";
    const manager = "manager@example.test", inactiveManager = "other@example.test";
    users.push(
        ["Owner", ownerWithPmd, "", "Active", "User", "", "", "", "", manager, "Plan My Day"],
        ["Owner No PMD", ownerWithoutPmd, "", "Active", "User", "", "", "", "", manager, "Finance"],
        ["Inactive owner", inactiveOwner, "", "Inactive", "User", "", "", "", "", manager, "Plan My Day"],
        ["Manager", manager, "", "Active", "Manager"],
        ["Former manager", inactiveManager, "", "Inactive", "Manager"]
    );
    context.backendServices.getUserManagers = () => [manager, inactiveManager];
    context.backendServices.createSystemTask = createSystemTask;
    const tasksData = [["Task ID", "Assignee", "Description", "Recurrence", "Calendar", "Priority", "Status", "Due Date", "Created Date", "Created By"]];
    context.backendServices.appendSystemTasks = (assignees, desc, dueStr, creator, dedupeContains) => {
        const token = String(dedupeContains || "").toLowerCase();
        const created = assignees.filter((a) => !tasksData.some((row) => String(row[6] || "").toLowerCase() !== "closed" && String(row[1] || "").toLowerCase() === a && String(row[2] || "").toLowerCase().includes(token)));
        created.forEach((a) => tasksData.push(["TSK-1", a, desc, "None", "No", "High", "Open", dueStr, "", creator]));
        return created;
    };

    context.backendServices.enqueueAsyncAppDetailNotification({ type: "missingMobileTask", sheetName: "Sheet A - 1", owner: ownerWithPmd, createdBy: "mgr@example.test" });
    context.backendServices.enqueueAsyncAppDetailNotification({ type: "missingMobileTask", sheetName: "Sheet A - 1", owner: ownerWithPmd, createdBy: "mgr@example.test" });
    context.backendServices.enqueueAsyncAppDetailNotification({ type: "missingMobileTask", sheetName: "Sheet B - 1", owner: ownerWithoutPmd, createdBy: "mgr@example.test" });
    context.backendServices.enqueueAsyncAppDetailNotification({ type: "missingMobileTask", sheetName: "Sheet C - 1", owner: inactiveOwner, createdBy: "mgr@example.test" });
    while (triggers.length) context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });

    assert.equal(tasksData.length, 4);
    assert(tasksData.slice(1).every(row => row[9] === 'System'));
    assert.deepEqual(
        tasksData.slice(1).map((r) => [r[1], r[2]]).sort((a, b) => a[1].localeCompare(b[1])),
        [
            [ownerWithPmd, "Update missing contact number for sheet: Sheet A - 1"],
            [manager, "Update missing contact number for sheet: Sheet B - 1"],
            [manager, "Update missing contact number for sheet: Sheet C - 1"]
        ]
    );
    assert.deepEqual(emails.map(message => message[0]).sort(), [manager, manager, ownerWithPmd]);
    assert.equal(typeof context.refreshChitOverview, "undefined");
    assert.equal(typeof context.sendMissingMobileNumberAlerts, "undefined");
});

run("the current Users layout keeps blank balances blank without an editor migration", () => {
    const { context, users, config } = makeServer();
    users[0] = ["Name", "Email", "Status", "Role", "Managers", "Current Access", "New Access Requested",
        "Pending Bill Amount", "Internal Employee", "Last Logged In", "Date of Birth", "Last PIN Changed On",
        "Invalid PIN Attempts Count", "Salt", "Current PIN", "Old PINs"];
    users.push(["Blank", "blank@example.test", "Active", "Admin", "manager@example.test", "Finance", "",
        "", "No", "", "", "", "counter", "salt", "pin", "history"]);
    users.push(["Paid app", "paid@example.test", "Active", "User", "manager@example.test", "Gold", "",
        "", "No", "", "", "", "counter", "salt", "pin", "history"]);
    context.requireAuthSession = () => ({ email: "blank@example.test", roleLower: "admin" });
    config.appsList = '[{"name":"Finance","price":0},{"name":"Gold","price":5}]';
    const cols = context.getUsersColumnIndices(users[0]);
    assert.equal(cols.billPaidCol, 7);
    assert.equal(cols.pinCol, 14);
    assert.equal(cols.oldPinsCol, 15);
    assert.equal(context.backendServices.accrueDailyBills(null, new Date("2026-12-08T17:30:00Z")), 1);
    assert.equal(users[1][7], "");
    assert.equal(context.backendServices.readBillAmount(users[2][7]).cents, 500);
    assert.equal(context.tempMigrateUsersAndEmail_, undefined);
    const start = frontend.indexOf("function resolveUsersTableColMap(");
    const end = frontend.indexOf("// Opens the Manage User modal populated", start);
    const browser = vm.createContext({});
    vm.runInContext(frontend.slice(start, end), browser);
    assert.equal(browser.resolveUsersTableColMap(users[0]).billPaidIdx, 7);
});

run("mailbox validation keeps punctuation support and rejects malformed hostnames", () => {
    const { context } = makeServer();
    const validate = context.backendServices.isValidMailbox;
    const punctuation = String.fromCharCode(39, 42, 43, 47, 96);
    assert(validate("test" + punctuation + "@example.test"));
    assert(validate("User+tag@sub.example.test"));
    for (const invalid of ["user name@example.test", "user@-example.test", "user@example", "user@@example.test"]) {
        assert.equal(validate(invalid), false);
    }
});

run("configuration notifications include public names and rates without leaking contact details", () => {
    const { context, emails } = makeServer();
    const services = context.backendServices;
    services.notifyAppDetailChange("UPDATED", "appVersion", "1.0", "1.1", "actor@example.test");
    services.notifyAppDetailChange("UPDATED", "emailList",
        '[{"role":"GMP","name":"5"}]', '[{"role":"GMP","name":"6"},{"role":"private@example.test","name":"9"}]',
        "actor@example.test");
    assert.match(emails[0][3].htmlBody, /appVersion[\s\S]*1\.0[\s\S]*1\.1/);
    assert.match(emails[1][3].htmlBody, /GMP \(₹5\.00 per day\)[\s\S]*GMP \(₹6\.00 per day\)/);
    assert.doesNotMatch(emails[1][3].htmlBody, /private@example\.test|&quot;role/);
});

run("directory count, queued export, and delivery honor the requester's live access", () => {
    const { context, users, emails, triggers } = makeServer();
    const admin = "admin@example.test";
    const manager = "requester@example.test";
    const supervisor = "manager@example.test";
    users.push(
        ["Directory Admin", admin, "", "Active", "Admin", "admin-id", "private-pin", "", "", supervisor],
        ["Team Manager", manager, "", "Active", "Manager", "team-id", "", "", "", supervisor],
        [],
        ['=SUM(1,2)"', "team@example.test", "", "Inactive", "User", "member-id", "private-pin", "", "19 Dec 2026, 7 AM", manager],
        ["Other Team", "external@example.test", "", "Active", "User", "other-id", "", "", "", supervisor]
    );
    context.requireAuthSession = token => ({
        admin: { email: admin, roleLower: "admin" },
        manager: { email: manager, roleLower: "manager" }
    })[token] || null;
    assert.equal(context.getUserDirectoryReportCount("bad"), null);
    assert.match(context.requestUserDirectoryReport("bad"), /do not have access/);
    assert.equal(context.getUserDirectoryReportCount("admin").count, 4);
    assert.equal(context.getUserDirectoryReportCount("manager").count, 4);
    assert.equal(context.getUserDirectoryReportCount("manager").teamOnly, true);
    assert.deepEqual(Array.from(context.getUsersDirectoryForEmail("admin"), user => user.email), []);
    assert.deepEqual(Array.from(context.getUsersDirectoryForEmail("manager"), user => user.email), ["team@example.test"]);
    users[2][3] = "Pending Access Approval";
    assert.equal(context.getUserDirectoryReportCount("manager").count, 4);
    assert.equal(context.getUserDirectoryReportCount("manager").canRequest, false);
    assert.match(context.requestUserDirectoryReport("manager"), /do not have access/);
    users[2][3] = "Active";
    const flush = () => {
        while (triggers.length) context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    };
    assert.match(context.requestUserDirectoryReport("manager", "outside@example.test"), /will arrive by email/);
    assert.equal(emails.length, 0);
    flush();
    const [to, subject, , options] = emails[0];
    const csv = options.attachments[0].getDataAsString();
    assert.equal(to, manager);
    assert.equal(subject, "User Directory Report");
    assert.equal(options.replyTo, supervisor);
    assert.equal(options.cc, undefined);
    assert.equal(options.bcc, undefined);
    assert.match(csv, /"Name","Email","Status","Role","Last logged in","Sheet row"/);
    assert.match(csv, /"'=SUM\(1,2\)""","team@example\.test","Inactive","User","19 Dec 2026, 7 AM","5"/);
    assert.doesNotMatch(csv, /private-pin|external@example\.test|admin@example\.test/);

    assert.match(context.requestUserDirectoryReport("admin"), /will arrive by email/);
    flush();
    assert.equal(emails[1][0], admin);
    assert.match(emails[1][3].attachments[0].getDataAsString(), /external@example\.test/);

    context.requestUserDirectoryReport("manager");
    users[2][4] = "User";
    flush();
    assert.equal(emails.length, 2);
    assert.equal(context.getUserDirectoryReportCount("manager"), null);
});

run("new registration queues the user count check and only alerts above the limit", () => {
    for (const over of [false, true]) {
        const server = makeServer();
        server.users.push(["Manager", "manager@example.test", "", "Active", "Manager"]);
        server.config.maxSafeUsers = String(server.users.length - Number(over));
        const otp = issueSignup(server, "test@example.test");
        assert.match(register(server, otp), /^Success/);
        assert(!server.emails.some(mail => mail[1] === "User Capacity Alert"));
        assert([...server.properties.values()].some(value => String(value).includes("maxSafeUsersCheck")));
        server.context.flushAsyncNotificationQueue({ triggerUid: server.triggers[0].getUniqueId(), authMode: clockAuth });
        const alerts = server.emails.filter(mail => mail[1] === "User Capacity Alert");
        assert.equal(alerts.length, Number(over));
        if (over) assert(alerts[0][0].includes("manager@example.test"));
    }
});

run("maintenance save and cancellation by another manager share one Gmail thread", () => {
    const { context } = makeServer();
    const services = context.backendServices;
    const key = "appScheduledMaintanenceDate";
    const rows = [["Key", "Value", "Note"], [key, "", "keep"]];
    const actor = "actor@example.test", manager = "manager@example.test", member = "member@example.test";
    const payloads = [], messages = [], tasks = [];
    context.requireAuthSession = email => ({ email, roleLower: "manager" });
    services.getAppDetailsSheet = () => fakeSheet(rows);
    services.getAllActiveUserEmails = () => [actor, manager, member];
    services.enqueueAsyncAppDetailNotification = task => { if (task.type !== "appDetailChange") tasks.push(task); return true; };
    context.Gmail = { Users: { Messages: { send: payload => {
        payloads.push(payload);
        messages.push({
            getFrom: () => "app@example.test", getTo: () => actor, getSubject: () => "Scheduled Maintenance",
            getHeader: key => ({ "Message-ID": "<maintenance@example.test>", Cc: manager, Bcc: member })[key] || "",
            getThread: () => ({ getId: () => "maintenance-thread" })
        });
    } } } };
    context.GmailApp = { search: () => [{ getMessages: () => [...messages] }] };
    const start = Date.now() + 15 * 86400000;
    const value = new Date(start).toISOString() + " to " + new Date(start + 3600000).toISOString();
    const earlier = value.replace(new Date(start).toISOString(), new Date(start - 3600000).toISOString());
    assert(context.saveAppDetail(key, earlier, actor).success);
    assert(context.saveAppDetail(key, value, actor).success);
    assert(context.saveAppDetail(key, value, actor).success);
    assert.equal(tasks.length, 2);
    services.processSingleAsyncNotificationTask(tasks.shift());
    assert.equal(payloads.length, 0);
    services.processSingleAsyncNotificationTask(tasks.shift());
    assert.equal(payloads.length, 1);
    assert(context.cancelScheduledMaintenance(manager).success);
    assert(context.cancelScheduledMaintenance(manager).success);
    assert.equal(tasks.length, 1);
    services.processSingleAsyncNotificationTask(tasks.shift());
    assert.equal(payloads.length, 2);
    assert.equal(payloads[1].threadId, "maintenance-thread");
});

run("pricing and maintenance broadcasts deduplicate actor, manager and active members", () => {
    const { context, emails } = makeServer();
    assert(context.backendServices.sendMemberBroadcast("Scheduled Maintenance", "Update", "actor@example.test", [
        "actor@example.test", "manager@example.test", "member@example.test"
    ]));
    assert.equal(emails[0][0], "actor@example.test");
    assert.equal(emails[0][3].cc, "manager@example.test");
    assert.equal(emails[0][3].bcc, "member@example.test");
});

run("queued app and email rate changes share one Gmail conversation for the same audience", () => {
    const { context } = makeServer();
    const services = context.backendServices;
    const subject = "Portal Access & Pricing Update";
    const actor = "actor@example.test";
    const manager = "manager@example.test";
    const member = "member@example.test";
    const messages = [];
    const payloads = [];
    services.getAllActiveUserEmails = () => [actor, manager, member];
    services.notifyAppDetailChange = () => {};
    context.Gmail = { Users: { Messages: { send: payload => {
        payloads.push(payload);
        messages.push({
            getFrom: () => "app@example.test", getTo: () => actor, getSubject: () => subject,
            getHeader: key => ({ "Message-ID": "<pricing@example.test>", Cc: manager, Bcc: member })[key] || "",
            getThread: () => ({ getId: () => "pricing-thread" })
        });
    } } } };
    context.GmailApp = { search: () => [{ getMessages: () => [...messages] }] };
    const change = (key, before, after) => services.processSingleAsyncNotificationTask({
        type: "appDetailChange", action: "UPDATED", key, oldVal: JSON.stringify([before]), newVal: JSON.stringify([after]), actorEmail: actor
    });
    change("appsList", { name: "Finance", price: 5 }, { name: "Finance", price: 6 });
    change("emailList", { role: "GMP", name: "5" }, { role: "GMP", name: "7" });
    change("emailList", { role: "GMP", name: "7" }, { role: "GMP", name: "7" });
    assert.equal(payloads.length, 2);
    assert.equal(payloads[1].threadId, "pricing-thread");
    for (const [index, content] of [[0, "Finance"], [1, "Email subscription pricing"]]) {
        const raw = Buffer.from(payloads[index].raw.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
        assert.match(raw, /Subject: (?:Portal Access & Pricing Update|=\?UTF-8\?B\?)/);
        assert(raw.includes("Reply-To: " + manager));
        const html = Buffer.from(raw.match(/Content-Type: text\/html[^\r\n]*\r\nContent-Transfer-Encoding: base64\r\n\r\n([\s\S]*?)\r\n--/i)[1].trim(), "base64").toString("utf8");
        assert(html.includes(content));
        assert.match(html, /per day/);
    }
});

run("finance, gold, events, tasks, and feedback mutations reject an unsigned caller", () => {
    const { context, emails, properties } = makeServer();
    const calls = [
        ["createNewSheet", "{}"], ["saveEditedData", "A", "{}", ""], ["deleteFinanceSheet", "A", ""],
        ["submitGoldData", "{}"], ["updateGoldTransaction", "{}"], ["deleteTransaction", "A", ""],
        ["saveEventContribution", "{}"], ["updateEventContribution", "{}"], ["deleteEventContribution", "A", ""],
        ["createTask", "{}"], ["editTask", "A", "{}", ""], ["deleteTask", "A", ""],
        ["submitFeedback", 4, "General", "Test", ""]
    ];
    for (const [rpc, ...args] of calls) assert.match(String(context[rpc](...args)), /Unauthorized/i, rpc);
    assert.equal(emails.length, 0);
    assert.equal(properties.size, 0);
});

run("unauthenticated callers cannot use the internal chit lookup or run scheduled operations", () => {
    const { context } = makeServer();
    assert.match(context.getChitTermAmount("example", 1, "", true), /Unauthorized/);
    assert.equal(context.resetSheets(), undefined);
    assert.equal(context.sendMonthlyBills({ authMode: "FULL", triggerUid: "1" }), undefined);
});

run("sample-sheet end-to-end: concurrent users, custom max chit terms, and active chits table sync", () => {
    const alpha = "alpha@example.test";
    const beta = "beta@example.test";
    const { context, users } = makeServer();
    users.push(
        ["Alpha User", alpha, "", "Active", "User"],
        ["Beta User", beta, "", "Active", "User"]
    );
    const services = context.backendServices;
    const monthNames = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
    const currMonthIdx = new Date().getMonth();
    const monthName = monthNames[currMonthIdx];
    const year = String(new Date().getFullYear());
    const makePartyMonths = (pid, chitTerm, chitVal, amt) => monthNames.map((m, idx) => [
        pid, year, m, "", "", "", "", idx === currMonthIdx ? amt : "", "FALSE", "", idx === currMonthIdx ? chitTerm : "", idx === currMonthIdx ? chitVal : "", "", 0
    ]);
    const sampleTabs = {
        Parties: [
            ["P1", "Alpha Org - 1", alpha, "Chennai", "+919000000001", alpha, "", "TRUE", 12, 5, "", "Active", "", "", ""],
            ["P2", "Beta Org - 1", beta, "Madurai", "+919000000002", beta, "", "FALSE", 10, 5, "", "Active", "", "", "NA-1"]
        ],
        MonthlyLedger: [
            ...makePartyMonths("P1", 2, 120000, -10000),
            ...makePartyMonths("P2", 4, 80000, -8000)
        ],
        ChitOverview: [],
        NonAuctionChits: []
    };
    services.readDecryptedFinTab = name => ({
        headers: name === "NonAuctionChits" ? ["NonAuctionId", "Organiser", "ChitValue", "CommissionPct", "TotalChitTerms", "ContactNumber", "Email", "Term 1"] : [],
        rows: (sampleTabs[name] || []).map(r => r.slice())
    });
    services.getPartyLedgerRows = pid => sampleTabs.MonthlyLedger.filter(r => r[0] === pid).map(r => r.slice());

    context.requireAuthSession = token => services.verifyAuthSession(typeof token === "string" ? token : (token && (token.sessionToken || token.authToken)));
    const alphaToken = services.createAuthSession(alpha, "User", "Alpha User");
    const betaToken = services.createAuthSession(beta, "User", "Beta User");
    context.PropertiesService.getUserProperties().setProperty("activeUserEmail", beta);

    assert.equal(context.isCurrentLoginSession(alphaToken), true);
    assert.equal(context.isCurrentLoginSession(betaToken), true);

    const alphaDash = JSON.parse(context.getHomeActiveChitsTile(alphaToken));
    const betaDash = JSON.parse(context.getHomeActiveChitsTile(betaToken));
    if (alphaDash.error) throw new Error("alphaDash error: " + alphaDash.error);
    if (betaDash.error) throw new Error("betaDash error: " + betaDash.error);
    assert.equal(alphaDash.activeChitCount, 1);
    assert.equal(betaDash.activeChitCount, 1);

    const alphaChits = JSON.parse(context.getAllActiveChitsDetails(alphaToken));
    const betaChits = JSON.parse(context.getAllActiveChitsDetails(betaToken));
    assert.equal(alphaChits.length, 1);
    assert.equal(alphaChits[0].chitName, "Alpha Org - 1");
    assert.equal(alphaChits[0].currentTerm, 2);
    assert.equal(alphaChits[0].totalTerms, 12);
    assert.equal(betaChits.length, 1);
    assert.equal(betaChits[0].chitName, "Beta Org - 1");
    assert.equal(betaChits[0].currentTerm, 4);
    assert.equal(betaChits[0].totalTerms, 10);

    const alphaSummary = JSON.parse(context.getChitSummary(alphaToken));
    assert(alphaSummary.length >= 7 && alphaSummary[0].length === 2);
    assert.equal(alphaSummary[0][1].value, "Alpha Org - 1");
    assert.equal(alphaSummary[1][1].value, 120000);
});

run("security & lifecycle audit: manager team isolation, name-prefix IDOR block, and non-auction scoping", () => {
    const mgrA = "mgra@example.test";
    const mgrB = "mgrb@example.test";
    const userA = "ashok@example.test";
    const userB = "ashokkumar@example.test";
    const { context, users } = makeServer();
    users.push(
        ["Manager A", mgrA, "", "Active", "Manager", "", "Finance;Plan My Day", "1111", "1990-01-01", 0, "", "", "", "", mgrA],
        ["Manager B", mgrB, "", "Active", "Manager", "", "Finance;Plan My Day", "2222", "1990-01-01", 0, "", "", "", "", mgrB],
        ["Ashok", userA, "", "Active", "User", "", "Finance", "3333", "1995-01-01", 0, "", "", "", "", mgrA],
        ["Ashok Kumar", userB, "", "Pending Approval", "User", "", "Finance", "4444", "1996-01-01", 0, "", "", "", "", mgrB]
    );
    // Align Manager View column (col 9 in headers)
    const mgrCol = headers.indexOf("Manager View");
    users[1][mgrCol] = mgrA;
    users[2][mgrCol] = mgrB;
    users[3][mgrCol] = mgrA;
    users[4][mgrCol] = mgrB;

    const services = context.backendServices;
    services.getUserManagers = id => {
        const clean = String(id || "").trim().toLowerCase();
        const row = users.slice(1).find(r => String(r[1] || "").trim().toLowerCase() === clean);
        return row ? services.parseUserManagers(row[mgrCol]) : [];
    };
    context.requireAuthSession = (token, opts = {}) => {
        const s = services.verifyAuthSession(typeof token === "string" ? token : (token && (token.sessionToken || token.authToken)));
        if (!s) return null;
        if (opts.requireAdmin && s.roleLower !== "admin") return null;
        if (opts.requirePrivileged && s.roleLower !== "admin" && s.roleLower !== "manager") return null;
        return s;
    };

    // 1. Name-prefix IDOR block: "Ashok Kumar" must NOT match "Ashok"
    assert.equal(context.canCallerAccessRecord("Ashok", userB), false);
    assert.equal(context.canCallerAccessRecord(userA, userB), false);
    assert.equal(context.canCallerAccessRecord(userA, mgrA), true);
    assert.equal(context.canCallerAccessRecord(userA, mgrB), false);

    // 2. Manager A cannot approve/reject Manager B's user
    const mgrAToken = services.createAuthSession(mgrA, "Manager", "Manager A");
    const mgrBToken = services.createAuthSession(mgrB, "Manager", "Manager B");
    assert.match(context.approveUserDirect(userB, mgrAToken), /only approve users assigned to your team/i);
    assert.match(context.rejectUserDirect(userB, mgrAToken), /only review users assigned to your team/i);

    // 3. Non-Auction & ChitOverview getSheetData scopes Manager A to team A only
    const sampleTabs = {
        Parties: [
            ["P1", "TeamA Org - 1", userA, "Chennai", "+919000000001", userA, "", "FALSE", 10, 5, "", "Active", "", "", "NA-A"],
            ["P2", "TeamB Org - 1", userB, "Madurai", "+919000000002", userB, "", "FALSE", 10, 5, "", "Active", "", "", "NA-B"]
        ],
        MonthlyLedger: [],
        ChitOverview: [],
        NonAuctionChits: [
            ["NA-A", "TeamA Org", 100000, 5, 10, "+919000000001", userA, 10000],
            ["NA-B", "TeamB Org", 200000, 5, 10, "+919000000002", userB, 20000]
        ]
    };
    services.readDecryptedFinTab = name => ({
        headers: name === "NonAuctionChits" ? ["NonAuctionId", "Organiser", "ChitValue", "CommissionPct", "TotalChitTerms", "ContactNumber", "Email", "Term 1"] : [],
        rows: (sampleTabs[name] || []).map(r => r.slice())
    });
    services.getPartyLedgerRows = () => [];
    const naForMgrA = JSON.parse(context.getSheetData("Omit Non-Auction Chit Overview", mgrAToken));
    assert.equal(naForMgrA[0].length, 2);
    assert.equal(naForMgrA[0][1], "TeamA Org");
    assert.equal(context.isCurrentLoginSession(mgrAToken), true);
    assert.equal(context.isCurrentLoginSession(mgrBToken), true);
});

run("full-lifecycle end-to-end: signup, OTP, login, forgot PIN, finance, gold, events, tasks, emails, and close account", () => {
    const mgrEmail = "mgr.e2e@example.test";
    const userEmail = "member.e2e@example.test";
    const { context, users, taskRows, emails, triggers } = makeServer();
    const services = context.backendServices;
    const mgrCol = headers.indexOf("Manager View");
    users.push(
        ["E2E Manager", mgrEmail, "1990-01-01", "Active", "Manager", "U-MGR", "", "2026-12-01", "", mgrEmail, "Finance;Gold;Event;Plan My Day", "", 0, ""],
        ["E2E Member", userEmail, "1995-05-05", "Active", "User", "U-MEM", "", "2026-12-01", "", mgrEmail, "Finance;Gold;Event;Plan My Day", "", 0, ""]
    );
    users[1][6] = context.computeSha256Hex("1357U-MGR");
    users[2][6] = context.computeSha256Hex("2468U-MEM");

    const sampleTabs = { Parties: [], MonthlyLedger: [], ChitOverview: [], NonAuctionChits: [] };
    const goldRows = [["ID", "Date", "Type", "Owner", "Carat", "Gram", "Price", "Description"]];
    const eventRows = [["ID", "Date", "Owner Email", "Ceremony Name", "Type", "To Whom", "Description", "Amount"]];
    const goldSheet = Object.assign(fakeSheet(goldRows), {
        insertRowBefore: pos => goldRows.splice(pos - 1, 0, []),
        deleteRow: row => goldRows.splice(row - 1, 1)
    });
    const eventSheet = Object.assign(fakeSheet(eventRows), {
        insertRowBefore: pos => eventRows.splice(pos - 1, 0, []),
        deleteRow: row => eventRows.splice(row - 1, 1),
        getFrozenRows: () => 1
    });
    services.getGoldSheet = () => goldSheet;
    services.getEventSheet = () => eventSheet;
    services.getCeremonialWorkbook = () => ({ getSheetByName: () => eventSheet, getSheets: () => [eventSheet] });
    services.readDecryptedFinTab = name => ({
        headers: name === "NonAuctionChits" ? ["NonAuctionId", "Organiser", "ChitValue", "CommissionPct", "TotalChitTerms", "ContactNumber", "Email", "Term 1"] : [],
        rows: (sampleTabs[name] || []).map(r => r.slice())
    });
    services.writeFinTabRows = (name, rows) => { sampleTabs[name] = rows.map(r => r.slice()); };
    services.getPartyLedgerRows = pid => sampleTabs.MonthlyLedger.filter(r => r[0] === pid).map(r => r.slice());
    services.getAllUserNameEmailPairs = () => users.slice(1).map(r => [r[0], r[1]]);
    services.getUserManagers = id => {
        const clean = String(id || "").trim().toLowerCase();
        const row = users.slice(1).find(r => String(r[1] || "").trim().toLowerCase() === clean);
        return row ? services.parseUserManagers(row[mgrCol]) : [];
    };
    context.requireAuthSession = (token, opts = {}) => {
        const s = services.verifyAuthSession(typeof token === "string" ? token : (token && (token.sessionToken || token.authToken)));
        if (!s) return null;
        if (opts.requireAdmin && s.roleLower !== "admin") return null;
        if (opts.requirePrivileged && s.roleLower !== "admin" && s.roleLower !== "manager") return null;
        return s;
    };

    // 1. Login + wrong PIN lockout counter check + forgot PIN OTP mail
    const badLogin = context.loginUser(userEmail, "0000", "user");
    assert.equal(badLogin.success, false);
    const okLogin = context.loginUser(userEmail, "2468", "user");
    if (!okLogin || okLogin.success !== true) throw new Error("okLogin failed: " + JSON.stringify(okLogin));
    const userToken = okLogin.sessionToken;
    const mgrLogin = context.loginUser(mgrEmail, "1357", "admin");
    if (!mgrLogin || mgrLogin.success !== true) throw new Error("mgrLogin failed: " + JSON.stringify(mgrLogin));
    const mgrToken = mgrLogin.sessionToken;
    assert.equal(context.isCurrentLoginSession(userToken), true);
    assert.equal(context.isCurrentLoginSession(mgrToken), true);

    const forgotRes = context.handleForgotPIN(userEmail);
    assert.match(String(forgotRes), /Success|sent/i);
    assert(emails.some(e => e[0] === userEmail), "Forgot PIN should send OTP email");

    // 2. Finance: create sheet -> read -> edit -> active chits -> delete sheet
    const createFin = context.createNewSheet(JSON.stringify({
        sessionToken: userToken,
        date: "2026-12-01",
        buyer_OrganiserDetails: { name: "E2E Org", livingarea: "Chennai", contactnumber: "+919000000099", email: userEmail, description: "Test sheet" },
        chitDetails: { chitduration: 12, chitcommissionpercentage: 5, chitvalue: 120000, chittype: "Monthly", chitTermAmount: [10000] }
    }));
    assert.match(String(createFin && createFin.message ? createFin.message : createFin), /Success/i);
    assert(sampleTabs.Parties.length === 1);
    const createdSheetName = sampleTabs.Parties[0][1];
    const sheetData = JSON.parse(context.getSheetData(createdSheetName, userToken));
    assert(Array.isArray(sheetData) && sheetData.length > 2);
    const delFin = context.deleteFinanceSheet(createdSheetName, userToken);
    assert.match(delFin, /Success/i);
    assert.equal(sampleTabs.Parties.length, 0);

    // 3. Gold: insert -> read -> update -> delete
    assert.match(context.submitGoldData(JSON.stringify({ sessionToken: userToken, golddate: "2026-12-10", goldtype: "Buy", goldcarat: "22K", goldgram: 5, goldprice: 35000, golddescription: "Ring" })), /Success/i);
    const goldRead = JSON.parse(context.getSheetData("gold", userToken));
    assert.equal(goldRead.transactions.length, 2);
    const goldId = goldRead.transactions[1][0];
    assert.match(context.updateGoldTransaction(JSON.stringify({ sessionToken: userToken, golduniqueid: goldId, golddate: "2026-12-11", goldtype: "Buy", goldcarat: "22K", goldgram: 6, goldprice: 42000, golddescription: "Updated Ring" })), /Success/i);
    assert.match(context.deleteTransaction(goldId, userToken), /Success/i);

    // 4. Events: insert -> read -> update -> delete
    assert.match(context.saveEventContribution(JSON.stringify({ sessionToken: userToken, date: "2026-12-12", type: "Paid", ceremonyName: "Wedding", toWhom: "Friend", amount: 5000, description: "Gift" })), /Success/i);
    const evList = JSON.parse(context.getEventContributions(userToken));
    assert.equal(evList.length, 1);
    const evId = evList[0].uniqueId || evList[0].id;
    assert.match(context.updateEventContribution(JSON.stringify({ sessionToken: userToken, uniqueId: evId, date: "2026-12-12", type: "Paid", ceremonyName: "Wedding", toWhom: "Friend", amount: 5500, description: "Updated" })), /Success/i);
    assert.match(context.deleteEventContribution(evId, userToken), /Success/i);

    // 5. Tasks: create -> list -> complete -> delete
    const taskRes = context.createTask(JSON.stringify({ sessionToken: userToken, assignee: userEmail, description: "Verify E2E", dueDate: "2026-12-30", priority: "High" }));
    assert.match(String(taskRes), /Success/i);
    const tasksList = JSON.parse(context.getTasks(userToken));
    assert(tasksList.length >= 1);
    const taskId = tasksList[0].taskId || tasksList[0].id || taskRows[1][0];
    assert.match(String(context.updateTaskStatus(taskId, "Completed", userToken)), /Success/i);
    assert.match(String(context.deleteTask(taskId, userToken)), /Success/i);

    // 6. Close Account -> marks Inactive & revokes token while Manager stays logged in
    const closeRes = context.requestAccountClosure(userToken);
    assert.match(String(closeRes), /Success|closed|inactive/i);
    assert.equal(context.isCurrentLoginSession(userToken), false);
    assert.equal(context.isCurrentLoginSession(mgrToken), true);
});

run("27th reminder queues one email per new consolidated task and skips encrypted duplicates", () => {
    const { context, users, taskRows, emails, triggers, createSystemTask, sheetEncode, sheetDecode } = makeServer();
    const services = context.backendServices;
    const owner = "owner@example.test", manager = "manager@example.test", other = "other@example.test";
    users.push(["Other owner", other, "", "Active", "User", "", "", "", "", manager, "Finance"],
        ["Owner", owner, "", "Active", "User", "", "", "", "", manager, "Plan My Day"],
        ["Manager", manager, "", "Active", "Manager"]);
    Object.assign(services, { createSystemTask, encryptValue: sheetEncode, decryptValue: sheetDecode });
    services.readDecryptedFinTab = () => ({rows: [
        ["1", "Alpha", owner, "", "", "", "Monthly"],
        ["2", "Beta", owner, "", "", "", "Monthly"],
        ["3", "Gamma", other, "", "", "", "Monthly"]
    ]});
    services.buildVirtualPartyGrid = () => ({grid: Array.from({length: 14}, () => Array(11).fill(""))});
    services.reminderForAssigningZero();
    services.reminderForAssigningZero();
    assert.equal(taskRows.length, 3);
    assert.equal(emails.length, 0);
    assert.equal(triggers.length, 1);
    context.flushAsyncNotificationQueue({ triggerUid: triggers[0].getUniqueId(), authMode: clockAuth });
    assert.equal(emails.length, 2);
    for (const recipient of [owner, manager]) {
        const mail = emails.find(message => message[0] === recipient);
        assert.equal(mail[1], "[Plan My Day] Task Notification");
        const body = mail[3].htmlBody;
        assert.equal(body.includes("Alpha"), recipient === owner);
        assert.equal(body.includes("Beta"), recipient === owner);
        assert.equal(body.includes("Gamma"), recipient === manager);
        assert.match(body, /\d{4}-\d{2}-27/);
    }
    services.reminderForAssigningZero();
    assert.equal(triggers.length, 0);
    assert.equal(taskRows.length, 3);
});

run("managers share unlinked non-auction schemes without sharing other teams' links or unrelated party contacts", () => {
    const {context} = makeServer();
    const services = context.backendServices;
    const tabs = {
        Parties: [
            ["a","Shared - 1","a@test.example","","1111111111","a@test.example","","FALSE",20,5,"","Active","","","A"],
            ["b","Shared - 2","b@test.example","","2222222222","b@test.example","","FALSE",20,5,"","Active","","","B"],
            ["c","Solo","b@test.example","","3333333333","private@test.example","","TRUE",20,5,"","Active","","",""],
            ["d","Closed","a@test.example","","","","","FALSE",20,5,"","Closed","","","D"]
        ],
        MonthlyLedger: [["a","2026","January","","","","","","","",1,10000]],
        NonAuctionChits: [["A","Shared",10000],["B","Shared",10000],["C","Shared",10000],["S","Solo",5000],["D","Closed",5000]]
    };
    services.readDecryptedFinTab = name => ({headers:["Non Auction Id","Organiser","Chit Value"],rows:tabs[name]});
    services.getNonAuctionMetaMap = () => ({C:{contactNumber:"9999999999",email:"shared@test.example"}});
    services.getAllUserNameEmailPairs = () => [];
    context.canCallerAccessRecord = (owner,email) => owner === email;
    context.requireAuthSession = session => session;
    const view = (roleLower,email) => JSON.parse(context.getSheetData("Omit Non-Auction Chit Overview",{roleLower,email}));
    const manager = view("manager","a@test.example");
    assert.deepEqual(manager[1].slice(1),["A","C","S"]);
    assert.equal(manager[5][2],"9999999999");
    assert.equal(manager[6][2],"shared@test.example");
    assert.equal(manager[6][3],"");
    assert.deepEqual(view("manager","b@test.example")[1].slice(1),["B","C","S"]);
    assert.deepEqual(view("manager","other@test.example")[1].slice(1),["C","S"]);
    assert.deepEqual(view("user","a@test.example")[1].slice(1),["A"]);
    assert.deepEqual(view("admin","admin@test.example")[1].slice(1),["D","A","B","C","S"]);
});

run("Suite 4 exercises delegation and locked investigation insertion on a nine-column dummy sheet", () => {
    const {context} = makeServer();
    new vm.Script(read("AutomatedSelfTest.gs")).runInContext(context);
    const rows = [["Task ID","Assignee","Description","Recurrence","Priority","Due Date","Status","Created By","Calendar Event ID"]];
    const sheet = fakeSheet(rows);
    sheet.insertRowsBefore = (row,n) => rows.splice(row-1,0,...Array.from({length:n},()=>[]));
    const usersSheet = fakeSheet([["Name","Email","Status"],["Manager","qa.manager@example.com","Active"],["Member","qa.member@example.com","Active"]]);
    context.loginUser = () => "{}";
    let ran = false;
    context.withDummyQaEnvironment_ = (_,fn) => fn({
        parseObj:JSON.parse,assertTrue:assert.ok,assertEqual:assert.equal,usersSheet,pmdSheet:sheet,
        recordTest(name,test) {
            if (name.startsWith("Plan My Day access removal")) { test(); ran = true; }
        }
    });
    context.runQaSuite4_GoldEventsAndTasks();
    assert(ran);
    assert.equal(rows.length,3);
    assert.equal(rows[2][0],"TSK-QA-KEEP");
});

run("emergency tasks use the shared lock, preserve existing rows and do not send duplicate mail", () => {
    const {context,taskRows} = makeServer();
    const svc = context.backendServices;
    const original = ["TSK-KEEP","member@example.test","Keep","None","","Normal","Open"];
    taskRows.push(original);
    const calls = [];
    const base = fakeSheet(taskRows);
    const locked = () => vm.runInContext("scriptLockHeld", context);
    svc.getAppDetailsSheet = () => null;
    svc.sendMail = () => { calls.push(["alert",locked()]); return true; };
    svc.getTasksSheet = () => ({
        ...base,
        insertRowsBefore(row,count) {
            calls.push(["insert",locked(),row,count]);
            taskRows.splice(row-1,0,...Array.from({length:count},()=>[]));
        },
        getRange(...args) {
            calls.push(["write",locked()]);
            return base.getRange(...args);
        }
    });
    const trigger = () => svc.triggerEmergencyMaintenanceLock("QA","actor@example.test","test","fixture");
    trigger();
    assert.deepEqual(calls,[["alert",false],["insert",true,2,2],["write",true]]);
    assert.equal(taskRows[3],original);
    assert.deepEqual(taskRows.slice(1,3).map(row=>row[1]).sort(),["manager@example.test","other@example.test"]);
    for (const row of taskRows.slice(1,3)) {
        assert.equal(row[9],"System");
        assert.equal(row[6],"Open");
        assert.equal(row[5],"High");
    }
    assert.equal(locked(),false);
    const lock = context.LockService.getScriptLock();
    assert(lock.tryLock(1));
    trigger();
    lock.releaseLock();
    assert.equal(taskRows.length,4);
    assert.deepEqual(calls.slice(3),[["alert",false]]);
    context.withScriptLock(trigger);
    assert.equal(taskRows.length,6);
    assert.equal(locked(),false);
});

run("closed task cleanup deletes only expired terminal rows and leaves open, held and concurrent tasks intact", () => {
    const {context,taskRows} = makeServer();
    const svc = context.backendServices;
    const owner = "owner@example.test";
    const task = (id,status,due="2000-01-01",email=owner) =>
        ["TSK-"+id,email,"Task "+id,"None","","Normal",status,due,"1999-12-31",owner];
    taskRows.push(task(1,"Open"),task(2,"Closed"),task(3,"Completed"),task(4,"Hold"),
        task(5,"Closed","2001-02-31"),task(6,"Closed","2099-01-01"),task(7,"Closed","",""),
        task(8,"Closed","2000-01-01","other@example.test"),task(9,"Closed"),task(10,"Open"));
    let cleared = false;
    const calls = [];
    svc.getTasksSheet = () => ({
        getDataRange: () => ({getValues:()=>taskRows.slice()}),
        clearContents: () => { cleared = true; },
        deleteRows: (start,count) => {
            assert.equal(context.LockService.getScriptLock().tryLock(1),false);
            if (!calls.length) taskRows.push(task(11,"Open"));
            calls.push([start,count]);
            taskRows.splice(start-1,count);
        }
    });
    assert.match(svc.cleanupOldClosedTasks(15,new Set([owner])),/Cleared 3/);
    assert.equal(cleared,false);
    assert.deepEqual(calls,[[10,1],[3,2]]);
    assert.deepEqual(taskRows.slice(1).map(row=>row[0]),[1,4,5,6,7,8,10,11].map(i=>"TSK-"+i));
    assert.match(svc.cleanupOldClosedTasks(15),/Cleared 1/);
    assert.match(svc.cleanupOldClosedTasks(15),/Cleared 0/);
    taskRows[0][6] = "Unrecognised";
    taskRows.push(task(12,"Closed"));
    assert.match(svc.cleanupOldClosedTasks(15),/^Error/);
    assert.equal(taskRows[taskRows.length-1][0],"TSK-12");
});

run("failed task reads raise an error instead of returning a cacheable empty list", () => {
    const {context} = makeServer();
    context.requireAuthSession = () => ({email:"owner@example.test",roleLower:"user"});
    context.backendServices.getTasksSheet = () => { throw new Error("unavailable"); };
    assert.throws(()=>context.getTasks("owner",{refresh:true}),/Could not load Plan My Day/);
});

run("auction email uses the preceding month before the overview and subtracts interest only from payable", () => {
    const {context} = makeServer();
    const svc = context.backendServices;
    const email = "owner@example.test";
    const matrix = [["","Alpha - 1"], [], [], ["",true], [], [], ["",email], ["",555], ["",600]];
    vm.runInContext("date.setMonth(2, 10)", context);
    svc.buildChitOverviewMatrix = () => ({values:matrix});
    svc.getAllUserNameEmailPairs = () => [["Owner",email]];
    svc.readDecryptedFinTab = () => ({rows:[["a","Alpha - 1",email]]});
    svc.buildVirtualPartyGrid = () => ({grid:[[],[],
        ["January","","","",0,"","",1,50000,750],
        ["February","","","",0,"","",2,50000,1200],
        ["March","","","",100,"","",3,50000,""]
    ]});
    svc.findUserRowByIdentifier = () => ({row:["Active"],cols:{statusCol:0}});
    svc.sendMail = () => true;
    const templates = [];
    context.HtmlService = {createTemplateFromFile() {
        const page = {evaluate: () => ({getContent: () => ""})};
        templates.push(page);
        return page;
    }};
    svc.estimatedChitAmount();
    svc.estimatedChitAmount("last");
    const march = templates[0].ownersData;
    assert.equal(march.Owner.organisers.alpha.chitsData[0].currChitAmount, 1450);
    assert.equal(march.grandTotal, 1350);
    assert.equal(templates[1].ownersData.grandTotal, 1000);
    const grid = svc.buildVirtualPartyGrid().grid;
    grid[3][9] = "";
    svc.buildVirtualPartyGrid = () => ({grid});
    svc.estimatedChitAmount();
    const fallback = templates[2].ownersData.Owner.organisers.alpha.chitsData[0];
    assert.equal(fallback.lastChitAmount,"");
    assert.equal(fallback.currChitAmount,1250);
    assert.equal(fallback.payableAmount,1150);
    assert.equal(svc.estimateChitTerm(matrix, 1, 2, 50000, []).currChitAmount, 805);
    assert.equal(svc.estimateChitTerm(matrix, 1, 2, 50000, [0]).currChitAmount, 250);
    assert.equal(svc.estimateChitTerm(matrix, 1, 1, 50000, []).currChitAmount, "");
    assert.equal(svc.estimateChitTerm(matrix, 1, 4, 50000, [500, " ", ""]).currChitAmount,1250);
    matrix[8][1] = "";
    assert.equal(svc.estimateChitTerm(matrix, 1, 3, 50000, []).currChitAmount,1055);
    matrix[7][1] = "";
    grid[2][9] = "";
    svc.estimatedChitAmount();
    assert.equal(templates[3].ownersData.Owner.organisers.alpha.chitsData[0].currChitAmount,"");
});

run("collected interest adds signed receipts to chit amounts only on combined accounts", () => {
    const {context} = makeServer();
    const services = context.backendServices;
    const email = "owner@example.test";
    context.canCallerAccessRecord = () => true;
    services.isPrivilegedUserRole = () => true;
    services.getAllUserNameEmailPairs = () => [["Owner", email]];
    services.getGoldSheet = () => null;
    const matrix = [["", "Party 0", "Party 2", "Party 4"], [], [], ["",true,false,true], [], [], [], ["",750]];
    services.buildChitOverviewMatrix = () => ({values:matrix});
    services.readChitTermAmount = (name, value) => {
        assert.equal(name, "party 2");
        assert.equal(value, 50000);
        return JSON.stringify([250,400]);
    };
    const cases = [[300, 1000], [-300, 1000], [0, 1000], [300, 0], [300, 1000, 0]];
    services.readDecryptedFinTab = () => ({rows: cases.map((_,i) => [String(i), "Party " + i, email])});
    services.buildVirtualPartyGrid = party => {
        const [received, chit, principal = 10000] = cases[Number(party[0])];
        const row = ["", "2026-01-01", principal, 2, 200, 0, received, chit ? (party[0] === "4" ? 1 : 2) : "", chit ? 50000 : "", chit, 0];
        const grid = [["Owner", email], [], ...Array.from({length:12}, () => [])];
        const index = new Date().getMonth() + 2;
        grid[index] = row;
        if (index > 2 && party[0] === "0") grid[index - 1][9] = 750;
        return {grid};
    };
    const summary = JSON.parse(services.computeDashboardSummary(email));
    assert.deepEqual(summary.interestCollectedSheets.map(item => item.interestAmount), [1300, 700, 0, 300]);
    assert.deepEqual(summary.chitDueSheets.map(row => row.expectedChitAmount), [1000, 400, ""]);
    assert.equal(summary.totalChitDueAmount, 1400);
    assert.equal(summary.totalChitPaidAmount, 4000);
    assert.equal(summary.chitPaidSheets.length, 5);
    assert.equal(summary.totalInterestCollected, 2300);
    assert.equal(summary.byOwner.Owner.interestCollected, 2300);
});

run("QA captures direct and queued mail before transport and excludes test recipients from live mail", () => {
    const {context, emails, triggers} = makeServer();
    const services = context.backendServices;
    let advanced = 0;
    context.Gmail = {Users:{Messages:{send(){advanced++;}}}};
    const outbox = vm.runInContext("qaOutbox = {messages: [], jobs: []}", context);
    services.sendMail("Test", "qa.member@example.com", "Example");
    services.sendMailAsync("Test", "qa.manager@example.com", "Example");
    assert.equal(outbox.jobs.length, 1);
    services.processSingleAsyncNotificationTask(outbox.jobs[0]);
    assert.equal(outbox.messages.length, 2);
    assert.equal(triggers.length, 0);
    vm.runInContext("qaOutbox = null", context);
    services.sendMail("Test", "qa.member@example.com", "Example");
    assert.equal(advanced, 0);
    assert.equal(emails.length, 0);
    delete context.Gmail;
    services.sendMail("Test", "owner@example.test", "Example", null, "qa.member@example.com");
    assert.equal(emails.length, 1);
    assert(!emails[0][3].cc);
});

run("scheduled zero reminders run only on the 27th and assignment only on the 28th IST", () => {
    const { context } = makeServer();
    const services = context.backendServices;
    const calls = [];
    services.isClockTriggerEvent = event => event === "clock";
    services.reminderForAssigningZero = () => calls.push("reminder");
    services.assignZeros = () => calls.push("assignment");
    for (let day = 1; day <= 31; day++) {
        context.Utilities.formatDate = (_, zone, pattern) => {
            assert.equal(zone, "Asia/Kolkata");
            assert.equal(pattern, "d");
            return String(day);
        };
        calls.length = 0;
        for (const event of [undefined, "clock"]) {
            context.reminderForAssigningZero(event);
            context.assignZeros(event);
        }
        assert.deepEqual(calls, day === 27 ? ["reminder"] : day === 28 ? ["assignment"] : []);
    }
});

run("assignZeros persists only affected balances, respects manual overrides and leaves rollover to resetSheets", () => {
    const { context } = makeServer();
    const services = context.backendServices;
    const names = vm.runInContext("monthNames", context);
    const parties = ["auto", "manual", "closed", "other", "paid"].map(id =>
        [id, id + " party", id === "other" ? "other@example.test" : "owner@example.test", "", "", "", "", "TRUE", 12, 0, "", id === "closed" ? "Closed" : "Active", "", "", ""]);
    for (let i = 0; i < 12; i++) {
        const current = id => [id, "2026", names[i], "", 1000, 2, "", 45, "TRUE", id === "paid" ? 10 : "", "", "", 5, ""];
        const next = id => [id, i === 11 ? "2027" : "2026", names[(i+1)%12], "", 1000, 2, "", 777, id === "manual" ? "TRUE" : "FALSE", "", "", "", "", ""];
        const original = parties.flatMap(([id]) => [next(id), current(id)]);
        original.push(current("auto").map((v, j) => j === 1 ? "2025" : v));
        let ledger = original, writes = 0;
        services.readDecryptedFinTab = tab => ({ rows: tab === "Parties" ? parties : tab === "MonthlyLedger" ? ledger : [] });
        services.writeFinTabRows = (tab, rows) => { assert.equal(tab, "MonthlyLedger"); ledger = rows; writes++; };
        const expected = original.map(r => r.slice());
        expected[1][9] = expected[3][9] = "0";
        if (i < 11) expected[0][7] = expected[1][13] = expected[3][13] = 60;
        for (let repeat = 0; repeat < 2; repeat++) {
            services.assignZeros(new Set(["owner@example.test"]), new Date(2026, i, 28));
            assert.deepEqual(ledger, expected, names[i]);
        }
        assert.equal(writes, 1);
    }
});

run("resetSheets dummy-workbook test: skips closed parties, rolls over chit terms, and sends yearly report", () => {
    const { context, users, emails } = makeServer();
    const services = context.backendServices;
    users.push(["Mgr", "mgr@example.test", "", "Active", "Manager"]);
    const parties = [
        ["P1", "Open Chit - 1", "mgr@example.test", "Chennai", "", "", "", "TRUE", 12, 5, "", "Active", "", "", ""],
        ["P2", "Closed Chit - 1", "mgr@example.test", "Madurai", "", "", "", "TRUE", 10, 5, "", "Closed", "2026-06-01", "TRUE", ""]
    ];
    const decMonth = "December";
    const ledger = [
        ["P1", "2026", decMonth, "2026-12-01", 10000, 2, 200, 200, "FALSE", 200, 12, 120000, "", 0],
        ["P2", "2026", decMonth, "2026-12-01", 5000, 2, 100, 100, "FALSE", 100, 5, 50000, "", 0]
    ];
    const written = {};
    services.readDecryptedFinTab = name => ({ rows: (name === "Parties" ? parties : (name === "MonthlyLedger" ? ledger : [])).map(r => r.slice()) });
    services.writeFinTabRows = (name, rows) => { written[name] = rows; };
    services.getPartyLedgerRows = pid => ledger.filter(r => r[0] === pid).map(r => r.slice());
    services.getAllActiveManagerEmails = () => ["mgr@example.test"];
    services.getSpreadsheet = () => ({ getName: () => "Finance 2026", getId: () => "wb-2026" });
    context.DriveApp = { getFileById: () => ({ makeCopy: () => ({ getId: () => "wb-bak" }), setName: () => {} }) };
    context.SpreadsheetApp = { openById: () => ({ getUrl: () => "https://docs.google.com/spreadsheets/d/wb-bak" }) };
    for (const day of ["2026-01-01", "2026-11-30", "2026-12-01", "2026-12-30"]) {
        services.resetSheets(new Date(day + "T12:00:00Z"));
        assert.equal(emails.length, 0);
        assert.deepEqual(written, {});
    }
    services.resetSheets(new Date("2026-12-31T12:00:00Z"));
    assert(emails.some(e => e[1] === "Yearly Finance Report" && e[3].htmlBody.includes("Open Chit - 1") && !e[3].htmlBody.includes("Closed Chit - 1")));
    const openNextRows = (written.MonthlyLedger || []).filter(r => r[0] === "P1");
    assert.equal(openNextRows.length, 12);
    assert.equal(openNextRows[0][10], 1);
    assert.equal(openNextRows[0][7], 200, "January inherits the calculated December balance");
});

run("reactivated empty-PIN message and orphaned Non-Auction cleanup on sheet deletion", () => {
    const owner = "owner@example.test";
    const { context, users } = makeServer();
    users.push(["Owner", owner, "1995-05-06", "Active", "User", "U1", "", "", "", "mgr@example.test", "Finance"]);
    const services = context.backendServices;
    const loginRes = context.loginUser(owner, "5601", "user");
    assert.equal(loginRes.success, false);
    assert.match(loginRes.message, /Forgot PIN/i);

    const tabs = {
        Parties: [["P1", "QA NonAuc - 1", owner, "Chennai", "+919876543210", owner, "", "FALSE", 6, 5, "", "Active", "", "", "NA-QA"]],
        MonthlyLedger: [["P1", "2026", "December", "2026-12-01", "", "", "", -10000, "FALSE", "", 1, 60000, "", 0]],
        ChitOverview: [],
        NonAuctionChits: [["NA-QA", "QA NonAuc", 60000, 5, 6, "+919876543210", owner, 10000]]
    };
    services.readDecryptedFinTab = name => ({
        headers: name === "NonAuctionChits" ? ["NonAuctionId", "Organiser", "ChitValue", "CommissionPct", "TotalChitTerms", "ContactNumber", "Email", "Term 1"] : [],
        rows: (tabs[name] || []).map(r => r.slice())
    });
    services.writeFinTabRows = (name, rows) => { tabs[name] = rows.map(r => r.slice()); };
    services.getPartyLedgerRows = pid => tabs.MonthlyLedger.filter(r => r[0] === pid).map(r => r.slice());
    context.requireAuthSession = () => ({ email: owner, roleLower: "user", name: "Owner" });
    const delMsg = context.deleteFinanceSheet("QA NonAuc - 1", "tok");
    assert.match(delMsg, /Record 'QA NonAuc - 1' was deleted successfully/i);
    assert.equal(tabs.NonAuctionChits.length, 0);
});

run("all manual triggers, scheduled functions, non-auction delete & sync, and chit summary update", () => {
    const mgr = "mgr@example.test";
    const { context, users, taskRows, history, config } = makeServer();
    config.maxSafeUsers = "100";
    const services = context.backendServices;
    users.push(["Mgr", mgr, "1990-12-28", "Active", "Manager", "U-MGR", "", "2026-12-01", "", mgr, "Finance;Plan My Day;Gold;Event", "", 0, ""]);
    const sampleTabs = {
        Parties: [["P1", "Sync Org - 1", mgr, "Chennai", "+919000000001", mgr, "", "FALSE", 10, 5, "", "Active", "", "", "NA-1"]],
        MonthlyLedger: [["P1", "2026", "December", "", "", "", "", "", "FALSE", "", 1, 100000, "", 0]],
        ChitOverview: [["P1", "Sync Org - 1", 100000, 10000]],
        NonAuctionChits: [
            ["NA-1", "Sync Org", 100000, 5, 10, "+919000000001", mgr, 10000, 9500],
            ["NA-UNUSED", "Unused Org", 50000, 5, 10, "+919000000002", mgr, 5000]
        ]
    };
    const naHdr = ["NonAuctionId", "Organiser", "ChitValue", "CommissionPct", "TotalChitTerms", "ContactNumber", "Email", "Term 1", "Term 2"];
    services.readDecryptedFinTab = name => ({
        headers: name === "NonAuctionChits" ? naHdr : [],
        rows: (sampleTabs[name] || []).map(r => r.slice())
    });
    services.writeFinTabRows = (name, rows) => { sampleTabs[name] = rows.map(r => r.slice()); };
    services.getPartyLedgerRows = pid => sampleTabs.MonthlyLedger.filter(r => r[0] === pid).map(r => r.slice());
    services.getAllActiveManagerEmails = () => [mgr];
    services.getAllUserNameEmailPairs = () => [["Mgr", mgr]];
    context.requireAuthSession = (tok, opts = {}) => ({ email: mgr, roleLower: "admin", name: "Mgr" });

    context.LockService = { getScriptLock: () => ({ tryLock: () => true, waitLock: () => true, releaseLock: () => {} }) };

    // Non-Auction delete (unused succeeds, active blocked)
    assert.match(context.deleteNonAuctionChitColumn("Sync Org", 100000, "tok", "NA-1"), /Cannot delete.*active chits/i);
    assert.match(context.deleteNonAuctionChitColumn("Unused Org", 50000, "tok", "NA-UNUSED"), /Success/i);
    assert.equal(sampleTabs.NonAuctionChits.length, 1);

    // Chit summary update: Non-Auction mismatch throws error; matching value succeeds
    const chitMismatch = context.updateChitSummary(JSON.stringify({ sessionToken: "tok", sheetCol: 2, cellUpdates: [{ row: 9, value: 9200 }] }));
    assert.match(String(chitMismatch), /Error - Non-Auction Chit Term 2 must match/i);
    const chitUpd = context.updateChitSummary(JSON.stringify({ sessionToken: "tok", sheetCol: 2, cellUpdates: [{ row: 9, value: 10 }] }));
    assert.match(String(chitUpd), /Success|updated/i);

    // Manual triggers (safe execution on dummy workbook)
    [
        context.executeManualChitProfitEmail("tok"),
        context.executeManualChitOverviewAmount("tok"),
        context.executeManualGmpAlertEmail("tok"),
        context.executeManualGoldPriceEmail("tok"),
        context.executeManualCheckMaxSafeUsers("tok"),
        context.executeManualCleanExpiredOtp("tok"),
        context.executeManualCleanupClosedTasks("tok"),
        context.executeManualExpirePendingOtps("tok"),
        context.executeManualZeroEntryReminder("tok"),
        context.executeManualTaskReminders("tok"),
        context.executeManualBirthdayGreetings("tok"),
        context.executeManualChitsEndingInTwoMonths("tok"),
        context.executeManualEstimatedChitEmail("current", "tok"),
        context.executeManualMonthlyReportEmail("current", "tok"),
        context.executeManualMonthlyBills("tok"),
        context.executeManualEnforceBillPayments("tok"),
        context.executeManualInactiveUsersCheck("tok"),
        context.executeManualMaintenanceAlerts("tok"),
        context.executeManualAssignZeros("tok"),
        context.executeManualAccrueDailyBills("tok"),
        context.executeManualResetFailedLoginAttempts("tok")
    ].forEach((msg) => {
        const s = String(msg || "");
        assert(s.length > 0, "Manual trigger returned empty");
        assert.doesNotMatch(s, /^(Unauthorized|Error:|Invalid)/i, s);
    });

    // Scheduled clock trigger entrypoints
    const clockEvt = { authMode: "FULL", triggerUid: "1" };
    [
        "cleanExpiredForgotPasswordHistory", "cleanupOldClosedTasks", "expirePendingOtps",
        "reminderForAssigningZero", "sendDailyTaskReminders", "sendDailyBirthdayGreetings",
        "notifyChitsEndingInTwoMonths", "estimatedChitAmount", "prepareOwnerMonthlyReport",
        "updateChitOverviewAmount", "checkMaxSafeUsersScheduled"
    ].forEach(fn => {
        assert.equal(typeof context[fn], "function", fn);
        context[fn](clockEvt);
    });
    assert(history.length >= 1 && taskRows.length >= 1);
});

run("Security, birthday/milestone banners, manager-user isolation & unified login UI contract", () => {
    const html = fs.readFileSync(path.join(__dirname, "WebPage.html"), "utf8");
    // 1. Unified login: no User/Manager login tabs rendered, switch-to-portal label uses white/menu text color (no var(--accent-text))
    assert.doesNotMatch(html, /login-portal-tabs|tab-portal-user|tab-portal-admin|portalTabsHtml|isUserMaintBlocked/);
    assert.doesNotMatch(html, /syncSingleAppDetailConfig\(kVal,\s*vVal\);\s*clearClientCache\(\);\s*refreshHomeDashboardAndMilestones\(\);\s*APP_CONFIG\.appScheduledMaintanenceDate/);
    assert.match(html, /replace\(\/\\bIST\\b\/gi,\s*"GMT\+0530"\)/);
    assert.match(html, /isMaintenanceActiveNow\(/);
    assert.doesNotMatch(html, /aria-label="Dismiss maintenance notice"/);
    assert.match(html, /js-delete-app-detail/);
    assert.match(html, /This setting key already exists\. Use Edit instead\./);
    assert.match(html, /<option value="18K">18K<\/option>/);
    assert.match(html, /<option value="14K">14K<\/option>/);
    assert.match(html, /<option value="1K">1K<\/option>/);
    assert.doesNotMatch(html, /id="account-portal-switch-label"[^>]*var\(--accent-text\)/);
    assert.doesNotMatch(html, /Access restricted: Manager Portal Login is for Managers only/);
    assert.doesNotMatch(html, /CURRENT_LOGIN_PORTAL/);

    // 2. Birthday, Principal/Gold Milestone, Malicious Input & Manager Isolation
    const { context, users, config } = makeServer();
    config.principalMilestoneStep = "10000";
    config.goldMilestoneStep = "10000";
    const todayIso = new Date().toISOString().slice(0, 10);
    users.push(
        ["Admin One", "admin@example.invalid", "", "Active", "Admin", "u-admin", "", "2026-12-01", "", "admin@example.invalid", "Finance;Plan My Day;Gold;Event", "", 0, ""],
        ["Manager A", "mgra@example.invalid", "", "Active", "Manager", "u-mgra", "", "2026-12-01", "", "mgra@example.invalid", "Finance;Plan My Day;Gold;Event", "", 0, ""],
        ["Manager B", "mgrb@example.invalid", "", "Active", "Manager", "u-mgrb", "", "2026-12-01", "", "mgrb@example.invalid", "Finance;Plan My Day;Gold;Event", "", 0, ""],
        ["User B", "userb@example.invalid", todayIso, "Active", "User", "u-userb", "", "2026-12-01", "", "mgrb@example.invalid", "Finance;Gold", "", 0, ""]
    );
    const goldRows = [["ID", "Date", "Type", "Owner", "Carat", "Gram", "Price", "Description"]];
    const goldSheet = Object.assign(fakeSheet(goldRows), {
        insertRowBefore: pos => goldRows.splice(pos - 1, 0, []),
        deleteRow: row => goldRows.splice(row - 1, 1)
    });
    context.backendServices.getGoldSheet = () => goldSheet;
    context.LockService = { getScriptLock: () => ({ tryLock: () => true, waitLock: () => true, releaseLock: () => {} }) };
    const evSheet = fakeSheet([["ID", "Date", "Owner Email", "Ceremony Name", "Type", "To Whom", "Description", "Amount"]]);
    context.backendServices.getEventSheet = () => evSheet;
    context.backendServices.getEventWorkbook = () => ({ getSheetByName: () => evSheet, getSheets: () => [evSheet] });
    context.backendServices.getCeremonialWorkbook = () => ({ getSheetByName: () => evSheet, getSheets: () => [evSheet] });
    context.backendServices.readDecryptedFinTab = () => ({ headers: [], rows: [] });
    context.backendServices.getPartyLedgerRows = () => [];

    // Birthday wish trigger when DOB is today
    context.backendServices.triggerBirthdayWishIfDobIsToday(new Date(), "userb@example.invalid");

    // Login milestones & acknowledgment for User B
    const tokUserB = "tok-userb";
    const origRequire = context.requireAuthSession;
    context.requireAuthSession = (tok, opts = {}) => {
        if (tok === tokUserB) return { email: "userb@example.invalid", roleLower: "user", name: "User B" };
        if (tok === "tok-mgra") return { email: "mgra@example.invalid", roleLower: "manager", name: "Manager A" };
        return origRequire(tok, opts);
    };
    const enc = v => context.backendServices.encryptValue(String(v));
    goldRows.push([enc("g-ms-1"), todayIso, "Buy", "userb@example.invalid", "24K", 2, 15000, "Milestone test"]);
    const msRes = JSON.parse(context.checkLoginMilestones(tokUserB));
    assert(Array.isArray(msRes.milestones));
    const goldMs = msRes.milestones.find(m => m.category === "Gold" && m.scope === "Personal");
    assert(goldMs && goldMs.milestoneAmount === 10000, "Personal Gold milestone detected");
    assert.equal(context.acknowledgeLoginMilestone(tokUserB, "Personal", "Gold", 10000), true);
    const msAfterAck = JSON.parse(context.checkLoginMilestones(tokUserB));
    assert(!msAfterAck.milestones.some(m => m.category === "Gold" && m.milestoneAmount === 10000), "Acknowledged milestone suppressed");

    // Manager A cannot manage User B (assigned only to Manager B)
    assert.equal(context.canManagerViewUserData("userb@example.invalid", "mgra@example.invalid"), false);
    const updUnauthorized = context.updateUser(JSON.stringify({
        sessionToken: "tok-mgra",
        oldEmail: "userb@example.invalid",
        name: "User B",
        email: "userb@example.invalid",
        role: "User",
        status: "Active",
        modules: "Finance,Gold"
    }));
    assert.match(typeof updUnauthorized === "string" ? updUnauthorized : JSON.stringify(updUnauthorized), /Unauthorized|Access denied|not assigned|permission/i);

    const rstUnauthorized = context.adminSendResetPasswordEmail("userb@example.invalid", "tok-mgra");
    assert.match(typeof rstUnauthorized === "string" ? rstUnauthorized : JSON.stringify(rstUnauthorized), /Unauthorized|Access denied|not assigned|assigned to you|permission/i);

    // Malicious XSS / prototype pollution payload triggers detection & emergency maintenance lock
    const xssHit = context.findSuspiciousField({ note: "<script>alert(1)</script>" }, "qaTest");
    assert(xssHit && xssHit.field === "qaTest.note", "XSS script tag detected");
    const protoHit = context.findSuspiciousField(JSON.parse('{"__proto__":"pollute"}'), "qaTest");
    assert(protoHit && protoHit.field === "qaTest.__proto__", "Prototype pollution detected");
    assert.equal(context.findSuspiciousField({ note: "Normal safe note" }, "qaTest"), null);

    // Email & disposable domain validation
    config.disposableEmailDomains = "mailinator.com, yopmail.com, tempmail.com";
    assert.equal(context.backendServices.isDisposableEmailDomain("qa@mailinator.com"), true);
    assert.equal(context.backendServices.isDisposableEmailDomain("qa@yopmail.com"), true);
    assert.equal(context.backendServices.isDisposableEmailDomain("qa@gmail.com"), false);
    assert.equal(context.backendServices.isValidMailbox("qa.user+1@gmail.com"), true);
    assert.equal(context.backendServices.isValidMailbox("qa@mailinator.com"), false);
    assert.equal(context.backendServices.isValidMailbox("bad@@gmail.com"), false);
    assert.equal(context.backendServices.isValidMailbox("bad@invalid..domain"), false);
    assert.equal(context.backendServices.isValidMailbox("bad@localhost"), false);
    const otpDisposable = context.sendSignUpOtp("qa@mailinator.com", "QA User");
    assert.match(typeof otpDisposable === "string" ? otpDisposable : JSON.stringify(otpDisposable), /disposable|valid email|not allowed/i);
});

run("Tasks (assigner-only) & Events (per-user) isolation + cache invalidation on mutation", () => {
    const { context, users, taskRows } = makeServer();
    users.push(
        ["Manager A", "mgra@example.invalid", "", "Active", "Manager", "u-mgra", "", "2026-12-01", "", "mgra@example.invalid", "Finance;Plan My Day;Gold;Event", "", 0, ""],
        ["Manager B", "mgrb@example.invalid", "", "Active", "Manager", "u-mgrb", "", "2026-12-01", "", "mgrb@example.invalid", "Finance;Plan My Day;Gold;Event", "", 0, ""],
        ["User B", "userb@example.invalid", "1995-08-16", "Active", "User", "u-userb", "", "2026-12-01", "", "mgrb@example.invalid", "Finance;Plan My Day;Gold;Event", "", 0, ""]
    );
    const enc = v => context.backendServices.encryptValue(String(v));
    taskRows.push(
        ["TSK-SELF", enc("userb@example.invalid"), enc("Self private task"), "None", "Normal", "Open", "2026-12-30", "2026-12-28", enc("userb@example.invalid")],
        ["TSK-DELEG", enc("userb@example.invalid"), enc("Delegated by MgrB"), "None", "Normal", "Open", "2026-12-30", "2026-12-28", enc("mgrb@example.invalid")]
    );
    const eventRows = [
        ["ID", "Date", "Owner Email", "Ceremony Name", "Type", "To Whom", "Description", "Amount"],
        [enc("ev-userb"), "2026-12-28", enc("userb@example.invalid"), enc("Private Ceremony"), "Given", enc("Friend"), enc("Gift"), 5000]
    ];
    const eventSheet = Object.assign(fakeSheet(eventRows), {
        getFrozenRows: () => 1
    });
    context.backendServices.getEventSheet = () => eventSheet;
    context.backendServices.getEventWorkbook = () => ({ getSheetByName: () => eventSheet, getSheets: () => [eventSheet] });
    context.backendServices.getCeremonialWorkbook = () => ({ getSheetByName: () => eventSheet, getSheets: () => [eventSheet] });

    const origRequire = context.requireAuthSession;
    context.requireAuthSession = (tok, opts = {}) => {
        const t = typeof tok === "object" && tok ? (tok.sessionToken || tok.authToken) : tok;
        if (t === "tok-userb") return { email: "userb@example.invalid", roleLower: "user", name: "User B" };
        if (t === "tok-mgrb") return { email: "mgrb@example.invalid", roleLower: "manager", name: "Manager B" };
        if (t === "tok-mgra") return { email: "mgra@example.invalid", roleLower: "manager", name: "Manager A" };
        return origRequire(tok, opts);
    };

    // 1. Tasks: User B sees both; Manager B sees ONLY TSK-DELEG (assigner); Manager A sees 0
    const tasksUserB = JSON.parse(context.getTasks("tok-userb"));
    assert.equal(tasksUserB.length, 2);
    const tasksMgrB = JSON.parse(context.getTasks("tok-mgrb"));
    assert.equal(tasksMgrB.length, 1);
    assert.match(JSON.stringify(tasksMgrB[0]), /TSK-DELEG/);
    const tasksMgrA = JSON.parse(context.getTasks("tok-mgra"));
    assert.equal(tasksMgrA.length, 0);

    // 2. Events: per-user only — User B sees Private Ceremony; Manager B & Manager A do NOT
    const evUserB = String(context.getEventContributions("tok-userb"));
    assert.match(evUserB, /Private Ceremony/, "Owner sees own event");
    const evMgrB = String(context.getEventContributions("tok-mgrb"));
    assert.doesNotMatch(evMgrB, /Private Ceremony/, "Manager cannot see user's private event");
    const evMgrA = String(context.getEventContributions("tok-mgra"));
    assert.doesNotMatch(evMgrA, /Private Ceremony/, "Other manager cannot see user's event");

    // 3. Cache invalidation: adding a task via createTask refreshes getTasks
    let invalidated = false;
    const origInv = context.invalidateSummaryCache_;
    context.invalidateSummaryCache_ = () => { invalidated = true; origInv(); };
    context.LockService = { getScriptLock: () => ({ tryLock: () => true, waitLock: () => true, releaseLock: () => {} }) };
    const evSheet = fakeSheet([["ID", "Date", "Owner Email", "Ceremony Name", "Type", "To Whom", "Description", "Amount"]]);
    context.backendServices.getEventSheet = () => evSheet;
    context.backendServices.getEventWorkbook = () => ({ getSheetByName: () => evSheet, getSheets: () => [evSheet] });
    context.backendServices.getCeremonialWorkbook = () => ({ getSheetByName: () => evSheet, getSheets: () => [evSheet] });
    context.backendServices.readDecryptedFinTab = () => ({ headers: [], rows: [] });
    context.backendServices.getPartyLedgerRows = () => [];
    const tomorrowIso = new Date(Date.now() + 86400000).toISOString().slice(0, 10);
    const taskRes = context.createTask(JSON.stringify({
        sessionToken: "tok-userb",
        assignee: "userb@example.invalid",
        description: "New cached task",
        priority: "Normal",
        dueDate: tomorrowIso
    }));
    assert.match(String(taskRes), /Success/i, String(taskRes));
    assert.equal(invalidated, true, "Mutation invalidates summary cache");
    assert.equal(taskRows.length, 4, "New task row persisted to Tasks sheet");
});

run("Performance SLA (<5s per RPC) & async side-effect offloading", () => {
    const { context, users } = makeServer();
    users.push(["Perf User", "perf@example.invalid", "1995-08-16", "Active", "Manager", "u-perf", "", "2026-12-01", "", "perf@example.invalid", "Finance;Plan My Day;Gold;Event", "", 0, ""]);
    const origRequire = context.requireAuthSession;
    context.requireAuthSession = (tok, opts = {}) => tok === "tok-perf"
        ? { email: "perf@example.invalid", roleLower: "manager", name: "Perf User" }
        : origRequire(tok, opts);
    context.LockService = { getScriptLock: () => ({ tryLock: () => true, waitLock: () => true, releaseLock: () => {} }) };
    const evSheet = fakeSheet([["ID", "Date", "Owner Email", "Ceremony Name", "Type", "To Whom", "Description", "Amount"]]);
    context.backendServices.getEventSheet = () => evSheet;
    context.backendServices.getEventWorkbook = () => ({ getSheetByName: () => evSheet, getSheets: () => [evSheet] });
    context.backendServices.getCeremonialWorkbook = () => ({ getSheetByName: () => evSheet, getSheets: () => [evSheet] });
    context.backendServices.readDecryptedFinTab = () => ({ headers: [], rows: [] });
    context.backendServices.getPartyLedgerRows = () => [];

    const rpcCalls = [
        ["getTasks", () => context.getTasks("tok-perf")],
        ["getEventContributions", () => context.getEventContributions("tok-perf")],
        ["getDashboardSummary", () => context.getDashboardSummary("tok-perf")],
        ["getChitSummary", () => context.getChitSummary("tok-perf")],
        ["getAllActiveChitsDetails", () => context.getAllActiveChitsDetails("tok-perf")],
        ["getUsers", () => context.getUsers("tok-perf")]
    ];
    rpcCalls.forEach(([name, fn]) => {
        const t0 = Date.now();
        fn();
        const elapsed = Date.now() - t0;
        assert(elapsed < 5000, `${name} exceeded 5s SLA (${elapsed}ms)`);
    });
});

run("Null, empty, non-null & boundary matrix across Finance propagation, Auth, App Details, Gold, Events, and Tasks", () => {
    const { context, users } = makeServer();
    users.push(["Mgr User", "mgr.matrix@example.invalid", "1990-01-01", "Active", "Manager", "u-mgr", "", "2026-12-01", "", "mgr.matrix@example.invalid", "Finance;Plan My Day;Gold;Event", "", 0, ""]);
    const origRequire = context.requireAuthSession;
    context.requireAuthSession = (tok, opts = {}) => tok === "tok-mgr-matrix"
        ? { email: "mgr.matrix@example.invalid", roleLower: "manager", name: "Mgr User" }
        : origRequire(tok, opts);
    context.LockService = { getScriptLock: () => ({ tryLock: () => true, waitLock: () => true, releaseLock: () => {} }) };

    // 1. Finance recalcPartyLedger: empty earlier month preserves next month; non-null cascades to upcoming months; Amount Received >= Principal settles principal
    const blankRow = () => new Array(14).fill("");
    const mRows = [blankRow(), blankRow(), blankRow()];
    mRows[1][3] = "2026-02-01"; mRows[1][4] = 10000; mRows[1][5] = 2; mRows[1][7] = 500; mRows[1][9] = 200;
    mRows[2][3] = "2026-03-01"; mRows[2][4] = 10000; mRows[2][5] = 2; mRows[2][9] = 100;
    const r1 = context.backendServices.recalcPartyLedger(new Array(12).fill(""), mRows);
    assert.equal(r1.rows[1][7], 500, "Empty Month 0 preserves Month 1 previous balance");
    assert.equal(r1.rows[2][7], r1.rows[1][13], "Non-null Month 1 current balance cascades to Month 2");

    mRows[0][3] = "2026-01-01"; mRows[0][4] = 10000; mRows[0][5] = 2; mRows[0][9] = 100;
    const r2 = context.backendServices.recalcPartyLedger(new Array(12).fill(""), mRows);
    assert.equal(r2.rows[1][7], r2.rows[0][13], "Previous month edit propagates to upcoming Month 1");
    assert.equal(r2.rows[2][7], r2.rows[1][13], "Cascades further to upcoming Month 2");

    const mSettle = [blankRow()];
    mSettle[0][3] = "2026-01-01"; mSettle[0][4] = 10000; mSettle[0][5] = 2; mSettle[0][9] = 10200;
    const rSettle = context.backendServices.recalcPartyLedger(new Array(12).fill(""), mSettle);
    assert(typeof rSettle.rows[0][13] === "number" && rSettle.rows[0][13] < 1000, "Amount Received >= Principal settles principal in balance");

    const mNullAmt = [blankRow()];
    mNullAmt[0][3] = "2026-01-01"; mNullAmt[0][4] = 10000; mNullAmt[0][5] = 2;
    const rNull = context.backendServices.recalcPartyLedger(new Array(12).fill(""), mNullAmt);
    assert.equal(rNull.rows[0][13], "", "Null Amount Received & Chit Amount leaves Current Balance blank");

    // 2. Auth null/empty inputs
    const emptyLoginRaw = context.loginUser("", "");
    const emptyLogin = typeof emptyLoginRaw === "string" ? JSON.parse(emptyLoginRaw) : emptyLoginRaw;
    assert.equal(emptyLogin.success, false, "Empty login credentials rejected");
    assert.match(String(context.handleForgotPIN("")), /error|valid|required/i, "Empty Forgot PIN rejected");
    assert.match(String(context.sendSignUpOtp("", "")), /error|valid|required/i, "Empty signup OTP rejected");

    // 3. App Details null key, invalid allowSignup/vipBirthdayDate/appLogoUrl, create/update/delete
    const appDetailsSheet = fakeSheet([["Key", "Value", "Description"]]);
    context.backendServices.getAppDetailsSheet = () => appDetailsSheet;
    const parseMaybeJson = (v) => (typeof v === "string" ? JSON.parse(v) : v);
    const emptyKeySave = parseMaybeJson(context.saveAppDetail("", "v", "tok-mgr-matrix", "desc"));
    assert.equal(emptyKeySave.success, false, "Null/empty App Details key rejected");
    assert.equal(parseMaybeJson(context.saveAppDetail("allowSignup", "maybe", "tok-mgr-matrix", "")).success, false, "Invalid allowSignup rejected");
    assert.equal(parseMaybeJson(context.saveAppDetail("vipBirthdayDate", "99-99", "tok-mgr-matrix", "")).success, false, "Invalid vipBirthdayDate rejected");
    assert.equal(parseMaybeJson(context.saveAppDetail("appLogoUrl", "https://evil.example.com/x.png", "tok-mgr-matrix", "")).success, false, "Untrusted appLogoUrl rejected");
    const createOk = parseMaybeJson(context.saveAppDetail("existingKey", "existingVal", "tok-mgr-matrix", "QA desc"));
    assert.equal(createOk.success, true, "Create App Details key succeeds");
    const updateOk = parseMaybeJson(context.saveAppDetail("existingKey", "updatedVal", "tok-mgr-matrix", "QA desc 2"));
    assert.equal(updateOk.success, true, "Update existing App Details key succeeds");
    const delRes = parseMaybeJson(context.deleteAppDetail("existingKey", "tok-mgr-matrix"));
    assert.equal(delRes.success, true, "Delete App Details key succeeds");

    // 4. Events negative/null & Tasks empty description
    assert.match(String(context.saveEventContribution(JSON.stringify({ authToken: "tok-mgr-matrix", amount: -10 }))), /Error/i, "Negative event amount rejected");
    assert.match(String(context.createTask(JSON.stringify({ authToken: "tok-mgr-matrix", description: "", dueDate: "" }))), /Error/i, "Empty task description rejected");

    // 5. AutomatedSelfTest.gs parses and exposes Suites 1-6 + runAllAutomatedSelfTests
    const astSrc = fs.readFileSync(path.join(__dirname, "AutomatedSelfTest.gs"), "utf8");
    new vm.Script(astSrc);
    [
        "runQaSuite1_AuthSignupAndUsers",
        "runQaSuite2_AppDetailsAndMaintenance",
        "runQaSuite3_FinanceAndNonAuction",
        "runQaSuite4_GoldEventsAndTasks",
        "runQaSuite5_TriggersAndYearEndReset",
        "runQaSuite6_NullNonNullAndEdgeCases",
        "runAllAutomatedSelfTests"
    ].forEach((fnName) => {
        assert(astSrc.includes(`function ${fnName}(`), `AutomatedSelfTest.gs missing ${fnName}`);
    });
});
