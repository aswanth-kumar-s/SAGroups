/**
 * Description: Runs simulated server tests by default or local Chromium checks with --browser or --session-only.
 * Created By: Aswanth Kumar S
 * Created Date: 2026-12-28
 */
if (process.argv.includes("--browser") || process.argv.includes("--session-only")) return runBrowserChecks();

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
    const metadata=[];
    return {
        getDeveloperMetadata:()=>metadata,
        addDeveloperMetadata:(key,value)=>metadata.push({getKey:()=>key,getValue:()=>value}),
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
    const users = [headers.slice()];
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
        requireAuthSession: data => data?.sessionToken === "manager" ? { roleLower: "manager", email: "actor@example.test" } : null,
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
        sessionToken: "manager", status: "Active", managers: ["manager@example.test"], markBillPaid: "Yes", internalEmployee: "No"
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
    const result = context.saveAppDetail(bullionKey, previous, { sessionToken: "manager" });
    assert.equal(result.success, true);
    assert.equal(rows[1][2], "keep");
    assert.deepEqual(rows[2], ["emailList", "[]", "keep"]);
    assert.deepEqual(JSON.parse(rows[1][1]), { currency: "INR", ...schedule });
    assert.equal(context.tempUpdateLiveGoldSilverMarketHours_, undefined);
});

run("only Manager and User are recognized and unknown roles cannot gain manager access", () => {
    const {context:c}=makeServer(), b=c.backendServices;
    assert.equal(b.accountRole(" mANager "),"Manager");
    for (const role of ["User","Owner","unknown","",null]) assert.equal(b.accountRole(role),"User");
    assert.equal(b.isPrivilegedUserRole("unknown@example.test"),false);
    assert(frontend.includes(".managerSendResetPasswordEmail("));
    assert.equal(typeof c.managerSendResetPasswordEmail,"function");
});

run("browser RPC surface excludes storage helpers and retired manager utilities", () => {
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
        role: "Manager", status: "Active"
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

run("PIN reset searches live Sent mail on every send without using a cached ID", () => {
    const { context, users } = makeServer();
    users.push(["Test User", "test@example.test", "", "Active", "User", "uuid", "1234"]);
    const sent = [];
    let searches = 0, byId=0;
    context.GmailApp = {
        search: () => ++searches===1 ? [] : [{getMessages:()=>[{
            getSubject: () => "PIN Reset", getTo: () => "test@example.test", getFrom: () => "app@example.test",
            getHeader: name => name === "Message-ID" ? "<first-reset@app.example.test>" : "",
            getThread: () => ({ getId: () => "reset-thread" }), getDate:()=>new Date(1000)
        }]}],
        getMessageById:()=>{byId++;throw Error("Unexpected cached ID read");}
    };
    context.Gmail = { Users: { Messages: { send: payload => ({id:String(sent.push(payload))}) } } };
    assert.match(context.handleForgotPIN("test@example.test"), /^Success/);
    assert.match(context.handleForgotPIN("test@example.test"), /^Success/);
    assert.equal(searches, 2);
    assert.equal(byId,0);
    assert.equal(sent.length,2);
    assert.equal(sent[0].threadId, undefined);
    assert.equal(sent[1].threadId, "reset-thread");
    assert(!backend.includes("gmail_anchor_"));
});

run("latest sent message wins across conversations and pages even when a caller passes a stale message",()=>{
    const {context:c}=makeServer(), sent=[], starts=[];
    const address="member@example.test", subject="Report";
    const message=(id,time,to=address)=>({
        getFrom:()=>"app@example.test",getTo:()=>to,getSubject:()=>subject,getDate:()=>new Date(time),
        getHeader:k=>k==="Message-ID"?"<"+id+"@example.test>":"",getThread:()=>({getId:()=>id})
    });
    const thread=(...messages)=>({getMessages:()=>messages});
    c.GmailApp={search:(q,start,size)=>{
        starts.push(start);
        return start ? [thread(message("latest",600),message("earlier",500))] :
            Array.from({length:size},(_,i)=>thread(message("prior"+i,100+i),message("wrong",900,"other@example.test")));
    }};
    c.Gmail={Users:{Messages:{send:payload=>({id:String(sent.push(payload))})}}};
    assert(c.backendServices.replyMail(subject,[message("stale",1000)],address,"Update"));
    assert.deepEqual(starts,[0,20]);
    assert.equal(sent.length,1);
    assert.equal(sent[0].threadId,"latest");
    assert(Buffer.from(sent[0].raw,"base64").toString().includes("In-Reply-To: <latest@example.test>"));
});

run("metadata recovery examines later pages and messages within the same thread before sending once",()=>{
    const {context:c}=makeServer(), sent=[];
    c.GmailApp={search:()=>{throw Error("search unavailable")}};
    c.Gmail={Users:{Messages:{
        list:(_,opts)=>opts.pageToken ? {messages:[{id:"new",threadId:"shared"}]} :
            {messages:[{id:"old",threadId:"other"},{id:"mismatch",threadId:"shared"}],nextPageToken:"more"},
        get:(_,id)=>({threadId:id==="old"?"other":"shared",internalDate:id==="old"?"100":"300",
            payload:{headers:Object.entries({Subject:"Report",To:"member@example.test",From:"app@example.test",
                Cc:id==="mismatch"?"other@example.test":"","Message-ID":"<"+id+"@example.test>"}).map(([name,value])=>({name,value}))}}),
        send:payload=>({id:String(sent.push(payload))})
    }}};
    assert(c.backendServices.sendMail("Report","member@example.test","Update"));
    assert.equal(sent.length,1);
    assert.equal(sent[0].threadId,"shared");
    assert(Buffer.from(sent[0].raw,"base64").toString().includes("In-Reply-To: <new@example.test>"));
});

run("an manager PIN reset clears the active user's PIN date and uses the common subject", () => {
    const server = makeServer();
    server.users.push(["Test User", "test@example.test", "", "Active", "User", "uuid", "1234", "2026-11-01", "", "actor@example.test"]);
    server.users.push(["Other User", "other@example.test", "", "Active", "User", "", "", "", "", "other-manager@example.test"]);
    assert.equal(server.context.managerSendResetPasswordEmail("other@example.test", { sessionToken: "manager" }).success, false);
    server.properties.set("PIN_PEPPER","dummy");
    server.properties.set("PIN_KEY_CHECK",server.context.computeSha256Hex("dummy"));
    const existing = server.context.backendServices.newPinHash("4829","uuid");
    server.users[1][6] = existing;
    const result = server.context.managerSendResetPasswordEmail("test@example.test", { sessionToken: "manager" });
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

function enableDataKey(context, properties) {
    const key = crypto.randomBytes(32).toString("hex");
    properties.set("DATA_ENCRYPTION_KEY",key);
    properties.set("DATA_KEY_CHECK",context.computeSha256Hex(key));
}

run("AES-GCM matches Node crypto, supports Unicode and rejects tampering", () => {
    const {context:c,properties, sheetEncode, sheetDecode} = makeServer();
    assert.throws(()=>sheetEncode("earlier"),/key unavailable/);
    const key = crypto.randomBytes(32);
    properties.set("DATA_ENCRYPTION_KEY", key.toString("hex"));
    properties.set("DATA_KEY_CHECK", c.computeSha256Hex(key.toString("hex")));
    vm.runInContext("executionCache = {}",c);
    const message = "user \u20b9 \u0ba4 1234 % 99 \ud83d\udce4";
    const encoded = sheetEncode(message);
    assert(encoded.startsWith("ENC_GCM:"));
    assert.notEqual(encoded,sheetEncode(message));
    assert.equal(sheetDecode(encoded),message);
    assert.equal(sheetDecode("plain"),"plain");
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

run("Remember Me stores no raw email or PIN in localStorage", () => {
    assert(!frontend.includes('localStorage.setItem("remembered_user"'));
    assert(frontend.includes('placeholder="Enter email"'));
    assert(!frontend.includes("Saved account or enter email"));
});

run("current PIN keys, milestone records and non-auction metadata survive a rename", () => {
    const {context:c,users,properties:p,sheetEncode:enc,sheetDecode:dec}=makeServer();
    enableDataKey(c,p);
    const b=c.backendServices;
    Object.assign(b,{encryptValue:enc,decryptValue:dec});
    users.push(["Test",enc("user@example.test")]);
    const rows=[["Non Auction Id","Organiser","Chit Value","Term 1"],[enc("A"),enc("One"),enc("1000"),enc("25")]];
    const sheet=fakeSheet(rows);
    c.SpreadsheetApp={flush(){}};
    b.getSpreadsheet=()=>({getSheetByName:()=>sheet});
    assert.throws(()=>b.pinKey(false),/PIN key unavailable/);
    p.set("PIN_PEPPER","secret");
    p.set("PIN_KEY_CHECK",c.computeSha256Hex("secret"));
    users[0].push("Milestone Levels");
    users[1][users[0].length-1]=enc(JSON.stringify({personal_gold:500}));
    rows[0].push("Chit Metadata");
    rows[1].push(enc(JSON.stringify({commissionPercentage:4})));
    assert.equal(b.pinKey(true),"secret");
    assert.equal(b.userMilestones("user@example.test").personal_gold,500);
    assert.equal(b.getNonAuctionMetaMap().A.commissionPercentage,4);
    const tab=b.readDecryptedFinTab("NonAuctionChits");
    assert.equal(tab.rows[0].length,4);
    b.writeFinTabRows("NonAuctionChits",[["B","Two",2000,33],["C","One",1000,25]],{oldId:"A",id:"C",fields:{contactNumber:"123"}});
    assert.equal(dec(rows[2][3]),"25");
    assert.equal(JSON.parse(dec(rows[2][4])).commissionPercentage,4);
    assert.equal(JSON.parse(dec(rows[2][4])).contactNumber,"123");
});

run("profit notices group recipients, survive reordering and block retries after ambiguous delivery", () => {
    const {context:c,properties:p,sheetEncode:enc,sheetDecode:dec}=makeServer();
    enableDataKey(c,p);
    const b=c.backendServices;
    const rows=[["Party Id","Sheet Name","Chit Value",...Array.from({length:20},(_,i)=>"Term "+(i+1))],
        ...["A","B","C"].map(id=>[id,"Org "+id,2500,...Array(20).fill(100)])];
    const sheet=fakeSheet(rows);
    const sent=[];
    c.SpreadsheetApp={flush(){}};
    Object.assign(b,{encryptValue:enc,decryptValue:dec,getSpreadsheet:()=>({getSheetByName:()=>sheet}),
        getAllUserNameEmailPairs:()=>[],resolveProfitMailRecipients:email=>({to:email}),
        sendMail:(subject,to)=>{sent.push(to);return to.startsWith("a");},
        buildChitOverviewMatrix:()=>{
            const chitRows=b.readDecryptedFinTab("ChitOverview").rows;
            const values=Array.from({length:30},()=>[""]);
            for (const r of chitRows) [r[1],2500,0,true,"","",r[0]==="C"?"c@test.example":"a@test.example",...r.slice(3),2000,0,500].forEach((v,i)=>values[i].push(v));
            return {values,chitRows};
        }});
    const nonAuction=fakeSheet([["Non Auction Id","Organiser","Chit Value"]]);
    const finance={getId:()=>"finance",getSheetByName:n=>n==="NonAuctionChits"?nonAuction:sheet};
    c.SpreadsheetApp.getActiveSpreadsheet=()=>finance;
    b.getSpreadsheet=()=>finance;
    assert.throws(()=>b.sendChitProfitMail(true),/Profit Mail State/);
    assert.equal(sent.length,0);
    rows[0].push("Profit Mail State");
    for (const row of rows.slice(1)) row.push("");
    b.sendChitProfitMail(true,new Set(["a@test.example"]));
    assert.equal(sent.length,1);
    const tab=b.readDecryptedFinTab("ChitOverview",null,true);
    assert.equal(tab.headers.length,23);
    b.writeFinTabRows("ChitOverview",tab.rows.slice().reverse());
    assert.match(b.sendChitProfitMail(true),/Check Profit/);
    b.sendChitProfitMail(true);
    assert.deepEqual(sent,["a@test.example","c@test.example"]);
    assert.equal(JSON.parse(dec(rows[1][23])).status,"review");
    assert.equal(JSON.parse(dec(rows[3][23])).status,"sent");
    rows.push(["D","Fourth",2500,...Array(20).fill(100),enc(JSON.stringify({status:"sent"}))]);
    b.sendChitProfitMail(true);
    assert.equal(sent.length,2);
});

run("identical pending email and system task submissions are coalesced", () => {
    const {context:c,properties,taskRows}=makeServer();
    const b=c.backendServices;
    for(let i=0;i<2;i++) {
        b.appendSystemTasks(["a@test.example","a@test.example"],"Same","2026-12-28","System");
        b.sendMailAsync("Hello","a@test.example","Same");
    }
    assert.equal(taskRows.length,2);
    assert.equal([...properties.keys()].filter(k=>/^async_job_.*_0$/.test(k)).length,1);
    assert(!read("WebPage.html").includes("getMaintDismissStorageKey"));
});

run("replayed task assignments and repeated closures do not repeat notifications or recurrence", () => {
    const {context:c,taskRows}=makeServer();
    c.requireAuthSession=()=>({roleLower:"user",email:"me@test.example"});
    let notifications=0;
    c.backendServices.sendMailAsync=()=>{notifications++;return true;};
    const payload={requestId:"a".repeat(32),description:"Check",recurrence:"Daily",dueDate:"2099-12-01"};
    assert.match(c.createTask(payload),/^Success/);
    assert.match(c.createTask(payload),/already created/);
    assert.equal(notifications,1);
    assert.equal(taskRows.length,2);
    const id=taskRows[1][0];
    assert.match(c.updateTaskStatus(id,"Closed","test"),/^Success/);
    const after=[taskRows.length,notifications];
    assert.match(c.updateTaskStatus(id,"Closed","test"),/already updated/);
    assert.deepEqual([taskRows.length,notifications],after);
    assert.match(c.createTask({...payload,requestId:"b".repeat(32)}),/^Success/);
    assert.equal(taskRows.length,after[0]+1);
});

run("state writes stop on an unexpected identity, formula or changed value", () => {
    const {context:c}=makeServer(), b=c.backendServices;
    const header="Profit Mail State", data=[["ID",header],["A",""]];
    b.encryptValue=v=>v;
    let id="B",value="",formula="";
    const sheet={getRange:(row,col)=>({getValue:()=>col===1?id:value,getFormula:()=>formula,setValue:v=>{value=v;}})};
    const save=()=>b.writeState(sheet,data,1,header,{status:"sent"});
    assert.throws(save,/Row changed/);
    id="A";formula="=1";
    assert.throws(save,/formula/);
    formula="";value="reserved";
    assert.throws(save,/State changed/);
    assert.equal(value,"reserved");
    value="";save();
    assert.equal(JSON.parse(value).status,"sent");
});

run("encryption audit checks all marked cells and properties without writing", () => {
    const {context:c,properties,sheetEncode,sheetDecode} = makeServer();
    enableDataKey(c,properties);
    const b = c.backendServices;
    b.decryptValue = sheetDecode;
    b.encryptValue = sheetEncode;
    const book = {getId:()=>"book",getSheetByName:n=>tables[n],getSheets:()=>Object.values(tables)};
    const tables = {};
    for (const name of ["Parties","MonthlyLedger","ChitOverview","NonAuctionChits","App Details","Users","OTP History","Gold","Events","Plan My Day","Extra"]) {
        const rows = [["Key","Value"],[sheetEncode("appName"),sheetEncode("Name")]];
        tables[name] = Object.assign(fakeSheet(rows),{getName:()=>name,getSheetId:()=>name,getParent:()=>book,rows});
    }
    Object.assign(b,{getSpreadsheet:()=>book,getBaseAppDataWorkbook:()=>book,getGoldSheet:()=>tables.Gold,
        getEventSheet:()=>tables.Events,getTasksSheet:()=>tables["Plan My Day"],getUsersSheet:()=>tables.Users,getAppDetailsSheet:()=>tables["App Details"]});
    const shared="shared:"+sheetEncode("identity");
    tables.Users.rows[1][1]=shared;
    properties.set("nonauc_chit_meta",sheetEncode("{}"));
    const snapshot = new Map(properties);
    c.SpreadsheetApp={getActiveSpreadsheet:()=>null,getUi:()=>{throw new Error("No UI");}};
    assert.throws(()=>c.verifyDataEncryption(),/bound to Finance/);
    c.SpreadsheetApp.getActiveSpreadsheet=()=>book;
    const result=c.verifyDataEncryption();
    assert.equal(result.status,"PASS");
    assert.equal(result.sheets.length,11);
    assert.equal(result.protected,23);
    assert.deepEqual(properties,snapshot);
    assert.equal(tables.Users.rows[1][1],shared);
    tables.Extra.rows[1][1]="ENC_old";
    properties.set("nonauc_chit_meta","ENC_previous");
    tables["Plan My Day"].rows[1][1]="ENC_GCM:bad";
    properties.set("DATA_CURSOR_tasks","unfinished");
    const blocked=c.verifyDataEncryption();
    assert.equal(blocked.status,"REVIEW");
    assert.equal(blocked.unfinishedGroups.join(","),"tasks");
    assert.equal(blocked.sheets.find(s=>s.sheet==="Finance/Extra").legacy,1);
    assert.equal(blocked.invalid,1);
    assert.equal(blocked.legacy,2);
    assert(blocked.issues.length);
    tables.Extra.rows[1][1]="";
    tables["Plan My Day"].rows[1][1]="";
    properties.delete("DATA_CURSOR_tasks");
    properties.delete("nonauc_chit_meta");
    assert.equal(c.verifyDataEncryption().status,"PASS");
    assert(properties.has("DATA_ENCRYPTION_KEY") && properties.has("DATA_KEY_CHECK"));
    assert.throws(()=>sheetDecode("ENC_old"),/Unconverted/);
    assert.throws(()=>sheetEncode("ENC_old"),/Unconverted/);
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
    const actor = {sessionToken:"manager"};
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
    const values = [["Key","Value"],["coreVaultSpreadsheetUrl",opsUrl],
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
    assert.equal(b.getAppDetailsSheet().getParent(),finance);
    assert.equal(b.getGoldSheet().getName(),"Gold");
    assert.equal(b.getGoldSheet().getParent(),ops);
    const originalLookup = ops.getSheetByName;
    ops.getSheetByName = n => n === "Gold" ? null : originalLookup(n);
    vm.runInContext("executionCache.goldSheet = null", c);
    assert.equal(b.getGoldSheet(),null);
    ops.getSheetByName = originalLookup;
    for (const sheet of [b.getUsersSheet(),b.getTasksSheet(false),b.getEventSheet(false),b.getUsersWorkbook().getSheetByName("OTP History")]) assert.equal(sheet.getParent(),ops);
    assert.equal(c.findLiveBullionSheet(false).getParent(),market);
    assert.equal(b.expirePendingOtps(),0);
    assert.equal(b.cleanExpiredForgotPasswordHistory(),0);
    assert.deepEqual(opened,[opsUrl,pricesUrl]);
    vm.runInContext("executionCache = {}",c);
    values[1][1]="";
    assert.throws(()=>b.getTasksWorkbook(),/coreVaultSpreadsheetUrl/);
    assert.equal(opened.length,2);
    vm.runInContext("executionCache = {}",c);
    values[1][1]=opsUrl;
    values.push(["coreVaultSpreadsheetUrl","wrong"]);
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
    const result = context.getAppDetailsData({ sessionToken: "manager" }, { page: 1 });
    assert.equal(result.totalCount, 1);
    assert.equal(result.rows[0].value, "Example Portal");
    settings[1][1] = "Updated Portal";
    assert.equal(context.getAppDetailsData({ sessionToken: "manager" }, { page: 1 }).rows[0].value, "Updated Portal");
    assert.equal(context.getAppDetailsData({ sessionToken: "manager" }, { page: 1, refresh: true }).rows[0].value, "Updated Portal");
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
    assert(server.emails[0][3].htmlBody.includes("last paragraph<p style="));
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
        if (args[1] === "User Account Update" && ++attempts <= 2) throw Error("Service invoked too many times: email");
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
        "actor@example.test", "Finance;Gold;Plan My Day", '{"added":[],"removed":["Finance","Plan My Day"]}', "", "No"]);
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

    context.backendServices.getAllActiveManagerEmails=()=>["actor@example.test"];
    const approval = JSON.stringify({ sessionToken: "manager", email: owner, status: "Active" });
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
        "actor@example.test", "Finance", "", "No", "No"]);
    context.backendServices.getAllActiveManagerEmails=()=>["actor@example.test"];
    const result = context.updateUser(JSON.stringify({
        sessionToken: "manager", email: "test@example.test", name: "Updated Name", status: "Inactive"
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

run("Every notification category uses SA Groups and keeps its own subject", () => {
    const {context,emails}=makeServer();
    const subjects=["PIN Reset","User Account Update","Monthly Finance Report","Daily Plan My Day Briefing",
        "Live Gold & Silver Update","Live IPO GMP","Happy Birthday","Contact Us","Scheduled Maintenance",
        "Ceremony Update","New Notification"];
    for(const subject of subjects) assert(context.backendServices.sendMail(subject,"recipient@example.test","<p>Update</p>"));
    assert.deepEqual(emails.map(email=>email[1]),subjects);
    assert(emails.every(email=>email[3].name==="SA Groups"));
});

run("Email buttons retain escaped HTTPS destinations and remove invalid links",()=>{
    const {context,emails}=makeServer(),b=context.backendServices;
    const link="https://script.google.com/macros/s/example/exec?a=1&b=2";
    const body=b.portalMailButton(link,"Open SA Groups") + b.portalMailButton("http://example.test","Insecure") +
        '<a href="https://name:password@example.test">Unexpected</a><a href="mailto:other@example.test">Email</a>';
    assert(b.sendMail("Portal", "recipient@example.test",body));
    const html=emails[0][3].htmlBody;
    assert.deepEqual(html.match(/href="[^"]*"/g),['href="'+link.replace("&","&amp;")+'"']);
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
    context.GmailApp = { search: () => [{getMessages:()=>[message]}] };
    context.Gmail = { Users: { Messages: { send: payload => ({id:String(payloads.push(payload))}) } } };
    const message = {
        getSubject: () => "Finance Report",
        getTo: () => "person@example.test",
        getFrom: () => "Finance Manager <app@example.test>",
        getHeader: name => ({ "Message-ID": "<previous@example.test>", Cc: "actor@example.test", Bcc: "audit@example.test", "Reply-To": "unrelated@example.test" })[name] || "",
        getThread: () => ({ getId: () => "thread1" })
    };
    context.backendServices.getUserManagers = () => ["manager@example.test", "other@example.test"];
    assert(context.backendServices.replyMail("Finance Report", [message], "person@example.test", "Updated report", null, "actor@example.test", "audit@example.test"));
    assert.equal(payloads[0].threadId, "thread1");
    const raw = Buffer.from(payloads[0].raw.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    assert(raw.includes("From: =?UTF-8?B?"+Buffer.from("SA Groups").toString("base64")+"?= <app@example.test>\r\n"));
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

run("uncertain Gmail delivery after a failed search never falls through to a second send",()=>{
    const {context:c,emails,properties,triggers}=makeServer();
    let attempts=0;
    c.GmailApp={search:()=>{throw Error("Sent unavailable")}};
    c.Gmail={Users:{Messages:{
        list:()=>{throw Error("metadata unavailable")},get:()=>{},
        send:()=>{attempts++;throw Error("Delivery interrupted")}
    }}};
    assert(c.backendServices.sendMailAsync("Report","member@example.test","Update"));
    c.flushAsyncNotificationQueue({triggerUid:triggers[0].getUniqueId(),authMode:clockAuth});
    assert.equal(attempts,1);
    assert.equal(emails.length,0);
    assert([...properties.entries()].some(([key,value])=>key.endsWith("_mail") && value.includes("pending")));
    assert(![...properties.keys()].some(key=>key.endsWith("_retry")));
});

run("daily briefing renders one shared header and one task table",()=>{
    const { context:c, users, emails, wrapModernEmail, createSystemTask }=makeServer();
    c.wrapModernEmailTemplate=wrapModernEmail;
    c.getDynamicAppVersion=()=>"Test";
    users.push(["Recipient","recipient@example.test","","Active","User"]);
    assert(createSystemTask("recipient@example.test","Review quote","2025-11-11","System",null,false));
    assert.match(c.backendServices.sendDailyTaskReminders(),/1 assignee/);
    assert.equal(emails.length,1);
    assert.equal(emails[0][1],"Daily Plan My Day Briefing");
    const html=emails[0][3].htmlBody;
    assert.equal((html.match(/class="email-title"/g)||[]).length,1);
    assert(!/<h2\b[^>]*>Daily Plan My Day Briefing/i.test(html));
    assert.equal((html.match(/class="summary-table"/g)||[]).length,1);
    for(const part of ["Dear Recipient,","Review quote","OVERDUE","Open Plan My Day"]) assert(html.includes(part),part);
});

run("daily briefings use fresh Gmail results and reject a different audience", () => {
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
    context.Gmail = { Users: { Messages: { send: payload => ({id:String(payloads.push(payload))}) } } };
    context.GmailApp = { search: query => {
        assert(query.includes('to:"' + to + '" subject:"' + subject + '"'));
        return [{ getMessages: () => [message(cc, "matching"), message("other@example.test", "different-audience")] }];
    } };
    assert(context.backendServices.sendMail(subject, to, "Today's task summary", null, cc));
    assert.equal(payloads[0].threadId, "matching");
    assert(context.backendServices.sendMail(subject, to, "A due task", null, cc + ",manager@example.test"));
    assert.equal(payloads[1].threadId, undefined);
});

run("Mail greets the actual To recipient once and never guesses a name from an address", () => {
    const {context:c,emails}=makeServer();
    const b=c.backendServices;
    b.getAllUserNameEmailPairs=()=>[["A & B","name@example.test"],["Manager","copy@example.test"]];
    const known="name@example.test";
    for(const body of ["<!DOCTYPE html><html><body><p><!--APP_MAIL_GREETING-->Dear,<br><br>Report</p></body></html>",
        "<p>Dear <b>Owner</b>,</p>Report","<h2>Status</h2><p>Hello Owner,</p>Report","Dear,<br>Report","Report"]){
        assert(b.sendMail("Monthly Finance Report",known,body,null,"copy@example.test"));
        const sent=emails[emails.length-1];
        assert.equal((sent[3].htmlBody.match(/Team SA Groups/g)||[]).length,1);
        assert.equal((sent[3].htmlBody.match(/Dear /g)||[]).length,1);
        assert(sent[3].htmlBody.includes("Dear A &amp; B,"));
        assert(sent[2].startsWith("Dear A & B,\n\n"));
        assert.match(sent[3].htmlBody,/Dear A &amp; B,(?:<br><br>Report|<\/p>Report)/);
    }
    for(const body of ["<p style='margin:0 0 16px'>Hello Owner,</p><p style='margin:20px 0'>", "<p>Good morning,</p><br><p>", "<p>"]){
        assert(b.sendMail("Notice",known,body+"First<br><br>Second</p>"));
        const sent=emails[emails.length-1][3].htmlBody;
        assert.match(sent,/margin-bottom:1.5em!important;[^>]*>Dear A &amp; B,<\/p><p[^>]*margin-top:0!important;[^>]*>First<br><br>Second/);
    }
    for (const to of ["unknown.person@example.test",known+",copy@example.test"]) {
        assert(b.sendMail("Notice",to,"<p>Hello Owner,</p>Report"));
        assert(emails[emails.length-1][3].htmlBody.includes("Dear,</p>Report"));
    }
});

run("Live Gold & Silver recovers a matching conversation after a missed search without resending", () => {
    const {context:c}=makeServer();
    const subject="Live Gold & Silver Update", recipients="alice@example.test,bob@example.test";
    const payloads=[];
    c.GmailApp={search:()=>[]};
    c.Gmail={Users:{Messages:{
        list:(_,args)=>{
            assert(args.q.includes("subject:Gold subject:Silver"));
            return {messages:[{id:"wrong"},{id:"right"}]};
        },
        get:(_,id,args)=>{
            assert.equal(args.format,"metadata");
            const headers={Subject:subject,From:"app@example.test",To:"Bob <bob@example.test>, Alice <alice@example.test>",
                "Message-Id":"<gold@example.test>",Cc:id==="wrong"?"other@example.test":"",References:"<first@example.test>"};
            return {threadId:id,payload:{headers:Object.entries(headers).map(([name,value])=>({name,value}))}};
        },
        send:payload=>({id:String(payloads.push(payload))})
    }}};
    assert(c.backendServices.sendMail(subject,recipients,"Today"));
    assert.equal(payloads[0].threadId,"right");
    const raw=Buffer.from(payloads[0].raw,"base64").toString();
    assert(raw.includes("References: <first@example.test> <gold@example.test>"));
    assert(raw.includes("In-Reply-To: <gold@example.test>"));
    assert(c.backendServices.sendMail(subject,"alice@example.test","Changed audience"));
    assert.equal(payloads.length,2);
    assert.equal(payloads[1].threadId,undefined);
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
    app.Gmail = { Users: { Messages: { send: payload => ({id:String(payloads.push(payload))}) } } };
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
    browser.showCurrentMonthOverview(null,"tableContainer",true,{data:[]});
    assert.equal(requests.length,2);
    assert.equal(container.currentMonthReady,true);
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
    const key=context.backendServices.getCurrentSessionIdentity(other).sessionKey;
    context.PropertiesService.getScriptProperties().deleteProperty(key);
    assert.equal(context.isCurrentLoginSession(other),false);
    const replacement=context.backendServices.createAuthSession("other@example.test","User","Other");
    assert(context.isCurrentLoginSession(replacement));
    assert.equal(context.isCurrentLoginSession(other),false);
});

run("current-month calculation respects user, manager, and unknown role scope and omits closed records", () => {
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
    assert.deepEqual(names("unknown"), ["Own ledger"]);
    const fullGrid = context.backendServices.buildVirtualPartyGrid(parties[0]).grid;
    assert.deepEqual(Array.from(overview("user")[1].slice(1, 11)), Array.from(fullGrid[13].slice(1)));
    assert.equal(overview("user")[1][2], 0);
    assert.equal(overview("user")[1][5], 90);
    parties[0][6] = "Yearly";
    assert.equal(context.backendServices.computeCurrentMonthData("own@example.test","user","202612").rowMeta[1].otherMonthsInterest,100);
    parties[0][6] = "Monthly";
    assert.equal(context.backendServices.computeCurrentMonthData("own@example.test","user","202612").rowMeta[1].otherMonthsInterest,0);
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

run("a complete ledger save updates just the changed months and keeps other ciphertext intact", () => {
    const {context:c}=makeServer(), b=c.backendServices;
    const months="January February March April May June July August September October November December".split(" ");
    const rows=months.map(m=>["P","2026",m,...Array(11).fill("")]);
    const headers=Array(14).fill("header"), raw=[headers,["Other"],...rows.map(row=>row.slice()),["Other2"]];
    const stats={writes:0}, sheet=fakeSheet(raw,stats);
    let encrypted=0;
    b.encryptValue=v=>{encrypted++;return "sealed:"+v;};
    const changes=rows.map(r=>r.slice());
    changes[6][9]=0;
    changes[6][12]=300;
    changes[7][7]=125;
    b.saveLedgerMonths({headers,sheet,rows:[["Other"],...rows,["Other2"]]},"P","2026",changes);
    assert.equal(stats.writes,1);
    assert.equal(encrypted,3);
    assert.equal(raw[8][9],"sealed:0");
    assert.equal(raw[8][12],"sealed:300");
    assert.equal(raw[9][7],"sealed:125");
    assert.deepEqual(raw[1],["Other"]);
    assert.deepEqual(raw[14],["Other2"]);
    assert.deepEqual(raw[7],rows[5]);
    assert.deepEqual(raw[10],rows[8]);
});

run("queued finance refresh keeps different owner scopes separate", () => {
    const {context:c,triggers}=makeServer(),b=c.backendServices,seen=[];
    b.refreshChitOverview=scope=>seen.push([...scope].join(","));
    for(const owner of ["a@example.test","a@example.test","b@example.test"])
        assert(b.enqueueAsyncAppDetailNotification({type:"refreshChitOverview",owner}));
    c.flushAsyncNotificationQueue({triggerUid:triggers[0].getUniqueId(),authMode:clockAuth});
    assert.deepEqual(seen.sort(),["a@example.test","b@example.test"]);
});

run("a ledger edit checks and writes the displayed year and rejects a stale overview snapshot", () => {
    const {context} = makeServer();
    const svc = context.backendServices;
    const email = "owner@example.test";
    const party = ["p", "Ledger", email];
    const month = svc.editLedgerMonth("Ledger");
    const previous = ["p", "2025", month, "", "", "", "", "", "", 999, "", "", "", ""];
    let ledger = [previous, ["p", "2026", month, "", "", "", "", "", "", 0, "", "", "", ""]];
    context.requireAuthSession = () => ({email, roleLower:"manager"});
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
    snap[6]=123;
    const fromHome=JSON.parse(context.saveEditedData("Ledger",JSON.stringify(edit),"token",JSON.stringify(snap),true));
    assert.match(fromHome.message,/^Success/);
    assert.equal(fromHome.overview.data[1][6],234);
    assert.equal(fromHome.sheetData,undefined);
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

run("direct login instructions precede a single signed gray footer", () => {
    const { context, emails, wrapModernEmail } = makeServer();
    context.wrapModernEmailTemplate = wrapModernEmail;
    context.getDynamicAppVersion = () => "Pre-Prod 1.0";
    assert(context.backendServices.sendMail("User Account Update", "owner@example.test", "Approved", null, null, false, null, { directRecipient: true, approvalLoginEmail: "owner@example.test" }));
    const html = emails[0][3].htmlBody;
    assert.match(html, /class="email-subtitle" style="color:#ffffff/);
    assert.match(html, /Email for login:<\/strong> owner@example\.test[\s\S]*<strong><em>Thanks,<br>Team SA Groups<\/em><\/strong>/);
    assert.match(html, /color:#6b7280;text-align:center;">This mailbox is not monitored/);
    assert(!/Generated on|Security Notice:|APP_MAIL_CLOSING/.test(html));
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
    context.requireAuthSession=()=>({email:"manager@example.test",roleLower:"manager"});
    const result = context.updateUser(JSON.stringify({ email: "member@example.test", status: "Inactive", sessionToken: "manager" }));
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
    enableDataKey(context,properties);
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

run("protected PIN login, reuse prevention and key loss after migration", () => {
    const {context:c, users, properties} = makeServer({projectUserIdentities:true});
    const b = c.backendServices;
    c.SpreadsheetApp = {flush() {}};
    users[0] = [...headers, "Old PINs"];
    properties.set("PIN_PEPPER","dummy");
    properties.set("PIN_KEY_CHECK",c.computeSha256Hex("dummy"));
    const protectedPin=b.newPinHash("4829","salt");
    users.push(["Owner","owner@example.test","","Active","User","salt",protectedPin,new Date(),"","manager@example.test","Finance","","","",JSON.stringify([b.newPinHash("7392","salt")])]);
    assert.match(protectedPin, /^PIN2\$[0-9a-f]{64}$/);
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
    assert.throws(() => b.pinKey(true), /key unavailable/);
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

run("internal employees keep their balances and access without billing mail, including queued copies", () => {
    const {context:c,users,config}=makeServer(), b=c.backendServices;
    const staff="staff@example.test", customer="customer@example.test", manager="manager@example.test";
    users[0]=users[0].map(h=>h==="Bill Paid"?"Bill Amount":h);
    config.billingEnforcementDay="15";
    config.appsList=JSON.stringify([{name:"Finance",price:1}]);
    config.emailList=JSON.stringify([{role:"GMP",name:"5"}]);
    users.push(["Staff",staff,"","Active","Manager","","","","","","Finance","","80.00","Yes"]);
    users.push(["Customer",customer,"","Active","User","","","","","","Finance","","40.00","No"]);
    const original=users[1].slice(), queue=[], delivered=[];
    b.getNotificationManagers=()=>[staff,manager];
    b.enqueueAsyncAppDetailNotification=task=>{queue.push(task);return true;};
    b.isLastDayOfMonth=()=>true;
    assert.match(b.sendMonthlyBills(false),/Queued 1/);
    assert.match(b.sendMonthlyBills(true,new Set([staff])),/Queued 0/);
    assert.match(b.sendMonthlyBills(true),/Queued 0/);
    assert.equal(b.readBillAmount(users[2][12]).cents,4100);
    c.formatDateIST=()=> "15";
    c.getDynamicIntConfig=()=>15;
    assert.match(b.enforceMonthlyBillPayments(false),/Moved 1/);
    assert.match(b.enforceMonthlyBillPayments(true),/Moved 0/);
    assert.deepEqual(users[1],original);
    assert.equal(users[2][3],"Pending Bill Payment");
    assert.deepEqual(queue.map(t=>t.subject),["Monthly Bill","Payment Overdue"]);
    b.sendMail=(subject,to,body,attachment,cc)=>{delivered.push([subject,to,cc]);return true;};
    for (const task of queue) {
        assert.equal(task.toEmail,customer);
        assert(b.processSingleAsyncNotificationTask({...task,toEmail:staff}));
        assert(b.processSingleAsyncNotificationTask(task));
    }
    assert.deepEqual(delivered,[["Monthly Bill",customer,manager],["Payment Overdue",customer,manager]]);
    assert(b.processSingleAsyncNotificationTask({type:"sendMail",subject:"Monthly Finance Report",toEmail:staff}));
    assert.equal(delivered.length,3);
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
    const end = frontend.indexOf("// Returns the active regular user's", start);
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
        sessionToken: "manager", name: "Additional internal", email: shared, role: "User",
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
    assert.match(context.updateUser(JSON.stringify({ email: identity, status: "Active", sessionToken: "manager" })), /Set a unique email/);
    assert.match(context.backendServices.approveUserDirectInternal(identity, { email: "actor@example.test", roleLower: "manager" }), /Set a unique email/);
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
    users.push(["Manager","manager@example.test","","Active","Manager"]);
    context.requireAuthSession = () => ({ email: "manager@example.test", name: "Manager", roleLower: "manager" });
    const profile = { mode: "manage", changes: { internalEmployee: "Yes", status: "Inactive" } };
    assert.match(context.requestUserEmailChange(previous, next, "manager", profile), /^Success/);
    const otp = emails[0][3].htmlBody.match(/>(\d{6})</)[1];
    assert.match(context.confirmUserEmailChange(previous, next, otp, "manager", profile), /Shared address saved/);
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
    assert.match(context.backendServices.migrateRegisteredEmail(previous, unique, "Manager"), /^Success/);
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

run("Manager deactivation transfers only the affected team and queues one notice per member", () => {
    for (const mode of ["manual","scheduled","closure"]) {
        const {context:c,users}=makeServer();
        const b=c.backendServices, old="leaving@example.test",a="manager@example.test",d="other@example.test";
        const jobs=[],messages=[];
        const older=new Date(Date.now()-45*86400000).toISOString();
        users.push(["Leaving",old,"","Active","Manager","id","",older,older,a,"Finance"],
            ["A",a,"","Active","Manager","","","","",d],
            ["B",d,"","Active","Manager","","","","",a],
            ["Member","m@example.test","","Active","User","","","","",old,"Finance"],
            ["Inactive","i@example.test","","Inactive","User","","","","",old+", "+a,"Gold"],
            ["Other","z@example.test","","Active","User","","","","",a],
            ["Former","former@example.test","","Inactive","Manager","","","","",a]);
        b.enqueueAsyncAppDetailNotification=job=>{jobs.push(job);return true;};
        b.getUserManagers=email=>b.parseUserManagers(users.find(r=>r[1]===email)?.[9]).filter(v=>[a,d].includes(v));
        if(mode==="scheduled") assert.match(b.processInactiveUsers(new Set([old])),/Actions taken: 1/);
        c.requireAuthSession=()=>({email:a,roleLower:"manager"});
        if(mode==="manual") assert.match(c.updateUser(JSON.stringify({sessionToken:"manager",email:old,status:"Inactive"})),/^Success/);
        if(mode==="closure"){
            c.requireAuthSession=()=>({email:old,roleLower:"manager"});
            c.backendServices.revokeAuthSession=()=>{};
            assert.match(c.requestAccountClosure("session"),/^Success/);
        }
        assert.equal(users[1][3],"Inactive");
        assert.equal(users[4][9],a+", "+d);
        assert.equal(users[5][9],a+", "+d);
        assert.equal(users[6][9],a);
        b.removeManagerFromAllUsers(old,true);
        const transfers=jobs.filter(job=>job.managerTransfer);
        assert.equal(transfers.length,2);
        c.GmailApp={search:()=>[]};
        c.Gmail={Users:{Messages:{send:payload=>{
            messages.push(Buffer.from(payload.raw,"base64").toString().split("\r\n\r\n")[0]);
            return {id:String(messages.length)};
        }}}};
        transfers.forEach(job=>assert(b.processAccountUpdateNotice(job)));
        assert.equal(messages.length,2);
        assert(messages[0].includes("To: m@example.test\r\n"));
        assert(messages[0].includes("Cc: "+a+", "+d));
        assert(messages[1].includes("To: "+a+", "+d));
        assert(!messages[1].includes("i@example.test"));
        assert(messages.every(h=>h.includes("Reply-To: "+a+", "+d)));
        users[4][9]=a;
        assert(b.processAccountUpdateNotice(transfers[0]));
        assert.equal(messages.length,2);
    }
});

run("December 30 VIP delivery does not depend on Users membership and never falls through to an ordinary greeting",()=>{
    for(const status of ["Inactive","Absent","Active"]){
        const {context:c,users,config,emails}=makeServer();
        const addr="vip@example.test";
        Object.assign(config,{vipBirthdayEmail:addr,vipBirthdayDate:"12-30",vipBirthdaySubject:"VIP wish",vipBirthdayMessage:"Test wish",vipBirthdayName:"VIP Guest"});
        let instant=Date.parse("2026-12-30T00:54:33+05:30");
        c.Date=class extends Date{constructor(...args){super(...(args.length?args:[instant]))}};
        c.Utilities.formatDate=(day,zone,pattern)=>{
            assert.equal(zone,"Asia/Kolkata");
            assert.equal(pattern,"MM-dd");
            return new Date(+day+19800000).toISOString().slice(5,10);
        };
        if(status!=="Absent")users.push(["VIP",addr,"1990-12-"+new Date(instant).getDate(),status,"User"]);
        users.push(["Unrelated","unrelated@example.test","","Inactive","User"]);
        c.backendServices.getAllActiveUserEmails=()=>assert.fail("VIP is independent of directory membership");
        const event={triggerUid:"clock",authMode:clockAuth};
        assert.equal(c.backendServices.sendDailyBirthdayGreetings(true,"",new Set(["other@example.test"])).vip,"outside scope");
        assert.equal(emails.length,0);
        const result=c.sendDailyBirthdayGreetings(event);
        assert.equal(result.vip,"sent");
        assert.equal(result.sent,1);
        assert.equal(emails.length,1);
        assert.equal(emails[0][0],addr);
        assert(emails[0][3].htmlBody.includes("Dear VIP Guest,"));
        assert.equal(emails[0][1],"VIP wish");
        assert.equal(emails[0][3].cc,"manager@example.test");
        assert.equal(emails[0][3].replyTo,"manager@example.test");
        assert(emails[0][3].htmlBody.includes("Test wish"));
        if(status==="Inactive")assert.equal(c.backendServices.sendMail("Ordinary",addr,"test"),false);
        instant+=86400000;
        assert.equal(c.sendDailyBirthdayGreetings(event).vip,"not due");
        assert.equal(emails.length,1);
    }
});

run("VIP configuration and delivery failures surface without a second birthday attempt",()=>{
    const {context:c,users,config,emails}=makeServer();
    const addr="vip@example.test",event={triggerUid:"clock",authMode:clockAuth};
    const today=new Date();
    users.push(["VIP",addr,"", "Active","User"]);
    users[1][2]=today.getFullYear()+"-"+(today.getMonth()+1)+"-"+today.getDate();
    c.formatDateIST=()=> "12-30";
    Object.assign(config,{vipBirthdayEmail:addr,vipBirthdayDate:"12-30",vipBirthdaySubject:"VIP"});
    assert.throws(()=>c.sendDailyBirthdayGreetings(event),/vipBirthdayMessage/);
    assert.equal(emails.length,0);
    config.vipBirthdayMessage="test";
    let attempts=0;
    c.MailApp.sendEmail=()=>{attempts++;throw Error("Provider unavailable");};
    assert.throws(()=>c.sendDailyBirthdayGreetings(event),/not confirmed/);
    assert.equal(attempts,1);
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
    users.push(["Blank", "blank@example.test", "Active", "Manager", "manager@example.test", "Finance", "",
        "", "No", "", "", "", "counter", "salt", "pin", "history"]);
    users.push(["Paid app", "paid@example.test", "Active", "User", "manager@example.test", "Gold", "",
        "", "No", "", "", "", "counter", "salt", "pin", "history"]);
    context.requireAuthSession = () => ({ email: "blank@example.test", roleLower: "manager" });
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
    const second = "second@example.test";
    const manager = "requester@example.test";
    const supervisor = "manager@example.test";
    users.push(
        ["Second Manager", second, "", "Active", "Manager", "second-id", "private-pin", "", "", supervisor],
        ["Team Manager", manager, "", "Active", "Manager", "team-id", "", "", "", supervisor],
        [],
        ['=SUM(1,2)"', "team@example.test", "", "Inactive", "User", "member-id", "private-pin", "", "19 Dec 2026, 7 AM", manager],
        ["Other Team", "external@example.test", "", "Active", "User", "other-id", "", "", "", supervisor]
    );
    context.requireAuthSession = token => ({
        second: { email: second, roleLower: "manager" },
        manager: { email: manager, roleLower: "manager" }
    })[token] || null;
    assert.equal(context.getUserDirectoryReportCount("bad"), null);
    assert.match(context.requestUserDirectoryReport("bad"), /do not have access/);
    assert.equal(context.getUserDirectoryReportCount("second").count, 4);
    assert.equal(context.getUserDirectoryReportCount("manager").count, 4);
    assert.equal(context.getUserDirectoryReportCount("manager").teamOnly, true);
    assert.deepEqual(Array.from(context.getUsersDirectoryForEmail("second"), user => user.email), []);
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
    assert.doesNotMatch(csv, /private-pin|external@example\.test|second@example\.test/);

    assert.match(context.requestUserDirectoryReport("second"), /will arrive by email/);
    flush();
    assert.equal(emails[1][0], second);
    assert.doesNotMatch(emails[1][3].attachments[0].getDataAsString(), /external@example\.test/);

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
        return {id:String(messages.length)};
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
        return {id:String(messages.length)};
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

        if (opts.requirePrivileged && s.roleLower !== "manager") return null;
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

        if (opts.requirePrivileged && s.roleLower !== "manager") return null;
        return s;
    };

    // 1. Login + wrong PIN lockout counter check + forgot PIN OTP mail
    const badLogin = context.loginUser(userEmail, "0000", "user");
    assert.equal(badLogin.success, false);
    const okLogin = context.loginUser(userEmail, "2468", "user");
    if (!okLogin || okLogin.success !== true) throw new Error("okLogin failed: " + JSON.stringify(okLogin));
    const userToken = okLogin.sessionToken;
    const mgrLogin = context.loginUser(mgrEmail, "1357", "manager");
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
    const taskRes = context.createTask(JSON.stringify({ sessionToken: userToken, assignee: userEmail, description: "Verify E2E", dueDate: context.formatDateIST(new Date(Date.now()+86400000)), priority: "High" }));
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
    const props = context.PropertiesService.getScriptProperties();
    const testKey = crypto.randomBytes(32).toString("hex");
    props.setProperties({DATA_ENCRYPTION_KEY:testKey,DATA_KEY_CHECK:context.computeSha256Hex(testKey)});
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
    assert.deepEqual(view("unknown","other@test.example")[1].slice(1),[]);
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

run("Estimated chits route by account, deduct sheet and other interest once and respect manual scope", () => {
    const {context:c}=makeServer(), b=c.backendServices, sent=[];
    const mgr="manager@example.test", member="member@example.test", other="other@example.test";
    vm.runInContext("date.setMonth(2,10)",c);
    const party=(id,name,email,type="Monthly")=>[id,name,email,"","","",type];
    const parties=[party("A","XYZ - 1",mgr),party("B","XYZ - 2",mgr),party("C","XYZ - 3",mgr,"Yearly"),
        party("D","XYZ - 4",mgr),party("E","XYZ - 5",member),party("F","ABC - 1",member),party("G","Other - 1",mgr)];
    const amounts={A:100,B:0,C:30,D:40,E:50,F:10,G:900};
    const chitIds=["A","B","C","F"];
    const matrix=[["","XYZ - 1","XYZ - 2","XYZ - 3","ABC - 1"],[],[],["",true,true,true,true],[],[],["",mgr,mgr,mgr,member]];
    b.buildChitOverviewMatrix=()=>({values:matrix,chitRows:chitIds.map(id=>[id])});
    b.readDecryptedFinTab=()=>({rows:parties});
    b.getAllUserNameEmailPairs=()=>[["Same",mgr],["Same",member],["Other",other]];
    b.getAllActiveManagerEmails=()=>[mgr];
    b.getUserManagers=()=>[mgr];
    b.findUserRowByIdentifier=email=>[mgr,member,other].includes(email)?{row:["Active"],cols:{statusCol:0}}:null;
    b.buildVirtualPartyGrid=([id])=>({grid:[[],[],...["January","February","March"].map((m,i)=>
        [m,new Date(2026,2,1),"","",id==="C"?(i+1)*10:amounts[id],"","",chitIds.includes(id)?i+1:"",chitIds.includes(id)?10000:"",chitIds.includes(id)?750:""])]});
    c.HtmlService={createTemplateFromFile(){return {evaluate(){return {getContent:()=>this.ownersData}}}}};
    b.sendMail=(subject,to,body,attachment,cc)=>{sent.push({to,body,cc});return true};
    b.estimatedChitAmount();
    assert.equal(sent.length,2);
    const manager=sent.find(x=>x.to===mgr), team=sent.find(x=>x.to===member);
    assert.equal(manager.cc,null);
    assert.equal(team.cc,mgr);
    assert.equal(team.body.grandTotal,990);
    const xyz=manager.body.Same.organisers.xyz;
    assert.deepEqual(Array.from(xyz.chitsData,r=>r.interestAmount),[100,"",60]);
    assert.equal(xyz.payableAmountTotal,2840);
    assert.equal(xyz.otherInterestTotal,90);
    assert.equal(xyz.netPayable,2750);
    assert.equal(manager.body.grandTotal,2750);
    sent.length=0;
    b.estimatedChitAmount("last",new Set([mgr]));
    assert.equal(sent.length,1);
    assert.equal(sent[0].body.Same.organisers.xyz.interestAmountTotal,100);
    assert.equal(sent[0].body.Same.organisers.xyz.otherInterestTotal,40);
    sent.length=0;
    parties.push(party("H","XYZ - 6",member));
    amounts.H=80;
    chitIds.push("H");
    matrix[0].push("XYZ - 6");
    matrix[3].push(true);
    matrix[6].push(member);
    b.estimatedChitAmount();
    const abc=sent.find(x=>x.to===mgr).body.Same.organisers.xyz;
    const abc1=sent.find(x=>x.to===member).body.Same.organisers.xyz;
    assert.equal(abc.otherInterestTotal,40);
    assert.equal(abc.netPayable,2800);
    assert.equal(abc1.interestAmountTotal,80);
    assert.equal(abc1.otherInterestTotal,50);
    assert.equal(abc1.netPayable,870);
    assert.equal(sent.find(x=>x.to===member).body.grandTotal,1860);
    b.sendMail=()=>false;
    assert.throws(()=>b.estimatedChitAmount(),/delivery unconfirmed/);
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
    assert.equal(templates[0].showOwner,false);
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
    svc.findUserRowByIdentifier=()=>({row:["Inactive"],cols:{statusCol:0}});
    svc.getUserManagers=()=>["other@example.test","manager@example.test"];
    const delivered=[];
    svc.sendMail=(subject,to)=>delivered.push(to);
    svc.estimatedChitAmount();
    assert.equal(templates[4].showOwner,true);
    assert.deepEqual(delivered,["manager@example.test,other@example.test"]);
});

run("Inactive reports combine identical manager audiences without mixing unrelated owners", () => {
    const {context:c}=makeServer();
    const b=c.backendServices, messages=[];
    vm.runInContext("date.setMonth(2,10)",c);
    const pairs=["One","Two","Three"].map(name=>[name,name.toLowerCase()+"@example.test"]);
    b.getAllUserNameEmailPairs=()=>pairs;
    b.readDecryptedFinTab=()=>({rows:pairs.map(([name,email])=>[name,name,email])});
    b.buildVirtualPartyGrid=()=>({grid:[[],[],["March","",100,2,2,0,1,1,500,200,0]]});
    b.findUserRowByIdentifier=()=>({row:["Inactive"],cols:{statusCol:0}});
    const a="manager@example.test",d="other@example.test";
    b.getUserManagers=address=>address.startsWith("three")?[a]:address.startsWith("two")?[d,a]:[a,d];
    c.HtmlService={createTemplateFromFile:()=>{const page={evaluate:()=>({getContent:()=>page.ownerDataArr.map(x=>x.owner).join(",")})};return page;}};
    b.sendMail=(subject,to,body,attachment,cc)=>messages.push([to,body,cc]);
    b.prepareOwnerMonthlyReport(true);
    assert.deepEqual(messages,[[a+","+d,"One,Two",null],[a,"Three",null]]);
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
        const row = ["", "2026-01-01", principal, 2, 200, 0, received, party[0] !== "3" ? (party[0] === "4" ? 1 : 2) : "", party[0] !== "3" ? 50000 : "", chit, 0];
        const grid = [["Owner", email], [], ...Array.from({length:12}, () => [])];
        const index = new Date().getMonth() + 2;
        grid[index] = row;
        if (index > 2 && party[0] === "0") grid[index - 1][9] = 750;
        return {grid};
    };
    const summary = JSON.parse(services.computeDashboardSummary(email));
    assert.deepEqual(summary.interestCollectedSheets.map(item => item.interestAmount), [1300, 700, 0, 300]);
    assert.equal(summary.chitDueSheets.length,0);
    assert.equal(summary.totalChitDueAmount,0);
    assert.equal(summary.totalChitPaidAmount, 4000);
    assert.equal(summary.chitPaidSheets.length, 5);
    assert.equal(summary.totalInterestCollected, 2300);
    assert.equal(summary.byOwner.Owner.interestCollected, 2300);
    for (const i of [0,2,4]) cases[i][1]="";
    const due=JSON.parse(services.computeDashboardSummary(email));
    assert.deepEqual(due.chitDueSheets.map(row=>row.expectedChitAmount),[1000,400,""]);
    assert.equal(due.totalChitDueAmount,1400);
    cases[2][1]=0;
    const zero=JSON.parse(services.computeDashboardSummary(email));
    assert.equal(zero.chitDueCount,2);
    assert(zero.chitPaidSheets.some(r=>r.sheetName==="Party 2" && r.amount===0));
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

run("custom recurrence includes its end date and rejects invalid or unbounded loops", () => {
    const next=makeServer().context.backendServices.nextTaskDue;
    assert.equal(next("Every 2 Days until 2026-12-31","2026-12-29","2026-12-29"),"2026-12-31");
    assert.equal(next("Every 2 Days until 2026-12-31","2026-12-31","2026-12-31"),"");
    assert.equal(next("Monthly","2028-01-31","2028-02-01"),"2028-02-29");
    assert.equal(next("Yearly","2028-02-29","2028-02-29"),"2029-02-28");
    for(const rule of ["Unknown","Every 0 Days","Every 1 Week until 2026-02-29"])
        assert.throws(()=>next(rule,"2000-01-01","2026-01-01"),/Invalid/);
});

run("unknown provider outcome blocks retries and retains a review receipt", () => {
    const {context:c,properties,emails,triggers}=makeServer();
    c.MailApp.sendEmail=(...args)=>{emails.push(args);throw Error("Provider interrupted");};
    c.backendServices.sendMailAsync("Test","person@test.example","Hello");
    c.flushAsyncNotificationQueue({triggerUid:triggers[0].getUniqueId(),authMode:clockAuth});
    assert.equal(emails.length,1);
    assert([...properties.entries()].some(([k,v])=>k.endsWith("_mail") && v.includes("pending")));
    assert(![...properties.keys()].some(k=>k.endsWith("_retry")));
});

run("worker retry after a confirmed send does not send again", () => {
    const {context:c,properties,emails,triggers}=makeServer();
    const b=c.backendServices, processJob=b.processSingleAsyncNotificationTask;
    b.sendMailAsync("Test","person@test.example","Hello");
    let runs=0;
    b.processSingleAsyncNotificationTask=job=>{processJob(job);return ++runs>1;};
    for(let i=0;i<2;i++) c.flushAsyncNotificationQueue({triggerUid:triggers[0].getUniqueId(),authMode:clockAuth});
    assert.equal(runs,2);
    assert.equal(emails.length,1);
    assert.equal(properties.size,0);
});

run("synthetic sorting keeps owners aligned and profit reports respect 12 and 24 terms and restored rows", () => {
    const {context:c}=makeServer(), b=c.backendServices;
    const party=(id,name,count)=>[id,name,id+"@example.test","","","","","TRUE",count,0,"","Active","","",""];
    const parties=[party("A","Same",12),party("B","Same",24),party("D","Alpha",20)];
    assert.throws(()=>b.matchParty(parties,"","Same"),/Ambiguous/);
    const rows=[["Party Id","Sheet Name","Chit Value",...Array.from({length:24},(_,i)=>"Term "+(i+1)),"Profit Mail State"],
        ["B","Same",3000,...Array(20).fill(100),...Array(5).fill("")],
        ["A","Same",2000,...Array(12).fill(100),...Array(13).fill("")]];
    const sheet=fakeSheet(rows), sent=[];
    c.SpreadsheetApp={flush(){}};
    const ledger=[["D",2026,"January","","","","","","","",1,1000,50]];
    const realRead=b.readDecryptedFinTab;
    b.encryptValue=b.decryptValue=v=>v;
    b.getSpreadsheet=()=>({getSheetByName:()=>sheet});
    b.readDecryptedFinTab=(n,l,r)=>n==="ChitOverview"?realRead(n,l,r):{rows:n==="Parties"?parties:ledger};
    b.resolveProfitMailRecipients=email=>({to:email});
    b.getAllUserNameEmailPairs=()=>[];
    b.sendMail=(sub,to,body)=>{sent.push([to,body]);return true;};
    const ov=b.buildChitOverviewMatrix();
    assert.equal(ov.chitRows.map(r=>r[0]).join(","),"D,A,B");
    assert.equal(ov.termCounts.join(","),"20,12,24");
    b.sendChitProfitMail(true);
    assert.equal(sent.length,1);
    assert.equal(sent[0][0].toLowerCase(),"a@example.test");
    rows[1].fill(100,23,27);
    b.sendChitProfitMail(true);
    assert.equal(sent.length,2);
    assert.equal(sent[1][0].toLowerCase(),"b@example.test");
    rows[1][27]="";
    b.sendChitProfitMail(true);
    assert.equal(sent.length,2);
});

run("annual backup cleanup checks permissions, completed rollover IDs, live workbook and preview freshness", () => {
    const {context:c, properties}=makeServer(), b=c.backendServices;
    const key="annual_rollover_live", moved=[];
    c.requireAuthSession=token=>token ? {email:"test@example.test",roleLower:token} : null;
    b.getSpreadsheet=()=>({getId:()=>"live",getName:()=>"Finance 2027"});
    c.formatDateIST=()=>"2027-01-01";
    c.MimeType={GOOGLE_SHEETS:"sheet"};
    let modified=10;
    c.DriveApp={getFileById(id){
        assert(!["live","current"].includes(id));
        return {getId:()=>id,getName:()=>id==="older"?"Finance 2025 Backup":id==="old"?"Finance 2026 Backup":"Unrelated",
            getMimeType:()=>"sheet",isTrashed:()=>moved.includes(id),getLastUpdated:()=>new Date(modified),
            setTrashed(flag){assert.equal(flag,true);moved.push(id)}};
    }};
    const review=c.reviewAnnualFinanceBackups;
    for (const token of ["","user","unknown"]) assert.throws(()=>review(token),/Manager access/);
    assert.equal(review("manager").backups.length,0);
    const record={year:2026,original:"Finance 2026",backup:"old",stage:"written",history:[
        {year:2025,backup:"older",name:"Finance 2025 Backup"},
        {year:2027,backup:"current",name:"Finance 2027 Backup"},
        {year:2024,backup:"live",name:"Finance 2024 Backup"},
        {year:2023,backup:"renamed",name:"Finance 2023 Backup"}]};
    properties.set(key,JSON.stringify(record));
    assert.throws(()=>review("manager"),/Finish the annual/);
    record.stage="complete";
    properties.set(key,JSON.stringify(record));
    const preview=review("manager");
    assert.deepEqual(Array.from(preview.backups,b=>b.name),["Finance 2025 Backup","Finance 2026 Backup"]);
    assert.equal(preview.keptUrl,"https://docs.google.com/spreadsheets/d/live/edit");
    assert.equal(preview.backups[0].url,"https://docs.google.com/spreadsheets/d/older/edit");
    assert.match(preview.note,/2023/);
    modified++;
    assert.throws(()=>review("manager",preview.signature),/changed/);
    assert.throws(()=>review("manager","live"),/changed/);
    assert.deepEqual(moved,[]);
    const next=review("manager");
    for (const token of ["","user","unknown"]) assert.throws(()=>review(token,next.signature),/Manager access/);
    assert.match(review("manager",next.signature).message,/Moved 2/);
    assert.deepEqual(moved,["older","old"]);
    assert.equal(JSON.parse(properties.get(key)).stage,"complete");
    assert.equal(review("manager").backups.length,0);
    assert.throws(()=>review("manager",next.signature),/changed/);
    assert.equal(moved.length,2);
});

run("resetSheets dummy-workbook test: skips closed parties, rolls over chit terms, and sends yearly report", () => {
    const { context, users, emails, taskRows } = makeServer();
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
    let writes=0,copies=0,missingUrl=true,interrupt=true;
    services.readDecryptedFinTab = name => ({ rows: (written[name] || (name === "Parties" ? parties : ledger)).map(r => r.slice()) });
    services.writeFinTabRows = (name, rows) => { writes++; written[name] = rows; if(interrupt)throw Error("interrupted"); };
    services.getPartyLedgerRows = pid => ledger.filter(r => r[0] === pid).map(r => r.slice());
    services.getAllActiveManagerEmails = () => ["mgr@example.test"];
    services.getSpreadsheet = () => ({ getName: () => "Finance 2026", getId: () => "wb-2026" });
    context.DriveApp = { getFileById: () => ({ makeCopy: () => {copies++;return { getId: () => "wb-bak" };}, setName: () => {} }) };
    context.SpreadsheetApp = {flush(){}, openById: () => ({ getUrl: () => missingUrl ? "" : "https://docs.google.com/spreadsheets/d/wb-bak",
        getSheetByName:n=>fakeSheet([[],...(n==="Parties"?parties:ledger).map(r=>r.slice())]) }) };
    for (const day of ["2026-01-01", "2026-11-30", "2026-12-01", "2026-12-30"]) {
        services.resetSheets(new Date(day + "T12:00:00Z"));
        assert.equal(emails.length, 0);
        assert.deepEqual(written, {});
    }
    const runYear=()=>services.resetSheets(new Date("2026-12-31T12:00:00Z"));
    ledger.push(["P1","2027","January"]);
    assert.throws(runYear,/Next-year entries/);
    ledger.pop();
    assert.throws(runYear,/Invalid annual backup URL/);
    assert.equal(writes+emails.length,0);
    missingUrl=false;
    assert.throws(runYear,/interrupted/);
    assert.equal(emails.length,0);
    interrupt=false;
    written.MonthlyLedger[0][3]="manual change";
    assert.throws(runYear,/Ledger changed/);
    written.MonthlyLedger[0][3]=ledger[1][3];
    assert.equal(taskRows.length,1);
    const notices=[];
    services.getAllActiveManagerEmails=()=>["mgr@example.test","second@example.test","mgr@example.test"];
    let failSecond=true;
    services.sendMailAsync=(subject,to,html)=>{
        if(to==="second@example.test" && failSecond) return false;
        notices.push({subject,to,html});
        return true;
    };
    assert.throws(runYear,/notification could not be queued/);
    assert.equal(taskRows.length,3);
    failSecond=false;
    runYear();
    assert.equal(taskRows.length,3);
    assert.deepEqual(notices.map(n=>n.to),["mgr@example.test","second@example.test"]);
    for(const task of taskRows.slice(1)){
        assert.equal(task[2],"Review the yearly refresh data and update any, if needed.");
        assert.equal(task[5],"High");
        assert.equal(task[6],"Open");
        assert.equal(task[7],"2027-01-07");
        assert.equal(task[9],"System");
        assert(notices.some(n=>n.to===task[1] && n.subject==="[Plan My Day] Task Notification" && n.html.includes(task[2])));
    }
    runYear();
    assert.equal(copies,1);
    assert.equal(writes,1);
    assert.equal(emails.length,1);
    assert(emails[0][2].includes("https://docs.google.com/spreadsheets/d/wb-bak"));
    assert(!emails[0][3].attachments?.length);
    assert(emails.some(e => e[1] === "Yearly Finance Report" && e[3].htmlBody.includes('href="https://docs.google.com/spreadsheets/d/wb-bak"') && !e[3].htmlBody.includes("Open Chit - 1") && !e[3].htmlBody.includes("Closed Chit - 1")));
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
    context.requireAuthSession = (tok, opts = {}) => ({ email: mgr, roleLower: "manager", name: "Mgr" });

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
    assert.doesNotMatch(html, /login-portal-tabs|tab-portal-user|tab-portal-manager|portalTabsHtml|isUserMaintBlocked/);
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
        ["Manager One", "manager@example.invalid", "", "Active", "Manager", "u-manager", "", "2026-12-01", "", "manager@example.invalid", "Finance;Plan My Day;Gold;Event", "", 0, ""],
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
    users[0].push("Milestone Levels");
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

    const rstUnauthorized = context.managerSendResetPasswordEmail("userb@example.invalid", "tok-mgra");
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

run("Grouped Home reads isolate modules and return totals only on populated sheets", () => {
    const {context:c,taskRows} = makeServer();
    const b=c.backendServices, email="perf@example.invalid", year=String(new Date().getFullYear());
    c.requireAuthSession=t=>t==="good"?{email,roleLower:"manager"}:null;
    assert.equal(JSON.parse(c.getHomeFinanceTiles("bad")).error,"Unauthorized");
    assert.equal(JSON.parse(c.getHomeEventTiles("bad")).error,"Unauthorized");
    const parties=[], months=[];
    for(let i=1;i<=26;i++){
        const id="P"+i;
        parties.push([id,"Sample "+i,email,"","","","Monthly","TRUE",20,0,"","Active","","",""]);
        for(let m=1;m<=12;m++) months.push([id,year,new Date(2026,m-1,1).toLocaleString("en-US",{month:"long"}),year+"-01-01",10000,2,200,0,"FALSE",150,1,50000,50,0]);
    }
    const tabs={Parties:{rows:parties},MonthlyLedger:{rows:months}};
    b.readDecryptedFinTab=name=>tabs[name]||{rows:[]};
    b.getAllUserNameEmailPairs=()=>[["Perf",email]];
    c.canCallerAccessRecord=()=>true;
    b.isPrivilegedUserRole=()=>true;
    let unrelated=0;
    b.getGoldSheet=b.getEventSheet=b.getTasksSheet=()=>{ unrelated++;return null; };
    const start=Date.now();
    const f=JSON.parse(c.getHomeFinanceTiles("good"));
    assert.equal(unrelated,0);
    assert.equal(f.totalPrincipal,260000);
    assert.equal(Object.keys(f).length,10);
    const financeMs=Date.now()-start;
    let events=0;
    b.computeEventSummary=owner=>{assert.equal(owner,email);events++;return JSON.stringify({totalCeremonyReceived:50,totalCeremonyPaid:40,rows:["private"]});};
    assert.deepStrictEqual(JSON.parse(c.getHomeEventTiles("good")),{totalCeremonyReceived:50,totalCeremonyPaid:40});
    assert.equal(events,1);
    for(let i=0;i<250;i++) taskRows.push(["TSK-"+i,email,"Task "+i,"None","No","Normal","Open","2099-01-01","2026-01-01","System"]);
    b.getTasksSheet=()=>fakeSheet(taskRows);
    const before=Date.now();
    const counts=JSON.parse(b.computeTasksSummaryForEmail(email,true));
    const taskMs=Date.now()-before;
    assert.equal(counts.openCount,250);
    assert.equal(counts.openCount,JSON.parse(b.computeTasksSummaryForEmail(email)).openCount);
    console.log("TIMING simulated Finance 312 rows "+financeMs+" ms, tasks 250 rows "+taskMs+" ms");
    assert.ok(financeMs<5000 && taskMs<5000);
});

run("Simulated performance (<5s per RPC) & async side-effect offloading", () => {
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

function runBrowserChecks() {
const assert = require("assert").strict;
const fs = require("fs");
const path = require("path");
const { pathToFileURL } = require("url");
const { spawnSync } = require("child_process");

const frontend = fs.readFileSync(path.join(__dirname, "WebPage.html"), "utf8").replace(/\r\n/g, "\n");
const programs = [
    process.env.APP_TEST_BROWSER,
    path.join(process.env.ProgramFiles || "", "Google", "Chrome", "Application", "chrome.exe"),
    path.join(process.env["ProgramFiles(x86)"] || "", "Microsoft", "Edge", "Application", "msedge.exe"),
    "/usr/bin/chromium",
    "/usr/bin/google-chrome"
];
const browser = programs.find(file => file && fs.existsSync(file));
assert(browser, "Set APP_TEST_BROWSER to the path of a local Chromium browser.");

function sourceBetween(start, end) {
    const first = frontend.indexOf(start);
    const last = frontend.indexOf(end, first + start.length);
    assert(first >= 0 && last > first, "Missing browser fixture source: " + start);
    return frontend.slice(first, last);
}

const accessSource = sourceBetween("function parsePortalModulesClient(", "// Validates that at least one Portal Module");
const emailSource = sourceBetween("function resetInlineEmailCode(", "function showAccountDetails(");
const accountEmail = sourceBetween('<input id="account-email"', '        </div>\n        <div class="form-group">');
const manageEmail = sourceBetween('<input id="manage-user-email"', '        </div>\n        <div class="form-group">');
const portalCss = sourceBetween("<style>", "</style>").slice("<style>".length);
const portalHeader = sourceBetween('<header class="navbar">', '<div class="portal-session-banner" id="maintenance-schedule-banner"');
const authSource = sourceBetween("function getAuthViewConfig(", "function bindEmbeddedAuthEvents(") +
    sourceBetween("function renderEmbeddedAuth(", "// Validates and submits the public Contact Us");
const marketPanelSource = sourceBetween("function renderBullionPanel(", "const marketPriceFormat");
const pickerSource = sourceBetween("function syncDatePlaceholder(", 'document.addEventListener("input", event => syncDatePlaceholder(event.target));') +
    sourceBetween("function activateDateTimePicker(", 'document.addEventListener("keydown", activateDateTimePicker);') +
    'document.addEventListener("keydown", activateDateTimePicker);';
const visibilitySource = sourceBetween("function warnWhenPortalIsHidden(", "['mousemove', 'mousedown'");
const authInputs = `
    let CURRENT_AUTH_STATE = "Login", IS_LOGGED_IN = false;
    const APP_CONFIG = {}, APP_USER_DATA = [], APP_NAME = "Fixture";
    window.CURRENT_LOGIN_PORTAL = "user";
    const escapeHtml = value => String(value ?? "");
    const isPublicSignupAllowed = () => true;
    const getMarketStatus = () => ({ text: "Open", color: "#71e4b5" });
    function stopBirthdayCelebration() {}
    function startBirthdayCelebration() {}
    function bindEmbeddedAuthEvents() {}
    function updateAppLogos() {}
    function switchLoginBullionTab() {}
    let testToken = "", testPickerOpens = 0, testBackgroundLogouts = 0;
    const getAuthToken = () => testToken;
    const checkInactivityElapsed = () => {};
    const checkCurrentLoginSession = () => {};
    const getSessionWarningSeconds = () => 60;
    const centerPinToggles = () => {};
    const resetInactivityTimer = () => {};
    const logoutApp = (_, reason) => { if (reason === "background") testBackgroundLogouts++; testToken = ""; };
    const ModernCalendar = { open(input, event) { event.preventDefault(); testPickerOpens++; } };
    window.testPickerGesture = () => {
        const input = document.querySelector("#test-date");
        document.querySelector('label[for="test-date"] span').click();
        if (testPickerOpens !== 0 || document.activeElement === input) return false;
        input.dispatchEvent(new PointerEvent("pointerdown", { pointerType: "touch", bubbles: true, cancelable: true }));
        input.dispatchEvent(new PointerEvent("pointercancel", { pointerType: "touch", bubbles: true }));
        if (testPickerOpens !== 0) return false;
        input.click();
        input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
        return testPickerOpens === 2;
    };
    window.testBackgroundLogout = () => {
        testToken = "signed-in";
        Object.defineProperty(document, "hidden", { configurable: true, value: true });
        document.dispatchEvent(new Event("visibilitychange"));
        const signedOutSafe = !window.isWarningPopupOpen;
        const authMode = document.body.classList.contains("auth-mode");
        document.body.classList.remove("auth-mode");
        IS_LOGGED_IN = true;
        const modal = document.getElementById("inactivity-modal");
        let passed = signedOutSafe;
        for (let i = 0; i < 3; i++) {
            Object.defineProperty(document, "hidden", { configurable: true, value: true });
            document.dispatchEvent(new Event("visibilitychange"));
            const deadline = window.inactivityWarningDeadline;
            passed = passed && window.isWarningPopupOpen && modal.style.display === "flex";
            Object.defineProperty(document, "hidden", { configurable: true, value: false });
            document.dispatchEvent(new Event("visibilitychange"));
            passed = passed && window.isWarningPopupOpen && modal.style.display === "flex"
                && deadline > Date.now() && deadline === window.inactivityWarningDeadline;
            continueUserSession();
            passed = passed && !window.isWarningPopupOpen && modal.style.display === "none";
        }
        IS_LOGGED_IN = false;
        document.body.classList.toggle("auth-mode", authMode);
        delete document.hidden;
        return Boolean(passed && testToken === "signed-in" && testBackgroundLogouts === 0);
    };
    const APP_CLIENT_CACHE = { get: () => null };
    renderEmbeddedAuth("Login");
`;
const runCases = `
    window.APP_CONFIG = {
        appsList: JSON.stringify([{ name: "Finance", free: true }]),
        emailAccessOptions: [
            { name: "GMP", key: "email:gmp", price: 5 },
            { name: "Live Gold & Price", key: "email:live%20gold%20%26%20price", price: 5 }
        ]
    };
    window.PORTAL_MODULES_META = [{ key: "Finance", tabId: "interestandchit", icon: "receipt" }];
    function escapeHtml(value) {
        const span = document.createElement("span");
        span.textContent = value;
        return span.innerHTML;
    }
    function clearFieldError() {}
    function normalizeEmailAddress(value) { return String(value || "").trim().toLowerCase(); }

    const results = [];
    function check(name, test) {
        try { results.push([name, test() === true]); }
        catch (error) { results.push([name + " — " + error.message, false]); }
    }
    check("User table renders approved apps and email access on separate lines", () => {
        const cell = document.createElement("td");
        renderUserAccessCell(cell, "Finance;email:gmp");
        return Array.from(cell.children, row => row.textContent).join("|") === "APPS: Finance|EMAILS: GMP" &&
            cell.querySelectorAll("strong.access-heading").length === 2;
    });
    for (const id of ["signup-modules-container", "account-modules-container", "manage-modules-container"]) {
        renderPortalModulesWidget(id, ["Finance"]);
        check(id + " separates Apps and Emails and saves the selected subscription", () => {
            const picker = document.getElementById(id);
            picker.querySelector(".sf-multiselect-trigger").click();
            const dropdown = picker.querySelector(".sf-multiselect-dropdown");
            const headings = Array.from(dropdown.children).filter(node => !node.classList.contains("sf-multiselect-option"));
            if (headings.map(node => node.textContent).join(",") !== "Apps,Emails") return false;
            dropdown.querySelector('[data-module="email:gmp"]').parentElement.click();
            return getSelectedPortalModules(id).join(";") === "Finance;email:gmp" &&
                picker.querySelector(".sf-access-daily-rate").textContent.includes("₹5 per day");
        });
    }
    check("Missing emailList has a clear empty state", () => {
        const options = APP_CONFIG.emailAccessOptions;
        APP_CONFIG.emailAccessOptions = [];
        renderPortalModulesWidget("signup-modules-container", ["Finance"]);
        APP_CONFIG.emailAccessOptions = options;
        return document.getElementById("signup-modules-container").textContent.includes("No email updates are available.");
    });
    for (const [mode, fieldId] of [["account", "account-email"], ["manage", "manage-user-email"]]) {
        check(mode + " reveals and requires OTP for a changed address", () => {
            const field = document.getElementById(fieldId);
            const otp = document.getElementById(mode + "-email-change-code");
            const panel = document.getElementById(mode + "-email-change");
            field.value = field.dataset.previousValue = "before@example.test";
            resetInlineEmailCode(mode);
            if (!panel.hidden || otp.required) return false;
            field.value = "after@example.test";
            field.dispatchEvent(new Event("input", { bubbles: true }));
            return !panel.hidden && otp.required && panel.querySelector(".auth-otp-row button").textContent === "Send OTP";
        });
    }
    check("Manage User validates a shared email below the field and sends the selected account identity", () => {
        const field = document.getElementById("manage-user-email");
        field.dataset.identityEmail = "unique-record@example.test";
        field.dataset.previousValue = "already-shared@example.test";
        field.value = "different@example.test";
        resetInlineEmailCode("manage");
        let captured;
        window.getAuthToken = () => "test-token";
        window.showToast = () => {};
        window.setFieldError = (subject, message) => subject.dataset.validation = message;
        window.google = { script: { run: {
            withSuccessHandler(callback) { this.success = callback; return this; },
            withFailureHandler() { return this; },
            requestUserEmailChange(...args) {
                captured = args;
                this.success("Error - Email address: The account must be Inactive.");
            }
        } } };
        sendInlineEmailCode("manage");
        return captured[0] === "unique-record@example.test" && captured[1] === "different@example.test" &&
            captured[3].mode === "manage" && field.dataset.validation === "The account must be Inactive.";
    });
    function mountPortal(theme, width) {
        const frame = document.createElement("iframe");
        frame.style.cssText = "position:fixed;left:0;top:0;opacity:.01;height:900px;border:0;width:" + width + "px";
        document.body.appendChild(frame);
        const portal = frame.contentDocument;
        portal.open();
        portal.write('<!doctype html><html data-theme="' + theme + '"><head><style>' +
            PORTAL_CSS + ':is(#__unusedFixtureId#__unusedFixtureId, *) { transition: none !important; animation: none !important; }</style></head><body class="auth-mode">' +
            PORTAL_HEADER + '<nav class="footer" hidden></nav><main id="tableContainer"></main>' +
            '<div class="table-wrapper"><table><thead><tr><th>Amount</th><th>Balance</th></tr></thead><tbody><tr><td>100</td><td>200</td></tr></tbody></table></div>' +
            '<div id="test-otp" class="email-change-otp"><label for="test-otp-value">6-Digit OTP</label><div class="auth-otp-row">' +
            '<input id="test-otp-value" type="text"><button class="auth-otp-button">Send OTP</button></div></div>' +
            '<label for="test-date"><span>Date</span></label><input type="date" id="test-date"><select id="test-select"><option>One</option></select>' +
            '<input type="time" id="test-time"><input type="number" id="test-number"><textarea id="test-notes"></textarea>' +
            '<div class="sf-multiselect-trigger" id="test-managers" tabindex="0">Managers</div>' +
            '<div class="sf-multiselect-dropdown" id="test-options">' + '<div style="height:30px">Option</div>'.repeat(16) + '</div>' +
            '<div id="test-modal" class="modal-content loading"><div class="section-loading-box">Loading</div></div>' +
            '<div id="content-container" style="display:block!important"><div class="sheet-title-row">' +
            '<div class="sheet-select-wrapper"><select id="sheet-name"><option>Example sheet</option></select></div>' +
            '<div class="sheet-actions-group"><div id="sheet-quick-actions"><a href="tel:123">Call</a><a href="mailto:test@example.test">Email</a></div>' +
            '<button id="btn-delete-sheet">Delete Sheet</button></div></div></div>' +
            '<div id="inactivity-modal" style="display:none"><div id="inactivity-modal-msg"></div><span id="inactivity-countdown"></span></div></body></html>');
        portal.close();
        frame.contentWindow.eval(PORTAL_AUTH);
        return { frame, portal, view: frame.contentWindow };
    }

    function contrast(first, second) {
        const luminance = color => {
            const channels = color.match(/[0-9.]+/g)?.slice(0, 3).map(Number) || [];
            if (channels.length !== 3) return NaN;
            const linear = channels.map(channel => {
                const srgb = channel / 255;
                return srgb <= 0.04045 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
            });
            return linear[0] * 0.2126 + linear[1] * 0.7152 + linear[2] * 0.0722;
        };
        const a = luminance(first), b = luminance(second);
        return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    }

    for (const theme of ["dark", "light"]) {
        for (const width of [320, 375, 1280]) {
            const { frame, portal, view } = mountPortal(theme, width);
            check(theme + " login layout at " + width + "px keeps sign-in first and fits the viewport", () => {
                const card = portal.querySelector(".auth-card");
                const rates = portal.querySelector(".auth-hero-showcase");
                const cardBounds = card.getBoundingClientRect();
                const ratesBounds = rates.getBoundingClientRect();
                return card.compareDocumentPosition(rates) & Node.DOCUMENT_POSITION_FOLLOWING
                    ? portal.documentElement.scrollWidth <= width + 1 &&
                      (width < 761 ? ratesBounds.top >= cardBounds.bottom : ratesBounds.left >= cardBounds.right) &&
                      view.getComputedStyle(portal.querySelector("nav.footer")).display === "none"
                    : false;
            });
            check(theme + " sign-in text and controls have clear contrast at " + width + "px", () => {
                const card = portal.querySelector(".auth-card");
                const subtitle = portal.querySelector(".auth-form-heading p");
                const forgot = portal.querySelector('a[onclick="handleForgotPIN()"]');
                const submit = portal.querySelector("#btn-embedded-auth-submit");
                const input = portal.querySelector("#logged-user-identifier");
                const surface = view.getComputedStyle(card).backgroundColor;
                const action = view.getComputedStyle(submit);
                return contrast(view.getComputedStyle(subtitle).color, surface) >= 4.5 &&
                    contrast(view.getComputedStyle(forgot).color, surface) >= 4.5 &&
                    contrast(action.color, action.backgroundColor) >= 4.5 &&
                    input.getBoundingClientRect().height >= 42;
            });
            check(theme + " header is borderless and field values differ from placeholders at " + width + "px", () => {
                const input = portal.querySelector("#logged-user-identifier");
                const header = portal.querySelector(".navbar");
                return view.getComputedStyle(header).borderTopWidth === "0px" &&
                    view.getComputedStyle(header).borderBottomWidth === "0px" &&
                    view.getComputedStyle(input).color !== view.getComputedStyle(input, "::placeholder").color;
            });
            if (width < 769) check(theme + " mobile logo and unboxed content at " + width + "px", () => {
                const crest = portal.querySelector(".navbar .brand-crest");
                if (crest.getBoundingClientRect().width < 44) return false;
                return ["#content-container", "#sheet-quick-actions"]
                    .every(selector => {
                        const element = portal.querySelector(selector);
                        return element && view.getComputedStyle(element).borderTopWidth === "0px" &&
                            view.getComputedStyle(element).boxShadow === "none";
                    });
            });
            check(theme + " sign-in and market panels have matching perimeter borders at " + width + "px", () => {
                const [auth, market] = [".auth-card", ".market-panel"].map(selector => view.getComputedStyle(portal.querySelector(selector)));
                return ["Top", "Right", "Bottom", "Left"].every(side =>
                    auth["border" + side + "Width"] === "1px" && market["border" + side + "Width"] === "1px" &&
                    auth["border" + side + "Color"] === market["border" + side + "Color"]);
            });
            if (width === 375 || width === 1280) check(theme + " table frame and sticky cell lines stay visible on scroll at " + width + "px", () => {
                const wrapper = portal.querySelector(".table-wrapper");
                const table = wrapper.querySelector("table");
                const header = table.querySelector("th");
                const firstColumn = table.querySelector("td");
                wrapper.style.setProperty("max-height", "90px", "important");
                wrapper.style.setProperty("overflow", "auto", "important");
                wrapper.style.scrollBehavior = "auto";
                table.style.setProperty("min-width", "calc(100% + 160px)", "important");
                for (let row = 0; row < 8; row++) table.tBodies[0].appendChild(table.tBodies[0].rows[0].cloneNode(true));
                const before = wrapper.getBoundingClientRect();
                wrapper.scrollTop = 30;
                wrapper.scrollLeft = 45;
                const after = wrapper.getBoundingClientRect();
                const frame = view.getComputedStyle(wrapper);
                const aligned = wrapper.scrollTop > 0 && wrapper.scrollLeft > 0 &&
                    after.top === before.top && after.left === before.left &&
                    frame.borderTopWidth === "1px" && frame.borderLeftWidth === "1px" &&
                    view.getComputedStyle(table).borderCollapse === "separate" &&
                    view.getComputedStyle(header).borderBottomWidth === "1px" &&
                    view.getComputedStyle(firstColumn).borderRightWidth === "1px" &&
                    Math.abs(header.getBoundingClientRect().top - after.top - 1) <= 2 &&
                    Math.abs(firstColumn.getBoundingClientRect().left - after.left - 1) <= 2;
                if (!aligned) throw new Error(JSON.stringify({
                    scrollTop: wrapper.scrollTop, scrollLeft: wrapper.scrollLeft,
                    before: before.toJSON(), after: after.toJSON(),
                    frame: [frame.borderTopWidth, frame.borderLeftWidth],
                    collapse: view.getComputedStyle(table).borderCollapse,
                    header: [header.getBoundingClientRect().top, view.getComputedStyle(header).borderBottomWidth],
                    firstColumn: [firstColumn.getBoundingClientRect().left, view.getComputedStyle(firstColumn).borderRightWidth]
                }));
                return aligned;
            });
            check(theme + " Remember me, Forgot PIN and Sign Up share one line at " + width + "px", () => {
                const signup = portal.getElementById("auth-signup-action");
                signup.hidden = false;
                const row = portal.querySelector(".auth-login-actions").getBoundingClientRect();
                const bounds = ['label:has(#remember-me)', 'a[onclick="handleForgotPIN()"]', '#auth-signup-action a']
                    .map(selector => portal.querySelector(selector).getBoundingClientRect());
                const centers = bounds.map(rect => (rect.top + rect.bottom) / 2);
                const aligned = bounds.every(rect => rect.width > 0 && rect.left >= row.left - 1 && rect.right <= row.right + 1) &&
                    Math.max(...centers) - Math.min(...centers) < 2 &&
                    bounds.every((rect, index) => !index || rect.left >= bounds[index - 1].right);
                if (!aligned) throw new Error(JSON.stringify([row.toJSON(), ...bounds.map(rect => rect.toJSON())]));
                return true;
            });
            if (width === 1280) check(theme + " desktop finance selector and actions share a row", () => {
                const rects = ["#sheet-name", "#sheet-quick-actions a", "#sheet-quick-actions a + a", "#btn-delete-sheet"]
                    .map(selector => portal.querySelector(selector).getBoundingClientRect());
                const centers = rects.map(rect => (rect.top + rect.bottom) / 2);
                return rects.every(rect => rect.width > 0) && Math.max(...centers) - Math.min(...centers) < 2 &&
                    rects.every((rect, index) => !index || rect.left >= rects[index - 1].right);
            });
            if (width === 375) {
                check(theme + " sign-in has readable labels, links and a distinct heading", () => {
                    const ids = ['label[for="logged-user-identifier"]', 'label[for="logged-user-pin"]',
                        'label:has(#remember-me)', 'a[onclick="handleForgotPIN()"]', '#auth-signup-action a'];
                    const styles = ids.map(selector => view.getComputedStyle(portal.querySelector(selector)));
                    const surface = view.getComputedStyle(portal.querySelector(".auth-card")).backgroundColor;
                    const heading = view.getComputedStyle(portal.querySelector("#auth-view-title"));
                    return styles.every(style =>
                        style.fontFamily === styles[0].fontFamily && parseFloat(style.fontSize) >= 13 &&
                        style.textTransform === "none" && contrast(style.color, surface) >= 4.5) &&
                        parseFloat(heading.fontSize) >= 24 &&
                        styles.slice(3).every(style => style.textDecorationLine === "none") &&
                        view.getComputedStyle(portal.querySelector("#embedded-auth-form")).rowGap === "12px";
                });
                check(theme + " text, date, time, number, notes, select, and managers share active outlines and radii with taller notes", () => {
                    const inputs = ["#logged-user-identifier", "#test-date", "#test-time", "#test-number",
                        "#test-notes", "#test-select", "#test-managers"];
                    const styles = inputs.map(selector => {
                        const input = portal.querySelector(selector);
                        input.setAttribute("aria-expanded", "true");
                        const style = view.getComputedStyle(input);
                        const appearance = [style.outlineStyle, style.boxShadow, style.height, style.borderRadius].join("/");
                        input.removeAttribute("aria-expanded");
                        return appearance;
                    });
                    const submit = view.getComputedStyle(portal.querySelector("#btn-embedded-auth-submit"));
                    const otp = view.getComputedStyle(portal.querySelector("#test-otp button"));
                    if (!styles[0].startsWith("none/") || !styles[0].includes("inset") ||
                        !styles[4].includes("/96px/") || new Set(styles.map((v,i)=>i===4?v.replace("/96px/","/46px/"):v)).size !== 1 || submit.borderRadius !== otp.borderRadius) {
                        throw new Error(styles.map((style, index) => inputs[index] + " " + style).join(", "));
                    }
                    return true;
                });
                check(theme + " date labels leave the field unfocused and only direct activation opens the picker", () => view.testPickerGesture());
                check(theme + " repeated tab switches restore the warning until Continue", () => view.testBackgroundLogout());
                if (theme === "dark") check("dark forms, tables, sections and loading layers use black", () => {
                    const surfaces = [".auth-card", "th", "td", "#logged-user-identifier",
                        "#test-date", "#test-time", "#test-number", "#test-notes", "#test-select", "#test-managers",
                        "#test-options", "#test-modal", ".section-loading-box"];
                    portal.body.classList.add("loading");
                    const colors = surfaces.map(selector => view.getComputedStyle(portal.querySelector(selector)).backgroundColor);
                    colors.push(view.getComputedStyle(portal.body, "::after").backgroundColor,
                        view.getComputedStyle(portal.querySelector("#test-modal"), "::after").backgroundColor);
                    portal.body.classList.remove("loading");
                    const selectors = [...surfaces, "body::after", ".modal-content::after"];
                    const mismatches = colors.flatMap((color, index) =>
                        color === "rgb(0, 0, 0)" ? [] : [selectors[index] + " " + color]);
                    if (mismatches.length) throw new Error(mismatches.join(", "));
                    return true;
                });
                check(theme + " compact multiselect scrolls and allows scrolling the parent", () => {
                    const options = portal.querySelector("#test-options");
                    const style = view.getComputedStyle(options);
                    options.scrollTop = options.scrollHeight;
                    return options.clientHeight <= 160 && options.scrollTop > 0 &&
                        style.overscrollBehaviorY === "auto" && style.position !== "absolute";
                });
                check(theme + " sign-in aligns email and PIN identically", () => {
                    const email = view.getComputedStyle(portal.querySelector("#logged-user-identifier"));
                    const pin = view.getComputedStyle(portal.querySelector("#logged-user-pin"));
                    return email.textAlign === pin.textAlign && email.paddingInlineStart === pin.paddingInlineStart;
                });
                check(theme + " table headers are distinct and OTP uses the shared label and action treatment", () => {
                    const heading = view.getComputedStyle(portal.querySelector("th"));
                    const bodyCell = view.getComputedStyle(portal.querySelector("td"));
                    const nextHeading = view.getComputedStyle(portal.querySelector("th + th"));
                    const label = view.getComputedStyle(portal.querySelector("#test-otp label"));
                    const submit = view.getComputedStyle(portal.querySelector("#btn-embedded-auth-submit"));
                    const otp = view.getComputedStyle(portal.querySelector("#test-otp button"));
                    return heading.color !== bodyCell.color && contrast(heading.color, heading.backgroundColor) >= 4.5 &&
                        heading.backgroundColor === nextHeading.backgroundColor &&
                        heading.fontSize === bodyCell.fontSize &&
                        parseFloat(label.marginBlockEnd) >= 6 && submit.color === otp.color &&
                        submit.backgroundColor === otp.backgroundColor;
                });
                check(theme + " uses the built-in table and button colors", () => {
                    const heading = view.getComputedStyle(portal.querySelector("th"));
                    const submit = view.getComputedStyle(portal.querySelector("#btn-embedded-auth-submit"));
                    return heading.backgroundColor === (theme === "dark" ? "rgb(0, 0, 0)" : "rgb(238, 239, 241)") &&
                        submit.backgroundColor === (theme === "dark" ? "rgb(215, 190, 247)" : "rgb(230, 210, 250)");
                });
                view.renderEmbeddedAuth("Sign Up");
                check(theme + " mobile signup keeps OTP next to the email and profile fields after the PIN", () => {
                    const otp = portal.querySelector("#logged-user-otp");
                    const dob = portal.querySelector("#logged-user-dob");
                    return Boolean(otp && dob && otp.compareDocumentPosition(dob) & Node.DOCUMENT_POSITION_FOLLOWING) &&
                        otp.parentElement.querySelector("button").textContent === "Send OTP" &&
                        portal.documentElement.scrollWidth <= width + 1;
                });
            }
            check(theme + " fixed header covers the top edge while scrolling at " + width, () => {
                const nav = portal.querySelector(".navbar");
                const spacer = portal.createElement("div");
                spacer.style.height = "200vh";
                portal.body.appendChild(spacer);
                try {
                    view.scrollTo({top:180,behavior:"instant"});
                    const rect = nav.getBoundingClientRect();
                    return view.scrollY > 0 && rect.top === 0 && rect.left === 0 &&
                        rect.right === portal.documentElement.clientWidth &&
                        [1, width/2, rect.right-2].every(x=>nav.contains(portal.elementFromPoint(x,1)));
                } finally {
                    view.scrollTo({top:0,behavior:"instant"});
                    spacer.remove();
                }
            });
            if (width === 320) check(theme + " signed-in mobile header displays the complete last-login timestamp", () => {
                portal.body.classList.remove("auth-mode");
                portal.querySelector("#nav-print-item").style.display = "inline-flex";
                portal.querySelector("#nav-account-dropdown-wrapper").style.display = "inline-flex";
                portal.querySelector(".app-name-display").textContent = "SA Groups";
                const version = portal.querySelector(".brand-version");
                version.textContent = "(Pre-Prod 1.0)";
                version.hidden = false;
                const lastLogin = portal.getElementById("header-last-login");
                lastLogin.textContent = "Last login: 17 Dec 2026, 11:45:30 PM";
                lastLogin.hidden = false;
                const header = portal.querySelector(".navbar").getBoundingClientRect();
                const range = portal.createRange();
                range.selectNodeContents(lastLogin);
                const lines = [...range.getClientRects()];
                const print = portal.querySelector("#nav-print-item button").getBoundingClientRect();
                const account = portal.querySelector("#user-avatar-badge").getBoundingClientRect();
                const avatar = portal.querySelector("#nav-user-avatar-circle").getBoundingClientRect();
                const arrow = portal.querySelector(".account-chevron-icon").getBoundingClientRect();
                const brand = portal.querySelector(".brand-logo-container").getBoundingClientRect();
                const title = portal.getElementById("navbar-brand-title").getBoundingClientRect();
                const login = lastLogin.getBoundingClientRect();
                const aligned = header.left === 0 && header.top === 0 && header.right === portal.documentElement.clientWidth &&
                    parseFloat(portal.defaultView.getComputedStyle(portal.querySelector("main")).paddingLeft)>=8 && lines.length >= 1 && lines.every(line =>
                    line.right <= lastLogin.getBoundingClientRect().right + 1 && line.bottom <= header.bottom + 1) &&
                    login.top - title.bottom >= -1 && login.top - title.bottom <= 5 && Math.abs(login.left - title.left) < 2 &&
                    print.width > 0 && print.left >= brand.right - 1 && account.left > print.right &&
                    account.right <= header.right && header.right - account.right < 24 &&
                    arrow.left > (avatar.left + avatar.right) / 2 && arrow.top > avatar.top + 4 &&
                    arrow.right > avatar.right && arrow.bottom <= account.bottom + 1 &&
                    [print, account, portal.querySelector("#theme-toggle").getBoundingClientRect()].every(control =>
                        Math.abs((header.top + header.bottom - control.top - control.bottom) / 2) < 2);
                if (!aligned) throw new Error(JSON.stringify({ header, brand, print, account, lines, lastLogin: lastLogin.getBoundingClientRect() }));
                return aligned;
            });
            if (width === 375) check(theme + " signup date and manager email are left aligned", () => {
                view.renderEmbeddedAuth("Sign Up");
                const date = portal.querySelector("#logged-user-dob");
                const referral = portal.querySelector("#logged-user-referral");
                const login = portal.querySelector(".auth-switch a");
                return [date, referral].every(field => field && view.getComputedStyle(field).textAlign === "left") &&
                    login && view.getComputedStyle(login).textDecorationLine === "none";
            });
            frame.remove();
        }
    }
    document.body.dataset.result = results.every(([, passed]) => passed) ? "pass" : "fail";
    document.getElementById("results").textContent = JSON.stringify(results);
`;

const fixture = '<!doctype html><meta charset="utf-8"><body>' +
    '<div id="signup-modules-container"></div><div id="account-modules-container"></div><div id="manage-modules-container"></div>' +
    accountEmail + manageEmail + '<pre id="results"></pre><script>' +
    'const PORTAL_CSS = ' + JSON.stringify(portalCss).replace(/</g, "\\u003c") + ';\n' +
    'const PORTAL_HEADER = ' + JSON.stringify(portalHeader).replace(/</g, "\\u003c") + ';\n' +
    'const PORTAL_AUTH = ' + JSON.stringify([authSource, pickerSource, visibilitySource, marketPanelSource, authInputs].join("\n")).replace(/</g, "\\u003c") + ';\n' +
    accessSource + emailSource + runCases + '</script></body>';
const tempRoot = path.resolve(__dirname);
const tempDir = fs.mkdtempSync(path.join(tempRoot, ".portal-browser-test-"));

function runBrowserFixture(name, html) {
    const file = path.join(tempDir, name + ".html");
    fs.writeFileSync(file, html);
    const run = spawnSync(browser, [
        "--headless", "--disable-gpu", "--disable-software-rasterizer", "--window-size=1280,900",
        "--no-first-run", "--disable-background-networking",
        "--host-resolver-rules=MAP * ~NOTFOUND", name === "session" ? "--virtual-time-budget=20000" : "--virtual-time-budget=1000",
        "--user-data-dir=" + path.join(tempDir, name + "-profile"), "--dump-dom", pathToFileURL(file).href
    ], { encoding: "utf8", windowsHide: true, timeout: 25000, maxBuffer: 8 * 1024 * 1024 });
    if (run.error) throw run.error;
    const output = /<pre id="results">([^<]*)<\/pre>/.exec(run.stdout);
    assert(output && output[1], name + " failed to report results. " + run.stderr);
    return JSON.parse(output[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&"));
}

function buildMailFixture() {
    const vm = require("vm");
    const read = name => fs.readFileSync(path.join(__dirname,name),"utf8").replace(/\r\n/g,"\n");
    const long = "Record".repeat(18);
    const value = 12345678.90;
    const totals = { totalPrinciple:value,totalActualInterestAmount:value,totalPreviousMonthBalance:value,
        totalInterestAmountReceived:value,totalChitType:value,totalChitAmount:value,totalInterestCurrentBalance:-20,totalChitAmountPaid:value };
    const cell = { name:long,transactiondate:"Dec 15, 2026",principle:value,interest:2,actualinterestamount:200,
        previousmonthbalance:-10,interestamountreceived:100,chitmonth:12,chittype:500000,chitamount:4321,currentbalance:-20 };
    const org = { chitsData:[{currChitTerm:12,lastChitAmount:value,currChitAmount:value,interestAmount:200,payableAmount:value}],
        lastChitAmountTotal:value,currChitAmountTotal:value,interestAmountTotal:200,payableAmountTotal:value,otherInterestTotal:150,netPayable:value-150 };
    const archive = { userName:long,reason:long,timestamp:"Dec 15" };
    for(const key of ["parties","ledger","gold","events","tasks"]) archive[key]=[{partyId:long,description:long,desc:long}];
    function render(name, showOwner=true) {
        const parts=read(name+".html").replace(/<link[^>]+>/g,"").split(/<\?([\s\S]*?)\?>/);
        const code=parts.map((part,i)=>i%2===0 ? "out+="+JSON.stringify(part)+";" :
            part.startsWith("=") ? "out+=("+part.slice(1)+");" : part).join("\n");
        return vm.runInNewContext('let out="";\n'+code+'\nout',{...totals,archive,showOwner,appName:"SA Groups",monthName:"December",
            currMonth:"December",lastMonth:"November",dateAndTime:"Dec 15",ownerDataArr:[{owner:"Sample",monthData:{...totals,interest:[cell]}}],
            ownersData:{Sample:{total:value,organisers:{[long]:org}},grandTotal:value}},{timeout:1000});
    }
    const handler=read("WebPageAndTriggerHandler.gs");
    const wrap=vm.runInNewContext(handler.match(/function wrapModernEmailTemplate\([\s\S]*?\n\}/)[0]+"\nwrapModernEmailTemplate",
        {getDynamicAppName:()=>"SA Groups",getDynamicAppVersion:()=>"Test"});
    const source=read("TriggersAndSchedules.gs");
    function report(variable, heading) {
        const lines=source.split("\n").filter(line=>line.includes(variable+" +=") && line.includes("<tr") && line.includes("<small")===false);
        const start=source.split("\n").find(line=>line.includes(heading) && line.includes("report-grid"));
        const header=start.slice(start.indexOf("<table"),start.indexOf("<tbody>")+7);
        const body=lines.filter(line=>line.includes("padding:6px 2px;")).map(line=>line.slice(line.indexOf("<tr"),line.lastIndexOf("</tr>")+5)).join("");
        return wrap(heading,(header+body+"</tbody></table>").replace(/\$\{[^}]+\}/g,"12345678.99"));
    }
    const summaryTables=[handler,source].flatMap(code=>Array.from(code.matchAll(/<table class="summary-table"[^>]*>[\s\S]*?<\/table>/g),match=>
        match[0].replace(/\$\{(?:bodyRowsHtml|taskRowsHtml|silverRowsHtml)\}/g,"<tr><td>Sample</td><td>123456.78</td></tr>").replace(/\$\{[^}]+\}/g,"123456.78")));
    assert(summaryTables.length>=6);
    const notification=Array.from(handler.matchAll(/<table border="1"[^>]*>[\s\S]*?<\/table>/g),match=>match[0])
        .find(table=>table.includes("Assigned By") && table.includes("Description"));
    assert(notification);
    const url="https://docs.google.com/spreadsheets/d/"+"a".repeat(50)+"/edit";
    const annual=source.match(/const htmlBody = .(<p><a href=.*backupUrl.*<\/p>)/)[1].replace(/\$\{escapeHtml\(backupUrl\)\}/g,url);
    for(const reportName of ["OwnerMonthlyReportMail","EstimatedChitAmountMail"]){
        assert(!render(reportName,false).includes("SAMPLE"));
        assert(render(reportName,true).includes("SAMPLE"));
    }
    const samples=[render("OwnerMonthlyReportMail"),render("EstimatedChitAmountMail"),render("UserDataPurgeArchiveMail"),
        wrap("Example",notification.replace(/\$\{[^}]+\}/g,long)),
        wrap("Yearly Finance Report",annual),report("sectionHtml","Imaginary Scenarios"),wrap("Summary tables",summaryTables.join(""))];
    return '<pre id="results"></pre><script>const samples='+JSON.stringify(samples)+`;
        const checks=[];
        const labels=["Monthly","Estimate","Archive","Notification","Annual","Chit profit","Shared summaries"];
        for(const width of [320,360,390,768,1024]){
            samples.forEach((html,i)=>{
                const frame=document.createElement("iframe");
                frame.width=width; frame.height=1600;
                document.body.append(frame);
                const doc=frame.contentDocument;
                doc.open();doc.write(html);doc.close();
                const root=doc.documentElement;
                const fit=root.scrollWidth<=root.clientWidth+1 && [...doc.querySelectorAll("table,td,div")].every(el=>el.scrollWidth<=el.clientWidth+1);
                const header=doc.querySelector(".email-header,.email-card-cell").getBoundingClientRect();
                const flushHeader=header.top<=1 && header.left<=1 && header.width>=root.clientWidth-2;
                const heading=doc.querySelector("h3");
                const centered=i>=2 || (heading.textContent.trim()==="SAMPLE" && frame.contentWindow.getComputedStyle(heading).textAlign==="center");
                const table=doc.querySelector(".report-table");
                const summary=doc.querySelector("table.summary-grid");
                const spacedGreeting=i>=2 || doc.querySelector(".email-body p").querySelectorAll("br").length===2;
                const fields=i!==0 || (summary && summary.tBodies[0].rows.length===8 &&
                    Math.abs(summary.getBoundingClientRect().width-table.getBoundingClientRect().width)<=1 &&
                    [...summary.querySelectorAll("th,td")].every(cell=>frame.contentWindow.getComputedStyle(cell).textAlign==="center") &&
                    doc.querySelectorAll(".report-table").length===1 &&
                    table.tHead.rows[0].cells.length===11 && table.tBodies[0].rows[0].cells.length===11 &&
                    ["12","500000","4321","-20"].every((v,j)=>{
                        const el=table.tBodies[0].rows[0].cells[7+j];
                        const rect=el.getBoundingClientRect();
                        return el.innerText.trim()===v && rect.width>0 && rect.right<=width+1;
                    }) && table.innerText.includes("Owner Total") &&
                    table.innerText.includes(width<=900?"Amt.":"Amount"));
                const grid=doc.querySelector(".report-grid");
                const columns=i===1 ? table.tHead.rows[0].cells.length===5 && table.rows[3].cells[0].colSpan===3 && table.rows[3].innerText.includes("Other Interest Total") && table.rows[4].innerText.includes("Net Payable") :
                    i===2 ? doc.querySelectorAll("table thead").length===5 :
                    i===4 ? !grid && doc.querySelector(".email-body-cell a").textContent===doc.querySelector(".email-body-cell a").href :
                    i===5 ? grid.tBodies[0].rows.length===2 && grid.tHead.rows[0].cells.length===8 : true;
                const blocks=[...doc.querySelectorAll(".summary-grid,.report-table,.owner-card,.grand-total-card,.card table,.report-grid,.summary-table")];
                const fullWidth=i===3 || i===4 || (blocks.length>0 && blocks.every(el=>{
                    const rect=el.getBoundingClientRect();
                    return rect.width>=root.clientWidth-22 && Math.abs(rect.left+rect.right-root.clientWidth)<3;
                }));
                const totals=[...doc.querySelectorAll(".owner-card,.grand-total-card,.total-row td,.pocket-row td,.card th,.card td,.report-grid th,.report-grid td,.summary-table th,.summary-table td")];
                const aligned=i===3 || i===4 || (totals.length>0 && totals.every(el=>frame.contentWindow.getComputedStyle(el).textAlign==="center"));
                checks.push([labels[i]+" mail fits "+width+"px",flushHeader&&fit&&centered&&fields&&columns&&fullWidth&&aligned&&spacedGreeting]);
                if(width<=390) {
                    const before=doc.body.textContent;
                    doc.querySelectorAll("style,link").forEach(node=>node.remove());
                    const view=frame.contentWindow;
                    const cells=[...doc.querySelectorAll(".report-table td,.card td,.summary-grid td,.report-grid td,.summary-table td,.email-body-cell table[border] td")];
                    const borders=i===4 ? cells.length===0 : cells.length>0 && cells.every(cell=>parseFloat(view.getComputedStyle(cell).borderLeftWidth)>0);
                    const bar=doc.querySelector(".email-header,.card th,.email-card-cell");
                    const color=bar && view.getComputedStyle(bar).backgroundColor==="rgb(52, 36, 71)";
                    const fits=root.scrollWidth<=root.clientWidth+1 && [...doc.querySelectorAll("table,td,th,div")].every(el=>el.scrollWidth<=el.clientWidth+1);
                    checks.push([labels[i]+" inline borders, color and width "+width+"px"+[!borders?" borders":"",!color?" color":"",!fits?" overflow":""].join(""),
                        borders&&color&&fits&&doc.body.textContent===before]);
                }
                frame.remove();
            });
        }
        document.getElementById("results").textContent=JSON.stringify(checks);
    </script>`;
}

function buildFullPageFixture(prefilled, sessionTest = "") {
    const bulletinWeekdays = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
    const marketKey = "liveGolld&SilverMarketHours";
    const closedSchedule = { weekly_schedule: Object.fromEntries(
        bulletinWeekdays.map(day => [day, { inactive_windows: [{ start: "00:00", end: "23:59" }] }])
    ) };
    const sampleSchedule = JSON.parse(JSON.stringify(closedSchedule));
    sampleSchedule.organization = "Legacy organization";
    sampleSchedule.timezone = "Asia/Kolkata";
    sampleSchedule.weekly_schedule.Monday.inactive_windows = [
        { start: "00:00", end: "11:29" }, { start: "12:01", end: "16:29" }, { start: "17:01", end: "23:59" }
    ];
    const config = {
        allowSignup: prefilled ? "No" : "Yes", appName: prefilled ? "Prefilled Portal" : "Fetched Portal",
        appVersion: "1.0", inactivityTimeoutMinutes: "5", sessionWarningCountdownSeconds: "60",
        [marketKey]: closedSchedule
    };
    const captureStartup = `<script>
        const startupErrors = [];
        let configRequests = 0;
        const appDetailsRequests = [];
        const savedSettings = [];
        localStorage.setItem("theme", ${JSON.stringify(prefilled ? "light" : "dark")});
        window.addEventListener("error", event => { if (event.message) startupErrors.push(event.message); });
        window.addEventListener("unhandledrejection", event => {
            startupErrors.push(String(event.reason));
            if (!document.getElementById("results")) {
                const report = document.createElement("pre");
                report.id = "results";
                report.textContent = JSON.stringify([["Browser fixture rejected: " + (event.reason?.stack || event.reason), false]]);
                document.body.appendChild(report);
            }
        });
        function mockAppsScriptRun(success, failure) {
            return new Proxy({}, { get(target, method) {
                if (method === "withSuccessHandler") return handler => mockAppsScriptRun(handler, failure);
                if (method === "withFailureHandler") return handler => mockAppsScriptRun(success, handler);
                return (...args) => queueMicrotask(() => {
                    if (method === "getHomeFinanceTiles") { window.financeCalls=(window.financeCalls||0)+1;success?.('{"totalPrincipal":500,"chitDueCount":1}'); }
                    else if (method === "getHomeEventTiles") { window.eventCalls=(window.eventCalls||0)+1;success?.('{"totalCeremonyReceived":50,"totalCeremonyPaid":40}'); }
                    else if (method === "getPublicAppConfig") { configRequests++; success?.(${JSON.stringify(config)}); }
                    else if (method === "getSheetData" && args[0] === "live gold") success?.(JSON.stringify([["Weight", "24K", "22K"], ["1 g", "₹12,748.00 (0)", "₹11,685.00 (+40)"], ["8 g", "₹1,01,984.00 (0)", "₹93,480.00 (+320)"]]));
                    else if (method === "getSheetData" && args[0] === "live silver") success?.(JSON.stringify([
                        ["Weight", "Today", "Previous", "Change"], ["1 g", "₹159.90 (▼ −₹0.10)"],
                        ["8 g", "₹1,279.20", "₹1,280.00"], ["10 g", "₹1,599.00", "", "-1"],
                        ["100 g", "₹15,990.00", "", "₹10 ▼"], ["1 kg", "₹1,59,900.00", "", "-100"]
                    ]));
                    else if (method === "saveEditedData") {
                        window.saveCalls = (window.saveCalls || 0)+1;
                        window.finishSave = () => success?.(JSON.stringify({message:"Success - Data saved successfully",
                            overview:{data:[["Organiser","Date","Principal","Interest","Actual","Previous","Received","Term","Type","Chit","Balance","Action"],
                                ["Updated ledger(Owner)","","","","","","-50",1,10000,50,0,"Edit"]]}}));
                    }
                    else if (method === "getAllActiveChitsDetails") {
                        window.finishChits = result => success?.(result);
                    }
                    else if (method === "getCurrentMonthData") {
                        success?.(JSON.stringify({ data: [
                            ["Organiser", "Date", "Principal", "Rate", "Interest", "Previous balance", "Received", "Term", "Type", "Chit amount", "Balance", "Action"],
                            ["Example ledger(Example Owner)", "", 0, "", "", 50, "", "", "", "", "", "Edit"]
                        ] }));
                    }
                    else if (method === "getTasks") success?.(JSON.stringify([
                        { taskId: "task-1", description: "Delegated example", createdBy: "Owner (owner@example.test)", assignee: "other@example.test", status: "Open" },
                        { taskId: "task-2", description: "Incoming example", createdBy: "other@example.test", assignee: "OWNER@EXAMPLE.TEST", status: "Open", dueDate: "2000-01-01" }
                    ]));
                    else if (method === "getUsers") success?.(JSON.stringify([
                        ["Name", "Email", "Status", "Role", "Managers", "Current Access", "New Access Requested"],
                        ["Access Applicant", "access@example.test", "Pending Access Approval", "User", "", "Finance", "Gold"],
                        ["New Applicant", "signup@example.test", "Pending", "User", "", "", ""],
                        ["Active Account", "active@example.test", "Active", "User", "owner@example.test", "Finance;Plan My Day", ""],
                        ["Unassigned Active", "unassigned@example.test", "Active", "User", "another@example.test", "Finance", ""],
                        ["Owner", "owner@example.test", "Active", "Manager", "", "Finance", ""]
                    ]));
                    else if (method === "getAppDetailsData") {
                        appDetailsRequests.push(args[1]);
                        success?.(JSON.stringify({
                            rows: [{ key: "appName", value: "Test configuration value " + appDetailsRequests.length, rowIndex: 2 }],
                            page: 1, totalPages: 1
                        }));
                    }
                    else if (method === "saveAppDetail") {
                        savedSettings.push([args[0], JSON.parse(args[1])]);
                        const appDetails = [...document.querySelectorAll(".js-edit-app-detail")].map(({ dataset }) => ({
                            key: dataset.key, value: dataset.key === args[0] ? args[1] : dataset.val
                        }));
                        success?.({ success: true, appDetails });
                    }
                    else if (method === "reviewAnnualFinanceBackups") success?.({kept:"Finance 2027", keptUrl:"https://docs.google.com/spreadsheets/d/live/edit",backups:[{name:"Finance 2026 Backup",url:"https://docs.google.com/spreadsheets/d/old/edit"}],signature:"sample",note:""});
                    else if (method === "getUserDirectoryReportCount") success?.({ count: 5, teamOnly: true });
                    else if (method === "isCurrentLoginSession") success?.(${Boolean(sessionTest)});
                    else failure?.(new Error("Unexpected RPC on startup: " + String(method)));
                });
            } });
        }
        window.google = { script: { run: mockAppsScriptRun() } };
    </script>`;
    const checkStartup = `<script>
        document.addEventListener("DOMContentLoaded", () => setTimeout(async () => {
            document.dispatchEvent(new MouseEvent("mousemove", { bubbles: true }));
            const submit = document.getElementById("btn-embedded-auth-submit");
            const signup = document.getElementById("auth-signup-action");
            const passed = startupErrors.length === 0 && Boolean(submit && signup) &&
                signup.hidden === ${prefilled} && configRequests === ${prefilled ? 0 : 1} &&
                document.body.classList.contains("auth-mode") && document.title.includes(${JSON.stringify(config.appName)}) &&
                getMarketStatus().text === "Market Closed" &&
                getComputedStyle(document.body).backgroundColor === ${JSON.stringify(prefilled ? "rgb(244, 245, 246)" : "rgb(0, 0, 0)")} &&
                getComputedStyle(submit).backgroundColor === ${JSON.stringify(prefilled ? "rgb(230, 210, 250)" : "rgb(215, 190, 247)")};
            const results = document.createElement("pre");
            results.id = "results";
            const label = ${JSON.stringify(prefilled ? "prefilled full portal starts cleanly" : "cold full portal starts and hydrates public config")};
            const details = startupErrors.length ? ": " + startupErrors.join(" | ") : "";
            const signupSetting = APP_CONFIG.allowSignup;
            APP_CONFIG.allowSignup = "";
            syncSignupAvailability();
            const signupConfigPrivate = signup.hidden && !document.querySelector("#auth-signup-config-error") &&
                !document.getElementById("embedded-auth-form").textContent.includes("App Details");
            APP_CONFIG.allowSignup = signupSetting;
            syncSignupAvailability();
            const brand = document.querySelector("#navbar-brand-title .app-name-display");
            const version = document.querySelector("#navbar-brand-title .brand-version");
            const brandStyle = brand && getComputedStyle(brand);
            const brandIsProminent = Boolean(brandStyle && version && !version.hidden &&
                version.textContent === ${JSON.stringify("(" + config.appVersion + ")")} &&
                submit && parseFloat(brandStyle.fontSize) >= 17 &&
                parseFloat(brandStyle.fontSize) <= 20 &&
                parseFloat(getComputedStyle(version).fontSize) < parseFloat(brandStyle.fontSize) &&
                brandStyle.fontFamily === getComputedStyle(submit).fontFamily);
            const support = document.querySelector("#nav-auth-contact-item button");
            const supportBounds = support.getBoundingClientRect();
            const themeBounds = document.getElementById("theme-toggle").getBoundingClientRect();
            const supportAligned = Math.abs(supportBounds.top - themeBounds.top) < 2 &&
                supportBounds.right <= themeBounds.left && themeBounds.left - supportBounds.right < 30 &&
                getComputedStyle(support).pointerEvents !== "none" && getComputedStyle(support, "::before").content === "none";
            const formsAreGrouped = ["accountpopup", "addnewuserpopup", "manageuserspopup"].every(id =>
                document.getElementById(id).querySelectorAll("fieldset.profile-section > legend").length === 3);
            const readableControls = [".auth-form-heading p", "#logged-user-identifier",
                "#accountpopup legend", "#manage-user-role", "#account-email", "#name", "#owner"]
                .every(selector => {
                    const element = document.querySelector(selector);
                    return element && parseFloat(getComputedStyle(element).fontSize) >= 13;
                });
            const interest = document.getElementById("interest-details-section");
            const chit = document.getElementById("chit-details-section");
            const nonAuction = document.getElementById("chit-monthwise-amount-section");
            const selectionAppearance = element => {
                const style = getComputedStyle(element);
                return [style.backgroundColor, style.backgroundImage, style.borderColor, style.color, style.boxShadow, style.backdropFilter].join("|");
            };
            const activePortal = document.getElementById("login-tab-gold");
            const activeFill = getComputedStyle(activePortal).backgroundColor;
            const selectionText = getComputedStyle(activePortal).color;
            const activeAppearance = selectionAppearance(activePortal);
            const activeColors = getComputedStyle(activePortal);
            const managerSubmit = getComputedStyle(document.getElementById("btn-embedded-auth-submit"));
            const primaryColorDifferences = ["color", "backgroundColor", "backgroundImage", "borderColor"]
                .filter(property => activeColors[property] !== managerSubmit[property])
                .map(property => property + " " + activeColors[property] + " / " + managerSubmit[property]);
            const transparent = button => getComputedStyle(button).backgroundColor === "rgba(0, 0, 0, 0)";
            const selected = button => button.getAttribute("aria-pressed") === "true" &&
                selectionAppearance(button) === activeAppearance;
            const quietFixtures = document.createElement("style");
            quietFixtures.textContent = "#interestandchitpopup button { transition: none !important; }";
            document.head.appendChild(quietFixtures);
            const initialChoices = transparent(interest) && transparent(chit) && nonAuction.hidden;
            interest.click();
            chit.click();
            const activeChoices = selected(interest) && selected(chit) && !nonAuction.hidden && transparent(nonAuction);
            document.getElementById("name").value = "Test Organiser";
            document.getElementById("chit-duration").value = "20";
            (document.getElementById("chit-value") || document.getElementById("chit-term")).value = "10000";
            const originalLookup = window.getFixedChitInputs;
            window.getFixedChitInputs = () => {};
            nonAuction.click();
            window.getFixedChitInputs = originalLookup;
            const activeNonAuction = selected(nonAuction) && document.getElementById("chit-type").value === "Non-Auction";
            chit.click();
            interest.click();
            const resetChoices = transparent(interest) && transparent(chit) && nonAuction.hidden &&
                nonAuction.getAttribute("aria-pressed") === "false" && document.getElementById("chit-type").value === "Auction";
            const financeStates = [initialChoices, activeChoices, activeNonAuction, resetChoices];
            const actionTable = document.createElement("table");
            actionTable.innerHTML = '<tbody><tr><td class="action-col"><button class="action-btn"><i class="material-icons">edit</i> Edit</button><button class="action-btn">Delete</button></td></tr></tbody>';
            document.body.appendChild(actionTable);
            formatInlineActions(actionTable);
            const [edit, remove] = actionTable.querySelectorAll("button");
            const dividerColor = document.documentElement.dataset.theme === "light" ? "rgb(0, 0, 0)" : "rgb(255, 255, 255)";
            const textActions = edit.classList.contains("inline-table-action") &&
                [edit, remove].every(transparent) &&
                getComputedStyle(edit.querySelector("i")).display === "none" && getComputedStyle(remove, "::before").content.includes("|") &&
                getComputedStyle(remove, "::before").color === dividerColor &&
                getComputedStyle(edit).color === getComputedStyle(remove).color &&
                ["btn-edit-details", "btn-delete-sheet"].every(id => {
                    const button = document.getElementById(id);
                    return button.classList.contains("inline-table-action") && transparent(button) &&
                        getComputedStyle(button.querySelector("i")).display === "none";
                });
            const portalTabs = document.querySelector(".login-portal-tabs");
            const loginStyle = !portalTabs && submit && document.getElementById("logged-user-identifier") &&
                document.getElementById("logged-user-pin") && submit.type === "submit";
            APP_CONFIG.appsList = JSON.stringify([{ name: "Finance", free: true }, { name: "Gold", price: 10 }]);
            APP_CONFIG.emailAccessOptions = [{ key: "email:gmp", name: "GMP", price: 5 }];
            APP_USER_NAMES = [{ name: "Example Manager", email: "manager@example.test", role: "Manager", status: "Active" },
                { name: "Another Manager", email: "another@example.test", role: "Manager", status: "Active" }];
            renderPortalModulesWidget("manage-modules-container", ["Finance", "Gold"]);
            renderManagersMultiselectWidget("manage-managers-container", ["manager@example.test"]);
            const selectionDetails = [];
            const neutralTextSample = document.createElement("span");
            neutralTextSample.style.color = "var(--text-main)";
            document.body.appendChild(neutralTextSample);
            const optionText = getComputedStyle(neutralTextSample).color;
            neutralTextSample.remove();
            const textPaintMatches = (element, expected) => {
                const style = getComputedStyle(element);
                return style.color === expected && style.getPropertyValue("-webkit-text-fill-color") === expected;
            };
            const selectionStyle = ["manage-modules-container", "manage-managers-container"].every(id => {
                const picker = document.getElementById(id);
                const trigger = picker.querySelector(".sf-multiselect-trigger");
                const unselected = picker.querySelector(".sf-multiselect-option:has(input:not(:checked))");
                const selectedParts = [...picker.querySelectorAll(".sf-multiselect-pill")];
                const checkedRows = [...picker.querySelectorAll(".sf-multiselect-option:has(input:checked)")];
                return selectedParts.length > 0 && selectedParts.every(element => {
                    const colors = [element, ...element.querySelectorAll("span")].map(part => getComputedStyle(part).color);
                    const shade = getComputedStyle(element).backgroundColor;
                    selectionDetails.push([element.textContent, shade, activeFill, colors].join(" / "));
                    return shade === activeFill &&
                        [element, ...element.querySelectorAll("span")].every(part => textPaintMatches(part, selectionText));
                }) && checkedRows.length > 0 && checkedRows.every(row =>
                    transparent(row) &&
                    [row, ...row.querySelectorAll("span")].every(part => textPaintMatches(part, optionText))) &&
                    unselected && transparent(unselected) && textPaintMatches(unselected, optionText) &&
                    getComputedStyle(trigger).backgroundColor === getComputedStyle(document.getElementById("manage-user-email")).backgroundColor;
            });
            openPopup("account", "My Account Profile", "", null);
            renderPortalModulesWidget("account-modules-container", ["Finance"]);
            const profileChips = [...document.querySelectorAll("#modal #account-modules-container .sf-multiselect-pill")];
            const profileChipText = "rgb(44, 23, 68)";
            const profileChipPaint = profileChips.length > 0 && profileChips.every(chip =>
                getComputedStyle(chip).backgroundColor === activeFill &&
                [chip, ...chip.querySelectorAll("span")].every(part => textPaintMatches(part, profileChipText)));
            const accountHelpNode = document.querySelector("#account-modules-container .sf-access-daily-rate");
            const accountTrigger = document.querySelector("#account-modules-container .sf-multiselect-trigger");
            const accountDropdown = document.querySelector("#account-modules-container .sf-multiselect-dropdown");
            accountTrigger.click();
            const accessOpened = accountTrigger.getAttribute("aria-expanded") === "true";
            accountHelpNode.click();
            const helpClosesDropdown = accessOpened && accountDropdown.style.display === "none" &&
                accountTrigger.getAttribute("aria-expanded") === "false";
            const accountHelp = accountHelpNode?.textContent;
            const managerHelp = document.querySelector("#manage-modules-container .sf-access-daily-rate")?.textContent;
            const labelHelp = ["new-user-email", "manage-user-email"].every(id => {
                const help = document.getElementById(id + "-help");
                return help.previousElementSibling?.htmlFor === id && help.nextElementSibling?.id === id;
            });
            closePopup();
            const profileIcons = [...document.querySelectorAll("#accountpopup legend .material-icons")];
            const profilePolish = accountHelp?.includes("Selected total") && accountHelp.includes("Access changes require manager approval.") &&
                accountHelpNode.nextElementSibling?.classList.contains("sf-multiselect-select-box") &&
                managerHelp?.includes("Access changes require manager approval.") && labelHelp &&
                profileIcons.length === 0 &&
                [...document.querySelectorAll("#accountpopup legend")].map(heading => heading.lastChild.textContent.trim()).join("|") ===
                    "PERSONAL DETAILS|ACCESS & MANAGERS|SECURITY";
            const toggleTrack = document.querySelector("#task-send-invite-group .toggle-slider");
            toggleTrack.previousElementSibling.checked = true;
            const tintedToggle = getComputedStyle(toggleTrack, "::before").backgroundColor ===
                getComputedStyle(document.getElementById("btn-embedded-auth-submit")).color;
            toggleTrack.previousElementSibling.checked = false;
            const themeButton = document.getElementById("theme-toggle");
            const themeIcon = parseFloat(getComputedStyle(themeButton).fontSize) >= 18 && themeButton.textContent.trim() ===
                (document.documentElement.dataset.theme === "light" ? "dark_mode" : "light_mode");
            const printButton = document.querySelector("#nav-print-item button");
            const matchedUtilityIcons = getComputedStyle(themeButton).fontSize === getComputedStyle(printButton).fontSize &&
                getComputedStyle(themeButton).width === getComputedStyle(printButton).width &&
                getComputedStyle(themeButton).height === getComputedStyle(printButton).height;
            const authType = ['label[for="logged-user-identifier"]',
                'label[for="logged-user-pin"]', "#logged-user-identifier", "#logged-user-pin", "#btn-embedded-auth-submit",
                "#login-tab-gold", "#login-tab-silver", "label:has(#remember-me) > span:last-child",
                'a[onclick="handleForgotPIN()"]', "#auth-signup-action a", "#account-name", "#manage-user-role",
                "#feedback-comments"];
            const bodySize = getComputedStyle(document.body).fontSize;
            const matchingAuthType = authType.every(selector => {
                const node = document.querySelector(selector);
                return node && getComputedStyle(node).fontSize === bodySize;
            }) && parseFloat(getComputedStyle(document.getElementById("header-last-login")).fontSize) < parseFloat(bodySize) &&
                getComputedStyle(document.getElementById("logged-user-identifier"), "::placeholder").fontSize === bodySize &&
                parseFloat(getComputedStyle(document.getElementById("welcome-market-title")).fontSize) > parseFloat(bodySize) &&
                !document.querySelector(".welcome-market-icon");
            const dateIndicator = [...document.styleSheets].filter(sheet => !sheet.href)
                .flatMap(sheet => [...sheet.cssRules])
                .find(rule => rule.selectorText === 'input[type="date"]::-webkit-calendar-picker-indicator');
            const dateIconEnlarged = dateIndicator?.style.transform === "scale(1.3)";
            const divineSymbols = [...document.querySelectorAll("#about-blessings-card .blessings-symbol")];
            const themedSymbols = divineSymbols.length === 2 && divineSymbols.every(symbol =>
                getComputedStyle(symbol).backgroundColor === activeFill &&
                getComputedStyle(symbol).color === activeAppearance.split("|")[3]);
            const homeMarket = document.createElement("div");
            homeMarket.id = "home-bullion-wrapper";
            homeMarket.innerHTML = renderBullionPanel(true);
            document.body.appendChild(homeMarket);
            const signInStyle = getComputedStyle(document.querySelector(".auth-card"));
            const marketPanels = [homeMarket.firstElementChild, document.querySelector("#welcome-gold-price-container")];
            const matchingMarketFrames = marketPanels.every(panel => {
                const style = getComputedStyle(panel);
                return panel.classList.contains("market-panel") && style.borderTopWidth === "1px" &&
                    style.borderTopColor === signInStyle.borderTopColor && style.borderRadius === signInStyle.borderRadius;
            });
            const accountMenu = document.getElementById("account-dropdown-menu");
            const accountStyle = getComputedStyle(accountMenu);
            const inputSelectors = ["#logged-user-identifier", "#logged-user-pin", "#date", "#owner", "#account-email", "#manage-user-email"];
            const inputBackgrounds = inputSelectors.map(selector => getComputedStyle(document.querySelector(selector)).backgroundColor);
            const accountRowBackground = getComputedStyle(accountMenu.querySelector(".account-menu-row")).backgroundColor;
            const formSurfacesMatch = new Set(inputBackgrounds).size === 1 && accountStyle.backgroundColor === signInStyle.backgroundColor &&
                accountStyle.backgroundImage === signInStyle.backgroundImage && accountRowBackground === "rgba(0, 0, 0, 0)";
            const surfaceDetails = formSurfacesMatch ? "" : " (inputs " + inputBackgrounds.join(" / ") +
                "; menu " + accountStyle.backgroundColor + " vs " + signInStyle.backgroundColor + "; row " + accountRowBackground + ")";
            const goldRows = [["Weight", "24K", "22K", "24K Previous", "22K Change"],
                ["1 g", "₹12,748.00 (0)", "₹11,685.00 (₹40 ▲)", "₹12,740", "₹60 ▲"],
                ["8 g", "₹1,01,984.00", "₹93,480.00", "₹1,02,000", ""]];
            const silverRows = [["Gram", "Price"], ["1", "₹165", "", "0"], ["8", "₹1,320", "", "₹8 ▼"],
                ["10", "₹1,650", "₹1,640", ""], ["100", "₹16,500", "", ""]];
            const quoteCards = renderGoldRateCards(goldRows);
            const readableQuotes = quoteCards.querySelectorAll(".welcome-rate").length === 2 &&
                quoteCards.textContent.includes("No change") && quoteCards.querySelector(".welcome-rate-up")?.textContent.includes("▲") &&
                quoteCards.querySelector(".welcome-rate-down")?.textContent === "▼ −₹16.00" &&
                quoteCards.textContent.includes("No change") && document.querySelector("#welcome-market-title")?.textContent === "Market rates";
            const [goldTab, silverTab] = ["login-tab-gold", "login-tab-silver"].map(id => document.getElementById(id));
            const goldSelected = selectionAppearance(goldTab) === activeAppearance;
            silverTab.click();
            await Promise.resolve();
            const loginSilver = document.querySelector("#welcome-silver-price-body .welcome-rate-grid");
            const loginSilverCards = Boolean(loginSilver &&
                [...loginSilver.querySelectorAll("h3")].map(heading => heading.textContent).join("|") === "1 g|8 g|10 g|100 g|1 kg" &&
                loginSilver.querySelectorAll(".welcome-rate-down").length === 5 &&
                loginSilver.lastElementChild.textContent.includes("₹1,59,900.00") &&
                !document.querySelector("#welcome-silver-price-body table"));
            loginSilver?.after(quoteCards);
            const matchingRateHeadings = Boolean(loginSilver &&
                getComputedStyle(loginSilver.querySelector("h3")).color === getComputedStyle(quoteCards.querySelector("h3")).color);
            quoteCards.remove();
            const marketSwitch = silverTab.getAttribute("aria-pressed") === "true" && goldTab.getAttribute("aria-pressed") === "false" &&
                document.getElementById("welcome-gold-view").style.display === "none" && selectionAppearance(silverTab) === activeAppearance;
            switchLoginBullionTab("gold");
            const eye = document.querySelector("#embedded-auth-form .toggle-pin");
            const pin = document.getElementById("logged-user-pin");
            eye.click();
            const revealed = pin.type === "text" && eye.getAttribute("aria-label") === "Hide PIN";
            const eyeBounds = eye.getBoundingClientRect();
            const pinBounds = pin.getBoundingClientRect();
            const centeredEye = Math.abs((eyeBounds.top + eyeBounds.bottom - pinBounds.top - pinBounds.bottom) / 2) < 2 &&
                pinBounds.right - eyeBounds.right >= 4 && pinBounds.right - eyeBounds.right < 16 &&
                getComputedStyle(eye).pointerEvents !== "none" && getComputedStyle(eye, "::before").content === "none";
            eye.click();
            const restoredMask = pin.type === "password" && eye.getAttribute("aria-label") === "Show PIN";
            homeMarket.remove();
            APP_CLIENT_CACHE.set("liveGold", goldRows);
            APP_CLIENT_CACHE.set("liveSilver", silverRows);
            IS_LOGGED_IN = true;
            APP_USER_DATA[10] = "Finance";
            document.body.classList.remove("auth-mode");
            showDashboard();
            const monthWrapper = document.getElementById("defaultMonthOverviewWrapper");
            const monthOverview = document.getElementById("defaultMonthOverview");
            const loadsWhileCollapsed = monthWrapper?.style.display === "none" && monthOverview?.currentMonthPending;
            await Promise.resolve();
            toggleCurrentMonthOverview();
            const overviewLoaded = loadsWhileCollapsed && monthWrapper.style.display === "block" &&
                monthOverview.currentMonthReady && !monthOverview.currentMonthPending &&
                monthOverview.querySelector("tbody td")?.textContent === "Example ledger" &&
                monthOverview.querySelector("tbody td:nth-child(3)")?.textContent === "0" &&
                monthOverview.querySelector(".action-col")?.textContent === "Edit";
            APP_CLIENT_CACHE.set("allActiveChitsDetails","[]");
            showChitsEndingThisYearModal();
            await Promise.resolve();
            const chitDialog = document.querySelector("#modal .modal-body");
            const waitedForChits = chitDialog.querySelector(".modal-loader-inline")?.getBoundingClientRect().height > 0;
            window.finishChits(JSON.stringify([{chitName:"Sample chit",endsSooner:true,currentTerm:19,owner:"Owner"}]));
            const chitsReady = chitDialog.textContent.includes("Sample chit");
            closePopup();
            APP_CLIENT_CACHE.set("allActiveChitsDetails",JSON.stringify([{chitName:"Cached chit",endsSooner:true,currentTerm:19,owner:"Owner"}]));
            showChitsEndingThisYearModal();
            await Promise.resolve();
            const cachedChitsReady = chitDialog.textContent.includes("Cached chit");
            window.finishChits("[]");
            const emptyChitsReady = chitDialog.textContent.includes("No active chits");
            closePopup();
            openEditMonthRecordModal({rowValues:["Example ledger","","","","","","",1,10000,50],sheetName:"Example ledger",isOverviewTable:true});
            document.getElementById("modal-edit-fill-amount").click();
            saveMonthRecordFromModal();
            saveMonthRecordFromModal();
            await Promise.resolve();
            const savingDialog = document.querySelector("#modal .modal-content");
            const savingVisible = window.saveCalls===1 && savingDialog.classList.contains("loading") && document.body.classList.contains("loading");
            window.finishSave();
            const savedVisible = !document.body.classList.contains("loading") && !savingDialog.classList.contains("loading") &&
                monthOverview.textContent.includes("Updated ledger") && !monthOverview.currentMonthPending;
            const initialTheme = document.documentElement.dataset.theme;
            const interestTile = document.getElementById("card-total-principal").closest(".dashboard-card");
            const tileText = interestTile.textContent;
            let stableThemeTiles = true;
            for (const theme of ["dark","light","dark","light",initialTheme]) {
                if (document.documentElement.dataset.theme !== theme) themeButton.click();
                await new Promise(resolve=>setTimeout(resolve,16));
                const style = getComputedStyle(interestTile);
                stableThemeTiles = stableThemeTiles && document.documentElement.dataset.theme===theme &&
                    interestTile.isConnected && interestTile.textContent===tileText &&
                    interestTile.getBoundingClientRect().height>0 && style.visibility==="visible" &&
                    style.opacity==="1" && style.backdropFilter==="none" && style.transitionProperty!=="all";
            }
            const homeGold = document.querySelector("#home-gold-rates-container .welcome-rate-grid");
            const homeSilver = document.querySelector("#home-silver-rates-container .welcome-rate-grid");
            const sharedGold = homeGold?.innerHTML === quoteCards.innerHTML &&
                document.querySelector("#home-bullion-wrapper .market-metal-tabs")?.textContent.trim().replace(/\\s+/g, " ") === "Gold Silver";
            switchHomeBullionTab("silver");
            const homeSelection = selectionAppearance(document.getElementById("home-tab-silver")) === activeAppearance;
            const filterFixture = document.createElement("div");
            filterFixture.innerHTML = '<button class="tasks-filter-btn is-active">Open</button><button class="action-btn chit-owner-pill active">All owners</button><div class="filter-pill"><input type="checkbox" checked><label>My transactions</label></div>';
            document.body.appendChild(filterFixture);
            const filtersMatch = Array.from(filterFixture.querySelectorAll("button, label"), control => selectionAppearance(control))
                .every(appearance => appearance === activeAppearance);
            const filterRadii = [...filterFixture.querySelectorAll("button,label"),
                document.getElementById("home-tab-silver")].map(control => getComputedStyle(control).borderTopLeftRadius);

            const filterRadiusMatches = filterRadii.every(radius => radius === "999px");
            const purpleChannels = activeFill.match(/\\d+/g).slice(0, 3).map(Number);
            const lavenderSelection = purpleChannels[2] > purpleChannels[0] && purpleChannels[0] > purpleChannels[1];
            const silverBackgrounds = Array.from(homeSilver?.querySelectorAll(".welcome-rate") || [], card => getComputedStyle(card).backgroundColor);
            const sameSilverBackground = silverBackgrounds.length === 4 &&
                silverBackgrounds.every(color => color === getComputedStyle(homeGold.querySelector(".welcome-rate")).backgroundColor) &&
                homeSilver.innerHTML === renderSilverRateCards(silverRows).innerHTML &&
                homeSilver.textContent.includes("No change") &&
                homeSilver.querySelector(".welcome-rate-down")?.textContent.includes("▼") &&
                homeSilver.querySelector(".welcome-rate-up")?.textContent === "▲ +₹10.00";
            const dashboardCard = document.createElement("div");
            dashboardCard.className = "dashboard-card";
            dashboardCard.innerHTML = '<div class="card-label">Chit due</div><div class="card-val">8</div>';
            document.body.appendChild(dashboardCard);
            const figures = [...dashboardCard.children, ...homeGold.querySelectorAll(".market-price, dt"), ...homeSilver.querySelectorAll(".market-price")];
            const sharedType = new Set(figures.map(figure => getComputedStyle(figure).fontSize)).size === 1 &&
                [...figures, document.body, document.getElementById("account-name"), document.getElementById("modal-title")]
                    .every(element => getComputedStyle(element).fontFamily.includes("Plus Jakarta Sans"));
            APP_USER_DATA[1] = "owner@example.test";
            showTasksSummaryModal();
            await Promise.resolve();
            const taskModal = document.getElementById("modal-body");
            const taskIncoming = taskModal.textContent.includes("Incoming example") && !taskModal.textContent.includes("Delegated example");
            const taskMineOnly = taskIncoming && !taskModal.querySelector("[data-task-filter]");
            closePopup();
            AUTH_SESSION_TOKEN = "synthetic-signed-in-session";
            window.currentActiveTabId = "tasks";
            showTasks("ALL", true);
            await Promise.resolve();
            setTasksDelegationFilter("BY_ME");
            await new Promise(resolve => setTimeout(resolve, 100));
            const taskText = document.getElementById("tableContainer").textContent;
            const delegatedInTasks = taskText.includes("Delegated example") && !taskText.includes("Incoming example");
            APP_USER_DATA[0] = "Example User";
            let poppers = 0;
            const originalCelebration = window.startBirthdayCelebration;
            window.startBirthdayCelebration = () => { poppers++; };
            showSessionNotice("17 Dec 2026, 9:00 AM", true, false, "");
            const birthdayBanner = document.getElementById("birthday-banner");
            const expectedBirthdayName = String(APP_USER_DATA[0] || "").split("(")[0].trim();
            const birthdayVisible = !birthdayBanner.hidden && birthdayBanner.textContent.includes("Happy Birthday, " + expectedBirthdayName + "!") &&
                birthdayBanner.querySelector(".banner-emoji").textContent === "🎂" && poppers === 1 &&
                !birthdayBanner.querySelector("button") && !document.getElementById("birthdaypopup") &&
                document.getElementById("header-last-login").textContent.includes("Last login: 17 Dec");
            const isBannerCentered = banner => {
                const bounds = banner.getBoundingClientRect();
                const message = banner.querySelector(".banner-message").getBoundingClientRect();
                const items = [...banner.querySelectorAll(".banner-message > *, .close-btn:not([hidden])")];
                return bounds.width > 0 && Math.abs((bounds.left + bounds.right - message.left - message.right) / 2) < 2 &&
                    items.every(element => {
                        const item = element.getBoundingClientRect();
                        const offset = (item.top + item.bottom - bounds.top - bounds.bottom) / 2;
                        return item.height > 0 && Math.abs(offset + (element.matches('[role="status"]') ? 2 : 0)) < 2;
                    });
            };
            const centeredBirthday = isBannerCentered(birthdayBanner);
            milestoneNotices = [
                { scope: "Personal", category: "Principal", milestoneAmount: 1000, actualAmount: 1250 },
                { scope: "Team", category: "Gold", milestoneAmount: 2000, actualAmount: 2000 }
            ];
            showNextMilestoneBanner();
            const achievement = document.getElementById("milestone-banner");
            const dismissAchievement = achievement.querySelector('[aria-label="Dismiss achievement"]');
            const achievementText = document.getElementById("milestone-banner-text");
            const firstAchievement = !achievement.hidden && achievementText.textContent === "Your Principal: ₹1,250" &&
                document.getElementById("modal").style.display === "none";
            const maintenanceBanner = document.getElementById("maintenance-schedule-banner");
            const nextNotice = document.getElementById("portal-next-notice");
            const onlyVisible = expected => [birthdayBanner, achievement, maintenanceBanner].every(banner => banner.hidden === (banner !== expected));
            const centeredAchievement = isBannerCentered(achievement);
            document.getElementById("maintenance-schedule-banner-text").textContent = "Scheduled maintenance notice";
            setPortalNoticeAvailable(maintenanceBanner, true, true);
            const maintenanceFirst = onlyVisible(maintenanceBanner);
            const centeredCelebrations = centeredBirthday && centeredAchievement && isBannerCentered(maintenanceBanner);
            nextNotice.click();
            const cycledToAchievement = onlyVisible(achievement) && nextNotice.parentElement === achievement;
            nextNotice.click();
            const cycledToBirthday = onlyVisible(birthdayBanner) && nextNotice.parentElement === birthdayBanner;
            nextNotice.click();
            const noticesCycle = !nextNotice.hidden && maintenanceFirst && cycledToAchievement && cycledToBirthday && onlyVisible(maintenanceBanner);
            setPortalNoticeAvailable(maintenanceBanner, false);
            dismissAchievement.click();
            const secondAchievement = onlyVisible(achievement) && achievementText.textContent === "Yours + Your team's Gold: ₹2,000";
            dismissAchievement.click();
            const bannerSequence = firstAchievement && secondAchievement && onlyVisible(birthdayBanner) && nextNotice.hidden && poppers === 3;
            window.startBirthdayCelebration = originalCelebration;
            startBirthdayCelebration(birthdayBanner);
            const popperCanvas = document.getElementById("birthday-celebration-canvas");
            await new Promise(resolve => requestAnimationFrame(resolve));
            const canvasPixels = popperCanvas && popperCanvas.getContext("2d").getImageData(0, 0, innerWidth, 240).data;
            const drawsVisiblePoppers = Boolean(canvasPixels?.some((value, index) => index % 4 === 3 && value > 0));
            const bannersAreSticky = [birthdayBanner, achievement, maintenanceBanner].every(banner => {
                const wasHidden = banner.hidden;
                banner.hidden = false;
                const sticky = getComputedStyle(banner).position === "sticky";
                banner.hidden = wasHidden;
                return sticky;
            });
            stopBirthdayCelebration();
            const yearGrid = Array.from({length:15},()=>[]);
            yearGrid[0][9]="Yearly";
            yearGrid[2][4]=10; yearGrid[4][4]=25; yearGrid[13][4]=40; yearGrid[14][4]=75;
            openEditMonthRecordModal({rowValues:["March","",500,5,25,70,"",1,2,5],financeGrid:yearGrid,rowIndex:4});
            document.getElementById("modal-edit-fill-amount").click();
            const annualNet = document.getElementById("modal-edit-actual-interest").value;
            openEditMonthRecordModal({rowValues:["Example","",500,5,25],isOverviewTable:true,otherMonthsInterest:50});
            document.getElementById("modal-edit-fill-amount").click();
            const annualOverview = document.getElementById("modal-edit-actual-interest").value;
            openEditMonthRecordModal({ rowValues: ["March", "", 500, 5, 25, 70], prevMonthCurBal: 45 });
            const fill = document.getElementById("modal-edit-fill-amount");
            const received = document.getElementById("modal-edit-actual-interest");
            const chitAmount = document.getElementById("modal-edit-chit-amount");
            const termField = document.getElementById("modal-edit-chit-term");
            fill.click();
            const interestFilled = received.value==="25" && annualNet==="70" && annualOverview==="75";
            termField.value="3";
            fill.click();
            const missingChit = received.value==="25" && !!chitAmount.closest(".form-group").querySelector(".field-error-msg");
            chitAmount.value="42.5";
            fill.click();
            const netFilled = received.value==="-17.5";
            chitAmount.value="0";
            fill.click();
            const acceptsZero = received.value==="25";
            document.getElementById("modal-edit-principal").value="";
            document.getElementById("modal-edit-interest").value="";
            chitAmount.value="42.5";
            fill.click();
            const chitOnly = received.value==="-42.5";
            const modalBounds = document.querySelector("#modal > .modal-content").getBoundingClientRect();
            const desktopDialogFits = modalBounds.width <= 760 && modalBounds.width <= innerWidth - 54;
            const buttonRadii = [document.querySelector("#modal-submit-btn"),
                document.getElementById("btn-embedded-auth-submit") || document.querySelector("#modal-footer .btn-modal-cancel")]
                .map(control => getComputedStyle(control).borderTopLeftRadius);
            const buttonRadiusMatches = buttonRadii[0] === buttonRadii[1];
            const borderedModal = getComputedStyle(document.querySelector("#modal > .modal-content")).borderTopWidth === "1px";
            const fx = document.getElementById("modal-edit-btn-restore-formula");
            const manualBalance = document.getElementById("modal-edit-btn-override");
            const balanceInput = document.getElementById("modal-edit-prev-balance");
            const dimensions = element => {
                const style = getComputedStyle(element);
                return [style.width, style.height, style.fontSize].join(" ");
            };
            const balanceIconsMatch = dimensions(fx) === dimensions(manualBalance) &&
                dimensions(fx.querySelector("i")) === dimensions(manualBalance.querySelector("i"));
            const initialFormula = fx.getAttribute("aria-pressed") === "true" && balanceInput.disabled;
            manualBalance.click();
            const inactiveFormulaColor = getComputedStyle(fx).color;
            const headingColor = getComputedStyle(document.querySelector("#modal-title")).color;
            const neutralFormula = inactiveFormulaColor === headingColor;
            const manualSelection = manualBalance.getAttribute("aria-pressed") === "true" && !balanceInput.disabled;
            fx.click();
            const formulaRestored = initialFormula && neutralFormula && manualSelection && balanceInput.disabled && balanceInput.value === "45";
            closePopup();
            APP_USER_DATA[4] = "Manager";
            window.ACTIVE_PORTAL_MODE = "manager";
            showToast("Old sticky warning", true, true);
            setAuthUI(true);
            await Promise.resolve();
            const activeToast = document.getElementById("toast");
            const stickyToastClosed = !activeToast.classList.contains("show") && activeToast.dataset.dismissOnly === undefined;
            const accountButton = document.getElementById("user-avatar-badge");
            accountButton.click();
            const accountMenuBelow = accountButton.getAttribute("aria-expanded") === "true" &&
                accountMenu.getBoundingClientRect().top >= accountButton.getBoundingClientRect().bottom;
            accountButton.click();
            window.currentActiveTabId = "appdetails";
            renderAppDetailsManagement(true);
            await Promise.resolve();
            const configurationVisible = document.getElementById("tableContainer").textContent.includes("Test configuration value");
            const beforeRefresh = appDetailsRequests.length;
            const appDetailsTab = document.getElementById("appdetails");
            appDetailsTab.classList.add("active");
            appDetailsTab.click();
            await Promise.resolve();
            const activeTabRefreshes = appDetailsRequests.length === beforeRefresh + 1 && appDetailsRequests.at(-1)?.refresh === true &&
                document.getElementById("tableContainer").textContent.includes("Test configuration value " + appDetailsRequests.length);
            const sampleSchedule = ${JSON.stringify(sampleSchedule)};
            const currentMarketSchedule = APP_CONFIG[liveBullionScheduleKey];
            APP_CONFIG[liveBullionScheduleKey] = sampleSchedule;
            const marketWindowTransitions = [
                ["2026-12-21T05:59:00Z", "Market Closed"], ["2026-12-21T06:00:00Z", "Market Active"],
                ["2026-12-21T06:30:59Z", "Market Active"], ["2026-12-21T06:31:00Z", "Market Closed"],
                ["2026-12-21T11:00:00Z", "Market Active"], ["2026-12-21T11:31:00Z", "Market Closed"],
                ["2026-12-26T06:00:00Z", "Market Closed"]
            ].every(([timestamp, status]) => getMarketStatus(new Date(timestamp)).text === status);
            APP_CONFIG[liveBullionScheduleKey] = currentMarketSchedule;
            buildAppDetailsUI([
                { key: liveBullionScheduleKey, value: JSON.stringify(sampleSchedule) },
                { key: "reportSettings", value: JSON.stringify({ sampleGroup: { threshold: 3 }, labels: ["one", "two"] }) }
            ]);
            const settingsText = document.getElementById("tableContainer").textContent;
            let structuredSettings = settingsText.includes("Monday · Inactive 12:00 AM–11:29 AM IST, 12:01 PM–4:29 PM IST, 5:01 PM–11:59 PM IST") &&
                settingsText.includes("Saturday · Inactive all day") && settingsText.includes("Sample Group · Threshold: 3") &&
                !settingsText.includes("Open this setting to review its details") &&
                !settingsText.includes("Legacy organization") && !settingsText.includes("Asia/Kolkata");
            const clickEdit = key => document.querySelector('.js-edit-app-detail[data-key="' + key + '"]').click();
            clickEdit(liveBullionScheduleKey);
            const mondayEnd = document.querySelector('[data-weekday="Monday"] [name="inactive-end"]');
            structuredSettings &&= mondayEnd?.value === "11:29" &&
                document.querySelectorAll('[data-weekday="Monday"] .market-window-row').length === 3 &&
                !document.querySelector("[name='market-time-zone']");
            mondayEnd.click();
            const picker = document.getElementById("modern-time-dropdown");
            const hourSelector = picker.querySelector(".modern-time-hour");
            hourSelector.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true }));
            hourSelector.focus();
            const anchoredTop = picker.style.top;
            window.dispatchEvent(new Event("scroll"));
            const timePickerStaysOpen = ModernTimePicker.isOpen() && picker.style.top === anchoredTop;
            picker.querySelector(".modern-time-btn-close").click();
            mondayEnd.value = "11:28";
            document.getElementById("modal-submit-btn").click();
            await Promise.resolve();
            clickEdit("reportSettings");
            const threshold = document.querySelector("#app-detail-val-slot input[type=number]");
            structuredSettings &&= threshold?.value === "3" && !document.querySelector("#app-detail-val-input");
            threshold.value = "5";
            document.getElementById("modal-submit-btn").click();
            await Promise.resolve();
            structuredSettings &&= savedSettings[0]?.[1]?.weekly_schedule?.Monday?.inactive_windows[0].end === "11:28" &&
                !("organization" in savedSettings[0][1]) && !("timezone" in savedSettings[0][1]) &&
                savedSettings[1]?.[1]?.sampleGroup?.threshold === 5 && savedSettings[1]?.[1]?.labels?.join(",") === "one,two";
            window.currentActiveTabId = "users";
            showUsers(true);
            await Promise.resolve();
            const usersTable = document.getElementById("tableContainer");
            const approvalLabels = ["Approve Access", "Reject Access", "Approve User", "Reject User"].every(label =>
                [...usersTable.querySelectorAll("button")].some(button => button.textContent.trim() === label));
            const accessWidths = ["th.users-current-access", "th.users-requested-access"]
                .map(selector => usersTable.querySelector(selector)?.getBoundingClientRect().width || 0);
            const accessColumnsWide = accessWidths[0] >= 220 && accessWidths[1] >= 180;
            const directoryRows = [...usersTable.querySelectorAll("tr")].slice(1);
            const activeRow = directoryRows.find(row => row.textContent.includes("active@example.test"));
            const activeActions = activeRow.querySelector(".table-action-list");
            const resetPin = [...activeActions.querySelectorAll("button")].find(button => button.textContent === "Reset PIN");
            const resetPinVisible = resetPin?.getBoundingClientRect().width > 0 && !resetPin.disabled &&
                directoryRows.filter(row => row !== activeRow).every(row => !row.querySelector(".action-col").textContent.includes("Reset PIN"));
            const cells = directoryRows.map(row => [...row.cells].map(cell => cell.getBoundingClientRect().width));
            const stableColumnWidths = cells.every(row => row.every((width, index) => width === cells[0][index]));
            const actionBounds = activeRow.lastElementChild.getBoundingClientRect();
            const actionsMatchColumns = activeRow.lastElementChild.offsetWidth === activeRow.cells[3].offsetWidth &&
                [...activeActions.children].every(action => action.getBoundingClientRect().right <= actionBounds.right) &&
                getComputedStyle(activeRow.querySelector(".access-heading")).color === getComputedStyle(document.getElementById("manage-user-email").labels[0]).color;
            const actionsAreTextOnly = [...activeActions.children].every(action => {
                const style = getComputedStyle(action);
                return transparent(action) && style.borderTopWidth === "0px" && style.boxShadow === "none";
            });
            const wrappedActions = getComputedStyle(activeActions).flexWrap === "wrap" &&
                activeActions.lastElementChild.getBoundingClientRect().top > activeActions.firstElementChild.getBoundingClientRect().top;
            const managerLabel = activeActions.querySelector(".table-action-label");
            const actionRange = document.createRange();
            actionRange.selectNodeContents(managerLabel);
            const within = (line, bounds) => line.left >= bounds.left - 1 && line.right <= bounds.right + 1;
            const labelFitsCell = [...actionRange.getClientRects()].every(line => within(line, actionBounds));
            activeActions.style.maxInlineSize = "84px";
            const narrowActionBounds = activeActions.getBoundingClientRect();
            const wrappedLabel = [...actionRange.getClientRects()];
            const managerLabelFits = managerLabel.textContent === "Leave as Manager" && labelFitsCell &&
                wrappedLabel.length > 1 && wrappedLabel.every(line => within(line, narrowActionBounds));
            activeActions.style.removeProperty("max-inline-size");
            const wrapsDetails = JSON.stringify([cells, getComputedStyle(activeActions).flexWrap, [...activeActions.children].map(child => [child.textContent, child.offsetTop, child.offsetWidth])]);
            resetPin?.click();
            const resetConfirmation = document.getElementById("modal").style.display === "flex" &&
                document.getElementById("modal-title").textContent === "Reset PIN";
            closePopup();
            showPolicyModal("privacy");
            const policyCopy = document.querySelector("#privacypopup .policy-copy");
            const policyAligned = getComputedStyle(policyCopy.querySelector("h4")).textAlign === "start" &&
                [...policyCopy.querySelectorAll("h4,p")].every(block => block.getBoundingClientRect().left === policyCopy.getBoundingClientRect().left);
            const policyPlain = !/Google|Apps Script|spreadsheet|encryption|server/i.test(policyCopy.textContent);
            const initialsCorrect = getInitialsFromName("Asha Kumar Devan") === "AK" && getInitialsFromName("Élodie Dubois") === "ÉD";
            closePopup();
            openEditAppsListModal(JSON.stringify([{ name: "Finance", price: 5 }, { name: "Gold", price: 10 }]));
            const deleteConfig = document.querySelector(".js-app-remove");
            const neutralConfigDelete = deleteConfig && transparent(deleteConfig) &&
                getComputedStyle(deleteConfig).color !== headingColor && deleteConfig.getAttribute("aria-label") === "Delete entry";
            closePopup();
            const chitModal = document.getElementById("modal");
            const chitModalBody = chitModal.querySelector(".modal-body");
            const chitRows = Array.from({length: 31}, (_, index) => ["Row " + index, index === 0 ? "Sample chit" : ""]);
            chitModal.style.display = "flex";
            renderChitsSummaryMatrix(chitRows.map(row => row.map(value => ({value}))), chitModalBody);
            const inspectChitEdit = selector => {
                const button = chitModalBody.querySelector(selector);
                if (!button) return null;
                const style = getComputedStyle(button);
                const iconStyle = getComputedStyle(button.querySelector(".material-icons"));
                const cell = getComputedStyle(button.parentElement);
                return [style.borderTopWidth, style.backgroundColor, style.boxShadow, button.offsetWidth, button.offsetHeight,
                    iconStyle.fontSize, cell.flexDirection, cell.flexWrap, button.getAttribute("aria-label")];
            };
            const auctionEdit = inspectChitEdit("#chits-summary-matrix-table .inline-term-edit-btn");
            closePopup();
            chitRows[3][1] = 5;
            window.nonAuctionRawData = chitRows;
            showNonAuctionChitOverview(null, true);
            const nonAuctionEdit = inspectChitEdit("#non-auction-overview-table .inline-term-edit-btn");
            const chitEditsMatch = JSON.stringify(auctionEdit) === JSON.stringify([
                "0px", "rgba(0, 0, 0, 0)", "none", 32, 32, "17px", "row", "wrap", "Edit this term alone"
            ]) && JSON.stringify(nonAuctionEdit) === JSON.stringify([...auctionEdit.slice(0, -1), "Edit Non-Auction Chit"]);
            closePopup();
            renderAutomatedTriggersTab();
            await Promise.resolve();
            const triggerCards = [...document.querySelectorAll(".trigger-action-grid > .trigger-action-btn")];
            const report = document.getElementById("user-directory-report");
            const resetCard=triggerCards.find(card=>card.firstElementChild.textContent.trim()==="Annual Finance Reset");
            resetCard.click();
            const notice=document.getElementById("custom-alert-message");
            const resetInfo=notice.getBoundingClientRect().height>0 && notice.textContent.includes("December 31") &&
                notice.textContent.includes("Manual reset is unavailable") && notice.textContent.includes("Review Annual Backups");
            closePopup();
            reviewAnnualFinanceBackups();
            await Promise.resolve();
            const workbookLinks=[...document.querySelectorAll("#modal-body a")];
            const linkedBooks=workbookLinks.length===2 && workbookLinks[0].href.endsWith("/live/edit") &&
              workbookLinks[1].href.endsWith("/old/edit") && workbookLinks.every(a=>a.target==="_blank") &&
              parseFloat(getComputedStyle(workbookLinks[1].closest("ul")).paddingInlineStart)>0;
            closePopup();
            const triggerOrder = triggerCards.every((card,i)=>!i || triggerCards[i-1].firstElementChild.textContent.trim().localeCompare(card.firstElementChild.textContent.trim(),"en")<=0);
            const triggerAlignment = triggerCards.length > 2 && triggerCards.every(card => {
                const style = getComputedStyle(card);
                const title = card.firstElementChild.getBoundingClientRect();
                const description = card.lastElementChild.getBoundingClientRect();
                const bounds = card.getBoundingClientRect();
                return style.flexDirection === "column" && style.textAlign === "center" &&
                    description.top >= title.bottom && Math.abs((bounds.left + bounds.right - title.left - title.right) / 2) < 2;
            }) && report.firstElementChild.textContent === "Email Me the Team Directory" &&
                report.textContent.includes("5 users in the app") && report.textContent.includes("account and activity details") &&
                triggerCards.every(card => getComputedStyle(card).backgroundColor === getComputedStyle(report).backgroundColor) &&
                getComputedStyle(report.closest(".manual-triggers-panel")).borderTopWidth === "0px";
            AUTH_SESSION_TOKEN = "synthetic-replaced-session";
            APP_CLIENT_CACHE.set("private-test", "private account");
            sessionStorage.setItem("sheetData_old", "legacy finance");
            sessionStorage.setItem("fm_logged_in_user", "legacy account");
            localStorage.setItem("remembered_user", "saved@example.test");
            localStorage.setItem("active_session_email", "private@example.test");
            checkCurrentLoginSession();
            await Promise.resolve();
            const navigation = document.querySelector("nav.footer");
            const replacedSessionSignedOut = !IS_LOGGED_IN && !AUTH_SESSION_TOKEN && document.body.classList.contains("auth-mode") &&
                navigation.hidden && getComputedStyle(navigation).display === "none";
            const signOutClearsBrowser = APP_CLIENT_CACHE.get("private-test") === null && APP_USER_NAMES.length === 0 &&
                sessionStorage.getItem("sheetData_old") === null && sessionStorage.getItem("fm_logged_in_user") === null &&
                localStorage.getItem("active_session_email") === null && localStorage.getItem("remembered_user") === null;
            const hostedLogo = "https://lh3.googleusercontent.com/configured-logo.png";
            applyAppConfigToUI({ appLogoUrl: hostedLogo });
            const brandLogo = document.querySelector(".navbar .app-brand-logo-img");
            const logoRestored = brandLogo.getAttribute("src") === hostedLogo && !brandLogo.hidden &&
                document.querySelector('link[data-portal-favicon]').getAttribute("href") === hostedLogo;
            applyAppConfigToUI({ appLogoUrl: "" });
            const imports = [...document.querySelectorAll('link[rel="stylesheet"][href]')].map(link => new URL(link.href));
            const googleFonts = imports.length === 2 && imports.every(url => url.origin === "https://fonts.googleapis.com") &&
                imports.some(url => url.searchParams.get("family") === "Plus Jakarta Sans:wght@400..800") &&
                imports.some(url => url.searchParams.get("family") === "Material Icons");
            results.textContent = JSON.stringify([[label + details, passed], [label + " with compact branding", brandIsProminent],
                ["Plus Jakarta Sans and Material Icons use only the official Google Fonts stylesheets", googleFonts],
                ["Contact Us uses one icon beside the theme control", supportAligned],
                ["Profile and user forms keep their sections and readable labels", formsAreGrouped && readableControls],
                ["Table actions use purple text with no fill and a divider", textActions], ["Unified login shows email, PIN and submit without portal tabs", loginStyle],
                ["Multiselect chips use the button foreground and transparent rows use the neutral theme text" + (selectionStyle ? "" : " (" + selectionDetails.join("; ") + ")"), Boolean(selectionStyle)],
                ["Both chit summaries use matching borderless edit controls" + (chitEditsMatch ? "" : " " + JSON.stringify([auctionEdit, nonAuctionEdit])), chitEditsMatch],
                ["User table actions have no button border, fill, or shadow", actionsAreTextOnly],
                ["Account Profile paints dark text and remove icons on lavender chips", profileChipPaint],
                ["Clicking access help closes the multiselect dropdown", helpClosesDropdown],
                ["Configured Google-hosted image restores the logo and favicon", Boolean(logoRestored)],
                ["Profile combines approval guidance and pricing and aligns section icons", Boolean(profilePolish)],
                ["Checked toggle thumb uses the selected button text color", tintedToggle],
                ["Theme icon is readable in the navigation", themeIcon],
                ["Print and theme use the same icon and button sizes", matchedUtilityIcons],
                ["Sign-in, market tabs, form values and helper text share the body size", matchingAuthType],
                ["Date field uses the larger picker icon", Boolean(dateIconEnlarged)],
                ["Divine Blessings symbols match filled controls", themedSymbols],
                ["Birthday banner uses a colored emoji and plays poppers without opening a dialog", birthdayVisible],
                ["Birthday, achievement, and maintenance banners are sticky with centered icons and raised text", centeredCelebrations && bannersAreSticky],
                ["Celebration draws a visible confetti burst by the banner on the first frame", drawsVisiblePoppers],
                ["Next notice cycles between maintenance, achievement and birthday one at a time", noticesCycle],
                ["Achievement banners can be dismissed and each plays its celebration without a dialog", bannerSequence],
                ["Finance edit popup has a visible border", borderedModal],
                ["Desktop dialogs stay within their width cap", desktopDialogFits],
                ["Filters share the pill radius and modal buttons share the save radius" + (filterRadiusMatches && buttonRadiusMatches ? "" :
                    " (" + [filterRadii, buttonRadii].join("; ") + ")"), filterRadiusMatches && buttonRadiusMatches],
                ["The Previous Month Balance formula and edit icons share the same dimensions", balanceIconsMatch],
                ["Ending chits waits for fresh data and handles cached JSON and empty lists",waitedForChits && chitsReady && cachedChitsReady && emptyChitsReady],
                ["Interest tile stays visible through repeated dark and light switches", stableThemeTiles],
                ["Finance save stays busy until the returned overview replaces the old rows", savingVisible && savedVisible],
                ["Finance amount shortcut handles interest, chit, net, missing and zero",interestFilled && missingChit && netFilled && acceptsZero && chitOnly],
                ["Previous Month Balance uses the shared formula color and restores the balance" + (formulaRestored ? "" :
                    " (" + [initialFormula, manualSelection, balanceInput.disabled, balanceInput.value, inactiveFormulaColor, headingColor].join(", ") + ")"), formulaRestored],
                ["Home task summary shows assigned work without filters", taskMineOnly],
                ["Tasks list recognizes delegated work with a named creator address", delegatedInTasks],
                ["Users table distinguishes access requests from account approvals", approvalLabels],
                ["Users table reserves width for both access columns", accessColumnsWide],
                ["Users actions use the standard column width and wrap between labels" + (stableColumnWidths && wrappedActions && actionsMatchColumns ? "" :
                    " " + wrapsDetails), stableColumnWidths && wrappedActions && actionsMatchColumns],
                ["Leave as Manager text wraps inside a narrow Action cell", managerLabelFits],
                ["Reset PIN opens confirmation only for active assigned users", resetPinVisible && resetConfirmation],
                ["App Configuration renders rows returned by the server", configurationVisible],
                ["Public signup hides setup instructions when its setting is missing", signupConfigPrivate],
                ["App Details shows and saves market hours and nested values through editable fields", Boolean(structuredSettings)],
                ["Gold and Silver status follows both inclusive weekday windows and stays closed on weekends", marketWindowTransitions],
                ["The time picker stays open when its hour selector receives focus", timePickerStaysOpen],
                ["Clicking the active App Details tab reloads its data", activeTabRefreshes],
                ["Legal copy is generic and left aligned, and signed-in avatars use name initials", policyPlain && policyAligned && initialsCorrect],
                ["Successful sign-in clears old sticky toasts", stickyToastClosed],
                ["Configuration row delete icons use the neutral utility treatment", Boolean(neutralConfigDelete)],
                ["Annual Finance Reset opens a visible schedule notice",resetInfo],
                ["Backup preview links open separately and the list is indented",linkedBooks],
                ["Trigger cards sort by their visible labels",triggerOrder],
                ["All trigger cards stack their title over the description", triggerAlignment],
                ["Replaced login switches the old browser back to sign-in", replacedSessionSignedOut],
                ["Sign-out removes legacy email and private browser state", signOutClearsBrowser],
                ["Primary action and the active market tab share the same lavender palette " + primaryColorDifferences.join("; "), !primaryColorDifferences.length],
                ["Sign-in and Home use the same market panel and perimeter border", matchingMarketFrames],
                ["The account menu opens below the account button", accountMenuBelow],
                ["Account menu, dates, selects and text inputs use shared surfaces" + surfaceDetails, formSurfacesMatch],
                ["Current Month Overview fetches while collapsed and shows the transactions when opened", Boolean(overviewLoaded)],
                ["Manager Login, market tabs, and filters share lavender selection", goldSelected && marketSwitch && homeSelection && filtersMatch && lavenderSelection],
                ["Market shows real quotes, neutral zero changes and switches metals", Boolean(readableQuotes && marketSwitch)],
                ["Login Silver cards render the five sample weights and price changes", loginSilverCards],
                ["Silver weight and Gold purity headings share the gold accent", matchingRateHeadings],
                ["Home Gold and Silver share the card layout and price changes", Boolean(sharedGold && sameSilverBackground)],
                ["App text, headings, fields, and prices use Plus Jakarta Sans", Boolean(sharedType)],
                ["PIN eye and slash stay centered when visibility changes", Boolean(revealed && restoredMask && centeredEye)],
                ["Finance choices are transparent until selected and reset when removed" + (financeStates.every(Boolean) ? "" : " (" + financeStates.join(", ") + ")"), financeStates.every(Boolean)]]);
            document.body.appendChild(results);
        }, 100), { once: true });
    </script>`;
    return frontend.replace("<head>", "<head>" + captureStartup)
        .replace('<div id="server-app-config" style="display:none;" aria-hidden="true">{}</div>', (markup) =>
            prefilled ? markup.replace("{}", JSON.stringify(config)) : markup)
        .replace("</body>", (sessionTest || checkStartup) + "</body>");
}

function buildSessionFixture() {
    const exercise = `<script>
      document.addEventListener("DOMContentLoaded", () => setTimeout(async () => {
        const results = [];
        const report = document.createElement("pre");
        report.id = "results";
        try {
          window.dispatchEvent(new Event("blur"));
          results.push(["signed-out blur stays quiet", !window.isWarningPopupOpen]);
          AUTH_SESSION_TOKEN = "test-session";
          APP_USER_DATA = ["Owner", "owner@example.test"];
          setAuthUI(true);
          const modal = document.getElementById("inactivity-modal");
          const button = document.getElementById("btn-continue-session");
          const visible = () => window.isWarningPopupOpen && modal.getClientRects().length > 0 &&
            button.getBoundingClientRect().width > 0 && getComputedStyle(modal).visibility === "visible";
          function visibility(hidden) {
            Object.defineProperty(document, "hidden", { configurable: true, value: hidden });
            document.dispatchEvent(new Event("visibilitychange"));
          }
          showInactivityWarning("background");
          button.click();
          results.push(["Continue after a login-time warning", !window.isWarningPopupOpen]);
          for (let i = 1; i <= 3; i++) {
            visibility(true);
            const deadline = window.inactivityWarningDeadline;
            visibility(false);
            results.push(["full page switch " + i, Boolean(visible() && deadline > Date.now() && deadline === window.inactivityWarningDeadline)]);
            button.click();
            results.push(["Continue " + i, !window.isWarningPopupOpen && modal.getClientRects().length === 0]);
          }
          button.dispatchEvent(new Event("blur", { bubbles: false }));
          results.push(["control blur stays quiet", !window.isWarningPopupOpen]);
          for (let i = 1; i <= 3; i++) {
            window.dispatchEvent(new Event("blur"));
            const deadline = window.inactivityWarningDeadline;
            window.dispatchEvent(new Event("focus"));
            results.push(["focus-only return " + i, Boolean(visible() && deadline > Date.now())]);
            button.click();
          }
          window.dispatchEvent(new Event("blur"));
          const timer = window.inactivityCountdownInterval;
          const deadline = window.inactivityWarningDeadline;
          visibility(true);
          visibility(false);
          window.dispatchEvent(new Event("focus"));
          results.push(["combined events keep one countdown", Boolean(visible() && deadline === window.inactivityWarningDeadline && timer === window.inactivityCountdownInterval)]);
          button.click();
          window.dispatchEvent(new Event("focus"));
          results.push(["focus after Continue stays quiet", !window.isWarningPopupOpen]);
          APP_USER_DATA = ["Owner", "owner@example.test"];
          APP_USER_DATA[4] = "Manager";
          document.getElementById("modal").style.display = "flex";
          const rows = Array.from({ length: 31 }, (_, i) => [i === 30 ? "Total" : "Row " + i, i === 6 ? "Owner" : 100, i === 6 ? "Second" : 200]);
          const centered = id => {
            const cells = [...document.querySelectorAll("#" + id + " tr > :first-child")];
            return cells.length > 20 && cells.every(cell => {
              const style = getComputedStyle(cell);
              return style.textAlign === "center" && style.paddingLeft === style.paddingRight;
            });
          };
          renderChitsSummaryMatrix(rows.map(row => row.map(value => ({value}))), document.querySelector("#modal .modal-body"));
          results.push(["Chit Overview first column centered", centered("chits-summary-matrix-table")]);
          for (const owner of ["SECOND", "OWNER", "ALL"]) {
            const pill = [...document.querySelectorAll(".chit-owner-pill")].find(p => p.dataset.owner === owner);
            pill.click();
            results.push(["centered after owner filter " + owner, pill.classList.contains("active") && centered("chits-summary-matrix-table")]);
          }
          window.nonAuctionRawData = rows;
          showNonAuctionChitOverview(null, true);
          results.push(["Non-Auction Chit Overview first column centered", centered("non-auction-overview-table")]);
          const fieldGroup = document.querySelector('label[for="interest-type"]').parentElement.cloneNode(true);
          document.querySelector("#modal .modal-body").appendChild(fieldGroup);
          const label = fieldGroup.querySelector("label"), control = fieldGroup.querySelector("select");
          const spacing = control.offsetTop - label.offsetTop - label.offsetHeight;
          results.push(["Interest Type label spacing", spacing >= 8]);
          fieldGroup.remove();
          results.push(["Plus Jakarta Sans is the primary body font", getComputedStyle(document.body).fontFamily.split(",")[0].includes("Plus Jakarta Sans")]);
          const modalBody = document.querySelector("#modal .modal-body");
          for (const kind of ["OPEN", "OVERDUE"]) {
            showTasksSummaryModal(kind);
            await Promise.resolve();
            results.push([kind + " shows only my tasks without filters", modalBody.textContent.includes("Incoming example") && !modalBody.textContent.includes("Delegated example") && !modalBody.querySelector("[data-task-filter]")]);
          }
          APP_USER_DATA[10] = "Finance;Plan My Day;Event";
          window.financeCalls=window.eventCalls=0;
          showDashboard(true);
          await Promise.resolve();
          results.push(["Home groups finance and ceremony requests",window.financeCalls===1 && window.eventCalls===1]);
          await Promise.resolve();
          applyHomeDashboardTiles({chitDueCount:8, totalChitDueAmount:999, totalChitPaidAmount:1234});
          results.push(["expected due total, count and paid total", document.querySelector("#card-chit-due")?.textContent.includes("999.00 (8)") && document.querySelector("#card-chit-paid")?.textContent.includes("1,234")]);
          LAST_DASHBOARD_DATA = {chitDueSheets:[{owner:"Owner",sheetName:"Due",chitTerm:1,chitValue:50000,expectedChitAmount:999},{owner:"Owner",sheetName:"Unknown",chitTerm:1,expectedChitAmount:""}],chitPaidSheets:[{owner:"Owner",sheetName:"Paid",amount:1234}]};
          showChitDueModal();
          results.push(["due detail shows expected amount", modalBody.textContent.includes("Grand Total (Expected Chit Amount)") && modalBody.querySelector("th:last-child").textContent === "Expected Chit Amount" && modalBody.textContent.includes("999.00") && !modalBody.textContent.includes("50,000")]);
          const unknown = [...modalBody.querySelectorAll("tr")].find(row=>row.textContent.includes("Unknown"));
          results.push(["unknown auction amount is blank", unknown?.lastElementChild.textContent === ""]);
          showChitDueModal(true);
          results.push(["paid detail includes amount", modalBody.textContent.includes("1,234")]);
          LAST_DASHBOARD_DATA = { interestCollectedSheets: [300, -300, 0].map((amount, i) => ({
            owner: "Owner", sheetName: "Party " + i, rowData: ["", "", 10000, 2, 200, 0, amount, 1, 50000, 1000, 0]
          })) };
          showInterestCollectedModal();
          const detail = document.querySelector("#modal .modal-body").textContent;
          results.push(["interest detail includes signed amounts and matching totals", detail.includes("1,300.00") && detail.includes("700.00") && detail.split("2,000.00").length >= 3]);
          window.dispatchEvent(new Event("blur"));
          window.inactivityWarningDeadline = Date.now() - 1;
          localStorage.setItem("birthday_poppers_2026_owner@example.test_owner","1");
          localStorage.setItem("remembered_user","owner@example.test");
          localStorage.setItem("remembered_device", "expired-device");
          window.dispatchEvent(new Event("focus"));
          results.push(["expired countdown still signs out", !IS_LOGGED_IN && !getAuthToken() && !visible()]);
          results.push(["retired email and birthday storage removed", !localStorage.getItem("remembered_user") && !localStorage.getItem("birthday_poppers_2026_owner@example.test_owner")]);
          const heartbeat = setInterval(() => {}, 2);
          await rememberedEmail("save","owner@example.test");
          renderEmbeddedAuth("Login");
          const savedId = document.getElementById("logged-user-identifier");
          const rememberBox = document.getElementById("remember-me");
          await emailStorageQueue;
          results.push(["Remember Me restores email and Enter email placeholder", rememberBox.checked && savedId.value === "owner@example.test" && savedId.placeholder === "Enter email" && !localStorage.getItem("remembered_device")]);
          rememberBox.click();
          results.push(["unchecking Remember Me forgets this device", !(await rememberedEmail("read"))]);
          clearInterval(heartbeat);
        } catch (err) { results.push([String(err.stack), false]); }
        report.textContent = JSON.stringify(results);
        document.body.appendChild(report);
      }, 150));
    </script>`;
    return buildFullPageFixture(true, exercise);
}

try {
    const results = process.argv.includes("--session-only") ? [] : ["component", "cold", "prefilled"].flatMap(name =>
        runBrowserFixture(name, name === "component" ? fixture : buildFullPageFixture(name === "prefilled")));
    if (!process.argv.includes("--session-only")) results.push(...runBrowserFixture("mail",buildMailFixture()));
    results.push(...runBrowserFixture("session", buildSessionFixture()));
    for (const [name, passed] of results) console.log((passed ? "PASS " : "FAIL ") + name);
    assert(results.every(([, passed]) => passed), "One or more browser scenarios failed.");
} finally {
    const resolved = path.resolve(tempDir);
    if (path.dirname(resolved) === tempRoot && path.basename(resolved).startsWith(".portal-browser-test-") &&
        !fs.lstatSync(resolved).isSymbolicLink()) {
        fs.rmdirSync(resolved, { recursive: true });
    }
}

}
