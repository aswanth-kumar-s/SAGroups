/**
 * Description: Runs local Chrome checks for sign-in, session handling and portal views.
 * Created By: Aswanth Kumar S
 * Created Date: 2026-12-28
 * Modified Version: V2.0
 *
 * Version     Date          Modified By        Reason
 * V2.0        2026-12-29    Aswanth Kumar S    Standardize the browser test header.
 */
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
                check(theme + " text, date, time, number, notes, select, and managers share dimensions and the active outline", () => {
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
                        new Set(styles).size !== 1 || submit.borderRadius !== otp.borderRadius) {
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
                const aligned = lines.length >= 1 && lines.every(line =>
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
        "--host-resolver-rules=MAP * ~NOTFOUND", "--virtual-time-budget=1000",
        "--user-data-dir=" + path.join(tempDir, name + "-profile"), "--dump-dom", pathToFileURL(file).href
    ], { encoding: "utf8", windowsHide: true, timeout: 25000, maxBuffer: 8 * 1024 * 1024 });
    if (run.error) throw run.error;
    const output = /<pre id="results">([^<]*)<\/pre>/.exec(run.stdout);
    assert(output && output[1], name + " failed to report results. " + run.stderr);
    return JSON.parse(output[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&"));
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
                    if (method === "getPublicAppConfig") { configRequests++; success?.(${JSON.stringify(config)}); }
                    else if (method === "getSheetData" && args[0] === "live gold") success?.(JSON.stringify([["Weight", "24K", "22K"], ["1 g", "₹12,748.00 (0)", "₹11,685.00 (+40)"], ["8 g", "₹1,01,984.00 (0)", "₹93,480.00 (+320)"]]));
                    else if (method === "getSheetData" && args[0] === "live silver") success?.(JSON.stringify([
                        ["Weight", "Today", "Previous", "Change"], ["1 g", "₹159.90 (▼ −₹0.10)"],
                        ["8 g", "₹1,279.20", "₹1,280.00"], ["10 g", "₹1,599.00", "", "-1"],
                        ["100 g", "₹15,990.00", "", "₹10 ▼"], ["1 kg", "₹1,59,900.00", "", "-100"]
                    ]));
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
                        ["Owner", "owner@example.test", "Active", "Admin", "", "Finance", ""]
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
            switchLoginPortal("admin");
            const activePortal = document.getElementById("tab-portal-admin");
            const activeFill = getComputedStyle(activePortal).backgroundColor;
            const selectionText = getComputedStyle(activePortal).color;
            const activeAppearance = selectionAppearance(activePortal);
            const activeColors = getComputedStyle(activePortal);
            const adminSubmit = getComputedStyle(document.getElementById("btn-embedded-auth-submit"));
            const primaryColorDifferences = ["color", "backgroundColor", "backgroundImage", "borderColor"]
                .filter(property => activeColors[property] !== adminSubmit[property])
                .map(property => property + " " + activeColors[property] + " / " + adminSubmit[property]);
            switchLoginPortal("user");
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
            const portalButton = portalTabs.querySelector("button");
            const portalRadius = getComputedStyle(portalButton).borderTopLeftRadius;
            const loginStyle = getComputedStyle(portalTabs).borderTopWidth === "0px" &&
                getComputedStyle(portalButton).borderTopWidth === "1px" &&
                getComputedStyle(portalButton).textTransform === "none" && getComputedStyle(document.getElementById("btn-embedded-auth-submit")).boxShadow.includes("inset");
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
            const adminHelp = document.querySelector("#manage-modules-container .sf-access-daily-rate")?.textContent;
            const labelHelp = ["new-user-email", "manage-user-email"].every(id => {
                const help = document.getElementById(id + "-help");
                return help.previousElementSibling?.htmlFor === id && help.nextElementSibling?.id === id;
            });
            closePopup();
            const profileIcons = [...document.querySelectorAll("#accountpopup legend .material-icons")];
            const profilePolish = accountHelp?.includes("Selected total") && accountHelp.includes("Access changes require manager approval.") &&
                accountHelpNode.nextElementSibling?.classList.contains("sf-multiselect-select-box") &&
                adminHelp?.includes("Access changes require manager approval.") && labelHelp &&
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
            const authType = ["#tab-portal-user", "#tab-portal-admin", 'label[for="logged-user-identifier"]',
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
            filterRadii.push(portalRadius);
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
            openEditMonthRecordModal({ rowValues: ["March", "", 500, 5, 25, 70], prevMonthCurBal: 45 });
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
            APP_USER_DATA[4] = "Admin";
            window.ACTIVE_PORTAL_MODE = "admin";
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
                ["Table actions use purple text with no fill and a divider", textActions], ["Login controls have clear hierarchy", loginStyle],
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
                ["All trigger cards stack their title over the description", triggerAlignment],
                ["Replaced login switches the old browser back to sign-in", replacedSessionSignedOut],
                ["Sign-out removes legacy email and private browser state", signOutClearsBrowser],
                ["Primary action and active portal tabs share the same lavender palette " + primaryColorDifferences.join("; "), !primaryColorDifferences.length],
                ["Sign-in and Home use the same market panel and perimeter border", matchingMarketFrames],
                ["The account menu opens below the account button", accountMenuBelow],
                ["Account menu, dates, selects and text inputs use shared surfaces" + surfaceDetails, formSurfacesMatch],
                ["Current Month Overview fetches while collapsed and shows the transactions when opened", Boolean(overviewLoaded)],
                ["Admin Login, market tabs, and filters share lavender selection", goldSelected && marketSwitch && homeSelection && filtersMatch && lavenderSelection],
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
          APP_USER_DATA[10] = "Finance;Plan My Day";
          showDashboard(true);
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
          const savedDevice = "device:"+(Date.now()+86400000)+":"+"a".repeat(32)+":"+"b".repeat(64);
          localStorage.setItem("remembered_device",savedDevice);
          window.dispatchEvent(new Event("focus"));
          results.push(["expired countdown still signs out", !IS_LOGGED_IN && !getAuthToken() && !visible()]);
          results.push(["retired email and birthday storage removed", !localStorage.getItem("remembered_user") && !localStorage.getItem("birthday_poppers_2026_owner@example.test_owner")]);
          renderEmbeddedAuth("Login");
          const savedId = document.getElementById("logged-user-identifier");
          const rememberBox = document.getElementById("remember-me");
          results.push(["remembered device restores without displaying email", rememberBox.checked && !savedId.value && savedId.dataset.savedDevice === savedDevice]);
          rememberBox.click();
          results.push(["unchecking Remember Me forgets this device", !localStorage.getItem("remembered_device") && !savedId.dataset.savedDevice]);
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
