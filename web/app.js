/* keyvault -- the cover page, the unlock, and the board.
 *
 * The page never holds a key in a variable longer than it has to: the
 * session token lives in sessionStorage and the records live in the DOM
 * only while the board is on screen.
 */
"use strict";

var cover = document.getElementById("cover");
var board = document.getElementById("board");
var lockEl = document.getElementById("lock");
var form = document.getElementById("login");
var userIn = document.getElementById("username");
var passIn = document.getElementById("password");
var unlockBtn = document.getElementById("unlock");
var msg = document.getElementById("msg");
var rows = document.getElementById("rows");
var countEl = document.getElementById("count");
var emptyEl = document.getElementById("empty");
var lockAgain = document.getElementById("lockagain");

var TOKEN_KEY = "keyvault.session";

/* ------------------------------------------------------------------ http */

function api(path, options) {
  options = options || {};
  var headers = { "Content-Type": "application/json" };
  var token = sessionStorage.getItem(TOKEN_KEY);
  if (token && options.auth !== false) {
    headers["Authorization"] = "Bearer " + token;
  }
  return fetch(path, {
    method: options.method || "GET",
    headers: headers,
    body: options.body ? JSON.stringify(options.body) : undefined
  }).then(function (res) {
    return res.text().then(function (text) {
      var data = {};
      if (text) {
        try { data = JSON.parse(text); } catch (err) { data = { raw: text }; }
      }
      return { ok: res.ok, status: res.status, data: data };
    });
  });
}

/* ----------------------------------------------------------------- login */

form.addEventListener("submit", function (event) {
  event.preventDefault();
  unlockBtn.disabled = true;
  msg.textContent = "";
  msg.className = "msg";

  api("/auth/login", {
    method: "POST",
    auth: false,
    body: { username: userIn.value.trim(), password: passIn.value }
  }).then(function (res) {
    if (!res.ok) {
      var detail = res.data && res.data.detail;
      msg.textContent = typeof detail === "string"
        ? detail.toUpperCase()
        : "LOGIN REFUSED";
      msg.className = "msg";
      lockEl.classList.remove("shake");
      /* restart the shake animation */
      void lockEl.offsetWidth;
      lockEl.classList.add("shake");
      unlockBtn.disabled = false;
      return;
    }
    sessionStorage.setItem(TOKEN_KEY, res.data.token);
    lockEl.classList.add("unlocked");
    msg.textContent = "UNLOCKED";
    msg.className = "msg ok";
    unlockBtn.disabled = false;
    setTimeout(function () { openBoard(); }, 700);
  }).catch(function () {
    msg.textContent = "THE VAULT DID NOT ANSWER";
    unlockBtn.disabled = false;
  });
});

/* ----------------------------------------------------------------- board */

function openBoard() {
  api("/board").then(function (res) {
    if (!res.ok) {
      sessionStorage.removeItem(TOKEN_KEY);
      msg.textContent = "SESSION EXPIRED";
      msg.className = "msg";
      lockEl.classList.remove("unlocked");
      return;
    }
    render(res.data);
    cover.hidden = true;
    board.hidden = false;
  }).catch(function () {
    msg.textContent = "THE VAULT DID NOT ANSWER";
  });
}

function render(data) {
  /* "keys" is one entry per key pair, with the latest balance and chain.
     "records" is the whole history -- a revision appends a reading, so
     one key pair can have several.  The board draws one card per key. */
  var keys = (data && data.keys) || [];
  rows.innerHTML = "";
  countEl.textContent = keys.length + (keys.length === 1
    ? " KEY PAIR" : " KEY PAIRS");
  emptyEl.hidden = keys.length !== 0;

  keys.forEach(function (rec) {
    var card = document.createElement("div");
    card.className = "card";

    var addr = document.createElement("div");
    addr.className = "addr";
    addr.textContent = rec.address || "-";
    card.appendChild(addr);

    var dl = document.createElement("dl");
    addRow(dl, "PRIVATE", rec.privkey || "(none stored)", true);
    addRow(dl, "PUBLIC", rec.pubkey || "-");
    addRow(dl, "BALANCE", rec.balance || "-");
    addRow(dl, "CHAIN", rec.chain || "-");
    addRow(dl, "SOURCE", rec.source || "-");
    if (rec.note) { addRow(dl, "NOTE", rec.note); }
    addRow(dl, "STORED", rec.stored_at || "-");
    if (rec.readings > 1) {
      addRow(dl, "READINGS", rec.readings + " (latest shown)");
    }
    card.appendChild(dl);

    rows.appendChild(card);
  });
}

function addRow(dl, label, value, raw) {
  var dt = document.createElement("dt");
  dt.textContent = label;
  var dd = document.createElement("dd");
  dd.textContent = value;
  if (raw) { dd.className = "raw"; }
  dl.appendChild(dt);
  dl.appendChild(dd);
}

lockAgain.addEventListener("click", function () {
  sessionStorage.removeItem(TOKEN_KEY);
  rows.innerHTML = "";
  board.hidden = true;
  cover.hidden = false;
  lockEl.classList.remove("unlocked");
  msg.textContent = "";
  msg.className = "msg";
});
