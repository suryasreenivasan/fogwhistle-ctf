/*
 * Fogwhistle Harbor Authority: Staff Portal dashboard (v0.3)
 * Written by Ezra over one weekend. Please don't judge.
 */
(function () {
  "use strict";

  var SESSION_KEY = "fogwhistle.portal.session";

  function readSession() {
    try {
      return JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
    } catch (e) {
      return null;
    }
  }

  var session = readSession();
  if (!session || !session.user) {
    // Not logged in: back to the login page.
    location.replace("./");
    return;
  }

  // Notes are scrambled so they don't show up if somebody searches the code. Clever! -- Ezra
  var MOTD = [@MOTD@];
  var VAULT = [@VAULT@];

  function unscramble(codes) {
    return codes
      .map(function (c) {
        return String.fromCharCode(c ^ 0x2a);
      })
      .join("");
  }

  var role = String(session.role || "").trim().toLowerCase();

  document.getElementById("who").textContent = session.user;
  document.getElementById("role").textContent = session.role || "(none)";
  document.getElementById("motd-flag").textContent = unscramble(MOTD);

  var vault = document.getElementById("vault");
  var status = document.getElementById("vault-status");
  if (role === "harbormaster") {
    vault.classList.add("open");
    status.textContent = "Vault open. Welcome back, Harbormaster.";
    document.getElementById("vault-flag").textContent = unscramble(VAULT);
  } else {
    status.textContent =
      "Locked. Only the role “harbormaster” may open the vault. Your role: " +
      (session.role || "(none)") +
      ".";
  }

  document.getElementById("logout").addEventListener("click", function () {
    localStorage.removeItem(SESSION_KEY);
    location.href = "./";
  });
})();
