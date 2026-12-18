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
  var MOTD = [108, 102, 107, 109, 81, 73, 70, 67, 79, 68, 94, 117, 89, 67, 78, 79, 117, 73, 66, 79, 73, 65, 89, 117, 75, 88, 79, 117, 89, 95, 77, 77, 79, 89, 94, 67, 69, 68, 89, 87];
  var VAULT = [108, 102, 107, 109, 81, 68, 79, 92, 79, 88, 117, 94, 88, 95, 89, 94, 117, 94, 66, 79, 117, 73, 70, 67, 79, 68, 94, 117, 93, 67, 94, 66, 117, 88, 69, 70, 79, 89, 87];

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
