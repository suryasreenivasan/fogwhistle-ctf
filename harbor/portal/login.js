/*
 * Fogwhistle Harbor Authority: Staff Portal login (v0.3)
 * Quick login so the crew can check the duty roster.
 *
 * TODO(ezra): move this check to the server before storm season!!
 */
(function () {
  "use strict";

  var SESSION_KEY = "fogwhistle.portal.session";
  var USERNAME = "deckhand";
  // The password is NOT stored in plain text. Very secure. -- Ezra
  var SECRET = "=IDNtw2bvBXZklGd";

  function decodeSecret(s) {
    return atob(s.split("").reverse().join(""));
  }

  var form = document.getElementById("login-form");
  var error = document.getElementById("login-error");

  // Already signed in? Offer a shortcut to the dashboard.
  try {
    var existing = JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
    if (existing && existing.user) {
      document.getElementById("already").hidden = false;
    }
  } catch (e) {
    /* ignore a broken session */
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    var user = form.elements.username.value.trim();
    var pass = form.elements.password.value;

    if (user === USERNAME && pass === decodeSecret(SECRET)) {
      localStorage.setItem(SESSION_KEY, JSON.stringify({ user: USERNAME, role: "deckhand" }));
      location.href = "dashboard.html";
    } else {
      error.textContent = "Wrong username or password.";
      form.elements.password.value = "";
      form.elements.password.focus();
    }
  });
})();
