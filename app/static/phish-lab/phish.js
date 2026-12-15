(function () {
  "use strict";

  var resultA = document.getElementById("result-a");
  var resultB = document.getElementById("result-b");
  var logEl = document.getElementById("log");

  async function runAttempt(label, rpId, outEl) {
    var challenge = new Uint8Array(32);
    window.crypto.getRandomValues(challenge);
    var entry;
    try {
      await navigator.credentials.get({
        publicKey: {
          challenge: challenge,
          rpId: rpId,
          userVerification: "required",
          timeout: 10000,
        },
      });
      entry = { case: label, rpId: rpId, ok: true, errorName: null, errorMessage: null };
    } catch (err) {
      entry = {
        case: label,
        rpId: rpId,
        ok: false,
        errorName: err && err.name ? err.name : "Error",
        errorMessage: err && err.message ? err.message : String(err),
      };
    }
    var line = JSON.stringify(entry);
    console.log(line);
    outEl.textContent = line;
    logEl.textContent += line + "\n";
  }

  document.getElementById("btn-phish-rpid").addEventListener("click", function () {
    runAttempt("a", "auth.rsk.test", resultA);
  });

  document.getElementById("btn-phish-own").addEventListener("click", function () {
    runAttempt("b", "auth.rsk-phish.test", resultB);
  });
})();
