(function () {
  "use strict";

  var form = document.getElementById("login-form");
  var usernameInput = document.getElementById("username");
  var statusEl = document.getElementById("status");

  function setStatus(text, kind) {
    statusEl.textContent = text;
    statusEl.className = "status" + (kind ? " " + kind : "");
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var username = usernameInput.value.trim();
    if (!username) {
      setStatus("Укажите имя пользователя", "err");
      return;
    }
    try {
      setStatus("Запрос challenge...", "");
      var optRes = await window.FidoLab.apiJson("/api/auth/options", "POST", { username: username });
      if (!optRes.ok) {
        setStatus("Ошибка options: " + JSON.stringify(optRes.data), "err");
        return;
      }
      setStatus("Подтвердите вход на токене...", "");
      var pk = window.FidoLab.prepareRequestOptions(optRes.data.publicKey);
      var cred = await navigator.credentials.get({ publicKey: pk });
      var payload = window.FidoLab.serializeAssertion(cred);
      var verRes = await window.FidoLab.apiJson("/api/auth/verify", "POST", {
        challenge_id: optRes.data.challenge_id,
        credential: payload,
      });
      if (!verRes.ok) {
        setStatus("Отказ входа (" + verRes.status + "): " + JSON.stringify(verRes.data), "err");
        return;
      }
      setStatus("Вход выполнен: " + verRes.data.user.username + " (" + verRes.data.user.role + ")", "ok");
      window.location.assign("/portal");
    } catch (err) {
      setStatus("Ошибка WebAuthn: " + err.name + ": " + err.message, "err");
    }
  });
})();
