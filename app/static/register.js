(function () {
  "use strict";

  var form = document.getElementById("register-form");
  var inviteInput = document.getElementById("invite-code");
  var labelInput = document.getElementById("label");
  var statusEl = document.getElementById("status");

  function setStatus(text, kind) {
    statusEl.textContent = text;
    statusEl.className = "status" + (kind ? " " + kind : "");
  }

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var inviteCode = inviteInput.value.trim();
    var label = labelInput.value.trim();
    if (!inviteCode) {
      setStatus("Укажите код приглашения", "err");
      return;
    }
    try {
      setStatus("Проверка приглашения...", "");
      var optRes = await window.FidoLab.apiJson("/api/register/options", "POST", {
        invite_code: inviteCode,
      });
      if (!optRes.ok) {
        setStatus("Ошибка (" + optRes.status + "): " + JSON.stringify(optRes.data), "err");
        return;
      }
      setStatus("Подтвердите создание ключа на токене...", "");
      var pk = window.FidoLab.prepareCreationOptions(optRes.data.publicKey);
      var cred = await navigator.credentials.create({ publicKey: pk });
      var payload = window.FidoLab.serializeRegistration(cred);
      var verRes = await window.FidoLab.apiJson("/api/register/verify", "POST", {
        challenge_id: optRes.data.challenge_id,
        credential: payload,
        label: label,
      });
      if (!verRes.ok) {
        setStatus("Отказ регистрации (" + verRes.status + "): " + JSON.stringify(verRes.data), "err");
        return;
      }
      setStatus(
        "Токен зарегистрирован: id=" +
          verRes.data.id +
          ", aaguid=" +
          verRes.data.aaguid +
          ", cred_id_hash=" +
          verRes.data.cred_id_hash,
        "ok"
      );
    } catch (err) {
      setStatus("Ошибка WebAuthn: " + err.name + ": " + err.message, "err");
    }
  });
})();
