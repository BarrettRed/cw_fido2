(function () {
  "use strict";

  var userInfoEl = document.getElementById("user-info");
  var statusEl = document.getElementById("status");
  var orderForm = document.getElementById("order-form");
  var orderText = document.getElementById("order-text");

  function setStatus(text, kind) {
    statusEl.textContent = text;
    statusEl.className = "status" + (kind ? " " + kind : "");
  }

  async function loadOverview() {
    var me = await window.FidoLab.apiJson("/api/me", "GET");
    if (!me.ok) {
      userInfoEl.textContent = "Не авторизован (" + me.status + "): " + JSON.stringify(me.data);
      userInfoEl.className = "status err";
      return;
    }
    var ov = await window.FidoLab.apiJson("/portal/overview", "GET");
    userInfoEl.textContent = JSON.stringify({ me: me.data, overview: ov.data }, null, 2);
    userInfoEl.className = "status ok";
  }

  document.getElementById("btn-refresh").addEventListener("click", loadOverview);

  document.getElementById("btn-stepup").addEventListener("click", async function () {
    try {
      setStatus("Запрос step-up challenge...", "");
      var optRes = await window.FidoLab.apiJson("/api/step-up/options", "POST", {});
      if (!optRes.ok) {
        setStatus("Ошибка step-up options (" + optRes.status + "): " + JSON.stringify(optRes.data), "err");
        return;
      }
      var pk = window.FidoLab.prepareRequestOptions(optRes.data.publicKey);
      var cred = await navigator.credentials.get({ publicKey: pk });
      var payload = window.FidoLab.serializeAssertion(cred);
      var verRes = await window.FidoLab.apiJson("/api/step-up/verify", "POST", {
        challenge_id: optRes.data.challenge_id,
        credential: payload,
      });
      if (!verRes.ok) {
        setStatus("Отказ step-up (" + verRes.status + "): " + JSON.stringify(verRes.data), "err");
        return;
      }
      setStatus("Step-up подтверждён до " + verRes.data.stepup_until, "ok");
      await loadOverview();
    } catch (err) {
      setStatus("Ошибка WebAuthn: " + err.name + ": " + err.message, "err");
    }
  });

  orderForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var txt = orderText.value.trim();
    if (!txt) {
      setStatus("Введите текст распоряжения", "err");
      return;
    }
    var res = await window.FidoLab.apiJson("/portal/switching-orders", "POST", { order: txt });
    if (!res.ok) {
      setStatus("Ошибка (" + res.status + "): " + JSON.stringify(res.data), "err");
      return;
    }
    setStatus("Распоряжение принято: " + JSON.stringify(res.data), "ok");
    orderText.value = "";
  });

  document.getElementById("btn-logout").addEventListener("click", async function () {
    await window.FidoLab.apiJson("/api/logout", "POST", {});
    window.location.assign("/login");
  });

  loadOverview();
})();
