(function () {
  "use strict";

  var statusEl = document.getElementById("status");
  var usersEl = document.getElementById("users-table");
  var auditEl = document.getElementById("audit-table");

  function setStatus(text, kind) {
    statusEl.textContent = text;
    statusEl.className = "status" + (kind ? " " + kind : "");
  }

  function clearEl(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function cell(text) {
    var td = document.createElement("td");
    td.textContent = text == null ? "" : String(text);
    return td;
  }

  async function loadUsers() {
    var res = await window.FidoLab.apiJson("/admin/users", "GET");
    if (!res.ok) {
      setStatus("Ошибка /admin/users (" + res.status + "): " + JSON.stringify(res.data), "err");
      return;
    }
    clearEl(usersEl);
    var table = document.createElement("table");
    var thead = document.createElement("thead");
    var hr = document.createElement("tr");
    ["Пользователь", "Роль", "Статус", "Действия", "Ключи"].forEach(function (h) {
      var th = document.createElement("th");
      th.textContent = h;
      hr.appendChild(th);
    });
    thead.appendChild(hr);
    table.appendChild(thead);

    var tbody = document.createElement("tbody");
    res.data.items.forEach(function (u) {
      var tr = document.createElement("tr");
      tr.appendChild(cell(u.username));
      tr.appendChild(cell(u.role));
      tr.appendChild(cell(u.status));

      var actTd = document.createElement("td");
      var invBtn = document.createElement("button");
      invBtn.type = "button";
      invBtn.textContent = "Приглашение";
      invBtn.addEventListener("click", async function () {
        var ir = await window.FidoLab.apiJson("/admin/users/" + u.id + "/invites", "POST", {});
        setStatus(ir.ok ? "Код приглашения: " + ir.data.invite_code : JSON.stringify(ir.data), ir.ok ? "ok" : "err");
      });
      actTd.appendChild(invBtn);

      var disBtn = document.createElement("button");
      disBtn.type = "button";
      disBtn.className = "danger";
      disBtn.textContent = "Отключить";
      disBtn.addEventListener("click", async function () {
        var dr = await window.FidoLab.apiJson("/admin/users/" + u.id + "/disable", "POST", { reason: "admin_ui" });
        setStatus(dr.ok ? "Пользователь отключён" : JSON.stringify(dr.data), dr.ok ? "ok" : "err");
        if (dr.ok) loadUsers();
      });
      actTd.appendChild(disBtn);
      tr.appendChild(actTd);

      var tokTd = document.createElement("td");
      (u.tokens || []).forEach(function (t) {
        var div = document.createElement("div");
        div.textContent =
          (t.label || "token") + " [" + t.aaguid + "] cnt=" + t.sign_count + (t.revoked_at ? " REVOKED" : "") + (t.suspect ? " SUSPECT" : "");
        if (!t.revoked_at) {
          var rBtn = document.createElement("button");
          rBtn.type = "button";
          rBtn.className = "danger";
          rBtn.textContent = "Отозвать";
          rBtn.addEventListener("click", async function () {
            var rr = await window.FidoLab.apiJson("/admin/tokens/" + t.id + "/revoke", "POST", { reason: "admin_ui" });
            setStatus(rr.ok ? "Ключ отозван" : JSON.stringify(rr.data), rr.ok ? "ok" : "err");
            if (rr.ok) loadUsers();
          });
          div.appendChild(document.createTextNode(" "));
          div.appendChild(rBtn);
        }
        if (t.suspect) {
          var cBtn = document.createElement("button");
          cBtn.type = "button";
          cBtn.className = "secondary";
          cBtn.textContent = "Снять suspect";
          cBtn.addEventListener("click", async function () {
            var cr = await window.FidoLab.apiJson("/admin/tokens/" + t.id + "/clear-suspect", "POST", { reason: "admin_ui" });
            setStatus(cr.ok ? "Пометка suspect снята" : JSON.stringify(cr.data), cr.ok ? "ok" : "err");
            if (cr.ok) loadUsers();
          });
          div.appendChild(document.createTextNode(" "));
          div.appendChild(cBtn);
        }
        tokTd.appendChild(div);
      });
      tr.appendChild(tokTd);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    usersEl.appendChild(table);
  }

  async function loadAudit() {
    var ev = document.getElementById("audit-filter").value.trim();
    var q = ev ? "?event=" + encodeURIComponent(ev) + "&limit=50" : "?limit=50";
    var res = await window.FidoLab.apiJson("/admin/audit" + q, "GET");
    if (!res.ok) {
      setStatus("Ошибка /admin/audit (" + res.status + "): " + JSON.stringify(res.data), "err");
      return;
    }
    clearEl(auditEl);
    var table = document.createElement("table");
    var tbody = document.createElement("tbody");
    res.data.items.forEach(function (a) {
      var tr = document.createElement("tr");
      tr.appendChild(cell(a.id));
      tr.appendChild(cell(a.ts));
      tr.appendChild(cell(a.level));
      tr.appendChild(cell(a.event));
      tr.appendChild(cell(a.result));
      tr.appendChild(cell(a.reason));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    auditEl.appendChild(table);
  }

  document.getElementById("btn-stepup").addEventListener("click", async function () {
    try {
      var optRes = await window.FidoLab.apiJson("/api/step-up/options", "POST", {});
      if (!optRes.ok) {
        setStatus("Ошибка step-up (" + optRes.status + "): " + JSON.stringify(optRes.data), "err");
        return;
      }
      var pk = window.FidoLab.prepareRequestOptions(optRes.data.publicKey);
      var cred = await navigator.credentials.get({ publicKey: pk });
      var verRes = await window.FidoLab.apiJson("/api/step-up/verify", "POST", {
        challenge_id: optRes.data.challenge_id,
        credential: window.FidoLab.serializeAssertion(cred),
      });
      setStatus(verRes.ok ? "Step-up активен до " + verRes.data.stepup_until : JSON.stringify(verRes.data), verRes.ok ? "ok" : "err");
    } catch (err) {
      setStatus("Ошибка WebAuthn: " + err.name + ": " + err.message, "err");
    }
  });

  document.getElementById("btn-load-users").addEventListener("click", loadUsers);
  document.getElementById("btn-load-audit").addEventListener("click", loadAudit);

  document.getElementById("btn-verify-audit").addEventListener("click", async function () {
    var res = await window.FidoLab.apiJson("/admin/audit/verify", "GET");
    setStatus("audit/verify: " + JSON.stringify(res.data), res.ok && res.data.ok ? "ok" : "err");
  });

  document.getElementById("btn-breakglass").addEventListener("click", async function () {
    var res = await window.FidoLab.apiJson("/admin/breakglass/issue", "POST", {});
    setStatus("breakglass (" + res.status + "): " + JSON.stringify(res.data), res.ok ? "ok" : "err");
  });

  document.getElementById("create-user-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var validUntil = document.getElementById("new-valid-until").value.trim();
    var body = {
      username: document.getElementById("new-username").value.trim(),
      role: document.getElementById("new-role").value,
    };
    if (validUntil) body.valid_until = validUntil;
    var res = await window.FidoLab.apiJson("/admin/users", "POST", body);
    setStatus(res.ok ? "Пользователь создан: " + JSON.stringify(res.data) : JSON.stringify(res.data), res.ok ? "ok" : "err");
    if (res.ok) loadUsers();
  });

  document.getElementById("aaguid-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var res = await window.FidoLab.apiJson("/admin/aaguid", "POST", {
      aaguid: document.getElementById("aaguid-val").value.trim(),
      vendor: document.getElementById("aaguid-vendor").value.trim(),
      model: document.getElementById("aaguid-model").value.trim(),
      roots: [],
      enabled: true,
    });
    setStatus(res.ok ? "AAGUID сохранён: " + JSON.stringify(res.data) : JSON.stringify(res.data), res.ok ? "ok" : "err");
  });
})();
