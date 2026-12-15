(function () {
  "use strict";

  function b64urlToBuf(str) {
    var pad = "=".repeat((4 - (str.length % 4)) % 4);
    var b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
    var raw = atob(b64);
    var arr = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i += 1) {
      arr[i] = raw.charCodeAt(i);
    }
    return arr;
  }

  function bufToB64url(buf) {
    var bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    var bin = "";
    for (var i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function prepareCreationOptions(pk) {
    var out = Object.assign({}, pk);
    out.challenge = b64urlToBuf(pk.challenge);
    out.user = Object.assign({}, pk.user, { id: b64urlToBuf(pk.user.id) });
    if (Array.isArray(pk.excludeCredentials)) {
      out.excludeCredentials = pk.excludeCredentials.map(function (item) {
        return Object.assign({}, item, { id: b64urlToBuf(item.id) });
      });
    }
    return out;
  }

  function serializeRegistration(cred) {
    var transports = [];
    if (typeof cred.response.getTransports === "function") {
      transports = cred.response.getTransports();
    }
    return {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        attestationObject: bufToB64url(cred.response.attestationObject),
        transports: transports,
      },
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
      authenticatorAttachment: cred.authenticatorAttachment || null,
    };
  }

  function prepareRequestOptions(pk) {
    var out = Object.assign({}, pk);
    out.challenge = b64urlToBuf(pk.challenge);
    if (Array.isArray(pk.allowCredentials)) {
      out.allowCredentials = pk.allowCredentials.map(function (item) {
        return Object.assign({}, item, { id: b64urlToBuf(item.id) });
      });
    }
    return out;
  }

  function serializeAssertion(cred) {
    return {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        authenticatorData: bufToB64url(cred.response.authenticatorData),
        signature: bufToB64url(cred.response.signature),
        userHandle: cred.response.userHandle ? bufToB64url(cred.response.userHandle) : null,
      },
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
      authenticatorAttachment: cred.authenticatorAttachment || null,
    };
  }

  async function apiJson(url, method, body) {
    var opts = {
      method: method || "GET",
      credentials: "same-origin",
      headers: {},
    };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    var resp = await fetch(url, opts);
    var data = null;
    if (resp.status !== 204) {
      try {
        data = await resp.json();
      } catch (_e) {
        data = null;
      }
    }
    return { status: resp.status, ok: resp.ok, data: data };
  }

  window.FidoLab = {
    b64urlToBuf: b64urlToBuf,
    bufToB64url: bufToB64url,
    prepareCreationOptions: prepareCreationOptions,
    serializeRegistration: serializeRegistration,
    prepareRequestOptions: prepareRequestOptions,
    serializeAssertion: serializeAssertion,
    apiJson: apiJson,
  };
})();
