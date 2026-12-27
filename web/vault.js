(function () {
  const scriptEl = document.currentScript;
  const pageKind = scriptEl ? scriptEl.dataset.vaultPage : "index";
  const SESSION_KEY = "fam_vault_pwd_v1";

  const form = document.getElementById("vault-form");
  const pwdInput = document.getElementById("vault-pwd");
  const btn = document.getElementById("vault-submit");
  const errEl = document.getElementById("vault-err");

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function deriveAesKey(password, saltBytes, iterations) {
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey(
      "raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
  }

  async function decryptBytes(buf, aesKey) {
    const arr = new Uint8Array(buf);
    const iv = arr.slice(0, 12);
    const ct = arr.slice(12);
    return crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ct);
  }

  async function unlockWithPassword(password, fromSession) {
    btn.disabled = true;
    errEl.textContent = "";
    btn.textContent = "Déchiffrement en cours…";

    try {
      const metaResp = await fetch("vault_meta.json?v=18");
      if (!metaResp.ok) throw new Error("meta_fetch");
      const meta = await metaResp.json();

      const salt = b64ToBytes(meta.salt);
      const aesKey = await deriveAesKey(password, salt, meta.iterations);

      const payloadUrl = pageKind === "archive" ? "vault_archive.enc?v=18" : "vault_index.enc?v=18";
      const encResp = await fetch(payloadUrl);
      if (!encResp.ok) throw new Error("payload_fetch");
      const encBuf = await encResp.arrayBuffer();

      let decBuf;
      try {
        decBuf = await decryptBytes(encBuf, aesKey);
      } catch (e) {
        if (fromSession) {
          sessionStorage.removeItem(SESSION_KEY);
          btn.disabled = false;
          btn.textContent = "Déverrouiller";
          return;
        }
        throw new Error("bad_password");
      }

      const payload = JSON.parse(new TextDecoder().decode(decBuf));
      sessionStorage.setItem(SESSION_KEY, password);

      // Decrypt personal family media into in-memory blob: URLs in parallel
      const mediaMap = {};
      const entries = Object.entries(payload.mediaManifest || {});
      btn.textContent = `Déchiffrement des archives (${entries.length})…`;
      await Promise.all(entries.map(async ([origRel, info]) => {
        try {
          const r = await fetch("../" + info.encPath);
          if (!r.ok) return;
          const plain = await decryptBytes(await r.arrayBuffer(), aesKey);
          const blob = new Blob([plain], { type: info.mime || "image/jpeg" });
          mediaMap[origRel] = URL.createObjectURL(blob);
        } catch (_) {}
      }));

      function rewriteText(str) {
        let out = str;
        for (const [origRel, blobUrl] of Object.entries(mediaMap)) {
          out = out.split(origRel).join(blobUrl);
        }
        return out;
      }

      // Inject unlocked HTML & execute decrypted data.js + app/archive.js
      const gate = document.getElementById("vault-gate");
      if (gate) gate.remove();
      document.title = payload.title || document.title;
      document.getElementById("vault-root").innerHTML = rewriteText(payload.bodyHtml);

      const dataCode = rewriteText(payload.dataJs);
      const appCode = rewriteText(payload.appJs);

      const s1 = document.createElement("script");
      s1.textContent = dataCode;
      document.body.appendChild(s1);

      const s2 = document.createElement("script");
      s2.textContent = appCode;
      document.body.appendChild(s2);
    } catch (err) {
      btn.disabled = false;
      btn.textContent = "Déverrouiller";
      if (err && err.message === "bad_password") {
        errEl.textContent = "Mot de passe incorrect. Réessaie.";
        pwdInput.focus();
        pwdInput.select();
      } else {
        errEl.textContent = "Erreur de chargement du coffre (" + (err.message || err) + ").";
      }
    }
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const pwd = pwdInput.value;
    if (!pwd) return;
    unlockWithPassword(pwd, false);
  });

  // Auto-unlock seamlessly when navigating between index.html and archive.html in same session
  const saved = sessionStorage.getItem(SESSION_KEY);
  if (saved) {
    unlockWithPassword(saved, true);
  }
})();
