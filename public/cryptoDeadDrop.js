(function () {
  "use strict";

  async function deriveKey(answer, salt) {
    const normalized = answer.normalize("NFKC").trim().toLowerCase();
    const encoder = new TextEncoder();
    const material = await crypto.subtle.importKey(
      "raw",
      encoder.encode(normalized),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: 100000 },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  function toBase64(bytes) {
    let binary = "";
    for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
    return btoa(binary);
  }

  function fromBase64(value) {
    return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
  }

  async function encryptDeadDrop(clue, answer, hiddenMessage) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(answer, salt);
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      new TextEncoder().encode(hiddenMessage)
    );
    return {
      type: "dead_drop",
      clue: clue.trim(),
      ciphertext: toBase64(ciphertext),
      iv: toBase64(iv),
      salt: toBase64(salt)
    };
  }

  async function decryptDeadDrop(payload, answer) {
    const key = await deriveKey(answer, fromBase64(payload.salt));
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64(payload.iv) },
      key,
      fromBase64(payload.ciphertext)
    );
    return new TextDecoder().decode(plaintext);
  }

  window.cryptoDeadDrop = { encryptDeadDrop, decryptDeadDrop };
})();
