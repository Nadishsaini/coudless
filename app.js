const APP_BUILD = "plug-and-play-20261106d";
const DB_NAME = "cloudless-local-mirror";
const DB_STORE = "mirror";
const MAX_MESSAGE_LENGTH = 10000;
const DEFAULT_VAULT_ID = "default";
const DEFAULT_VAULT_LABEL = "Default profile";
const DEFAULT_DEMO_ROOM = "demo";
const DEFAULT_DEMO_SUPABASE = {
  url: "https://kypcdlzvcwetqtlatsze.supabase.co",
  publishableKey: "sb_publishable_LSlIfh2lJkomSeB1XO9Fcw_9WVrPF8g"
};

const state = {
  data: null,
  directory: null,
  vaultId: DEFAULT_VAULT_ID,
  vaultLabel: DEFAULT_VAULT_LABEL,
  mirrorKey: null,
  mirrorKeyDeviceId: null,
  activeContactId: null,
  detailsOpen: false,
  activeView: "messages",
  pollTimer: null,
  toastTimer: null,
  saving: Promise.resolve(),
  isPolling: false,
  cloudClient: null,
  cloudChannel: null,
  cloudConnecting: null,
  cloudDeviceId: null,
  cloudEnabled: false,
  cloudLastError: null,
  roomCode: null,
  roomChannel: null,
  roomConnecting: null,
  cloudEventChannels: new Map(),
  cloudEventConnecting: new Map(),
  cloudEventQueue: Promise.resolve(),
  cloudAttempts: new Map(),
  cloudMessagesInFlight: new Set(),
  resetting: false
};

const $ = (selector) => document.querySelector(selector);
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function applyTheme(theme) {
  const dark = theme === "dark";
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  $('meta[name="theme-color"]').content = dark ? "#050505" : "#ffffff";
  const toggle = $("#theme-toggle");
  const label = `Switch to ${dark ? "light" : "dark"} mode`;
  toggle.setAttribute("aria-label", label);
  toggle.setAttribute("aria-pressed", String(dark));
  toggle.title = label;
  $("#theme-icon").textContent = dark ? "☼" : "◐";
}

function toggleTheme() {
  const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  applyTheme(theme);
  try {
    localStorage.setItem("cloudless-theme", theme);
  } catch (error) {
    showToast(`Theme changed, but the preference could not be saved: ${error.message}`);
  }
}

function emptyData() {
  return {
    users: null,
    contacts: [],
    messages: [],
    settings: { updatedAt: new Date(0).toISOString() }
  };
}

function nowIso() {
  return new Date().toISOString();
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(value) {
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

function newId() {
  return crypto.randomUUID();
}

function normalizeData(data) {
  const users = data && data.users && data.users.profile
    ? { profile: data.users.profile }
    : null;
  const contacts = Array.isArray(data && data.contacts)
    ? data.contacts.map((contact) => contact && typeof contact === "object"
      ? { deviceId: contact.deviceId, name: contact.name, updatedAt: contact.updatedAt }
      : contact)
    : [];
  const messages = Array.isArray(data && data.messages)
    ? data.messages.map((message) => {
      if (!message || !message.packet) return message;
      const { id, senderId, recipientId, timestamp } = message.packet;
      return {
        ...message,
        packet: {
          id,
          senderId,
          recipientId,
          timestamp,
          body: message.body
        }
      };
    })
    : [];
  return {
    users,
    contacts,
    messages: chronologicalMessages(messages),
    settings: data && data.settings && typeof data.settings === "object"
      ? data.settings
      : { updatedAt: new Date(0).toISOString() }
  };
}

function latestRecords(first, second, key) {
  const records = new Map();
  for (const record of [...first, ...second]) {
    if (!record || typeof record[key] !== "string") continue;
    const prior = records.get(record[key]);
    if (!prior || Date.parse(record.updatedAt || record.timestamp || "") >=
      Date.parse(prior.updatedAt || prior.timestamp || "")) {
      records.set(record[key], record);
    }
  }
  return [...records.values()];
}

function mergeData(primary, secondary) {
  const left = normalizeData(primary);
  const right = normalizeData(secondary);
  let users = left.users || right.users;
  if (left.users && right.users &&
      Date.parse(right.users.profile.updatedAt || right.users.profile.createdAt) >
      Date.parse(left.users.profile.updatedAt || left.users.profile.createdAt)) {
    users = right.users;
  }
  const settings = Date.parse((right.settings.updatedAt || "")) >
    Date.parse((left.settings.updatedAt || ""))
    ? right.settings
    : left.settings;
  return {
    users,
    contacts: latestRecords(left.contacts, right.contacts, "deviceId"),
    messages: latestRecords(left.messages, right.messages, "id"),
    settings
  };
}

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(DB_STORE, { keyPath: "id" });
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("Could not open the encrypted local mirror."));
  });
}

function mirrorRecordId(id) {
  // Registry metadata is global; every other mirror record belongs to a vault.
  return id === "vault-registry" ? id : `vault:${state.vaultId}:${id}`;
}

async function readMirror(id = "state") {
  const database = await openDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const request = database.transaction(DB_STORE, "readonly").objectStore(DB_STORE).get(mirrorRecordId(id));
      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(request.error || new Error("Could not read the encrypted local mirror."));
    });
  } finally {
    database.close();
  }
}

async function writeMirror(record) {
  const database = await openDatabase();
  try {
    await new Promise((resolve, reject) => {
      const request = database.transaction(DB_STORE, "readwrite").objectStore(DB_STORE).put({
        ...record,
        id: mirrorRecordId(record.id)
      });
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error || new Error("Could not update the encrypted local mirror."));
    });
  } finally {
    database.close();
  }
}

async function saveLocalMirrorKey(deviceId, key) {
  await writeMirror({ id: "mirror-key", deviceId, key });
}

async function saveEncryptedMirror() {
  if (!state.data || !state.mirrorKey || !state.data.users) return;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const mirrorData = {
    ...state.data,
    messages: chronologicalMessages(state.data.messages)
  };
  const plaintext = encoder.encode(JSON.stringify(mirrorData));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, state.mirrorKey, plaintext);
  await writeMirror({
    id: "state",
    deviceId: state.data.users.profile.deviceId,
    iv: toBase64(iv),
    ciphertext: toBase64(ciphertext),
    updatedAt: nowIso()
  });
}

async function unlockMirror(record, key) {
  if (!record || !record.ciphertext) return emptyData();
  const cleartext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(record.iv) },
    key,
    fromBase64(record.ciphertext)
  );
  return normalizeData(JSON.parse(decoder.decode(cleartext)));
}

async function unlockLegacyMirror(record, privateKey) {
  if (!record || !record.ciphertext || !record.wrappedKey) return emptyData();
  const rawKey = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    fromBase64(record.wrappedKey)
  );
  const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", true, ["encrypt", "decrypt"]);
  const data = await unlockMirror(record, key);
  state.mirrorKey = key;
  return data;
}

async function deleteMirrorRecord(id) {
  const database = await openDatabase();
  try {
    await new Promise((resolve, reject) => {
      const request = database.transaction(DB_STORE, "readwrite").objectStore(DB_STORE).delete(mirrorRecordId(id));
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error || new Error("Could not update the local mirror."));
    });
  } finally {
    database.close();
  }
}

async function clearMirrorDatabase() {
  const database = await openDatabase();
  try {
    await new Promise((resolve, reject) => {
      const request = database.transaction(DB_STORE, "readwrite").objectStore(DB_STORE).clear();
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error || new Error("Could not clear the local mirror."));
    });
  } finally {
    database.close();
  }
}

async function getJsonFile(directory, name, fallback) {
  let handle;
  try {
    handle = await directory.getFileHandle(name);
  } catch (error) {
    if (error.name === "NotFoundError") return fallback;
    throw error;
  }
  const file = await handle.getFile();
  if (file.size === 0) return fallback;
  try {
    return JSON.parse(await file.text());
  } catch {
    throw new Error(`${name} contains invalid JSON. No data was changed.`);
  }
}

async function writeJsonFile(directory, name, data) {
  const handle = await directory.getFileHandle(name, { create: true });
  const writable = await handle.createWritable();
  try {
    await writable.write(`${JSON.stringify(data, null, 2)}\n`);
  } catch (error) {
    await writable.abort();
    throw error;
  }
  await writable.close();
}

function chronologicalMessages(messages) {
  return [...messages].sort((first, second) => {
    const firstTime = Date.parse(first.timestamp);
    const secondTime = Date.parse(second.timestamp);
    if (firstTime !== secondTime) return firstTime - secondTime;
    return String(first.id).localeCompare(String(second.id));
  });
}

async function readChatFiles(directory) {
  let chatsDirectory;
  try {
    chatsDirectory = await directory.getDirectoryHandle("chats");
  } catch (error) {
    if (error.name === "NotFoundError") return { contacts: [], messages: [] };
    throw error;
  }

  const contacts = [];
  const messages = [];
  for await (const [filename, handle] of chatsDirectory.entries()) {
    if (handle.kind !== "file" || !filename.toLowerCase().endsWith(".json")) continue;
    const file = await handle.getFile();
    let chat;
    try {
      chat = JSON.parse(await file.text());
    } catch {
      throw new Error(`chats/${filename} contains invalid JSON. No data was changed.`);
    }
    if (!chat || !/^CLD-[A-Z0-9-]{4,80}$/i.test(chat.deviceId) || !Array.isArray(chat.messages)) {
      throw new Error(`chats/${filename} is not a valid Cloudless conversation file.`);
    }
    if (chat.contact && typeof chat.contact === "object") {
      contacts.push({
        ...chat.contact,
        deviceId: chat.deviceId,
        updatedAt: chat.contact.updatedAt || chat.updatedAt || new Date(0).toISOString()
      });
    }
    for (const message of chat.messages) {
      if (
        message &&
        typeof message.id === "string" &&
        (message.senderId === chat.deviceId || message.recipientId === chat.deviceId) &&
        Number.isFinite(Date.parse(message.timestamp))
      ) {
        messages.push(message);
      }
    }
  }
  return { contacts, messages };
}

async function readVaultData(directory) {
  if (directory.kind === "server") {
    const response = await fetch("/api/vault", { cache: "no-store" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || `Could not read the default vault (${response.status}).`);
    return mergeData(
      normalizeData(data),
      normalizeData({ contacts: data.chats.flatMap((chat) => chat.contact ? [chat.contact] : []),
        messages: data.chats.flatMap((chat) => chat.messages || []) })
    );
  }
  const [users, contacts, messages, settings, chats] = await Promise.all([
    getJsonFile(directory, "users.json", null),
    getJsonFile(directory, "contacts.json", []),
    getJsonFile(directory, "messages.json", []),
    getJsonFile(directory, "settings.json", { updatedAt: new Date(0).toISOString() }),
    readChatFiles(directory)
  ]);
  const chatData = normalizeData(chats);
  return mergeData(
    normalizeData({ users, contacts, messages, settings }),
    chatData
  );
}

async function writeVaultData(directory, data) {
  if (directory.kind === "server") {
    const response = await fetch("/api/vault", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        users: data.users,
        contacts: data.contacts,
        messages: chronologicalMessages(data.messages),
        settings: data.settings
      })
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Could not save the default vault (${response.status}).`);
    return;
  }
  await writeJsonFile(directory, "users.json", data.users);
  await writeJsonFile(directory, "contacts.json", data.contacts);
  await writeJsonFile(directory, "messages.json", chronologicalMessages(data.messages));
  await writeJsonFile(directory, "settings.json", data.settings);

  const chatsDirectory = await directory.getDirectoryHandle("chats", { create: true });
  for (const contact of data.contacts) {
    if (!/^CLD-[A-Z0-9-]{4,80}$/i.test(contact.deviceId)) {
      throw new Error(`Cannot save a conversation with invalid Cloudless ID: ${contact.deviceId}`);
    }
    const chat = {
      deviceId: contact.deviceId,
      contact,
      updatedAt: nowIso(),
      messages: chronologicalMessages(
        data.messages.filter((message) =>
          message.senderId === contact.deviceId || message.recipientId === contact.deviceId)
      )
    };
    await writeJsonFile(chatsDirectory, `${contact.deviceId}.json`, chat);
  }
}

async function getDefaultVaultDirectory() {
  return { kind: "server", name: "Default profile" };
}

async function readVaultRegistry() {
  const database = await openDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const request = database.transaction(DB_STORE, "readonly")
        .objectStore(DB_STORE).get("vault-registry");
      request.onsuccess = () => resolve(request.result || { vaults: [] });
      request.onerror = () => reject(request.error || new Error("Could not read the vault registry."));
    });
  } finally {
    database.close();
  }
}

async function writeVaultRegistry(registry) {
  const database = await openDatabase();
  try {
    await new Promise((resolve, reject) => {
      const request = database.transaction(DB_STORE, "readwrite").objectStore(DB_STORE).put({
        id: "vault-registry",
        vaults: registry.vaults
      });
      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error || new Error("Could not update the vault registry."));
    });
  } finally {
    database.close();
  }
}

async function rememberVault(directory, name, id = `vault-${crypto.randomUUID()}`) {
  const registry = await readVaultRegistry();
  const existing = registry.vaults.find((vault) => vault.id === id);
  const vault = { id, name, handle: directory };
  registry.vaults = existing
    ? registry.vaults.map((item) => item.id === id ? { ...item, ...vault } : item)
    : [...registry.vaults, vault];
  await writeVaultRegistry(registry);
  return vault;
}

async function rememberVaultIdentity(vaultId, deviceId) {
  const registry = await readVaultRegistry();
  const vault = registry.vaults.find((item) => item.id === vaultId);
  if (!vault || vault.deviceId === deviceId) return;
  await writeVaultRegistry({
    vaults: registry.vaults.map((item) =>
      item.id === vaultId ? { ...item, deviceId } : item)
  });
}

async function findRememberedVault(directory) {
  const registry = await readVaultRegistry();
  for (const vault of registry.vaults || []) {
    if (vault.handle && typeof vault.handle.isSameEntry === "function" &&
        await vault.handle.isSameEntry(directory)) {
      return vault;
    }
  }
  return null;
}

async function rememberDefaultVault(directory) {
  return rememberVault(directory, DEFAULT_VAULT_LABEL, DEFAULT_VAULT_ID);
}

async function clearDirectoryData(directory) {
  if (directory.kind === "server") {
    const response = await fetch("/api/reset", { method: "POST" });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Could not reset the default vault (${response.status}).`);
    return;
  }
  for (const filename of ["users.json", "contacts.json", "messages.json", "settings.json"]) {
    try {
      await directory.removeEntry(filename);
    } catch (error) {
      if (error.name !== "NotFoundError") throw error;
    }
  }
  try {
    const chatsDirectory = await directory.getDirectoryHandle("chats");
    for await (const [filename, handle] of chatsDirectory.entries()) {
      if (handle.kind === "file") await chatsDirectory.removeEntry(filename);
    }
    if (!(await chatsDirectory.entries().next()).done) return;
    await directory.removeEntry("chats");
  } catch (error) {
    if (error.name !== "NotFoundError") throw error;
  }
}

function clearSavedRoom() {
  try {
    localStorage.removeItem("cloudless-room");
  } catch (error) {
    console.warn("Could not clear the saved room code.", error);
  }
  const url = new URL(window.location.href);
  url.searchParams.delete("room");
  window.history.replaceState({}, "", url);
}

function openNewIdentityModal() {
  if (!state.data || state.resetting) return;
  openModal({
    eyebrow: "START OVER",
    title: "Create a new ID?",
    intro: "This permanently deletes contacts, messages, profiles, encrypted browser data, saved vaults, and room settings. A new Cloudless ID will be created immediately.",
    buttons: [
      { label: "Cancel", action: closeModal },
      { label: "Delete everything and create new ID", primary: true, action: createNewIdentity }
    ]
  });
}

async function createNewIdentity() {
  if (state.resetting) return;
  state.resetting = true;
  closeModal();
  const activeDirectory = state.directory;
  try {
    const registry = await readVaultRegistry();
    const directories = [...new Map(
      [...(registry.vaults || []).map((vault) => vault.handle), activeDirectory]
        .filter(Boolean)
        .map((directory) => [directory, directory])
    ).values()];
    for (const directory of directories) {
      if (directory.kind !== "server" && typeof directory.requestPermission === "function" &&
          await directory.requestPermission({ mode: "readwrite" }) !== "granted") {
        throw new Error(`Permission was not granted to clear ${directory.name || "a saved vault"}.`);
      }
    }
    await stopVaultContext();
    for (const directory of directories) await clearDirectoryData(directory);
    await clearMirrorDatabase();
    clearSavedRoom();
    state.roomCode = null;
    state.vaultId = DEFAULT_VAULT_ID;
    state.vaultLabel = DEFAULT_VAULT_LABEL;
    const freshDirectory = activeDirectory || await getDefaultVaultDirectory();
    await rememberDefaultVault(freshDirectory);
    await switchVault(freshDirectory, DEFAULT_VAULT_ID, DEFAULT_VAULT_LABEL);
    showToast("Everything was deleted. Your new Cloudless ID is ready.");
  } catch (error) {
    showToast(`Could not create a new ID: ${error.message}`);
  } finally {
    state.resetting = false;
  }
}

function createIdentity() {
  const deviceId = `CLD-${crypto.randomUUID().toUpperCase()}`;
  const createdAt = nowIso();
  return {
    profile: { deviceId, name: "My Cloudless", createdAt, updatedAt: createdAt }
  };
}

async function ensureMirrorKey(deviceId) {
  if (state.mirrorKey && state.mirrorKeyDeviceId === deviceId) return;
  const saved = await readMirror("mirror-key");
  if (saved && saved.deviceId === deviceId && saved.key) {
    state.mirrorKey = saved.key;
    state.mirrorKeyDeviceId = deviceId;
    return;
  }
  state.mirrorKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  state.mirrorKeyDeviceId = deviceId;
  await saveLocalMirrorKey(deviceId, state.mirrorKey);
}

async function persistData({ requireUsb = false } = {}) {
  if (!state.data || !state.data.users) return;
  state.saving = state.saving.catch(() => {}).then(async () => {
    await ensureMirrorKey(state.data.users.profile.deviceId);
    state.data.messages = chronologicalMessages(state.data.messages);
    await saveEncryptedMirror();
    if (state.directory) {
      try {
        await writeVaultData(state.directory, state.data);
        setStorageStatus(`Vault active · ${state.vaultLabel}`, true);
      } catch (error) {
        state.directory = null;
        setStorageStatus("Vault unavailable", false);
        showToast(`Vault unavailable; changes are saved in the encrypted browser mirror. Reconnect to sync. (${error.message})`);
        if (requireUsb) throw new Error(`Could not save the conversation to the active vault; the message remains queued. (${error.message})`);
      }
    } else {
      setStorageStatus("Vault is not available", false);
      if (requireUsb) throw new Error("The active vault is unavailable, so this message remains queued.");
    }
  });
  try {
    await state.saving;
  } catch (error) {
    setStorageStatus("Sync needs attention", false);
    showToast(`Storage error: ${error.message}`);
    throw error;
  }
}

async function setupOrConnect() {
  if (!window.showDirectoryPicker) {
    throw new Error("Vault folder access requires a Chromium-based browser on localhost. Try Chrome or Edge.");
  }
  const directory = await window.showDirectoryPicker({ mode: "readwrite" });
  const remembered = await findRememberedVault(directory);
  if (remembered) {
    await switchVault(directory, remembered.id, remembered.name);
    return;
  }
  const name = await requestVaultName(directory.name || "New profile");
  if (!name) return;
  const vault = await rememberVault(directory, name);
  await switchVault(directory, vault.id, vault.name);
}

async function stopVaultContext() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
  if (state.cloudChannel && state.cloudClient) {
    await state.cloudClient.removeChannel(state.cloudChannel);
    state.cloudChannel = null;
  }
  if (state.roomChannel && state.cloudClient) {
    await state.cloudClient.removeChannel(state.roomChannel);
    state.roomChannel = null;
  }
  state.roomConnecting = null;
  for (const channel of state.cloudEventChannels.values()) {
    if (state.cloudClient) await state.cloudClient.removeChannel(channel);
  }
  state.cloudEventChannels.clear();
  state.cloudEventConnecting.clear();
  state.cloudEventQueue = Promise.resolve();
  state.cloudDeviceId = null;
  state.cloudConnecting = null;
  state.cloudAttempts.clear();
  state.cloudMessagesInFlight.clear();
  state.activeContactId = null;
  state.data = null;
  state.directory = null;
  state.mirrorKey = null;
  state.mirrorKeyDeviceId = null;
  state.saving = Promise.resolve();
}

async function switchVault(directory, vaultId, vaultLabel) {
  if (state.data) await persistData();
  await stopVaultContext();
  state.directory = directory;
  state.vaultId = vaultId;
  state.vaultLabel = vaultLabel;
  const vaultData = await readVaultData(directory);
  const registry = await readVaultRegistry();
  const existingOwner = (registry.vaults || []).find((vault) =>
    vault.id !== vaultId &&
    vault.deviceId &&
    vaultData.users &&
    vault.deviceId === vaultData.users.profile.deviceId);
  const hasIdentityCollision = Boolean(existingOwner);

  const mirrorRecord = hasIdentityCollision ? null : await readMirror();

  if (vaultData.users && !hasIdentityCollision) {
    let localData = null;
    if (mirrorRecord && mirrorRecord.deviceId === vaultData.users.profile.deviceId) {
      const mirrorKeyRecord = await readMirror("mirror-key");
      if (mirrorKeyRecord && mirrorKeyRecord.deviceId === mirrorRecord.deviceId && mirrorKeyRecord.key) {
        localData = await unlockMirror(mirrorRecord, mirrorKeyRecord.key);
      } else {
        const legacyKeyRecord = await readMirror("private-key");
        if (legacyKeyRecord && legacyKeyRecord.deviceId === mirrorRecord.deviceId && legacyKeyRecord.key) {
          localData = await unlockLegacyMirror(mirrorRecord, legacyKeyRecord.key);
          state.mirrorKeyDeviceId = mirrorRecord.deviceId;
          await saveLocalMirrorKey(mirrorRecord.deviceId, state.mirrorKey);
          await deleteMirrorRecord("private-key");
        }
      }
    }
    state.data = localData ? mergeData(vaultData, localData) : vaultData;
  } else {
    if (!hasIdentityCollision && (vaultData.contacts.length || vaultData.messages.length)) {
      throw new Error("This folder has Cloudless data but no users.json. Choose its original vault folder.");
    }
    state.data = {
      ...emptyData(),
      users: createIdentity()
    };
  }

  await rememberVaultIdentity(vaultId, state.data.users.profile.deviceId);
  await ensureMirrorKey(state.data.users.profile.deviceId);
  await writeVaultData(directory, state.data);
  await saveEncryptedMirror();
  updateIdentityUI();
  renderAll();
  updateVaultUI();
  setStorageStatus(`Vault active · ${state.vaultLabel}`, true);
  setComposerEnabled(true);
  startPolling();
  showToast(`Vault switched to ${state.vaultLabel}. Its identity and contacts are isolated.`);
}

function requestVaultName(defaultName) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      closeModal();
      resolve(value);
    };
    openModal({
      eyebrow: "NAME YOUR PROFILE",
      title: "Give this vault a name.",
      intro: "This name is saved only in this browser and will be linked to the selected folder.",
      fields: [{
        id: "vault-name-input",
        label: "Account name",
        placeholder: "For example, Personal or Work",
        value: defaultName,
        maxLength: 60
      }],
      buttons: [
        { label: "Cancel", action: () => finish(null) },
        {
          label: "Save profile",
          primary: true,
          action: () => {
            const name = $("#vault-name-input").value.trim();
            if (!name) {
              showModalError("Enter an account name.");
              return;
            }
            finish(name);
          }
        }
      ]
    });
  });
}

async function openVaultSwitcher() {
  const registry = await readVaultRegistry();
  const vaults = registry.vaults.filter((vault) => vault.handle);
  openModal({
    eyebrow: "YOUR PROFILES",
    title: "Switch account.",
    intro: "Choose a saved profile to open its linked vault, or add another local folder.",
    buttons: [
      { label: "Choose another folder", primary: true, action: () => { closeModal(); selectVaultFolder(); } },
      { label: "Cancel", action: closeModal }
    ]
  });
  const body = $("#modal-body");
  if (!vaults.length) {
    body.textContent = "No saved profiles yet.";
    return;
  }
  body.replaceChildren();
  for (const vault of vaults) {
    const button = document.createElement("button");
    button.className = "vault-option button button-outline";
    button.type = "button";
    button.textContent = vault.name;
    button.title = `Open ${vault.name}`;
    button.addEventListener("click", async () => {
      closeModal();
      try {
        if (vault.handle.kind === "server") {
          await switchVault(vault.handle, vault.id, vault.name);
          return;
        }
        const permission = await vault.handle.requestPermission({ mode: "readwrite" });
        if (permission !== "granted") throw new Error(`Permission was not granted for ${vault.name}.`);
        await switchVault(vault.handle, vault.id, vault.name);
      } catch (error) {
        showToast(`Could not open ${vault.name}: ${error.message}`);
      }
    });
    body.append(button);
  }
}

async function selectVaultFolder() {
  try {
    await setupOrConnect();
  } catch (error) {
    if (error.name === "AbortError") return;
    showToast(error.message);
  }
}

async function selectVault() {
  try {
    await openVaultSwitcher();
  } catch (error) {
    showToast(`Could not load saved profiles: ${error.message}`);
  }
}

function setStorageStatus(message, connected) {
  $("#storage-status").textContent = message;
  $("#storage-dot").classList.toggle("connected", connected);
  $("#device-dot").classList.toggle("connected", connected);
  $("#vault-button-label").textContent = connected ? "Switch vault" : "Choose vault";
  $("#overview-storage-value").textContent = connected ? "Vault active" : "Unavailable";
}

function updateVaultUI() {
  const label = state.vaultLabel || DEFAULT_VAULT_LABEL;
  $("#vault-label").textContent = label;
  $("#vault-button-label").textContent = "Switch vault";
  $("#overview-storage-value").textContent = "Vault active";
}

function updateIdentityUI() {
  if (!state.data || !state.data.users) return;
  const { deviceId, name } = state.data.users.profile;
  $("#sidebar-name").textContent = name || "My Cloudless";
  $("#sidebar-id").textContent = deviceId;
  $("#settings-device-id").textContent = deviceId;
  $("#copy-device-id").disabled = false;
  $("#new-device-id").disabled = false;
}

function setComposerEnabled(enabled) {
  const canSend = enabled && !!state.data && !!state.activeContactId;
  $("#message-input").disabled = !canSend;
  $("#message-form button").disabled = !canSend;
  $("#send-hint").textContent = !state.data
    ? "Setting up local storage."
    : !state.activeContactId
      ? "Choose a contact to start messaging."
      : state.cloudEnabled
        ? "Messages are sent through Supabase and saved on this device."
        : state.directory
          ? `Messages are sent in plain text and saved to ${state.vaultLabel}.`
          : "Messages are sent in plain text and saved to the active vault.";
}

async function configureCloudClient() {
  const params = new URLSearchParams(window.location.search);
  const configured = window.CLOUDLESS_SUPABASE || {};
  const config = configured.url && configured.publishableKey
    ? configured
    : params.get("supabaseUrl") && params.get("supabaseKey")
      ? { url: params.get("supabaseUrl"), publishableKey: params.get("supabaseKey") }
      : DEFAULT_DEMO_SUPABASE;
  if (!window.supabase || typeof window.supabase.createClient !== "function") {
    await new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2";
      script.onload = resolve;
      script.onerror = () => reject(new Error("Could not load the Supabase client library. Check the connection and reload."));
      document.head.append(script);
    });
  }
  if (!window.supabase || typeof window.supabase.createClient !== "function") {
    throw new Error("The Supabase client library loaded without its expected API.");
  }
  state.cloudClient = window.supabase.createClient(config.url, config.publishableKey);
  const { data: authData, error: authError } = await state.cloudClient.auth.getSession();
  if (authError) throw new Error(`Supabase authentication failed: ${authError.message}`);
  if (!authData.session) {
    const { error } = await state.cloudClient.auth.signInAnonymously();
    if (error) throw new Error(`Supabase anonymous sign-in failed: ${error.message}`);
  }
  state.cloudEnabled = true;
  $("#relay-label").textContent = "Supabase · connecting";
  $("#relay-description").textContent =
    "Cloud mode sends plain text only to connected recipients. Supabase processes the message transiently; it is not end-to-end encrypted.";
}

function normalizeRoomCode(value) {
  return String(value || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 40);
}

function savedRoomCode() {
  const fromUrl = normalizeRoomCode(new URLSearchParams(window.location.search).get("room"));
  if (fromUrl) return fromUrl;
  try {
    return normalizeRoomCode(localStorage.getItem("cloudless-room"));
  } catch (error) {
    console.warn("Could not restore the saved room code.", error);
    return "";
  }
}

function saveRoomCode(roomCode) {
  try {
    localStorage.setItem("cloudless-room", roomCode);
  } catch (error) {
    console.warn("Could not save the room code.", error);
  }
}

async function joinRoom(roomCode) {
  if (state.roomConnecting) return state.roomConnecting;
  state.roomConnecting = connectToRoom(roomCode);
  try {
    return await state.roomConnecting;
  } finally {
    state.roomConnecting = null;
  }
}

async function connectToRoom(roomCode) {
  if (!state.cloudEnabled || !state.cloudClient || !state.data) {
    throw new Error("The shared demo relay is unavailable. Check your internet connection and reload.");
  }
  const normalized = normalizeRoomCode(roomCode);
  if (!normalized) throw new Error("Enter a room code to continue.");
  if (state.roomChannel) {
    await state.cloudClient.removeChannel(state.roomChannel);
    state.roomChannel = null;
  }
  const channel = state.cloudClient.channel(`room:${normalized}`, {
    config: { broadcast: { self: false, ack: true } }
  });
  channel.on("broadcast", { event: "peer" }, ({ payload }) => {
    if (!payload || payload.deviceId === state.data.users.profile.deviceId) return;
    const contact = {
      deviceId: payload.deviceId,
      name: payload.name || payload.deviceId,
      updatedAt: nowIso()
    };
    if (!state.data.contacts.some((item) => item.deviceId === contact.deviceId)) {
      state.data.contacts.push(contact);
      persistData().then(renderAll).catch((error) => showToast(`Could not save room peer: ${error.message}`));
      showToast(`${contact.name} joined the room.`);
    }
  });
  try {
    await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error("Room connection timed out.")), 15000);
      channel.subscribe((status, error) => {
        if (status === "SUBSCRIBED") {
          clearTimeout(timeout);
          resolve();
        } else if (status === "CHANNEL_ERROR" || status === "TIMED_OUT" || status === "CLOSED") {
          clearTimeout(timeout);
          if (state.roomChannel === channel) state.roomChannel = null;
          reject(new Error(error && error.message || `Room status: ${status}`));
        }
      });
    });
  } catch (error) {
    await state.cloudClient.removeChannel(channel);
    throw error;
  }
  state.roomCode = normalized;
  state.roomChannel = channel;
  saveRoomCode(normalized);
  $("#relay-label").textContent = `Demo room · ${normalized}`;
  await channel.send({
    type: "broadcast",
    event: "peer",
    payload: {
      deviceId: state.data.users.profile.deviceId,
      name: state.data.users.profile.name || "Cloudless guest"
    }
  });
  showToast(`Room "${normalized}" is ready. Nearby guests appear automatically.`);
}

async function announceRoomPeer() {
  if (!state.roomChannel || !state.data) return;
  await state.roomChannel.send({
    type: "broadcast",
    event: "peer",
    payload: {
      deviceId: state.data.users.profile.deviceId,
      name: state.data.users.profile.name || "Cloudless guest"
    }
  });
}

function openRoomModal(initialRoom = savedRoomCode() || DEFAULT_DEMO_ROOM) {
  openModal({
    eyebrow: "LIVE DEMO",
    title: "Join a room.",
    intro: "Use the same room code on two devices. Guests discover each other automatically; no project setup or device IDs are needed.",
    fields: [{
      id: "room-code-input",
      label: "Room code",
      placeholder: "For example, demo",
      value: initialRoom,
      maxLength: 40,
      hint: "Share this short code with the other browser."
    }],
    buttons: [
      { label: "Use local mode", action: closeModal },
      {
        label: "Join room",
        primary: true,
        action: async () => {
          try {
            await joinRoom($("#room-code-input").value);
            closeModal();
          } catch (error) {
            showModalError(error.message);
          }
        }
      }
    ]
  });
}

function showToast(message) {
  const toast = $("#toast");
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => toast.classList.remove("show"), 3100);
}

function reportCloudConnectionError(error) {
  const message = error && error.message ? error.message : String(error);
  if (/socket closed:\s*1006|abnormal closure|status:\s*CLOSED|status:\s*TIMED_OUT/i.test(message)) {
    $("#relay-label").textContent = "Supabase · reconnecting";
    return;
  }
  $("#relay-label").textContent = "Supabase · offline";
  if (state.cloudLastError === message) return;
  state.cloudLastError = message;
  showToast(`Supabase connection failed: ${message}`);
}

function switchView(view) {
  state.activeView = view;
  document.querySelectorAll(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === view));
  document.querySelectorAll(".view").forEach((section) => section.classList.toggle("active", section.id === `${view}-view`));
  $("#page-title").textContent = view[0].toUpperCase() + view.slice(1);
}

function openModal({ eyebrow, title, intro, fields = [], buttons = [] }) {
  $("#modal-eyebrow").textContent = eyebrow;
  $("#modal-title").textContent = title;
  $("#modal-intro").textContent = intro;
  $("#modal-error").classList.add("hidden");
  const body = $("#modal-body");
  body.replaceChildren();
  for (const field of fields) {
    const wrapper = document.createElement("div");
    wrapper.className = "form-field";
    const label = document.createElement("label");
    label.htmlFor = field.id;
    label.textContent = field.label;
    const input = document.createElement(field.multiline ? "textarea" : "input");
    input.id = field.id;
    input.placeholder = field.placeholder || "";
    if (field.value !== undefined) input.value = field.value;
    if (field.maxLength) input.maxLength = field.maxLength;
    input.autocomplete = "off";
    if (field.multiline) input.spellcheck = false;
    else input.type = field.type || "text";
    wrapper.append(label, input);
    if (field.hint) {
      const hint = document.createElement("span");
      hint.className = "field-hint";
      hint.textContent = field.hint;
      wrapper.append(hint);
    }
    body.append(wrapper);
  }
  const actions = $("#modal-actions");
  actions.replaceChildren();
  for (const button of buttons) {
    const element = document.createElement("button");
    element.className = `button ${button.primary ? "button-primary" : "button-outline"}`;
    element.textContent = button.label;
    element.type = "button";
    element.addEventListener("click", button.action);
    actions.append(element);
  }
  $("#modal-backdrop").classList.remove("hidden");
  const firstInput = body.querySelector("input, textarea");
  if (firstInput) firstInput.focus();
}

function closeModal() {
  $("#modal-backdrop").classList.add("hidden");
}

function showModalError(message) {
  $("#modal-error").textContent = message;
  $("#modal-error").classList.remove("hidden");
}

function contactName(contact) {
  return contact.name || contact.deviceId;
}

function messagesFor(deviceId) {
  return state.data.messages
    .filter((message) => message.senderId === deviceId || message.recipientId === deviceId)
    .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
}

function lastMessageFor(deviceId) {
  return messagesFor(deviceId).at(-1);
}

function formatTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
}

function avatarLetter(name) {
  return (name || "?").trim().charAt(0).toUpperCase() || "?";
}

function renderConversations() {
  const list = $("#conversation-list");
  list.replaceChildren();
  const contacts = state.data ? [...state.data.contacts].sort((a, b) => {
    const aTime = lastMessageFor(a.deviceId)?.timestamp || a.updatedAt || "";
    const bTime = lastMessageFor(b.deviceId)?.timestamp || b.updatedAt || "";
    return Date.parse(bTime) - Date.parse(aTime);
  }) : [];
  $("#message-count").textContent = String(contacts.length);
  if (!contacts.length) {
    const empty = document.createElement("div");
    empty.className = "empty-list";
    empty.innerHTML = '<span class="empty-glyph">✳</span><strong>Your conversations will live here</strong><span>Add a contact to start a chat.</span><button class="text-button" data-action="add-contact">Add your first contact <span>→</span></button>';
    list.append(empty);
    return;
  }
  const query = $("#conversation-search").value.trim().toLowerCase();
  const filtered = contacts.filter((contact) =>
    contactName(contact).toLowerCase().includes(query) || contact.deviceId.toLowerCase().includes(query));
  for (const contact of filtered) {
    const message = lastMessageFor(contact.deviceId);
    const button = document.createElement("button");
    button.className = `conversation-item${state.activeContactId === contact.deviceId ? " selected" : ""}`;
    button.type = "button";
    const avatar = document.createElement("span");
    avatar.className = "avatar";
    avatar.textContent = avatarLetter(contactName(contact));
    const copy = document.createElement("span");
    copy.className = "conversation-copy";
    const top = document.createElement("span");
    top.className = "conversation-top";
    const title = document.createElement("strong");
    title.textContent = contactName(contact);
    const time = document.createElement("time");
    time.textContent = message ? formatTime(message.timestamp) : "";
    top.append(title, time);
    const preview = document.createElement("span");
    preview.className = "conversation-preview";
    preview.textContent = message ? message.body : "Start a conversation";
    copy.append(top, preview);
    button.append(avatar, copy);
    button.addEventListener("click", () => selectConversation(contact.deviceId));
    list.append(button);
  }
  if (!filtered.length) {
    const noResults = document.createElement("div");
    noResults.className = "empty-list";
    noResults.textContent = "No matching conversations.";
    list.append(noResults);
  }
}

function renderChat() {
  const contact = state.data && state.data.contacts.find((item) => item.deviceId === state.activeContactId);
  $("#chat-empty").classList.toggle("hidden", !!contact);
  $("#chat-active").classList.toggle("hidden", !contact);
  $("#contact-details").classList.toggle("hidden", !contact || !state.detailsOpen);
  $("#message-layout").classList.toggle("details-open", !!contact && state.detailsOpen);
  $("#chat-info").setAttribute("aria-expanded", String(!!contact && state.detailsOpen));
  $("#chat-empty-action").textContent = state.data && state.data.contacts.length
    ? "Open a conversation"
    : "Add a contact";
  if (!contact) {
    state.detailsOpen = false;
    $("#message-layout").classList.remove("details-open");
    setComposerEnabled(!!state.data);
    return;
  }
  $("#chat-avatar").textContent = avatarLetter(contactName(contact));
  $("#chat-name").textContent = contactName(contact);
  $("#chat-id").textContent = contact.deviceId;
  $("#details-avatar").textContent = avatarLetter(contactName(contact));
  $("#details-name").textContent = contactName(contact);
  $("#details-id").textContent = contact.deviceId;
  const list = $("#messages");
  const conversationChanged = list.dataset.contactId !== contact.deviceId;
  const wasAtBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 80;
  const previousScrollTop = list.scrollTop;
  list.dataset.contactId = contact.deviceId;
  list.replaceChildren();
  const messages = messagesFor(contact.deviceId);
  let previousDate = "";
  for (let index = 0; index < messages.length; index += 1) {
    const message = messages[index];
    const date = new Date(message.timestamp).toLocaleDateString([], { month: "long", day: "numeric", year: "numeric" });
    if (date !== previousDate) {
      const divider = document.createElement("div");
      divider.className = "day-divider";
      divider.textContent = date;
      list.append(divider);
      previousDate = date;
    }
    const mine = message.senderId === state.data.users.profile.deviceId;
    const previous = messages[index - 1];
    const continuesPrevious = previous &&
      previous.senderId === message.senderId &&
      new Date(previous.timestamp).toLocaleDateString([], { month: "long", day: "numeric", year: "numeric" }) === date;
    const row = document.createElement("div");
    row.className = `message-row${mine ? " mine" : ""}${continuesPrevious ? " group-continuation" : ""}`;
    const bubble = document.createElement("div");
    bubble.className = "message-bubble";
    bubble.textContent = message.body;
    const meta = document.createElement("div");
    meta.className = "message-meta";
    const time = document.createElement("time");
    time.textContent = formatTime(message.timestamp);
    meta.append(time);
    if (mine) {
      const status = document.createElement("span");
      status.className = "delivery-status";
      status.textContent = message.status === "sent"
        ? message.deliveryStatus === "delivered" ? "· delivered" : "· sent"
        : "· queued";
      meta.append(status);
    }
    row.append(bubble, meta);
    list.append(row);
  }
  if (conversationChanged || wasAtBottom) {
    list.scrollTop = list.scrollHeight;
  } else {
    list.scrollTop = previousScrollTop;
  }
  setComposerEnabled(!!state.data);
}

function renderContacts() {
  const list = $("#contacts-list");
  list.replaceChildren();
  const contacts = state.data ? state.data.contacts : [];
  $("#contacts-count").textContent = String(contacts.length);
  if (!contacts.length) {
    const empty = document.createElement("div");
    empty.className = "empty-contacts";
    empty.innerHTML = '<div class="empty-contact-icon">◎</div><strong>It’s better when we’re connected.</strong><span>Add someone with their Cloudless ID.</span><button class="button button-outline" data-action="add-contact">Add a contact</button>';
    list.append(empty);
    return;
  }
  for (const contact of contacts) {
    const row = document.createElement("div");
    row.className = "contact-row";
    const avatar = document.createElement("span");
    avatar.className = "avatar";
    avatar.textContent = avatarLetter(contactName(contact));
    const copy = document.createElement("div");
    copy.className = "contact-copy";
    const name = document.createElement("strong");
    name.textContent = contactName(contact);
    const id = document.createElement("span");
    id.textContent = contact.deviceId;
    copy.append(name, id);
    const actions = document.createElement("div");
    actions.className = "contact-actions";
    const messageButton = document.createElement("button");
    messageButton.className = "text-button";
    messageButton.textContent = "Message";
    messageButton.addEventListener("click", () => {
      switchView("messages");
      selectConversation(contact.deviceId);
    });
    const renameButton = document.createElement("button");
    renameButton.className = "text-button";
    renameButton.textContent = "Edit name";
    renameButton.type = "button";
    renameButton.setAttribute("aria-label", `Edit saved name for ${contactName(contact)}`);
    renameButton.addEventListener("click", () => openEditContactModal(contact.deviceId));
    actions.append(messageButton, renameButton);
    row.append(avatar, copy, actions);
    list.append(row);
  }
}

function renderAll() {
  renderConversations();
  renderChat();
  renderContacts();
  $("#overview-contact-count").textContent = String(state.data ? state.data.contacts.length : 0);
  $("#overview-message-count").textContent = String(state.data ? state.data.messages.length : 0);
}

function selectConversation(deviceId) {
  state.activeContactId = deviceId;
  renderConversations();
  renderChat();
  $("#message-input").focus();
}

function closeContactDetails() {
  state.detailsOpen = false;
  $("#contact-details").classList.add("hidden");
  $("#message-layout").classList.remove("details-open");
  $("#chat-info").setAttribute("aria-expanded", "false");
}

function openContactDetailsModal(contact) {
  openModal({
    eyebrow: "CONTACT DETAILS",
    title: contactName(contact),
    intro: "This contact and its saved name are stored on this device.",
    buttons: [
      { label: "Done", action: closeModal },
      { label: "Edit saved name", primary: true, action: () => openEditContactModal(contact.deviceId) }
    ]
  });
  const identity = document.createElement("div");
  identity.className = "identity-box";
  identity.textContent = contact.deviceId;
  $("#modal-body").append(identity);
}

function openAddContactModal() {
  if (!state.data) {
    showToast("Local storage is still starting. Try again in a moment.");
    return;
  }
  openModal({
    eyebrow: "GROW YOUR CLOUDLESS",
    title: "Add someone to your space.",
    intro: "Enter their Cloudless ID to start a chat.",
    fields: [
      { id: "contact-name-input", label: "Name (optional)", placeholder: "How you know them" },
      { id: "contact-id-input", label: "Cloudless ID", placeholder: "CLD-XXXXXXXX", hint: "IDs begin with CLD- and are case-insensitive." }
    ],
    buttons: [
      { label: "Cancel", action: closeModal },
      { label: "Add contact", primary: true, action: saveContactFromModal }
    ]
  });
}

function openEditContactModal(deviceId) {
  const contact = state.data && state.data.contacts.find((item) => item.deviceId === deviceId);
  if (!contact) {
    showToast("This contact is no longer available.");
    return;
  }
  openModal({
    eyebrow: "YOUR CONTACTS",
    title: "Change saved name.",
    intro: `Choose how ${contact.deviceId} appears in your contacts and conversations.`,
    fields: [
      {
        id: "contact-name-input",
        label: "Saved name",
        placeholder: "Enter a name",
        value: contactName(contact),
        maxLength: 60,
        hint: "This name is saved on this device and can be changed again anytime."
      }
    ],
    buttons: [
      { label: "Cancel", action: closeModal },
      { label: "Save name", primary: true, action: () => saveContactName(deviceId) }
    ]
  });
}

async function saveContactName(deviceId) {
  const contact = state.data && state.data.contacts.find((item) => item.deviceId === deviceId);
  if (!contact) {
    showModalError("This contact is no longer available.");
    return;
  }
  const name = $("#contact-name-input").value.trim();
  if (!name) {
    showModalError("Enter a name for this contact.");
    return;
  }
  const previousName = contact.name;
  const previousUpdatedAt = contact.updatedAt;
  contact.name = name;
  contact.updatedAt = nowIso();
  try {
    await persistData();
    closeModal();
    renderAll();
    showToast("Contact name updated.");
  } catch (error) {
    contact.name = previousName;
    contact.updatedAt = previousUpdatedAt;
    showModalError(`Could not save the contact name: ${error.message}`);
  }
}

async function saveContactFromModal() {
  try {
    const name = $("#contact-name-input").value.trim();
    const id = $("#contact-id-input").value.trim().toUpperCase();
    if (!/^CLD-[A-Z0-9-]{4,80}$/.test(id)) throw new Error("Enter a valid Cloudless ID.");
    if (id === state.data.users.profile.deviceId) throw new Error("You cannot add your own device as a contact.");
    const contact = { deviceId: id, name: name || id, updatedAt: nowIso() };
    state.data.contacts = latestRecords(state.data.contacts, [contact], "deviceId");
    await persistData();
    closeModal();
    renderAll();
    showToast("Contact added.");
  } catch (error) {
    showModalError(error.message);
  }
}

function createMessagePacket(contact, body) {
  return {
    id: newId(),
    senderId: state.data.users.profile.deviceId,
    recipientId: contact.deviceId,
    timestamp: nowIso(),
    body
  };
}

async function sendMessage(event) {
  event.preventDefault();
  const body = $("#message-input").value.trim();
  const contact = state.data && state.data.contacts.find((item) => item.deviceId === state.activeContactId);
  if (!body || !contact || !state.data) return;
  if (body.length > MAX_MESSAGE_LENGTH) {
    showToast(`Messages are limited to ${MAX_MESSAGE_LENGTH} characters.`);
    return;
  }
  try {
    const packet = createMessagePacket(contact, body);
    const record = {
      id: packet.id,
      senderId: packet.senderId,
      recipientId: packet.recipientId,
      timestamp: packet.timestamp,
      updatedAt: packet.timestamp,
      body,
      status: "queued",
      deliveryStatus: "pending",
      packet
    };
    state.data.messages.push(record);
    $("#message-input").value = "";
    await persistData();
    renderAll();
    await flushOutbox();
  } catch (error) {
    showToast(`Could not save message: ${error.message}`);
  }
}

async function flushOutbox() {
  if (!state.data || !navigator.onLine) return;
  const pending = state.data.messages.filter((message) => message.packet && (
    state.cloudEnabled
      ? (message.status === "queued" || message.deliveryStatus === "pending") &&
        message.deliveryStatus !== "delivered"
      : message.status === "queued"
  ));
  if (state.cloudEnabled) {
    if (!state.cloudClient) return;
    const now = Date.now();
    for (const message of pending) {
      const lastAttempt = state.cloudAttempts.get(message.id) || 0;
      if (now - lastAttempt < 15000) continue;
      state.cloudAttempts.set(message.id, now);
      try {
        const { error } = await state.cloudClient
          .from("message_queue")
          .upsert({
          id: message.packet.id,
          sender_id: state.data.users.profile.deviceId,
          recipient_id: message.packet.recipientId,
          message_timestamp: message.packet.timestamp,
          body: message.packet.body
        }, { onConflict: "id", ignoreDuplicates: true });
        if (error) throw error;
        message.status = "sent";
        message.updatedAt = nowIso();
        await persistData();
        renderAll();
      } catch (error) {
        if (/socket closed:\s*1006|abnormal closure|status:\s*CLOSED|status:\s*TIMED_OUT/i.test(error.message)) {
          reportCloudConnectionError(error);
        } else {
          showToast(`Supabase direct messaging failed: ${error.message}`);
        }
      }
    }
    await receiveQueuedCloudMessages();
    return;
  }

  for (const message of pending) {
    try {
      const response = await fetch("/api/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(message.packet)
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || `Relay returned ${response.status}`);
      message.status = "sent";
      message.updatedAt = nowIso();
      await persistData();
      renderAll();
    } catch (error) {
      if (error instanceof TypeError) return;
      showToast(`Relay could not accept a message: ${error.message}`);
      return;
    }
  }
}

async function registerCloudDevice() {
  const { data: userData, error: userError } = await state.cloudClient.auth.getUser();
  if (userError || !userData.user) throw new Error("Supabase authentication session is unavailable.");
  const { error } = await state.cloudClient.from("device_profiles").upsert({
    user_id: userData.user.id,
    device_id: state.data.users.profile.deviceId
  });
  if (error) throw new Error(`Could not register this Cloudless device: ${error.message}`);
}

async function acknowledgeQueuedCloudMessages(ids) {
  if (!ids.length || !state.cloudClient) return;
  const { error } = await state.cloudClient
    .from("message_queue")
    .delete()
    .in("id", ids);
  if (error) throw error;
}

async function receiveQueuedCloudMessages() {
  if (!state.cloudClient || !state.data) return;
  const ownDeviceId = state.data.users.profile.deviceId;
  const { data, error } = await state.cloudClient
    .from("message_queue")
    .select("id, sender_id, recipient_id, message_timestamp, body")
    .eq("recipient_id", ownDeviceId)
    .order("created_at", { ascending: true })
    .limit(100);
  if (error) throw error;
  const packets = (data || []).map((item) => ({
    id: item.id,
    senderId: item.sender_id,
    recipientId: item.recipient_id,
    timestamp: item.message_timestamp,
    body: item.body
  }));
  const acknowledged = [];
  for (const packet of packets) {
    const before = state.data.messages.length;
    try {
      await receiveCloudMessage(packet);
    } catch (error) {
      if (!state.data.messages.some((message) => message.id === packet.id)) throw error;
    }
    if (state.data.messages.length >= before) acknowledged.push(packet.id);
  }
  await acknowledgeQueuedCloudMessages(acknowledged);
}

async function acknowledgePackets(deviceId, ids) {
  if (!ids.length) return;
  const response = await fetch("/api/ack", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ deviceId, ids })
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || `Relay acknowledgement failed (${response.status})`);
}

async function receivePackets() {
  if (!state.data || state.isPolling || !navigator.onLine) return;
  state.isPolling = true;
  try {
    const ownDeviceId = state.data.users.profile.deviceId;
    const response = await fetch(`/api/poll?deviceId=${encodeURIComponent(ownDeviceId)}`, { cache: "no-store" });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Relay returned ${response.status}`);
    let changed = false;
    const acknowledgedIds = [];
    for (const packet of result.packets) {
      if (!packet || typeof packet.id !== "string" || packet.recipientId !== ownDeviceId) continue;
      if (state.data.messages.some((message) => message.id === packet.id)) {
        if (state.directory) {
          await persistData({ requireUsb: true });
          acknowledgedIds.push(packet.id);
        }
        continue;
      }
      try {
        if (!/^CLD-[A-Z0-9-]{4,80}$/i.test(packet.senderId)) {
          acknowledgedIds.push(packet.id);
          continue;
        }
        const body = packet.body;
        if (!body.trim() || body.length > MAX_MESSAGE_LENGTH ||
            !Number.isFinite(Date.parse(packet.timestamp))) {
          acknowledgedIds.push(packet.id);
          continue;
        }
        if (!state.data.contacts.some((contact) => contact.deviceId === packet.senderId)) {
          state.data.contacts.push({
            deviceId: packet.senderId,
            name: packet.senderId,
            updatedAt: nowIso()
          });
        }
        state.data.messages.push({
          id: packet.id,
          senderId: packet.senderId,
          recipientId: packet.recipientId,
          timestamp: packet.timestamp,
          body,
          status: "received",
          updatedAt: nowIso()
        });
        changed = true;
        acknowledgedIds.push(packet.id);
      } catch {
        acknowledgedIds.push(packet.id);
        showToast("A relay packet was invalid and was discarded.");
      }
    }
    if (changed) await persistData({ requireUsb: true });
    await acknowledgePackets(ownDeviceId, acknowledgedIds);
    if (changed) {
      renderAll();
      showToast("New message received.");
    }
  } catch (error) {
    if (!(error instanceof TypeError)) showToast(`Relay error: ${error.message}`);
  } finally {
    state.isPolling = false;
  }
}

async function sendCloudAcknowledgement(packet) {
  await sendCloudEvent(`device:${packet.senderId}`, "ack", {
    id: packet.id,
    senderId: state.data.users.profile.deviceId,
    recipientId: packet.senderId
  });
}

async function sendCloudEvent(topic, event, payload) {
  const send = state.cloudEventQueue.catch(() => {}).then(async () => {
    let lastError;
    for (let attempt = 0; attempt < 4; attempt += 1) {
      try {
        const channel = await getCloudEventChannel(topic);
        const status = await channel.send({ type: "broadcast", event, payload });
        if (status !== "ok") throw new Error(`Supabase broadcast failed: ${status}`);
        return;
      } catch (error) {
        lastError = error;
        const channel = state.cloudEventChannels.get(topic);
        if (channel && state.cloudClient) await state.cloudClient.removeChannel(channel);
        state.cloudEventChannels.delete(topic);
        state.cloudEventConnecting.delete(topic);
        if (!/socket closed:\s*1006|abnormal closure|status:\s*CLOSED|status:\s*TIMED_OUT/i.test(error.message) ||
            attempt === 3) {
          throw error;
        }
        await new Promise((resolve) => setTimeout(resolve, 750 * (attempt + 1)));
      }
    }
    throw lastError;
  });
  state.cloudEventQueue = send.catch(() => {});
  return send;
}

async function getCloudEventChannel(topic) {
  const existing = state.cloudEventChannels.get(topic);
  if (existing) return existing;
  const connecting = state.cloudEventConnecting.get(topic);
  if (connecting) return connecting;
  const channel = state.cloudClient.channel(topic, {
    config: { broadcast: { self: false, ack: true } }
  });
  const connection = new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("Supabase message channel timed out.")), 15000);
    channel.subscribe((status, error) => {
      if (status === "SUBSCRIBED") {
        clearTimeout(timeout);
        state.cloudEventChannels.set(topic, channel);
        resolve(channel);
      } else if (status === "CHANNEL_ERROR" || status === "TIMED_OUT" || status === "CLOSED") {
        clearTimeout(timeout);
        reject(new Error(error && error.message || `Supabase message channel status: ${status}`));
      }
    });
  }).finally(() => state.cloudEventConnecting.delete(topic));
  state.cloudEventConnecting.set(topic, connection);
  return connection;
}

async function receiveCloudMessage(packet) {
  const ownDeviceId = state.data.users.profile.deviceId;
  if (
    !packet ||
    typeof packet.id !== "string" ||
    packet.recipientId !== ownDeviceId ||
    !/^CLD-[A-Z0-9-]{4,80}$/i.test(packet.senderId) ||
    packet.senderId === ownDeviceId ||
    typeof packet.body !== "string" ||
    !packet.body.trim() ||
    packet.body.length > MAX_MESSAGE_LENGTH ||
    !Number.isFinite(Date.parse(packet.timestamp))
  ) {
    showToast("A Supabase message was invalid and was discarded.");
    return;
  }

  if (state.cloudMessagesInFlight.has(packet.id)) return;
  state.cloudMessagesInFlight.add(packet.id);
  try {
    const alreadySaved = state.data.messages.some((message) => message.id === packet.id);
    if (!alreadySaved) {
      if (!state.data.contacts.some((contact) => contact.deviceId === packet.senderId)) {
        state.data.contacts.push({
          deviceId: packet.senderId,
          name: packet.senderId,
          updatedAt: nowIso()
        });
      }
      state.data.messages.push({
        id: packet.id,
        senderId: packet.senderId,
        recipientId: packet.recipientId,
        timestamp: packet.timestamp,
        body: packet.body,
        status: "received",
        updatedAt: nowIso()
      });
      renderAll();
      showToast("New message received.");
    }
    await persistData();
    await sendCloudAcknowledgement(packet);
  } finally {
    state.cloudMessagesInFlight.delete(packet.id);
  }
}

async function receiveCloudAcknowledgement(packet) {
  const ownDeviceId = state.data.users.profile.deviceId;
  if (!packet || packet.recipientId !== ownDeviceId || typeof packet.id !== "string") return;
  const message = state.data.messages.find((item) =>
    item.id === packet.id &&
    item.senderId === ownDeviceId &&
    item.recipientId === packet.senderId &&
    item.packet &&
    item.deliveryStatus !== "delivered");
  if (!message) return;
  message.status = "sent";
  message.deliveryStatus = "delivered";
  message.updatedAt = nowIso();
  state.cloudAttempts.delete(message.id);
  await persistData();
  renderAll();
}

async function connectCloudTransport() {
  if (!state.cloudClient || !state.data) return;
  if (state.cloudConnecting) return state.cloudConnecting;
  const deviceId = state.data.users.profile.deviceId;
  await registerCloudDevice();
  if (state.cloudChannel && state.cloudDeviceId === deviceId) return;
  state.cloudConnecting = openCloudTransport(deviceId);
  try {
    await state.cloudConnecting;
  } finally {
    state.cloudConnecting = null;
  }
}

async function openCloudTransport(deviceId) {
  if (state.cloudChannel) {
    await state.cloudClient.removeChannel(state.cloudChannel);
    state.cloudChannel = null;
  }

  const channel = state.cloudClient.channel(`device:${deviceId}`, {
    config: { broadcast: { self: false, ack: false } }
  });
  channel
    .on("broadcast", { event: "message" }, ({ payload }) => {
      receiveCloudMessage(payload).catch((error) => showToast(error.message));
    })
    .on("broadcast", { event: "ack" }, ({ payload }) => {
      receiveCloudAcknowledgement(payload).catch((error) => showToast(error.message));
    });
  try {
    await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error("Supabase Realtime connection timed out.")), 15000);
      channel.subscribe((status, error) => {
        if (status === "SUBSCRIBED") {
          clearTimeout(timeout);
          resolve();
        } else if (status === "CHANNEL_ERROR" || status === "TIMED_OUT" || status === "CLOSED") {
          clearTimeout(timeout);
          if (state.cloudChannel === channel || state.cloudDeviceId === deviceId) {
            state.cloudChannel = null;
            state.cloudDeviceId = null;
            if (status !== "CLOSED") {
              reportCloudConnectionError(new Error(error && error.message || `Supabase Realtime status: ${status}`));
            } else {
              $("#relay-label").textContent = "Supabase · reconnecting";
            }
          }
          reject(new Error(error && error.message || `Supabase Realtime status: ${status}`));
        }
      });
    });
  } catch (error) {
    await state.cloudClient.removeChannel(channel);
    throw error;
  }
  state.cloudChannel = channel;
  state.cloudDeviceId = deviceId;
  state.cloudLastError = null;
  $("#relay-label").textContent = state.roomCode
    ? `Demo room · ${state.roomCode}`
    : `Supabase · connected · ${APP_BUILD}`;
  await flushOutbox();
}

function startPolling() {
  if (state.pollTimer) clearInterval(state.pollTimer);
  if (state.cloudEnabled) {
    connectCloudTransport().catch(reportCloudConnectionError);
    flushOutbox();
    state.pollTimer = setInterval(() => {
      if (!state.cloudChannel || state.cloudDeviceId !== state.data.users.profile.deviceId) {
        connectCloudTransport().catch(reportCloudConnectionError);
      } else {
        flushOutbox();
      }
      if (state.roomCode && !state.roomChannel) {
        joinRoom(state.roomCode).catch((error) => reportCloudConnectionError(error));
      } else {
        announceRoomPeer().catch((error) => showToast(`Room announcement failed: ${error.message}`));
      }
    }, 5000);
    return;
  }
  receivePackets();
  flushOutbox();
  state.pollTimer = setInterval(() => {
    receivePackets();
    flushOutbox();
  }, 3000);
}

async function copyDeviceId() {
  if (!state.data) return;
  const deviceId = state.data.users.profile.deviceId;
  try {
    await navigator.clipboard.writeText(deviceId);
    showToast("Cloudless ID copied. Share it with a contact.");
  } catch {
    openModal({
      eyebrow: "SHARE YOUR CLOUDLESS ID",
      title: "Your device ID.",
      intro: "Share this ID with someone so they can add you as a contact.",
      fields: [],
      buttons: [{ label: "Done", primary: true, action: closeModal }]
    });
    const box = document.createElement("div");
    box.className = "identity-box";
    box.textContent = deviceId;
    $("#modal-body").append(box);
  }
}

function handleClick(event) {
  if (event.target.closest("#theme-toggle")) toggleTheme();
  const nav = event.target.closest("[data-view]");
  if (nav) switchView(nav.dataset.view);
  if (event.target.closest("#connect-vault") || event.target.closest("#settings-connect")) selectVault();
  if (event.target.closest("#new-message")) {
    if (!state.data || !state.data.contacts.length) {
      if (!state.data) showToast("Local storage is still starting. Try again in a moment.");
      else openAddContactModal();
      return;
    }
    switchView("messages");
    if (!state.activeContactId) selectConversation(state.data.contacts[0].deviceId);
    $("#message-input").focus();
  }
  if (event.target.closest("#chat-empty-action")) {
    const firstContact = state.data && state.data.contacts[0];
    if (firstContact) selectConversation(firstContact.deviceId);
    else openAddContactModal();
  }
  if (event.target.closest("#add-contact") || event.target.closest('[data-action="add-contact"]')) openAddContactModal();
  if (event.target.closest("#modal-close")) closeModal();
  if (event.target.closest("#copy-device-id")) copyDeviceId();
  if (event.target.closest("#new-device-id")) openNewIdentityModal();
  if (event.target.closest("#chat-info") && state.activeContactId) {
    const contact = state.data.contacts.find((item) => item.deviceId === state.activeContactId);
    if (window.matchMedia("(max-width: 1200px)").matches) {
      openContactDetailsModal(contact);
    } else {
      state.detailsOpen = !state.detailsOpen;
      renderChat();
      $("#chat-info").setAttribute("aria-expanded", String(state.detailsOpen));
    }
  }
  if (event.target.closest("#details-close")) closeContactDetails();
  if (event.target.closest("#details-edit-name") && state.activeContactId) {
    openEditContactModal(state.activeContactId);
  }
  if (event.target.closest("#search-toggle")) $("#search-wrap").classList.toggle("hidden");
}

async function createLocalSession() {
  const directory = await getDefaultVaultDirectory();
  await rememberDefaultVault(directory);
  await switchVault(directory, DEFAULT_VAULT_ID, DEFAULT_VAULT_LABEL);
}

async function initialize() {
  let savedTheme = "dark";
  try {
    savedTheme = localStorage.getItem("cloudless-theme") || "dark";
  } catch (error) {
    console.warn("Could not restore the saved theme preference.", error);
  }
  applyTheme(savedTheme === "dark" ? "dark" : "light");
  document.addEventListener("click", handleClick);
  $("#message-form").addEventListener("submit", sendMessage);
  $("#message-input").addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      $("#message-form").requestSubmit();
    }
  });
  $("#message-input").addEventListener("input", (event) => {
    event.target.style.height = "auto";
    event.target.style.height = `${Math.min(event.target.scrollHeight, 90)}px`;
  });
  $("#conversation-search").addEventListener("input", renderConversations);
  $("#modal-backdrop").addEventListener("click", (event) => {
    if (event.target === $("#modal-backdrop")) closeModal();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !$("#modal-backdrop").classList.contains("hidden")) closeModal();
  });
  window.addEventListener("online", () => {
    flushOutbox();
    receivePackets();
  });
  $("#settings-device-id").textContent = "Creating device identity…";
  setComposerEnabled(false);
  try {
    await configureCloudClient();
  } catch (error) {
    state.cloudEnabled = false;
    state.cloudClient = null;
    $("#relay-label").textContent = "Local relay";
    showToast(`Supabase is unavailable; using local relay. ${error.message}`);
  }
  try {
    await createLocalSession();
    if (state.cloudEnabled) {
      try {
        await joinRoom(savedRoomCode() || DEFAULT_DEMO_ROOM);
      } catch (error) {
        reportCloudConnectionError(error);
      }
    }
    openRoomModal(state.roomCode || savedRoomCode() || DEFAULT_DEMO_ROOM);
  } catch (error) {
    showToast(`Could not restore local data: ${error.message}`);
  }
}

initialize();
