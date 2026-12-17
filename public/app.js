const APP_BUILD = "cloud-cloud-only-8";
const MAX_MESSAGE_LENGTH = 10000;
const MAX_MESSAGE_PACKET_LENGTH = 250000;
const MAX_PROFILE_BIO_LENGTH = 190;
const MAX_PROFILE_STATUS_LENGTH = 80;
const MAX_AVATAR_DATA_LENGTH = 150000;
const PRESENCE_IDLE_AFTER_MS = 5 * 60 * 1000;
const MAX_GROUP_MEMBERS = 100;
const GROUP_PROTOCOL = "cloudless-group";
const GROUP_PACKET_PREFIX = "CLOUDLESS_GROUP_V1:";
const DEFAULT_DEMO_SUPABASE = {
  url: "https://kypcdlzvcwetqtlatsze.supabase.co",
  publishableKey: "sb_publishable_LSlIfh2lJkomSeB1XO9Fcw_9WVrPF8g"
};

const state = {
  data: null,
  syncKey: null,
  cloudProfile: null,
  accountUserId: null,
  activeContactId: null,
  activeGroupId: null,
  detailsOpen: false,
  activeView: "messages",
  pollTimer: null,
  toastTimer: null,
  saving: Promise.resolve(),
  cloudClient: null,
  cloudChannel: null,
  cloudConnecting: null,
  cloudDeviceId: null,
  cloudEnabled: false,
  authListener: null,
  profileChannel: null,
  publicProfileChannel: null,
  publicProfileSubscriptionKey: "",
  presenceChannel: null,
  presenceTimer: null,
  lastPresenceActivity: 0,
  presenceIdle: false,
  presenceById: new Map(),
  publicProfiles: new Map(),
  pendingAvatarData: "",
  pendingGroupAvatarData: "",
  profileLoadInFlight: false,
  cloudLastError: null,
  roomCode: null,
  roomChannel: null,
  roomConnecting: null,
  cloudEventChannels: new Map(),
  cloudEventConnecting: new Map(),
  cloudEventQueue: Promise.resolve(),
  cloudAttempts: new Map(),
  cloudMessagesInFlight: new Set()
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
  const previous = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  applyTheme(theme);
  if (!state.data) return;
  state.data.settings = { ...state.data.settings, theme, updatedAt: nowIso() };
  persistData().catch((error) => {
    state.data.settings = { ...state.data.settings, theme: previous, updatedAt: nowIso() };
    applyTheme(previous);
    showToast(`Theme changed, but could not sync the preference: ${error.message}`);
  });
}

function emptyData() {
  return {
    users: null,
    contacts: [],
    groups: [],
    messages: [],
    settings: { theme: "dark", updatedAt: new Date(0).toISOString() }
  };
}

function nowIso() {
  return new Date().toISOString();
}

function isValidAvatarData(value) {
  return typeof value === "string" &&
    value.length <= MAX_AVATAR_DATA_LENGTH &&
    /^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(value);
}

function isValidDeviceId(value) {
  return typeof value === "string" && /^CLD-[A-Z0-9-]{4,80}$/i.test(value);
}

function normalizePublicProfile(row) {
  return {
    name: typeof row.public_name === "string" ? row.public_name.slice(0, 60) : "",
    bio: typeof row.public_bio === "string" ? row.public_bio.slice(0, MAX_PROFILE_BIO_LENGTH) : "",
    avatarData: isValidAvatarData(row.avatar_data) ? row.avatar_data : ""
  };
}

function setAvatarElement(element, name, avatarData = "") {
  element.replaceChildren();
  if (isValidAvatarData(avatarData)) {
    const image = document.createElement("img");
    image.src = avatarData;
    image.alt = "";
    image.loading = "lazy";
    element.append(image);
    element.classList.add("has-image");
    return;
  }
  element.classList.remove("has-image");
  element.textContent = avatarLetter(name);
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(value) {
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

async function deriveCloudKey(passphrase, salt) {
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 310000 },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptCloudData(data, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(JSON.stringify(data))
  );
  return { iv: toBase64(iv), ciphertext: toBase64(ciphertext) };
}

async function decryptCloudData(row, key) {
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(row.iv) },
    key,
    fromBase64(row.ciphertext)
  );
  const data = normalizeData(JSON.parse(decoder.decode(plaintext)));
  if (!data.users || data.users.profile.deviceId !== row.device_id) {
    throw new Error("This encrypted cloud profile does not match its Cloudless ID.");
  }
  return data;
}

async function fetchRecipientPublicKeys(deviceIds) {
  const ids = [...new Set(deviceIds)];
  if (!ids.length) return new Map();
  const { data, error } = await state.cloudClient
    .from("device_public_keys")
    .select("device_id,public_key")
    .in("device_id", ids);
  if (error) throw new Error(`Could not load recipient encryption keys: ${error.message}`);
  const keys = new Map((data || []).map((row) => [row.device_id, row.public_key]));
  const missing = ids.filter((deviceId) => !keys.has(deviceId));
  if (missing.length) {
    throw new Error(`These Cloudless IDs have not registered encryption keys: ${missing.join(", ")}`);
  }
  return keys;
}

async function encryptMessageForDevice(packet, recipientPublicKey = null) {
  if (!recipientPublicKey) {
    const keys = await fetchRecipientPublicKeys([packet.recipientId]);
    recipientPublicKey = keys.get(packet.recipientId);
  }
  const recipientKey = await crypto.subtle.importKey(
    "jwk",
    recipientPublicKey,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const ephemeral = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: "ECDH", public: recipientKey },
    ephemeral.privateKey,
    256
  );
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hkdfKey = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  const encryptionKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: encoder.encode(`cloudless-message:${packet.id}:${packet.senderId}:${packet.recipientId}`)
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    encryptionKey,
    encoder.encode(packet.body)
  );
  return JSON.stringify({
    version: 1,
    ephemeralKey: await crypto.subtle.exportKey("jwk", ephemeral.publicKey),
    salt: toBase64(salt),
    iv: toBase64(iv),
    ciphertext: toBase64(ciphertext)
  });
}

async function decryptMessageFromDevice(packet) {
  let envelope;
  try {
    envelope = JSON.parse(packet.body);
  } catch {
    throw new Error("This message is not encrypted with a supported Cloudless key.");
  }
  if (!envelope || envelope.version !== 1 || !envelope.ephemeralKey ||
      typeof envelope.salt !== "string" || typeof envelope.iv !== "string" ||
      typeof envelope.ciphertext !== "string") {
    throw new Error("The encrypted message is invalid.");
  }
  const ownProfile = state.data.users.profile;
  if (!ownProfile.privateKey) throw new Error("This Cloudless ID has no private encryption key.");
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    ownProfile.privateKey,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"]
  );
  const ephemeralKey = await crypto.subtle.importKey(
    "jwk",
    envelope.ephemeralKey,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    []
  );
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: "ECDH", public: ephemeralKey },
    privateKey,
    256
  );
  const hkdfKey = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  const decryptionKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: fromBase64(envelope.salt),
      info: encoder.encode(`cloudless-message:${packet.id}:${packet.senderId}:${packet.recipientId}`)
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const cleartext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(envelope.iv) },
    decryptionKey,
    fromBase64(envelope.ciphertext)
  );
  return decoder.decode(cleartext);
}

function newId() {
  return crypto.randomUUID();
}

function openRememberedDeviceDatabase() {
  if (!window.indexedDB) throw new Error("This browser does not support secure device memory.");
  return new Promise((resolve, reject) => {
    const request = window.indexedDB.open("cloudless-trusted-devices", 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains("profiles")) {
        request.result.createObjectStore("profiles", { keyPath: "userId" });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(new Error(
      "Could not open trusted-device storage: " + (request.error && request.error.message || "unknown error")
    ));
    request.onblocked = () => reject(new Error("Trusted-device storage is blocked by another tab."));
  });
}

async function getRememberedDeviceProfile(userId) {
  const database = await openRememberedDeviceDatabase();
  return new Promise((resolve, reject) => {
    const transaction = database.transaction("profiles", "readonly");
    const request = transaction.objectStore("profiles").get(userId);
    let profile = null;
    request.onsuccess = () => {
      profile = request.result || null;
    };
    request.onerror = () => {
      database.close();
      reject(new Error("Could not read trusted-device storage: " + (request.error && request.error.message || "unknown error")));
    };
    transaction.oncomplete = () => {
      database.close();
      resolve(profile);
    };
    transaction.onerror = () => {
      database.close();
      reject(new Error("Could not read trusted-device storage: " + (transaction.error && transaction.error.message || "unknown error")));
    };
    transaction.onabort = () => {
      database.close();
      reject(new Error("Reading trusted-device storage was cancelled."));
    };
  });
}

async function saveRememberedDeviceProfile(userId, deviceId, syncKey) {
  const database = await openRememberedDeviceDatabase();
  return new Promise((resolve, reject) => {
    const transaction = database.transaction("profiles", "readwrite");
    transaction.objectStore("profiles").put({ userId, deviceId, syncKey });
    transaction.oncomplete = () => {
      database.close();
      resolve();
    };
    transaction.onerror = () => {
      database.close();
      reject(new Error("Could not remember this device: " + (transaction.error && transaction.error.message || "unknown error")));
    };
    transaction.onabort = () => {
      database.close();
      reject(new Error("Saving trusted-device information was cancelled."));
    };
  });
}

async function clearRememberedDeviceProfile(userId) {
  const database = await openRememberedDeviceDatabase();
  return new Promise((resolve, reject) => {
    const transaction = database.transaction("profiles", "readwrite");
    transaction.objectStore("profiles").delete(userId);
    transaction.oncomplete = () => {
      database.close();
      resolve();
    };
    transaction.onerror = () => {
      database.close();
      reject(new Error("Could not forget this device: " + (transaction.error && transaction.error.message || "unknown error")));
    };
    transaction.onabort = () => {
      database.close();
      reject(new Error("Removing trusted-device information was cancelled."));
    };
  });
}

function normalizeData(data) {
  const users = data && data.users && data.users.profile
    ? {
      profile: {
        ...data.users.profile,
        name: typeof data.users.profile.name === "string" ? data.users.profile.name.slice(0, 60) : "",
        bio: typeof data.users.profile.bio === "string"
          ? data.users.profile.bio.slice(0, MAX_PROFILE_BIO_LENGTH)
          : "",
        statusText: typeof data.users.profile.statusText === "string"
          ? data.users.profile.statusText.trim().slice(0, MAX_PROFILE_STATUS_LENGTH)
          : "",
        avatarData: isValidAvatarData(data.users.profile.avatarData) ? data.users.profile.avatarData : ""
      }
    }
    : null;
  const contacts = Array.isArray(data && data.contacts)
    ? data.contacts.map((contact) => contact && typeof contact === "object"
      ? { deviceId: contact.deviceId, name: contact.name, updatedAt: contact.updatedAt }
      : contact)
    : [];
  const groups = Array.isArray(data && data.groups)
    ? data.groups
      .filter((group) => group && typeof group === "object")
      .map((group) => ({
        id: typeof group.id === "string" ? group.id : "",
        name: typeof group.name === "string" ? group.name.trim().slice(0, 60) : "",
        avatarData: isValidAvatarData(group.avatarData) ? group.avatarData : "",
        memberIds: Array.isArray(group.memberIds)
          ? [...new Set(group.memberIds.filter(isValidDeviceId))]
          : [],
        createdBy: group.createdBy,
        createdAt: group.createdAt,
        updatedAt: group.updatedAt
      }))
      .filter((group) =>
        group.id &&
        group.name &&
        group.memberIds.length >= 3 &&
        group.memberIds.length <= MAX_GROUP_MEMBERS &&
        isValidDeviceId(group.createdBy) &&
        group.memberIds.includes(group.createdBy) &&
        users && group.memberIds.includes(users.profile.deviceId))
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
          body: message.packet.body
        }
      };
    })
    : [];
  return {
    users,
    contacts,
    groups,
    messages: chronologicalMessages(messages),
    settings: data && data.settings && typeof data.settings === "object"
      ? data.settings
      : { theme: "dark", updatedAt: new Date(0).toISOString() }
  };
}

function latestRecords(first, second, key) {
  const records = new Map();
  for (const record of [...first, ...second]) {
    const current = records.get(record[key]);
    const currentTime = Date.parse(current && (current.updatedAt || current.timestamp) || "");
    const recordTime = Date.parse(record.updatedAt || record.timestamp || "");
    if (!current || recordTime >= currentTime) records.set(record[key], record);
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
  const settings = Date.parse(right.settings.updatedAt || "") >
    Date.parse(left.settings.updatedAt || "")
    ? right.settings
    : left.settings;
  return {
    users,
    contacts: latestRecords(left.contacts, right.contacts, "deviceId"),
    groups: latestRecords(left.groups, right.groups, "id"),
    messages: latestRecords(left.messages, right.messages, "id"),
    settings
  };
}

function chronologicalMessages(messages) {
  return [...messages].sort((first, second) => {
    const firstTime = Date.parse(first.timestamp);
    const secondTime = Date.parse(second.timestamp);
    if (firstTime !== secondTime) return firstTime - secondTime;
    return String(first.id).localeCompare(String(second.id));
  });
}

function openNewIdentityModal() {
  if (!state.accountUserId) return;
  openNewCloudProfileModal();
}

async function createNewIdentity() {
  closeModal();
  openNewCloudProfileModal();
}

function createIdentity() {
  const deviceId = `CLD-${crypto.randomUUID().toUpperCase()}`;
  const createdAt = nowIso();
  return {
    profile: {
      deviceId,
      name: "My Cloudless",
      bio: "",
      statusText: "",
      avatarData: "",
      createdAt,
      updatedAt: createdAt
    }
  };
}

async function persistData() {
  if (!state.data || !state.data.users) return;
  state.saving = state.saving.catch(() => {}).then(async () => {
    if (!navigator.onLine) throw new Error("Connect to the internet before saving cloud-synced chats.");
    if (!state.cloudEnabled || !state.cloudClient) throw new Error("Supabase is unavailable; chat changes were not saved.");
    state.data.messages = chronologicalMessages(state.data.messages);
    await saveCloudVault();
    $("#storage-status").textContent = "Encrypted Supabase sync";
    $("#storage-dot").classList.add("connected");
  });
  try {
    await state.saving;
  } catch (error) {
    setStorageStatus("Sync needs attention", false);
    showToast(`Storage error: ${error.message}`);
    throw error;
  }
}

async function stopCloudContext() {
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
  if (state.profileChannel && state.cloudClient) {
    await state.cloudClient.removeChannel(state.profileChannel);
    state.profileChannel = null;
  }
  if (state.publicProfileChannel && state.cloudClient) {
    await state.cloudClient.removeChannel(state.publicProfileChannel);
    state.publicProfileChannel = null;
  }
  state.publicProfileSubscriptionKey = "";
  if (state.presenceTimer) {
    clearTimeout(state.presenceTimer);
    state.presenceTimer = null;
  }
  if (state.presenceChannel && state.cloudClient) {
    await state.cloudClient.removeChannel(state.presenceChannel);
    state.presenceChannel = null;
  }
  state.presenceById.clear();
  state.lastPresenceActivity = 0;
  state.presenceIdle = false;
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
  state.publicProfiles.clear();
  state.pendingAvatarData = "";
  state.pendingGroupAvatarData = "";
  state.activeContactId = null;
  state.activeGroupId = null;
  state.data = null;
  state.cloudProfile = null;
  state.syncKey = null;
  state.saving = Promise.resolve();
}

function updatePresenceDirectory(channel) {
  if (state.presenceChannel !== channel) return;
  const next = new Map();
  for (const [presenceKey, entries] of Object.entries(channel.presenceState())) {
    for (const entry of entries) {
      const deviceId = typeof entry.deviceId === "string" ? entry.deviceId : presenceKey;
      if (!isValidDeviceId(deviceId)) continue;
      const currentPresence = {
        deviceId,
        name: typeof entry.name === "string" ? entry.name.slice(0, 60) : deviceId,
        activity: entry.activity === "idle" ? "idle" : "online",
        inRoom: entry.inRoom === true,
        statusText: typeof entry.statusText === "string"
          ? entry.statusText.slice(0, MAX_PROFILE_STATUS_LENGTH)
          : ""
      };
      const current = next.get(deviceId);
      const priority = (value) => value.inRoom ? 0 : value.activity === "online" ? 1 : 2;
      if (!current || priority(currentPresence) < priority(current)) next.set(deviceId, currentPresence);
    }
  }
  state.presenceById = next;
  renderAll();
}

async function startPresence() {
  if (!state.data || !state.cloudClient || !state.accountUserId) return;
  if (state.presenceChannel) {
    await state.cloudClient.removeChannel(state.presenceChannel);
    state.presenceChannel = null;
  }
  const channel = state.cloudClient.channel("cloudless-global-presence-v1", {
    config: { private: true, presence: { key: state.data.users.profile.deviceId } }
  });
  channel.on("presence", { event: "sync" }, () => updatePresenceDirectory(channel));
  channel.on("presence", { event: "join" }, () => updatePresenceDirectory(channel));
  channel.on("presence", { event: "leave" }, () => updatePresenceDirectory(channel));
  state.presenceChannel = channel;
  state.lastPresenceActivity = Date.now();
  state.presenceIdle = false;
  channel.subscribe((status, error) => {
    if (status === "SUBSCRIBED") {
      publishPresence(channel).then(schedulePresenceIdle)
        .catch((presenceError) => showToast("Could not publish live presence: " + presenceError.message));
    } else if (["CHANNEL_ERROR", "TIMED_OUT", "CLOSED"].includes(status)) {
      showToast("Live presence is unavailable: " + (error && error.message || status));
    }
  });
}

function schedulePresenceIdle() {
  if (state.presenceTimer) clearTimeout(state.presenceTimer);
  if (!state.presenceChannel) return;
  const remaining = Math.max(
    0,
    PRESENCE_IDLE_AFTER_MS - (Date.now() - state.lastPresenceActivity)
  );
  state.presenceTimer = setTimeout(() => {
    if (Date.now() - state.lastPresenceActivity < PRESENCE_IDLE_AFTER_MS) {
      schedulePresenceIdle();
      return;
    }
    state.presenceIdle = true;
    publishPresence().catch((error) => showToast("Could not update your idle status: " + error.message));
  }, remaining);
}

function notePresenceActivity() {
  if (!state.presenceChannel) return;
  state.lastPresenceActivity = Date.now();
  const wasIdle = state.presenceIdle;
  state.presenceIdle = false;
  schedulePresenceIdle();
  if (wasIdle) {
    publishPresence().catch((error) => showToast("Could not update your online status: " + error.message));
  }
}

async function publishPresence(channel = state.presenceChannel) {
  if (!channel || channel !== state.presenceChannel || !state.data) return;
  const profile = state.data.users.profile;
  const result = await channel.track({
    deviceId: profile.deviceId,
    name: profile.name || state.cloudProfile && state.cloudProfile.label || profile.deviceId,
    activity: state.presenceIdle ? "idle" : "online",
    inRoom: !!state.roomChannel,
    statusText: profile.statusText || ""
  });
  if (result !== "ok") throw new Error("Realtime returned " + result + " while publishing presence.");
}

function setStorageStatus(message, connected) {
  $("#storage-status").textContent = state.cloudProfile
    ? connected ? "Encrypted Supabase sync" : message
    : message;
  $("#storage-dot").classList.toggle("connected", connected);
  $("#device-dot").classList.toggle("connected", connected);
  $("#vault-button-label").textContent = state.cloudProfile
    ? state.cloudProfile.label
    : connected ? "Choose ID" : "Cloud unavailable";
  $("#overview-storage-value").textContent = state.cloudProfile
    ? connected ? "Supabase" : "Sync error"
    : "Supabase";
}

function updateIdentityUI() {
  if (!state.data || !state.data.users) return;
  const { deviceId, name } = state.data.users.profile;
  $("#sidebar-name").textContent = name || state.cloudProfile && state.cloudProfile.label || "My Cloudless";
  $("#sidebar-id").textContent = deviceId;
  setAvatarElement($("#sidebar-avatar"), name || deviceId, state.data.users.profile.avatarData);
  $("#settings-device-id").textContent = deviceId;
  $("#copy-device-id").disabled = false;
  $("#new-device-id").disabled = false;
  renderProfileForm();
}

function setComposerEnabled(enabled) {
  const hasConversation = !!state.activeContactId || !!state.activeGroupId;
  const canSend = enabled && !!state.data && !!state.syncKey && hasConversation &&
    state.cloudEnabled && navigator.onLine;
  $("#message-input").disabled = !canSend;
  $("#message-form button").disabled = !canSend;
  $("#send-hint").textContent = !state.data
    ? "Sign in to load an encrypted cloud profile."
    : !state.syncKey
    ? "Unlock a cloud profile to send messages."
    : !hasConversation
      ? "Choose a conversation to start messaging."
      : !navigator.onLine
        ? "Connect to the internet to send and sync chats."
        : "Encrypted messages and chat history sync through Supabase.";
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
  let session = authData.session;
  if (session && session.user.is_anonymous) {
    const { error } = await state.cloudClient.auth.signOut();
    if (error) throw new Error(`Could not replace the old anonymous session: ${error.message}`);
    session = null;
  }
  state.cloudEnabled = true;
  $("#relay-label").textContent = "Supabase · account required";
  $("#relay-description").textContent =
    "Cloud sync stores encrypted profiles and chat history in Supabase. Message contents are encrypted in your browser.";
  const { data: authListener } = state.cloudClient.auth.onAuthStateChange((event, session) => {
    if (event === "SIGNED_IN" && session && !state.accountUserId) {
      state.accountUserId = session.user.id;
      window.setTimeout(async () => {
        try {
          const restored = await restoreRememberedWorkspace();
          if (!restored) await beginCloudWorkspace();
        } catch (error) {
          state.accountUserId = null;
          showToast(`Could not open your cloud profiles: ${error.message}`);
        }
      }, 0);
    }
    if (event === "SIGNED_OUT") {
      const signedOutUserId = state.accountUserId;
      if (signedOutUserId) {
        clearRememberedDeviceProfile(signedOutUserId).catch((error) =>
          showToast(`Could not forget this device: ${error.message}`));
      }
      state.accountUserId = null;
      document.body.classList.remove("workspace-ready");
      state.data = null;
      state.activeContactId = null;
      state.activeGroupId = null;
      state.syncKey = null;
      state.cloudProfile = null;
      setComposerEnabled(false);
      renderAll();
      $("#sidebar-name").textContent = "Signed out";
      $("#sidebar-id").textContent = "Email sign-in required";
      setAvatarElement($("#sidebar-avatar"), "C");
      $("#settings-device-id").textContent = "Sign in to load a Cloudless ID";
      renderProfileForm();
      window.setTimeout(() => {
        stopCloudContext().then(closeModal)
          .catch((error) => showToast(`Could not close the cloud profile: ${error.message}`));
      }, 0);
    }
  });
  state.authListener = authListener;
  if (session) {
    state.accountUserId = session.user.id;
    return true;
  }
  return false;
}

function openEmailSignInModal(email = "") {
  openModal({
    eyebrow: "YOUR CLOUDLESS ACCOUNT",
    title: "Sign in with email.",
    intro: "Use the same email on each browser to access your synced Cloudless IDs and chats. We will email you a secure sign-in link.",
    fields: [{
      id: "account-email",
      label: "Email address",
      type: "email",
      placeholder: "you@example.com",
      value: email
    }],
    buttons: [
      {
        label: "Send sign-in link",
        primary: true,
        action: async () => {
          const address = $("#account-email").value.trim();
          if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address)) {
            showModalError("Enter a valid email address.");
            return;
          }
          try {
            const { error } = await state.cloudClient.auth.signInWithOtp({
              email: address,
              options: { emailRedirectTo: `${window.location.origin}${window.location.pathname}` }
            });
            if (error) throw error;
            openModal({
              eyebrow: "CHECK YOUR EMAIL",
              title: "Your sign-in link is on its way.",
              intro: `Open the link sent to ${address}. This browser will finish signing in automatically.`,
              buttons: [{
                label: "Back to sign in",
                primary: true,
                action: () => openEmailSignInModal(address)
              }]
            });
          } catch (error) {
            showModalError(`Could not send the sign-in link: ${error.message}`);
          }
        }
      }
    ]
  });
}

async function beginCloudWorkspace() {
  if (!state.cloudClient || !state.accountUserId || state.profileLoadInFlight) return;
  state.profileLoadInFlight = true;
  try {
    const { data: profiles, error } = await state.cloudClient
      .from("cloud_vaults")
      .select("device_id,label,salt,iv,ciphertext,revision,updated_at")
      .order("updated_at", { ascending: false });
    if (error) throw new Error(`Could not load cloud profiles: ${error.message}`);
    openCloudProfileChooser(profiles || []);
  } finally {
    state.profileLoadInFlight = false;
  }
}

async function restoreRememberedWorkspace() {
  if (!state.accountUserId) return false;
  const remembered = await getRememberedDeviceProfile(state.accountUserId);
  if (!remembered) return false;
  if (!isValidDeviceId(remembered.deviceId) || !remembered.syncKey) {
    await clearRememberedDeviceProfile(state.accountUserId);
    showToast("Saved device details are invalid. Unlock your Cloudless ID again.");
    return false;
  }
  const profile = await fetchCloudProfile(remembered.deviceId);
  let data;
  try {
    data = await decryptCloudData(profile, remembered.syncKey);
  } catch (error) {
    await clearRememberedDeviceProfile(state.accountUserId);
    showToast("This device could not unlock the saved ID. Please unlock it again: " + error.message);
    return false;
  }
  await activateCloudProfile(profile, remembered.syncKey, data, true);
  return true;
}

function openCloudProfileChooser(profiles) {
  openModal({
    eyebrow: "SUPABASE CLOUD",
    title: "Choose your Cloudless ID.",
    intro: "Each ID has its own encrypted contacts and chat history. Create more IDs or unlock one already synced to your account.",
    buttons: [
      {
        label: "Create a new ID",
        primary: true,
        action: () => openNewCloudProfileModal()
      },
      {
        label: "Sign out",
        action: async () => {
          const { error } = await state.cloudClient.auth.signOut();
          if (error) showModalError(`Could not sign out: ${error.message}`);
        }
      }
    ]
  });
  const body = $("#modal-body");
  if (!profiles.length) {
    const message = document.createElement("p");
    message.textContent = "No Cloudless IDs are linked to this email yet. Create your first ID to start syncing.";
    body.append(message);
    return;
  }
  for (const profile of profiles) {
    const button = document.createElement("button");
    button.className = "vault-option button button-outline";
    button.type = "button";
    button.textContent = `${profile.label} · ${profile.device_id}`;
    button.addEventListener("click", () => openUnlockCloudProfile(profile));
    body.append(button);
  }
}

function openUnlockCloudProfile(profile) {
  openModal({
    eyebrow: "UNLOCK CLOUD PROFILE",
    title: profile.label,
    intro: `Enter this ID's recovery passphrase to decrypt and sync its chat history. ID: ${profile.device_id}`,
    fields: [{
      id: "cloud-passphrase",
      label: "Recovery passphrase",
      type: "password",
      placeholder: "Your cloud encryption passphrase"
    }],
    rememberDevice: true,
    buttons: [
      { label: "Back", action: () => beginCloudWorkspace() },
      {
        label: "Unlock and sync",
        primary: true,
        action: async () => {
          try {
            const passphrase = $("#cloud-passphrase").value;
            if (!passphrase) throw new Error("Enter the recovery passphrase for this ID.");
            const rememberDevice = $("#remember-device").checked;
            const key = await deriveCloudKey(passphrase, fromBase64(profile.salt));
            const data = await decryptCloudData(profile, key);
            await activateCloudProfile(profile, key, data, rememberDevice);
            closeModal();
          } catch (error) {
            showModalError(error.name === "OperationError"
              ? "That passphrase did not unlock this profile."
              : error.message);
          }
        }
      }
    ]
  });
}

function openNewCloudProfileModal() {
  openModal({
    eyebrow: "CREATE CLOUD ID",
    title: "Make a new Cloudless ID.",
    intro: "This creates a separate identity and encrypted cloud history. Keep the recovery passphrase safe; it cannot be reset by email.",
    fields: [
      { id: "cloud-profile-name", label: "Profile name", placeholder: "Personal, work, or a nickname", maxLength: 60 },
      { id: "cloud-passphrase", label: "Recovery passphrase", type: "password", placeholder: "At least 12 characters" },
      { id: "cloud-passphrase-confirm", label: "Confirm passphrase", type: "password", placeholder: "Enter it again" }
    ],
    rememberDevice: true,
    buttons: [
      { label: "Back", action: () => beginCloudWorkspace() },
      {
        label: "Create and sync",
        primary: true,
        action: async () => {
          const name = $("#cloud-profile-name").value.trim();
          const passphrase = $("#cloud-passphrase").value;
          if (!name) {
            showModalError("Enter a name for this ID.");
            return;
          }
          if (passphrase.length < 12) {
            showModalError("Use a recovery passphrase with at least 12 characters.");
            return;
          }
          if (passphrase !== $("#cloud-passphrase-confirm").value) {
            showModalError("The passphrases do not match.");
            return;
          }
          const rememberDevice = $("#remember-device").checked;
          closeModal();
          try {
            await createCloudProfile(name, passphrase, rememberDevice);
          } catch (error) {
            showToast(`Could not create the cloud profile: ${error.message}`);
            await loadCloudProfilePicker();
          }
        }
      }
    ]
  });
}

async function createCloudIdentity(name) {
  const identity = createIdentity();
  identity.profile.name = name;
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"]
  );
  identity.profile.publicKey = await crypto.subtle.exportKey("jwk", pair.publicKey);
  identity.profile.privateKey = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return identity;
}

async function createCloudProfile(name, passphrase, rememberDevice) {
  if (state.data) await persistData();
  await stopCloudContext();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  state.syncKey = await deriveCloudKey(passphrase, salt);
  state.data = { ...emptyData(), users: await createCloudIdentity(name) };
  state.cloudProfile = {
    device_id: state.data.users.profile.deviceId,
    label: name,
    salt: toBase64(salt),
    revision: 0
  };
  try {
    await persistData();
    await registerCloudDevice();
    await storeDeviceTrust(rememberDevice, state.cloudProfile.device_id, state.syncKey);
    await finishCloudProfileSetup();
  } catch (error) {
    state.data = null;
    state.syncKey = null;
    state.cloudProfile = null;
    throw error;
  }
}

async function activateCloudProfile(profile, key, data, rememberDevice) {
  if (state.data) await persistData();
  await stopCloudContext();
  state.data = data;
  state.syncKey = key;
  state.cloudProfile = { ...profile };
  state.cloudProfile.revision = Number(profile.revision) || 0;
  state.activeContactId = null;
  state.activeGroupId = null;
  state.cloudAttempts.clear();
  state.cloudMessagesInFlight.clear();
  const identity = state.data.users.profile;
  if (!identity.publicKey || !identity.privateKey) {
    const upgraded = await createCloudIdentity(identity.name || profile.label);
    upgraded.profile.deviceId = identity.deviceId;
    upgraded.profile.createdAt = identity.createdAt || nowIso();
    state.data.users = upgraded;
  }
  await registerCloudDevice();
  await persistData();
  await storeDeviceTrust(rememberDevice, profile.device_id, key);
  await finishCloudProfileSetup();
}

async function storeDeviceTrust(rememberDevice, deviceId, syncKey) {
  if (!state.accountUserId) return;
  try {
    if (rememberDevice) {
      await saveRememberedDeviceProfile(state.accountUserId, deviceId, syncKey);
    } else {
      await clearRememberedDeviceProfile(state.accountUserId);
    }
  } catch (error) {
    showToast("Could not update this device's remember preference: " + error.message);
  }
}

async function finishCloudProfileSetup() {
  document.body.classList.add("workspace-ready");
  applyTheme(state.data.settings.theme === "light" ? "light" : "dark");
  updateIdentityUI();
  renderAll();
  $("#relay-label").textContent = "Supabase · syncing";
  $("#relay-description").textContent =
    "Your encrypted profile, contacts, settings and chat history sync through Supabase. Message contents are encrypted before sending.";
  $("#storage-description").textContent = "Cloud sync is enabled. Your browser encrypts this profile before saving it in Supabase.";
  $("#storage-status").textContent = "Encrypted Supabase sync";
  $("#vault-label").textContent = state.cloudProfile.label;
  $("#storage-dot").classList.add("connected");
  $("#overview-storage-value").textContent = "Supabase";
  $("#vault-button-label").textContent = state.cloudProfile.label;
  $("#device-dot").classList.add("connected");
  setComposerEnabled(true);
  await subscribeToCloudProfile();
  await subscribeToPublicProfiles();
  refreshPublicProfiles().catch((error) => showToast(`Could not load public profiles: ${error.message}`));
  startPresence().catch((error) => showToast(`Could not start live presence: ${error.message}`));
  startPolling();
  if (state.roomCode || savedRoomCode()) {
    try {
      await joinRoom(state.roomCode || savedRoomCode());
    } catch (error) {
      reportCloudConnectionError(error);
    }
  }
  showToast(`Cloud sync is ready for ${state.cloudProfile.label}.`);
}

async function fetchCloudProfile(deviceId) {
  const { data, error } = await state.cloudClient
    .from("cloud_vaults")
    .select("device_id,label,salt,iv,ciphertext,revision,updated_at")
    .eq("device_id", deviceId)
    .single();
  if (error) throw new Error(`Could not refresh the cloud profile: ${error.message}`);
  return data;
}

async function saveCloudVault() {
  if (!state.cloudProfile || !state.syncKey || !state.data) {
    throw new Error("Unlock a Cloudless cloud profile before saving.");
  }
  const profile = state.cloudProfile;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const encrypted = await encryptCloudData(state.data, state.syncKey);
    const values = {
      user_id: state.accountUserId,
      device_id: profile.device_id,
      label: profile.label,
      salt: profile.salt,
      ...encrypted,
      revision: Number(profile.revision) + 1,
      updated_at: nowIso()
    };
    if (profile.revision === 0) {
      const { error } = await state.cloudClient.from("cloud_vaults").insert(values);
      if (!error) {
        profile.revision = values.revision;
        return;
      }
      if (error.code !== "23505") throw new Error(`Could not save encrypted chat history: ${error.message}`);
    } else {
      const { data, error } = await state.cloudClient
        .from("cloud_vaults")
        .update(values)
        .eq("user_id", state.accountUserId)
        .eq("device_id", profile.device_id)
        .eq("revision", profile.revision)
        .select("revision")
        .maybeSingle();
      if (error) throw new Error(`Could not sync encrypted chat history: ${error.message}`);
      if (data) {
        profile.revision = Number(data.revision);
        return;
      }
    }
    const remote = await fetchCloudProfile(profile.device_id);
    const remoteData = await decryptCloudData(remote, state.syncKey);
    state.data = mergeData(remoteData, state.data);
    profile.revision = Number(remote.revision);
  }
  throw new Error("Cloud profile changed on another device; sync again before editing.");
}

async function subscribeToCloudProfile() {
  if (state.profileChannel) {
    await state.cloudClient.removeChannel(state.profileChannel);
    state.profileChannel = null;
  }
  const deviceId = state.cloudProfile.device_id;
  const channel = state.cloudClient
    .channel(`cloud-vault:${deviceId}`)
    .on("postgres_changes", {
      event: "UPDATE",
      schema: "public",
      table: "cloud_vaults",
      filter: `device_id=eq.${deviceId}`
    }, ({ new: row }) => {
      receiveCloudVaultUpdate(row).catch((error) => showToast(`Cloud sync failed: ${error.message}`));
    })
    .subscribe();
  state.profileChannel = channel;
}

async function subscribeToPublicProfiles() {
  const identity = state.data && state.data.users && state.data.users.profile;
  if (!identity || !state.cloudClient) return;
  const activeGroup = state.data.groups.find((group) => group.id === state.activeGroupId);
  const deviceIds = [...new Set([identity.deviceId, state.activeContactId, ...(activeGroup ? activeGroup.memberIds : [])]
    .filter((deviceId) => typeof deviceId === "string" && deviceId))].sort();
  const subscriptionKey = deviceIds.join(",");
  if (state.publicProfileChannel && subscriptionKey === state.publicProfileSubscriptionKey) return;
  if (state.publicProfileChannel) {
    await state.cloudClient.removeChannel(state.publicProfileChannel);
    state.publicProfileChannel = null;
  }
  const channel = state.cloudClient.channel("public-cloudless-profiles");
  for (const deviceId of deviceIds) {
    channel.on("postgres_changes", {
      event: "*",
      schema: "public",
      table: "device_public_keys",
      filter: `device_id=eq.${deviceId}`
    }, ({ new: row }) => {
      if (!row || row.device_id !== deviceId) return;
      state.publicProfiles.set(deviceId, normalizePublicProfile(row));
      renderAll();
    });
  }
  channel.subscribe((status, error) => {
      if (["CHANNEL_ERROR", "TIMED_OUT", "CLOSED"].includes(status)) {
        showToast(`Public profile sync is unavailable: ${error && error.message || status}`);
      }
    });
  state.publicProfileChannel = channel;
  state.publicProfileSubscriptionKey = subscriptionKey;
}

async function refreshPublicProfiles(deviceIds = null) {
  if (!state.cloudClient || !state.data) return;
  const ids = [...new Set((deviceIds || conversationContacts().map((contact) => contact.deviceId))
    .filter((deviceId) => typeof deviceId === "string" && deviceId))];
  if (!ids.length) return;
  await subscribeToPublicProfiles();
  const { data, error } = await state.cloudClient
    .from("device_public_keys")
    .select("device_id,public_name,public_bio,avatar_data")
    .in("device_id", ids);
  if (error) throw new Error(`Could not load contact profiles: ${error.message}`);
  for (const deviceId of ids) state.publicProfiles.set(deviceId, null);
  for (const row of data || []) {
    state.publicProfiles.set(row.device_id, normalizePublicProfile(row));
  }
  renderAll();
}

async function receiveCloudVaultUpdate(row) {
  if (!row || !state.cloudProfile || row.device_id !== state.cloudProfile.device_id ||
      Number(row.revision) <= Number(state.cloudProfile.revision)) return;
  const remote = await decryptCloudData(row, state.syncKey);
  const merged = mergeData(remote, state.data);
  const changed = JSON.stringify(merged) !== JSON.stringify(remote);
  state.data = merged;
  state.cloudProfile.revision = Number(row.revision);
  applyTheme(state.data.settings.theme === "light" ? "light" : "dark");
  updateIdentityUI();
  renderAll();
  publishPresence().catch((error) => showToast("Could not update your live status: " + error.message));
  if (changed) await persistData();
}

async function loadCloudProfilePicker() {
  try {
    await beginCloudWorkspace();
  } catch (error) {
    showToast(`Could not load cloud IDs: ${error.message}`);
  }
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
      persistData().then(() => {
        renderAll();
        refreshPublicProfiles([contact.deviceId]).catch((error) =>
          showToast(`Could not load this contact's profile: ${error.message}`));
        showToast(`${contact.name} joined the room.`);
      }).catch((error) => {
        state.data.contacts = state.data.contacts.filter((item) => item.deviceId !== contact.deviceId);
        showToast(`Could not sync room peer: ${error.message}`);
      });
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
          if (state.roomChannel === channel) {
            state.roomChannel = null;
            publishPresence().catch((presenceError) =>
              showToast("Could not update your room presence: " + presenceError.message));
          }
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
  publishPresence().catch((error) => showToast("Could not update your room presence: " + error.message));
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

function openRoomModal(initialRoom = savedRoomCode()) {
  openModal({
    eyebrow: "LIVE DEMO",
    title: "Join a room.",
    intro: "After signing in, use the same room code as another Cloudless user to discover their ID. Room discovery is optional.",
    fields: [{
      id: "room-code-input",
      label: "Room code",
      placeholder: "For example, demo",
      value: initialRoom,
      maxLength: 40,
      hint: "Share this short code with the other browser."
    }],
    buttons: [
      { label: "Not now", action: closeModal },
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

function openModal({ eyebrow, title, intro, fields = [], buttons = [], rememberDevice = false }) {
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
  if (rememberDevice) {
    const option = document.createElement("label");
    option.className = "remember-device-option";
    const checkbox = document.createElement("input");
    checkbox.id = "remember-device";
    checkbox.type = "checkbox";
    checkbox.checked = true;
    const description = document.createElement("span");
    const title = document.createElement("strong");
    title.textContent = "Remember this device";
    const detail = document.createElement("small");
    detail.textContent = "Skip sign-in and passphrase next time on this browser. Sign out to forget it.";
    description.append(title, detail);
    option.append(checkbox, description);
    body.append(option);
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
  state.pendingGroupAvatarData = "";
}

function showModalError(message) {
  $("#modal-error").textContent = message;
  $("#modal-error").classList.remove("hidden");
}

function contactName(contact) {
  const savedName = contact.name && contact.name !== contact.deviceId ? contact.name : "";
  const publicProfile = state.publicProfiles.get(contact.deviceId);
  return savedName || publicProfile && publicProfile.name || contact.name || contact.deviceId;
}

function messagesFor(deviceId) {
  return state.data.messages
    .filter((message) =>
      !message.groupId &&
      message.kind !== "group_invite" &&
      (message.senderId === deviceId || message.recipientId === deviceId))
    .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
}

function lastMessageFor(deviceId) {
  return messagesFor(deviceId).at(-1);
}

function messagesForGroup(groupId) {
  const grouped = new Map();
  for (const message of state.data.messages) {
    if (message.groupId !== groupId || message.kind !== "group_message") continue;
    const key = message.groupMessageId || message.id;
    const records = grouped.get(key) || [];
    records.push(message);
    grouped.set(key, records);
  }
  const ownDeviceId = state.data.users.profile.deviceId;
  return [...grouped.values()].map((records) => {
    const message = { ...records[0] };
    if (message.senderId === ownDeviceId && records.length > 1) {
      message.status = records.every((record) => record.status === "sent") ? "sent" : "queued";
      message.deliveryStatus = records.every((record) => record.deliveryStatus === "delivered")
        ? "delivered"
        : "pending";
    }
    return message;
  }).sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
}

function lastMessageForGroup(groupId) {
  return messagesForGroup(groupId).at(-1);
}

function formatTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
}

function avatarLetter(name) {
  return (name || "?").trim().charAt(0).toUpperCase() || "?";
}

function conversationContacts() {
  if (!state.data) return [];
  const conversations = new Map(
    state.data.contacts
      .filter((contact) => contact && typeof contact.deviceId === "string")
      .map((contact) => [contact.deviceId, contact])
  );
  const ownDeviceId = state.data.users && state.data.users.profile.deviceId;
  for (const message of state.data.messages) {
    if (!message || typeof message !== "object" || message.groupId || message.kind === "group_invite") continue;
    const deviceId = message.senderId === ownDeviceId
      ? message.recipientId
      : message.recipientId === ownDeviceId
        ? message.senderId
        : "";
    if (deviceId && deviceId !== ownDeviceId && !conversations.has(deviceId)) {
      conversations.set(deviceId, {
        deviceId,
        name: deviceId,
        updatedAt: message.timestamp
      });
    }
  }
  return [...conversations.values()];
}

function displayMemberName(deviceId) {
  if (state.data && state.data.users.profile.deviceId === deviceId) return "You";
  const contact = state.data && state.data.contacts.find((item) => item.deviceId === deviceId);
  return contactName(contact || { deviceId, name: deviceId });
}

function conversationEntries() {
  if (!state.data) return [];
  const entries = [
    ...conversationContacts().map((contact) => ({ type: "direct", id: contact.deviceId, contact })),
    ...state.data.groups.map((group) => ({ type: "group", id: group.id, group }))
  ];
  return entries.sort((a, b) => {
    const aMessage = a.type === "group" ? lastMessageForGroup(a.id) : lastMessageFor(a.id);
    const bMessage = b.type === "group" ? lastMessageForGroup(b.id) : lastMessageFor(b.id);
    const aTime = aMessage && aMessage.timestamp || (a.type === "group" ? a.group.updatedAt : a.contact.updatedAt) || "";
    const bTime = bMessage && bMessage.timestamp || (b.type === "group" ? b.group.updatedAt : b.contact.updatedAt) || "";
    return Date.parse(bTime) - Date.parse(aTime);
  });
}

function renderConversations() {
  const list = $("#conversation-list");
  list.replaceChildren();
  const conversations = conversationEntries();
  $("#message-count").textContent = String(conversations.length);
  if (!conversations.length) {
    const empty = document.createElement("div");
    empty.className = "empty-list";
    empty.innerHTML = '<span class="empty-glyph">✳</span><strong>Your conversations will live here</strong><span>Add a contact to start a chat.</span><button class="text-button" data-action="add-contact">Add your first contact <span>→</span></button>';
    list.append(empty);
    return;
  }
  const query = $("#conversation-search").value.trim().toLowerCase();
  const filtered = conversations.filter((entry) => {
    const isGroup = entry.type === "group";
    const name = isGroup ? entry.group.name : contactName(entry.contact);
    const deviceIds = isGroup ? entry.group.memberIds : [entry.contact.deviceId];
    const messages = isGroup ? messagesForGroup(entry.id) : messagesFor(entry.id);
    const searchable = [
      name,
      ...deviceIds,
      ...(isGroup ? deviceIds.map(displayMemberName) : []),
      ...messages.map((message) => message.body || "")
    ].join("\n").toLowerCase();
    return searchable.includes(query);
  });
  for (const entry of filtered) {
    const isGroup = entry.type === "group";
    const name = isGroup ? entry.group.name : contactName(entry.contact);
    const message = isGroup ? lastMessageForGroup(entry.id) : lastMessageFor(entry.id);
    const button = document.createElement("button");
    button.className = `conversation-item${(isGroup
      ? state.activeGroupId === entry.id
      : state.activeContactId === entry.id) ? " selected" : ""}`;
    button.type = "button";
    const avatar = document.createElement("span");
    avatar.className = "avatar";
    const publicProfile = isGroup ? null : state.publicProfiles.get(entry.id);
    setAvatarElement(
      avatar,
      name,
      isGroup ? entry.group.avatarData : publicProfile && publicProfile.avatarData
    );
    const copy = document.createElement("span");
    copy.className = "conversation-copy";
    const top = document.createElement("span");
    top.className = "conversation-top";
    const title = document.createElement("strong");
    title.textContent = name;
    const time = document.createElement("time");
    time.textContent = message ? formatTime(message.timestamp) : "";
    top.append(title, time);
    copy.append(top);
    if (isGroup) {
      const members = document.createElement("span");
      members.className = "conversation-bio";
      members.textContent = `${entry.group.memberIds.length} members`;
      copy.append(members);
    } else if (publicProfile && publicProfile.bio) {
      const bio = document.createElement("span");
      bio.className = "conversation-bio";
      bio.textContent = publicProfile.bio;
      copy.append(bio);
    }
    if (!isGroup) copy.append(createPresenceIndicator(state.presenceById.get(entry.id)));
    const preview = document.createElement("span");
    preview.className = "conversation-preview";
    preview.textContent = message
      ? `${isGroup ? `${displayMemberName(message.senderId)}: ` : ""}${message.body}`
      : isGroup ? "Start a group conversation" : "Start a conversation";
    copy.append(preview);
    button.append(avatar, copy);
    button.addEventListener("click", () =>
      isGroup ? selectGroup(entry.id) : selectConversation(entry.id));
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
  const group = state.data && state.data.groups.find((item) => item.id === state.activeGroupId);
  if (state.activeGroupId && !group) state.activeGroupId = null;
  const contact = group
    ? null
    : conversationContacts().find((item) => item.deviceId === state.activeContactId);
  const active = !!group || !!contact;
  $("#chat-empty").classList.toggle("hidden", active);
  $("#chat-active").classList.toggle("hidden", !active);
  $("#contact-details").classList.toggle("hidden", !contact || !state.detailsOpen);
  $("#message-layout").classList.toggle("details-open", !!contact && state.detailsOpen);
  $("#chat-info").setAttribute("aria-expanded", String(!!contact && state.detailsOpen));
  $("#chat-info").setAttribute("aria-label", group ? "Group details" : "Contact details");
  $("#chat-empty-action").textContent = conversationEntries().length
    ? "Open a conversation"
    : "Add a contact";
  if (!active) {
    state.detailsOpen = false;
    $("#message-layout").classList.remove("details-open");
    setComposerEnabled(!!state.data);
    return;
  }
  if (group) {
    state.detailsOpen = false;
    setAvatarElement($("#chat-avatar"), group.name, group.avatarData);
    $("#chat-name").textContent = group.name;
    $("#chat-id").textContent = `${group.memberIds.length} members`;
  } else {
    const publicProfile = state.publicProfiles.get(contact.deviceId);
    setAvatarElement($("#chat-avatar"), contactName(contact), publicProfile && publicProfile.avatarData);
    $("#chat-name").textContent = contactName(contact);
    $("#chat-id").textContent = contact.deviceId;
    setAvatarElement($("#details-avatar"), contactName(contact), publicProfile && publicProfile.avatarData);
    $("#details-name").textContent = contactName(contact);
    $("#details-id").textContent = contact.deviceId;
    $("#details-bio").textContent = publicProfile && publicProfile.bio || "No bio shared.";
  }
  const list = $("#messages");
  const conversationKey = group ? `group:${group.id}` : `contact:${contact.deviceId}`;
  const conversationChanged = list.dataset.conversationKey !== conversationKey;
  const wasAtBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 80;
  const previousScrollTop = list.scrollTop;
  list.dataset.conversationKey = conversationKey;
  list.replaceChildren();
  const messages = group ? messagesForGroup(group.id) : messagesFor(contact.deviceId);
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
    if (group && !mine) {
      const author = document.createElement("span");
      author.className = "message-author";
      author.textContent = displayMemberName(message.senderId);
      const content = document.createElement("span");
      content.className = "message-text";
      content.textContent = message.body;
      bubble.append(author, content);
    } else {
      bubble.textContent = message.body;
    }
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
    const publicProfile = state.publicProfiles.get(contact.deviceId);
    setAvatarElement(avatar, contactName(contact), publicProfile && publicProfile.avatarData);
    const copy = document.createElement("div");
    copy.className = "contact-copy";
    const name = document.createElement("strong");
    name.textContent = contactName(contact);
    if (publicProfile && publicProfile.bio) {
      const bio = document.createElement("span");
      bio.className = "contact-bio";
      bio.textContent = publicProfile.bio;
      copy.append(name, bio);
    } else {
      copy.append(name);
    }
    copy.append(createPresenceIndicator(state.presenceById.get(contact.deviceId)));
    const id = document.createElement("span");
    id.className = "contact-id";
    id.textContent = contact.deviceId;
    copy.append(id);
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

function presenceLabel(presence) {
  if (!presence) return "Offline";
  if (presence.inRoom) return "In a Discovery Room";
  return presence.activity === "idle" ? "Idle" : "Online";
}

function createPresenceIndicator(presence) {
  const indicator = document.createElement("span");
  indicator.className = "contact-presence";
  const dot = document.createElement("span");
  const variant = !presence
    ? ""
    : presence.inRoom
      ? "in-room"
      : presence.activity === "idle"
        ? "idle"
        : "online";
  dot.className = "presence-dot" + (variant ? " " + variant : "");
  dot.setAttribute("aria-hidden", "true");
  const label = document.createElement("span");
  label.textContent = presenceLabel(presence);
  indicator.append(dot, label);
  if (presence && presence.statusText) {
    const status = document.createElement("span");
    status.className = "presence-custom";
    status.textContent = "· " + presence.statusText;
    indicator.append(status);
  }
  return indicator;
}

function renderPresenceDirectory() {
  const list = $("#presence-list");
  if (!list) return;
  list.replaceChildren();
  const ownDeviceId = state.data && state.data.users.profile.deviceId;
  const people = [...state.presenceById.values()]
    .filter((presence) => presence.deviceId !== ownDeviceId)
    .sort((a, b) => {
      const priority = (presence) => presence.inRoom ? 0 : presence.activity === "online" ? 1 : 2;
      return priority(a) - priority(b) || a.name.localeCompare(b.name);
    });
  $("#presence-count").textContent = String(people.length);
  if (!people.length) {
    const empty = document.createElement("div");
    empty.className = "empty-presence";
    empty.textContent = "No one is live right now. Invite someone with their Cloudless ID.";
    list.append(empty);
    return;
  }
  for (const presence of people) {
    const row = document.createElement("div");
    row.className = "presence-row";
    const copy = document.createElement("div");
    copy.className = "presence-copy";
    const name = document.createElement("strong");
    name.textContent = presence.name || presence.deviceId;
    const meta = document.createElement("span");
    meta.className = "presence-meta";
    const stateLabel = createPresenceIndicator(presence);
    stateLabel.className = "presence-state";
    meta.append(stateLabel);
    const id = document.createElement("span");
    id.textContent = presence.deviceId;
    meta.append(id);
    copy.append(name, meta);
    row.append(copy);
    list.append(row);
  }
}

function updateProfilePreview() {
  const profile = state.data && state.data.users && state.data.users.profile;
  if (!profile) {
    $("#profile-preview-name").textContent = "Sign in to edit your profile";
    $("#profile-preview-id").textContent = "Your Cloudless ID will appear here.";
    $("#profile-bio-count").textContent = String($("#profile-bio").value.length);
    setAvatarElement($("#profile-avatar-preview"), "?", "");
    $("#profile-avatar-clear").disabled = true;
    return;
  }
  const name = $("#profile-name").value.trim() || profile.name || "My Cloudless";
  $("#profile-preview-name").textContent = name;
  $("#profile-preview-id").textContent = profile.deviceId;
  $("#profile-bio-count").textContent = String($("#profile-bio").value.length);
  setAvatarElement($("#profile-avatar-preview"), name, state.pendingAvatarData);
  $("#profile-avatar-clear").disabled = !profile || !state.pendingAvatarData;
}

function renderProfileForm() {
  const profile = state.data && state.data.users && state.data.users.profile;
  const enabled = !!profile && !!state.syncKey && state.cloudEnabled;
  $("#profile-name").disabled = !enabled;
  $("#profile-bio").disabled = !enabled;
  $("#profile-status").disabled = !enabled;
  $("#profile-avatar-select").disabled = !enabled;
  $("#profile-save").disabled = !enabled;
  if (!profile) {
    state.pendingAvatarData = "";
    $("#profile-name").value = "";
    $("#profile-bio").value = "";
    $("#profile-status").value = "";
    $("#profile-preview-name").textContent = "Sign in to edit your profile";
    $("#profile-preview-id").textContent = "Your Cloudless ID will appear here.";
  } else {
    $("#profile-name").value = profile.name || "";
    $("#profile-bio").value = profile.bio || "";
    $("#profile-status").value = profile.statusText || "";
    state.pendingAvatarData = profile.avatarData || "";
  }
  updateProfilePreview();
}

async function encodeProfileAvatar(file) {
  if (!file || !["image/jpeg", "image/png", "image/webp"].includes(file.type)) {
    throw new Error("Choose a JPEG, PNG, or WebP image.");
  }
  if (file.size > 5 * 1024 * 1024) throw new Error("Choose an image smaller than 5 MB.");
  if (typeof createImageBitmap !== "function") {
    throw new Error("This browser cannot resize profile images.");
  }
  const bitmap = await createImageBitmap(file);
  try {
    const canvas = document.createElement("canvas");
    const context = canvas.getContext("2d");
    if (!context) throw new Error("Could not prepare the profile image.");
    for (const [size, quality] of [[320, 0.82], [256, 0.76], [192, 0.68]]) {
      const scale = Math.min(1, size / Math.max(bitmap.width, bitmap.height));
      canvas.width = Math.max(1, Math.round(bitmap.width * scale));
      canvas.height = Math.max(1, Math.round(bitmap.height * scale));
      context.clearRect(0, 0, canvas.width, canvas.height);
      context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      const avatarData = canvas.toDataURL("image/jpeg", quality);
      if (avatarData.length <= MAX_AVATAR_DATA_LENGTH) return avatarData;
    }
    throw new Error("This image is too detailed to fit the profile size limit.");
  } finally {
    bitmap.close();
  }
}

async function handleProfileAvatarChange(event) {
  const file = event.target.files[0];
  if (!file) return;
  try {
    state.pendingAvatarData = await encodeProfileAvatar(file);
    updateProfilePreview();
  } catch (error) {
    showToast(`Could not use that avatar: ${error.message}`);
  } finally {
    event.target.value = "";
  }
}

async function saveProfile(event) {
  event.preventDefault();
  const profile = state.data && state.data.users && state.data.users.profile;
  if (!profile) return;
  const name = $("#profile-name").value.trim();
  const bio = $("#profile-bio").value.trim();
  const statusText = $("#profile-status").value.trim();
  if (!name) {
    showToast("Enter a display name.");
    $("#profile-name").focus();
    return;
  }
  if (bio.length > MAX_PROFILE_BIO_LENGTH) {
    showToast(`Your bio must be ${MAX_PROFILE_BIO_LENGTH} characters or fewer.`);
    return;
  }
  if (statusText.length > MAX_PROFILE_STATUS_LENGTH) {
    showToast("Your status must be " + MAX_PROFILE_STATUS_LENGTH + " characters or fewer.");
    return;
  }
  const previous = {
    name: profile.name,
    bio: profile.bio,
    statusText: profile.statusText,
    avatarData: profile.avatarData,
    updatedAt: profile.updatedAt
  };
  profile.name = name;
  profile.bio = bio;
  profile.statusText = statusText;
  profile.avatarData = state.pendingAvatarData;
  profile.updatedAt = nowIso();
  let vaultSaved = false;
  try {
    await persistData();
    vaultSaved = true;
    await registerCloudDevice();
    updateIdentityUI();
    renderAll();
    publishPresence().catch((error) => showToast("Could not update your live status: " + error.message));
    showToast("Your profile is saved and shared.");
  } catch (error) {
    if (!vaultSaved) Object.assign(profile, previous);
    updateIdentityUI();
    showToast(vaultSaved
      ? `Your encrypted profile was saved, but publishing it failed: ${error.message}`
      : `Could not save your profile: ${error.message}`);
  }
}

function renderAll() {
  renderConversations();
  renderChat();
  renderContacts();
  renderPresenceDirectory();
  $("#overview-contact-count").textContent = String(state.data ? state.data.contacts.length : 0);
  const logicalMessages = new Set((state.data ? state.data.messages : [])
    .filter((message) => message && message.kind !== "group_invite")
    .map((message) => message.groupId
      ? `group:${message.groupId}:${message.groupMessageId || message.id}`
      : `direct:${message.id}`));
  $("#overview-message-count").textContent = String(logicalMessages.size);
}

function selectConversation(deviceId) {
  state.activeContactId = deviceId;
  state.activeGroupId = null;
  state.detailsOpen = false;
  renderConversations();
  renderChat();
  $("#message-input").focus();
  if (!state.publicProfiles.has(deviceId)) {
    refreshPublicProfiles([deviceId]).catch((error) =>
      showToast(`Could not load this contact's profile: ${error.message}`));
  }
}

function selectGroup(groupId) {
  const group = state.data && state.data.groups.find((item) => item.id === groupId);
  if (!group) return;
  state.activeGroupId = groupId;
  state.activeContactId = null;
  state.detailsOpen = false;
  renderConversations();
  renderChat();
  $("#message-input").focus();
  refreshPublicProfiles(group.memberIds.filter((deviceId) => deviceId !== state.data.users.profile.deviceId))
    .catch((error) => showToast(`Could not load group member profiles: ${error.message}`));
}

function openGroupDetailsModal(group) {
  openModal({
    eyebrow: "GROUP CHAT",
    title: group.name,
    intro: `Fixed membership · ${group.memberIds.length} members`,
    buttons: [{ label: "Done", primary: true, action: closeModal }]
  });
  const avatar = document.createElement("div");
  avatar.className = "avatar details-avatar";
  setAvatarElement(avatar, group.name, group.avatarData);
  $("#modal-body").append(avatar);
  const members = document.createElement("div");
  members.className = "group-member-picker";
  const heading = document.createElement("strong");
  heading.textContent = "Members";
  members.append(heading);
  for (const deviceId of group.memberIds) {
    const row = document.createElement("div");
    row.className = "group-member-option";
    const copy = document.createElement("span");
    const name = document.createElement("strong");
    name.textContent = displayMemberName(deviceId);
    const id = document.createElement("small");
    id.textContent = deviceId;
    copy.append(name, id);
    row.append(copy);
    members.append(row);
  }
  $("#modal-body").append(members);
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
    intro: "Their public profile is visible to signed-in Cloudless users. Your saved name and chat history stay private.",
    buttons: [
      { label: "Done", action: closeModal },
      { label: "Edit saved name", primary: true, action: () => openEditContactModal(contact.deviceId) }
    ]
  });
  const publicProfile = state.publicProfiles.get(contact.deviceId);
  const avatar = document.createElement("div");
  avatar.className = "avatar details-avatar";
  setAvatarElement(avatar, contactName(contact), publicProfile && publicProfile.avatarData);
  $("#modal-body").append(avatar);
  const bio = document.createElement("p");
  bio.className = "profile-modal-bio";
  bio.textContent = publicProfile && publicProfile.bio || "No bio shared.";
  $("#modal-body").append(bio);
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

function updateGroupAvatarPreview() {
  const preview = $("#group-avatar-preview");
  if (!preview) return;
  setAvatarElement(preview, $("#group-name-input").value.trim() || "Group", state.pendingGroupAvatarData);
}

async function handleGroupAvatarChange(event) {
  const file = event.target.files[0];
  if (!file) return;
  try {
    state.pendingGroupAvatarData = await encodeProfileAvatar(file);
    updateGroupAvatarPreview();
  } catch (error) {
    showModalError(`Could not use that group avatar: ${error.message}`);
  } finally {
    event.target.value = "";
  }
}

function openCreateGroupModal() {
  if (!state.data || !state.syncKey) {
    showToast("Sign in and unlock a Cloudless ID first.");
    return;
  }
  const contacts = state.data.contacts.filter((contact) =>
    contact && isValidDeviceId(contact.deviceId) &&
    contact.deviceId !== state.data.users.profile.deviceId);
  if (contacts.length < 2) {
    showToast("Add at least two contacts before creating a group.");
    return;
  }
  state.pendingGroupAvatarData = "";
  openModal({
    eyebrow: "YOUR GROUP",
    title: "Create a group chat.",
    intro: `Choose at least two contacts. Group membership is fixed after creation, with up to ${MAX_GROUP_MEMBERS} people total.`,
    fields: [{
      id: "group-name-input",
      label: "Group name",
      placeholder: "A name for this group",
      maxLength: 60
    }],
    buttons: [
      { label: "Cancel", action: closeModal },
      { label: "Create group", primary: true, action: saveGroupFromModal }
    ]
  });

  const avatarField = document.createElement("div");
  avatarField.className = "form-field";
  const avatarLabel = document.createElement("span");
  avatarLabel.className = "group-picker-label";
  avatarLabel.textContent = "Group avatar (optional)";
  const avatarPicker = document.createElement("div");
  avatarPicker.className = "group-avatar-picker";
  const preview = document.createElement("span");
  preview.id = "group-avatar-preview";
  preview.className = "avatar group-avatar-preview";
  setAvatarElement(preview, "Group");
  const file = document.createElement("input");
  file.id = "group-avatar-file";
  file.className = "hidden";
  file.type = "file";
  file.accept = "image/jpeg,image/png,image/webp";
  file.addEventListener("change", handleGroupAvatarChange);
  const selectAvatar = document.createElement("button");
  selectAvatar.className = "button button-outline";
  selectAvatar.type = "button";
  selectAvatar.textContent = "Choose image";
  selectAvatar.addEventListener("click", () => file.click());
  const clearAvatar = document.createElement("button");
  clearAvatar.className = "text-button";
  clearAvatar.type = "button";
  clearAvatar.textContent = "Remove";
  clearAvatar.addEventListener("click", () => {
    state.pendingGroupAvatarData = "";
    updateGroupAvatarPreview();
  });
  avatarPicker.append(preview, selectAvatar, clearAvatar, file);
  avatarField.append(avatarLabel, avatarPicker);
  $("#modal-body").append(avatarField);

  const memberField = document.createElement("fieldset");
  memberField.className = "group-member-picker";
  const legend = document.createElement("legend");
  legend.textContent = `Select members (2–${MAX_GROUP_MEMBERS - 1})`;
  memberField.append(legend);
  contacts.forEach((contact, index) => {
    const label = document.createElement("label");
    label.className = "group-member-option";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.name = "group-member";
    checkbox.value = contact.deviceId;
    checkbox.addEventListener("change", () => {
      const selected = memberField.querySelectorAll('input[name="group-member"]:checked').length;
      if (selected > MAX_GROUP_MEMBERS - 1) {
        checkbox.checked = false;
        showModalError(`A group can have at most ${MAX_GROUP_MEMBERS} members, including you.`);
      }
    });
    const copy = document.createElement("span");
    const name = document.createElement("strong");
    name.textContent = contactName(contact);
    const id = document.createElement("small");
    id.textContent = contact.deviceId;
    copy.append(name, id);
    label.append(checkbox, copy);
    label.htmlFor = `group-member-${index}`;
    checkbox.id = label.htmlFor;
    memberField.append(label);
  });
  $("#modal-body").append(memberField);
  $("#group-name-input").addEventListener("input", updateGroupAvatarPreview);
}

async function saveGroupFromModal() {
  if (!state.data || !state.syncKey) {
    showModalError("Unlock your Cloudless ID before creating a group.");
    return;
  }
  const name = $("#group-name-input").value.trim();
  const selectedIds = [...$("#modal-body").querySelectorAll('input[name="group-member"]:checked')]
    .map((input) => input.value);
  const ownDeviceId = state.data.users.profile.deviceId;
  const memberIds = [...new Set([ownDeviceId, ...selectedIds])];
  if (!name) {
    showModalError("Enter a group name.");
    return;
  }
  if (memberIds.length < 3) {
    showModalError("Select at least two contacts so the group has three or more members.");
    return;
  }
  if (memberIds.length > MAX_GROUP_MEMBERS || memberIds.some((id) => !isValidDeviceId(id))) {
    showModalError(`A group must have valid Cloudless IDs and no more than ${MAX_GROUP_MEMBERS} members.`);
    return;
  }
  try {
    const recipientIds = memberIds.filter((id) => id !== ownDeviceId);
    const keys = await fetchRecipientPublicKeys(recipientIds);
    const createdAt = nowIso();
    const group = {
      id: newId(),
      name: name.slice(0, 60),
      avatarData: state.pendingGroupAvatarData,
      memberIds,
      createdBy: ownDeviceId,
      createdAt,
      updatedAt: createdAt
    };
    const invitation = `${GROUP_PACKET_PREFIX}${JSON.stringify({
      protocol: GROUP_PROTOCOL,
      type: "group_invite",
      group
    })}`;
    const outboxRecords = await Promise.all(recipientIds.map(async (recipientId) => {
      const packet = createMessagePacket({ deviceId: recipientId }, invitation);
      packet.body = await encryptMessageForDevice(packet, keys.get(recipientId));
      if (packet.body.length > MAX_MESSAGE_PACKET_LENGTH) {
        throw new Error("The encrypted group invitation exceeds the delivery size limit.");
      }
      return {
        id: packet.id,
        senderId: packet.senderId,
        recipientId: packet.recipientId,
        timestamp: packet.timestamp,
        updatedAt: packet.timestamp,
        body: "[Group invitation]",
        kind: "group_invite",
        groupId: group.id,
        status: "queued",
        deliveryStatus: "pending",
        packet
      };
    }));

    const previousGroups = state.data.groups;
    const previousMessages = state.data.messages;
    state.data.groups = [...previousGroups, group];
    state.data.messages = [...previousMessages, ...outboxRecords];
    try {
      await persistData();
    } catch (error) {
      state.data.groups = previousGroups;
      state.data.messages = previousMessages;
      throw error;
    }
    closeModal();
    selectGroup(group.id);
    renderAll();
    showToast("Group created. Encrypted invitations are being delivered.");
    await flushOutbox();
  } catch (error) {
    showModalError(`Could not create the group: ${error.message}`);
  }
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
        hint: "This name is encrypted and synced with your cloud profile."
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
  const previousContacts = state.data ? [...state.data.contacts] : [];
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
    refreshPublicProfiles([id]).catch((error) =>
      showToast(`Could not load this contact's profile: ${error.message}`));
    showToast("Contact added.");
  } catch (error) {
    if (state.data) state.data.contacts = previousContacts;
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
  const contact = conversationContacts().find((item) => item.deviceId === state.activeContactId);
  const group = state.data && state.data.groups.find((item) => item.id === state.activeGroupId);
  if (!body || (!contact && !group) || !state.data) return;
  if (body.length > MAX_MESSAGE_LENGTH) {
    showToast(`Messages are limited to ${MAX_MESSAGE_LENGTH} characters.`);
    return;
  }
  try {
    if (group) {
      await sendGroupMessage(group, body);
      return;
    }
    const packet = createMessagePacket(contact, body);
    packet.body = await encryptMessageForDevice(packet);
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
    try {
      await persistData();
    } catch (error) {
      state.data.messages = state.data.messages.filter((message) => message.id !== record.id);
      $("#message-input").value = body;
      throw error;
    }
    renderAll();
    await flushOutbox();
  } catch (error) {
    showToast(`Could not save message: ${error.message}`);
  }
}

async function sendGroupMessage(group, body) {
  const ownDeviceId = state.data.users.profile.deviceId;
  const recipientIds = group.memberIds.filter((deviceId) => deviceId !== ownDeviceId);
  if (recipientIds.length < 2) throw new Error("This group no longer has enough members.");
  const keys = await fetchRecipientPublicKeys(recipientIds);
  const groupMessageId = newId();
  const timestamp = nowIso();
  const payload = `${GROUP_PACKET_PREFIX}${JSON.stringify({
    protocol: GROUP_PROTOCOL,
    type: "group_message",
    groupId: group.id,
    groupMessageId,
    senderId: ownDeviceId,
    timestamp,
    body
  })}`;
  const outboxRecords = await Promise.all(recipientIds.map(async (recipientId) => {
    const packet = createMessagePacket({ deviceId: recipientId }, payload);
    packet.timestamp = timestamp;
    packet.body = await encryptMessageForDevice(packet, keys.get(recipientId));
    if (packet.body.length > MAX_MESSAGE_PACKET_LENGTH) {
      throw new Error("The encrypted group message exceeds the delivery size limit.");
    }
    return {
      id: packet.id,
      senderId: packet.senderId,
      recipientId: packet.recipientId,
      timestamp,
      updatedAt: timestamp,
      body,
      kind: "group_message",
      groupId: group.id,
      groupMessageId,
      status: "queued",
      deliveryStatus: "pending",
      packet
    };
  }));
  const previousMessages = state.data.messages;
  const previousUpdatedAt = group.updatedAt;
  state.data.messages = [...previousMessages, ...outboxRecords];
  group.updatedAt = timestamp;
  $("#message-input").value = "";
  try {
    await persistData();
  } catch (error) {
    state.data.messages = previousMessages;
    group.updatedAt = previousUpdatedAt;
    $("#message-input").value = body;
    throw error;
  }
  renderAll();
  await flushOutbox();
}

async function flushOutbox() {
  if (!state.data || !state.cloudProfile || !state.cloudClient || !navigator.onLine) return;
  const pending = state.data.messages.filter((message) => message.packet && (
    (message.status === "queued" || message.deliveryStatus === "pending") &&
    message.deliveryStatus !== "delivered"
  ));
  const now = Date.now();
  const ready = pending.filter((message) => now - (state.cloudAttempts.get(message.id) || 0) >= 15000);
  for (let offset = 0; offset < ready.length; offset += 10) {
    const batch = ready.slice(offset, offset + 10);
    const previous = batch.map((message) => ({
      message,
      status: message.status,
      updatedAt: message.updatedAt
    }));
    batch.forEach((message) => state.cloudAttempts.set(message.id, now));
    try {
      await Promise.all(batch.map(async (message) => {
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
      }));
      const sentAt = nowIso();
      batch.forEach((message) => {
        message.status = "sent";
        message.updatedAt = sentAt;
      });
      try {
        await persistData();
      } catch (error) {
        previous.forEach((item) => {
          if (item.message.deliveryStatus !== "delivered") {
            item.message.status = item.status;
            item.message.updatedAt = item.updatedAt;
          }
        });
        throw error;
      }
      renderAll();
    } catch (error) {
      previous.forEach((item) => {
        if (item.message.deliveryStatus !== "delivered") {
          item.message.status = item.status;
          item.message.updatedAt = item.updatedAt;
        }
      });
      if (/socket closed:\s*1006|abnormal closure|status:\s*CLOSED|status:\s*TIMED_OUT/i.test(error.message)) {
        reportCloudConnectionError(error);
      } else {
        showToast(`Supabase message delivery failed: ${error.message}`);
      }
    }
  }
  await receiveQueuedCloudMessages();
}

async function registerCloudDevice() {
  const identity = state.data.users.profile;
  const { error: profileError } = await state.cloudClient.from("device_profiles").upsert({
    user_id: state.accountUserId,
    device_id: identity.deviceId
  }, { onConflict: "device_id" });
  if (profileError) throw new Error(`Could not register this Cloudless ID: ${profileError.message}`);
  const { error: keyError } = await state.cloudClient.from("device_public_keys").upsert({
    device_id: identity.deviceId,
    public_key: identity.publicKey,
    public_name: identity.name || identity.deviceId,
    public_bio: identity.bio || "",
    avatar_data: identity.avatarData || null,
    updated_at: nowIso()
  }, { onConflict: "device_id" });
  if (keyError) throw new Error(`Could not publish the ID's encryption key: ${keyError.message}`);
  state.publicProfiles.set(identity.deviceId, normalizePublicProfile({
    public_name: identity.name,
    public_bio: identity.bio,
    avatar_data: identity.avatarData
  }));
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
    try {
      if (await receiveCloudMessage(packet)) acknowledged.push(packet.id);
    } catch (error) {
      showToast(`Could not save an encrypted message: ${error.message}`);
    }
  }
  await acknowledgeQueuedCloudMessages(acknowledged);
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

async function receiveGroupPacket(packet, payload) {
  const ownDeviceId = state.data.users.profile.deviceId;
  if (!payload || payload.protocol !== GROUP_PROTOCOL) {
    throw new Error("The encrypted group packet is invalid.");
  }
  if (payload.type === "group_invite") {
    const incoming = payload.group;
    if (
      !incoming ||
      typeof incoming.id !== "string" ||
      !/^[0-9a-f-]{36}$/i.test(incoming.id) ||
      typeof incoming.name !== "string" ||
      !incoming.name.trim() ||
      incoming.name.length > 60 ||
      (incoming.avatarData !== "" && !isValidAvatarData(incoming.avatarData)) ||
      !Array.isArray(incoming.memberIds) ||
      incoming.memberIds.length < 3 ||
      incoming.memberIds.length > MAX_GROUP_MEMBERS ||
      incoming.memberIds.some((deviceId) => !isValidDeviceId(deviceId)) ||
      new Set(incoming.memberIds).size !== incoming.memberIds.length ||
      incoming.createdBy !== packet.senderId ||
      !incoming.memberIds.includes(packet.senderId) ||
      !incoming.memberIds.includes(ownDeviceId) ||
      !Number.isFinite(Date.parse(incoming.createdAt))
    ) {
      throw new Error("The group invitation has invalid group details.");
    }
    const existing = state.data.groups.find((group) => group.id === incoming.id);
    if (existing) {
      const sameMembers = [...existing.memberIds].sort().join(",") ===
        [...incoming.memberIds].sort().join(",");
      if (!sameMembers || existing.createdBy !== incoming.createdBy ||
          existing.name !== incoming.name || existing.avatarData !== incoming.avatarData) {
        throw new Error("This group ID conflicts with a group already in your cloud profile.");
      }
      await sendCloudAcknowledgement(packet);
      return true;
    }
    const group = {
      id: incoming.id,
      name: incoming.name.trim(),
      avatarData: incoming.avatarData || "",
      memberIds: [...incoming.memberIds],
      createdBy: incoming.createdBy,
      createdAt: incoming.createdAt,
      updatedAt: Number.isFinite(Date.parse(incoming.updatedAt)) ? incoming.updatedAt : incoming.createdAt
    };
    const previousGroups = state.data.groups;
    state.data.groups = [...previousGroups, group];
    try {
      await persistData();
    } catch (error) {
      state.data.groups = previousGroups;
      throw error;
    }
    renderAll();
    refreshPublicProfiles(group.memberIds.filter((deviceId) => deviceId !== ownDeviceId))
      .catch((error) => showToast(`Could not load group member profiles: ${error.message}`));
    showToast(`Group invitation received: ${group.name}.`);
    await sendCloudAcknowledgement(packet);
    return true;
  }

  if (payload.type !== "group_message") {
    throw new Error("The encrypted group packet type is not supported.");
  }
  const group = state.data.groups.find((item) => item.id === payload.groupId);
  if (
    !group ||
    payload.senderId !== packet.senderId ||
    !group.memberIds.includes(packet.senderId) ||
    !group.memberIds.includes(ownDeviceId) ||
    typeof payload.groupMessageId !== "string" ||
    !/^[0-9a-f-]{36}$/i.test(payload.groupMessageId) ||
    typeof payload.body !== "string" ||
    !payload.body.trim() ||
    payload.body.length > MAX_MESSAGE_LENGTH ||
    !Number.isFinite(Date.parse(payload.timestamp)) ||
    Date.parse(payload.timestamp) !== Date.parse(packet.timestamp)
  ) {
    throw new Error("The encrypted group message is invalid or not addressed to a known group.");
  }
  const alreadySaved = state.data.messages.some((message) =>
    message && message.groupId === group.id &&
    message.groupMessageId === payload.groupMessageId);
  if (alreadySaved) {
    await sendCloudAcknowledgement(packet);
    return true;
  }
  const record = {
    id: packet.id,
    senderId: packet.senderId,
    recipientId: ownDeviceId,
    timestamp: payload.timestamp,
    body: payload.body,
    kind: "group_message",
    groupId: group.id,
    groupMessageId: payload.groupMessageId,
    status: "received",
    updatedAt: nowIso()
  };
  const previousMessages = state.data.messages;
  const previousUpdatedAt = group.updatedAt;
  state.data.messages = [...previousMessages, record];
  if (Date.parse(payload.timestamp) > Date.parse(group.updatedAt || "")) {
    group.updatedAt = payload.timestamp;
  }
  try {
    await persistData();
  } catch (error) {
    state.data.messages = previousMessages;
    group.updatedAt = previousUpdatedAt;
    throw error;
  }
  renderAll();
  showToast("New encrypted group message received and synced.");
  await sendCloudAcknowledgement(packet);
  return true;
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
    packet.body.length > MAX_MESSAGE_PACKET_LENGTH ||
    !Number.isFinite(Date.parse(packet.timestamp))
  ) {
    showToast("A Supabase message was invalid and was discarded.");
    return false;
  }

  if (state.cloudMessagesInFlight.has(packet.id)) return false;
  state.cloudMessagesInFlight.add(packet.id);
  try {
    const alreadySaved = state.data.messages.some((message) => message.id === packet.id);
    if (alreadySaved) {
      await sendCloudAcknowledgement(packet);
      return true;
    }
    const body = await decryptMessageFromDevice(packet);
    if (body.startsWith(GROUP_PACKET_PREFIX)) {
      let payload;
      try {
        payload = JSON.parse(body.slice(GROUP_PACKET_PREFIX.length));
      } catch {
        throw new Error("The encrypted group packet is malformed.");
      }
      return await receiveGroupPacket(packet, payload);
    }
    if (!body.trim() || body.length > MAX_MESSAGE_LENGTH) {
      throw new Error("The decrypted message is empty or exceeds the size limit.");
    }
    const addedContact = !state.data.contacts.some((contact) => contact.deviceId === packet.senderId);
    if (addedContact) {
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
    try {
      await persistData();
    } catch (error) {
      state.data.messages = state.data.messages.filter((message) => message.id !== packet.id);
      if (addedContact) {
        state.data.contacts = state.data.contacts.filter((contact) => contact.deviceId !== packet.senderId);
      }
      throw error;
    }
    renderAll();
    refreshPublicProfiles([packet.senderId]).catch((error) =>
      showToast(`Could not load this contact's profile: ${error.message}`));
    showToast("New encrypted message received and synced.");
    await sendCloudAcknowledgement(packet);
    return true;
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
  const previousStatus = message.status;
  const previousDeliveryStatus = message.deliveryStatus;
  const previousUpdatedAt = message.updatedAt;
  message.status = "sent";
  message.deliveryStatus = "delivered";
  message.updatedAt = nowIso();
  state.cloudAttempts.delete(message.id);
  try {
    await persistData();
  } catch (error) {
    message.status = previousStatus;
    message.deliveryStatus = previousDeliveryStatus;
    message.updatedAt = previousUpdatedAt;
    throw error;
  }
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
  if (state.cloudEnabled && state.cloudProfile) {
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
  }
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
  if (event.target.closest("#connect-vault") || event.target.closest("#settings-connect")) {
    loadCloudProfilePicker();
  }
  if (event.target.closest("#join-room")) openRoomModal(savedRoomCode());
  if (event.target.closest("#create-group")) openCreateGroupModal();
  if (event.target.closest("#new-message")) {
    const conversations = conversationEntries();
    if (!state.data || !conversations.length) {
      if (!state.data) showToast("Sign in and unlock a Cloudless ID first.");
      else openAddContactModal();
      return;
    }
    switchView("messages");
    if (!state.activeContactId && !state.activeGroupId) {
      const first = conversations[0];
      if (first.type === "group") selectGroup(first.id);
      else selectConversation(first.id);
    }
    $("#message-input").focus();
  }
  if (event.target.closest("#chat-empty-action")) {
    const first = conversationEntries()[0];
    if (first && first.type === "group") selectGroup(first.id);
    else if (first) selectConversation(first.id);
    else openAddContactModal();
  }
  if (event.target.closest("#profile-avatar-select")) $("#profile-avatar-file").click();
  if (event.target.closest("#profile-avatar-clear")) {
    state.pendingAvatarData = "";
    updateProfilePreview();
  }
  if (event.target.closest("#add-contact") || event.target.closest('[data-action="add-contact"]')) openAddContactModal();
  if (event.target.closest("#modal-close")) closeModal();
  if (event.target.closest("#copy-device-id")) copyDeviceId();
  if (event.target.closest("#new-device-id")) openNewIdentityModal();
  if (event.target.closest("#chat-info")) {
    if (state.activeGroupId) {
      const group = state.data && state.data.groups.find((item) => item.id === state.activeGroupId);
      if (group) openGroupDetailsModal(group);
    } else if (state.activeContactId) {
      const contact = conversationContacts().find((item) => item.deviceId === state.activeContactId);
      if (contact && window.matchMedia("(max-width: 1200px)").matches) {
        openContactDetailsModal(contact);
      } else if (contact) {
        state.detailsOpen = !state.detailsOpen;
        renderChat();
        $("#chat-info").setAttribute("aria-expanded", String(state.detailsOpen));
      }
    }
  }
  if (event.target.closest("#details-close")) closeContactDetails();
  if (event.target.closest("#details-edit-name") && state.activeContactId) {
    openEditContactModal(state.activeContactId);
  }
  if (event.target.closest("#search-toggle")) {
    const searchWrap = $("#search-wrap");
    const searchInput = $("#conversation-search");
    const opening = searchWrap.classList.contains("hidden");
    searchWrap.classList.toggle("hidden", !opening);
    $("#search-toggle").setAttribute("aria-expanded", String(opening));
    if (opening) {
      searchInput.focus();
    } else {
      searchInput.value = "";
      renderConversations();
    }
  }
}

async function initialize() {
  applyTheme("dark");
  document.addEventListener("click", handleClick);
  $("#landing-sign-in").addEventListener("click", () => openEmailSignInModal());
  $("#landing-sign-in-hero").addEventListener("click", () => openEmailSignInModal());
  document.addEventListener("pointerdown", notePresenceActivity, { passive: true });
  document.addEventListener("keydown", notePresenceActivity);
  $("#message-form").addEventListener("submit", sendMessage);
  $("#profile-form").addEventListener("submit", saveProfile);
  $("#profile-avatar-file").addEventListener("change", handleProfileAvatarChange);
  $("#profile-name").addEventListener("input", updateProfilePreview);
  $("#profile-bio").addEventListener("input", updateProfilePreview);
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
    setComposerEnabled(true);
    if (state.cloudEnabled && state.data) connectCloudTransport().catch(reportCloudConnectionError);
    notePresenceActivity();
    flushOutbox();
  });
  window.addEventListener("offline", () => {
    setComposerEnabled(false);
    $("#relay-label").textContent = "Supabase · offline";
  });
  $("#settings-device-id").textContent = "Sign in to load a Cloudless ID";
  setComposerEnabled(false);
  try {
    const hasSession = await configureCloudClient();
    if (hasSession) {
      const restored = await restoreRememberedWorkspace();
      if (!restored) await beginCloudWorkspace();
    }
  } catch (error) {
    state.cloudEnabled = false;
    state.cloudClient = null;
    $("#relay-label").textContent = "Supabase · unavailable";
    openModal({
      eyebrow: "CLOUD CONNECTION ERROR",
      title: "Supabase is unavailable.",
      intro: `Cloudless requires Supabase to save and sync chats. Check the Supabase URL, publishable key and network, then reload. ${error.message}`,
      buttons: [{ label: "Reload", primary: true, action: () => window.location.reload() }]
    });
  }
}

initialize();
