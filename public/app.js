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
  conversationFilter: "all",
  activeView: "messages",
  activeDrawer: null,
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
  cloudMessagesInFlight: new Set(),
  pendingGroupPackets: new Map(),
  pendingDeadDrop: null,
  gcLifeTimer: null,
  researchPosts: [],
  researchTag: "",
  flareChannel: null,
  flareMessageChannel: null,
  flares: [],
  sosPeers: new Map(),
  activeFlare: null,
  flareMessages: [],
  flareMessageIds: new Set(),
  expiringFlares: new Set(),
  flarePeerDeviceId: null
};

const $ = (selector) => document.querySelector(selector);
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function emptyData() {
  return {
    users: null,
    contacts: [],
    groups: [],
    messages: [],
    settings: { updatedAt: new Date(0).toISOString() }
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
      `Could not open trusted-device storage: ${request.error && request.error.message || "unknown error"}`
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
      reject(new Error(`Could not read trusted-device storage: ${request.error && request.error.message || "unknown error"}`));
    };
    transaction.oncomplete = () => {
      database.close();
      resolve(profile);
    };
    transaction.onerror = () => {
      database.close();
      reject(new Error(`Could not read trusted-device storage: ${transaction.error && transaction.error.message || "unknown error"}`));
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
      reject(new Error(`Could not remember this device: ${transaction.error && transaction.error.message || "unknown error"}`));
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
      reject(new Error(`Could not forget this device: ${transaction.error && transaction.error.message || "unknown error"}`));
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
  const settings = data && data.settings && typeof data.settings === "object"
    ? Object.fromEntries(Object.entries(data.settings).filter(([key]) => key !== "theme"))
    : { updatedAt: new Date(0).toISOString() };
  return {
    users,
    contacts,
    groups,
    messages: chronologicalMessages(messages),
    settings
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
  if (state.presenceTimer) {
    clearTimeout(state.presenceTimer);
    state.presenceTimer = null;
  }
  if (state.presenceChannel && state.cloudClient) {
    await state.cloudClient.removeChannel(state.presenceChannel);
    state.presenceChannel = null;
  }
  if (state.flareMessageChannel && state.cloudClient) {
    await state.cloudClient.removeChannel(state.flareMessageChannel);
    state.flareMessageChannel = null;
  }
  if (state.flareChannel && state.cloudClient) {
    await state.cloudClient.removeChannel(state.flareChannel);
    state.flareChannel = null;
  }
  closeFlareChat(false);
  state.flares = [];
  state.sosPeers.clear();
  state.expiringFlares.clear();
  renderFlareInbox();
  $("#sos-chat-banner").classList.add("hidden");
  state.presenceById.clear();
  state.lastPresenceActivity = 0;
  state.presenceIdle = false;
  state.publicProfileSubscriptionKey = "";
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
  state.pendingGroupPackets.clear();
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
      const presence = {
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
      if (!current || priority(presence) < priority(current)) next.set(deviceId, presence);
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
        .catch((presenceError) => showToast(`Could not publish live presence: ${presenceError.message}`));
    } else if (["CHANNEL_ERROR", "TIMED_OUT", "CLOSED"].includes(status)) {
      showToast(`Live presence is unavailable: ${error && error.message || status}`);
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
    publishPresence().catch((error) => showToast(`Could not update your idle status: ${error.message}`));
  }, remaining);
}

function notePresenceActivity() {
  if (!state.presenceChannel) return;
  state.lastPresenceActivity = Date.now();
  const wasIdle = state.presenceIdle;
  state.presenceIdle = false;
  schedulePresenceIdle();
  if (wasIdle) {
    publishPresence().catch((error) => showToast(`Could not update your online status: ${error.message}`));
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
  if (result !== "ok") throw new Error(`Realtime returned ${result} while publishing presence.`);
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
  setAvatarElement($("#nav-profile-avatar"), name || deviceId, state.data.users.profile.avatarData);
  $("#settings-device-id").textContent = deviceId;
  $("#copy-device-id").disabled = false;
  $("#new-device-id").disabled = false;
  renderProfileForm();
}

function setComposerEnabled(enabled) {
  const hasConversation = !!state.activeContactId || !!state.activeGroupId;
  let gcDepleted = false;
  if (state.activeGroupId && state.data && window.useGcLife) {
    const life = window.useGcLife.getGcLife(
      messagesForGroup(state.activeGroupId),
      state.data.users.profile.deviceId
    );
    gcDepleted = life.remainingLife === 0;
  }
  const canSend = enabled && !!state.data && !!state.syncKey && hasConversation &&
    state.cloudEnabled && navigator.onLine && !gcDepleted;
  $("#message-input").disabled = !canSend;
  $("#message-form button:not([data-unavailable])").disabled = !canSend;
  $("#dead-drop-trigger").disabled = !canSend;
  $("#send-hint").textContent = !state.data
    ? "Sign in to load an encrypted cloud profile."
    : !state.syncKey
    ? "Unlock a cloud profile to send messages."
    : !hasConversation
      ? "Choose a conversation to start messaging."
      : !navigator.onLine
        ? "Connect to the internet to send and sync chats."
        : gcDepleted
          ? `Signal depleted — recharges in ${window.useGcLife.formatCountdown(
              window.useGcLife.getGcLife(messagesForGroup(state.activeGroupId), state.data.users.profile.deviceId).rechargeMs
            )}`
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
    showToast(`This device could not unlock the saved ID. Please unlock it again: ${error.message}`);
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
  state.pendingGroupPackets.clear();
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
  if (!rememberDevice) {
    await clearRememberedDeviceProfile(state.accountUserId);
    return;
  }
  try {
    await saveRememberedDeviceProfile(state.accountUserId, deviceId, syncKey);
  } catch (error) {
    showToast(`This profile is ready, but this device could not be remembered: ${error.message}`);
  }
}

async function finishCloudProfileSetup() {
  document.body.classList.add("workspace-ready");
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
  subscribeToFlares().catch((error) => showToast(`Signal Flare is unavailable: ${error.message}`));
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
  updateIdentityUI();
  renderAll();
  publishPresence().catch((error) => showToast(`Could not update your live status: ${error.message}`));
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
              showToast(`Could not update your room presence: ${presenceError.message}`));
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
  publishPresence().catch((error) => showToast(`Could not update your room presence: ${error.message}`));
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
  document.querySelectorAll(".left-rail-button[data-view]").forEach((item) =>
    item.classList.toggle("active", item.dataset.view === view));
  document.querySelectorAll(".view").forEach((section) => section.classList.toggle("active", section.id === `${view}-view`));
  if (view !== "messages") document.body.classList.remove("mobile-chat-active");
  $("#page-title").textContent = view[0].toUpperCase() + view.slice(1);
}

function setActiveDrawer(drawer) {
  state.activeDrawer = drawer;
  const drawerElement = $("#list-drawer");
  drawerElement.classList.toggle("open", !!drawer);
  drawerElement.setAttribute("aria-hidden", String(!drawer));
  document.querySelectorAll("[data-drawer]").forEach((button) =>
    button.classList.toggle("active", button.dataset.drawer === drawer));
  if (drawer === "explore") return;
  const titles = { convos: "Convos", groups: "Group Chats", contacts: "Contacts" };
  $("#drawer-title").textContent = titles[drawer] || "";
  $("#drawer-search").value = "";
  renderDrawerList(drawer);
}

function closeActiveDrawer() {
  setActiveDrawer(null);
}

function renderDrawerList(drawer) {
  const list = $("#drawer-list");
  if (!list) return;
  list.replaceChildren();
  if (!state.data) {
    list.innerHTML = '<div class="empty-list"><strong>Sign in to load conversations</strong></div>';
    return;
  }
  const query = ($("#drawer-search").value || "").trim().toLowerCase();
  let items = [];
  if (drawer === "convos") {
    items = conversationContacts()
      .filter((contact) => contactName(contact).toLowerCase().includes(query))
      .map((contact) => ({
        title: contactName(contact),
        subtitle: contact.deviceId,
        avatar: contactName(contact)[0] || "?",
        action: () => { selectConversation(contact.deviceId); closeActiveDrawer(); }
      }));
  } else if (drawer === "groups") {
    items = state.data.groups
      .filter((group) => group.name.toLowerCase().includes(query))
      .map((group) => ({
        title: group.name,
        subtitle: `${group.memberIds.length} members`,
        avatar: group.name[0] || "#",
        action: () => { selectGroup(group.id); closeActiveDrawer(); }
      }));
  } else if (drawer === "contacts") {
    items = state.data.contacts
      .filter((contact) => contactName(contact).toLowerCase().includes(query))
      .map((contact) => ({
        title: contactName(contact),
        subtitle: contact.deviceId,
        avatar: contactName(contact)[0] || "?",
        action: () => { selectConversation(contact.deviceId); closeActiveDrawer(); }
      }));
  }
  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "empty-list";
    empty.innerHTML = drawer === "groups"
      ? '<strong>No group chats yet</strong><span>Create a group from the chat controls.</span>'
      : drawer === "contacts"
        ? '<strong>No contacts yet</strong><span>Add a contact to begin.</span>'
        : '<strong>No conversations yet</strong><span>Choose a contact to start.</span>';
    list.append(empty);
    return;
  }
  items.forEach((item) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "drawer-item";
    const avatar = document.createElement("span");
    avatar.className = "avatar";
    avatar.textContent = item.avatar;
    const copy = document.createElement("span");
    copy.className = "drawer-item-copy";
    const title = document.createElement("strong");
    title.textContent = item.title;
    const subtitle = document.createElement("span");
    subtitle.textContent = item.subtitle;
    copy.append(title, subtitle);
    button.append(avatar, copy);
    button.addEventListener("click", item.action);
    list.append(button);
  });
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

function flareRpc(name, args) {
  return state.cloudClient.rpc(name, args).then(({ data, error }) => {
    if (error) throw new Error(error.message);
    return data;
  });
}

async function subscribeToFlares() {
  if (!state.cloudClient || !state.accountUserId || !state.data) return;
  await flareRpc("expire_stale_flares", {});
  if (state.flareChannel) await state.cloudClient.removeChannel(state.flareChannel);
  const channel = state.cloudClient.channel("cloudless-flares-v1")
    .on("postgres_changes", {
      event: "*",
      schema: "public",
      table: "flares"
    }, () => {
      refreshFlareInbox().catch((error) =>
        showToast(`Could not refresh Signal Flare activity: ${error.message}`));
    })
    .subscribe((status, error) => {
      if (status === "CHANNEL_ERROR" || status === "TIMED_OUT") {
        showToast(`Signal Flare updates are unavailable: ${error && error.message || status}`);
      }
    });
  state.flareChannel = channel;
  await refreshFlareInbox();
}

async function refreshFlareInbox() {
  if (!state.cloudClient || !state.accountUserId || !state.data) return;
  const fields = "id,sender_id,recipient_id,mode,status,prompt,sender_revealed,recipient_revealed,expires_at,created_at";
  const [openResult, ownResult] = await Promise.all([
    state.cloudClient.from("flares").select(fields)
      .eq("mode", "open").eq("status", "active").is("recipient_id", null)
      .gt("expires_at", nowIso()).order("created_at", { ascending: false }),
    state.cloudClient.from("flares").select(fields)
      .or(`sender_id.eq.${state.accountUserId},recipient_id.eq.${state.accountUserId}`)
      .in("status", ["active", "matched"]).gt("expires_at", nowIso())
  ]);
  if (openResult.error) throw new Error(openResult.error.message);
  if (ownResult.error) throw new Error(ownResult.error.message);
  const flares = new Map();
  for (const flare of [...(openResult.data || []), ...(ownResult.data || [])]) {
    if (flare.expires_at && Date.parse(flare.expires_at) > Date.now()) flares.set(flare.id, flare);
  }
  state.flares = [...flares.values()];
  const sosRows = state.flares.filter((flare) => flare.mode === "sos");
  const sosPeers = new Map();
  await Promise.all(sosRows.map(async (flare) => {
    try {
      const deviceId = await flareRpc("get_flare_peer_device", { flare_id: flare.id });
      if (deviceId) sosPeers.set(flare.id, { deviceId });
    } catch (error) {
      if (!/not revealed|expired|active/i.test(error.message)) throw error;
    }
  }));
  state.sosPeers = sosPeers;
  const sosProfileIds = [...new Set([...sosPeers.values()].map((peer) => peer.deviceId))];
  if (sosProfileIds.length) {
    await refreshPublicProfiles(sosProfileIds);
    for (const [flareId, peer] of state.sosPeers) {
      const flare = state.flares.find((item) => item.id === flareId);
      const contact = state.data.contacts.find((item) => item.deviceId === peer.deviceId);
      const profile = state.publicProfiles.get(peer.deviceId);
      peer.name = flare && flare.mode === "sos" && flare.sender_id === state.accountUserId
        ? contactName(contact || { deviceId: peer.deviceId })
        : profile && profile.name || contactName(contact || { deviceId: peer.deviceId });
    }
  }
  renderFlareInbox();
  renderContacts();
  renderChat();
  if (state.activeFlare) {
    const updated = state.flares.find((flare) => flare.id === state.activeFlare.id);
    if (updated) {
      state.activeFlare = { ...state.activeFlare, ...updated };
      renderFlareChat();
      if (updated.sender_revealed && updated.recipient_revealed && !state.flarePeerDeviceId) {
        revealFlarePeerProfile().catch((error) =>
          showToast(`Could not load the revealed Cloudless profile: ${error.message}`));
      }
    } else if (Date.parse(state.activeFlare.expires_at) <= Date.now()) {
      expireFlareNow(state.activeFlare.id).catch((error) =>
        showToast(`Could not close the expired chat: ${error.message}`));
    }
  }
}

function countdownText(expiresAt) {
  const remaining = Math.max(0, Math.ceil((Date.parse(expiresAt) - Date.now()) / 1000));
  return `${String(Math.floor(remaining / 60)).padStart(2, "0")}:${String(remaining % 60).padStart(2, "0")}`;
}

function currentCloudlessIdIsOnline() {
  const deviceId = state.data && state.data.users && state.data.users.profile.deviceId;
  return !!deviceId && state.presenceById.has(deviceId);
}

function renderFlareInbox() {
  const inbox = $("#flare-inbox");
  if (!inbox) return;
  inbox.replaceChildren();
  const now = Date.now();
  const live = state.flares.filter((flare) => Date.parse(flare.expires_at) > now);
  const incomingOpen = live.filter((flare) => flare.mode === "open" &&
    flare.status === "active" && flare.sender_id !== state.accountUserId)
    .filter(() => currentCloudlessIdIsOnline());
  const ownOpen = live.filter((flare) => flare.mode === "open" &&
    flare.status === "active" && flare.sender_id === state.accountUserId);
  const matchedOpen = live.filter((flare) => flare.mode === "open" && flare.status === "matched");
  const sosRows = live.filter((flare) => flare.mode === "sos");
  const addItem = (flare, mode, title, detail, actionLabel, action) => {
    const item = document.createElement("div");
    item.className = `flare-inbox-item ${mode}`;
    const copy = document.createElement("div");
    copy.className = "flare-inbox-copy";
    const heading = document.createElement("strong");
    if (mode === "open" && title.startsWith("✳")) {
      const radar = document.createElement("span");
      radar.className = "flare-radar-dot";
      radar.setAttribute("aria-hidden", "true");
      heading.append(radar, document.createTextNode(title.slice(1).trim()));
    } else {
      heading.textContent = title;
    }
    const note = document.createElement("span");
    note.textContent = detail;
    copy.append(heading, note);
    item.append(copy);
    if (action) {
      const button = document.createElement("button");
      button.className = `button ${mode === "sos" ? "button-primary" : "button-outline"}`;
      button.type = "button";
      button.textContent = actionLabel;
      button.addEventListener("click", () => action().catch((error) => showToast(error.message)));
      item.append(button);
    }
    inbox.append(item);
  };
  for (const flare of sosRows) {
    const peer = state.sosPeers.get(flare.id);
    const isRecipient = flare.recipient_id === state.accountUserId;
    const name = isRecipient ? peer && peer.name || "A Cloudless contact" :
      contactName(state.data.contacts.find((contact) => contact.deviceId === (peer && peer.deviceId)) || { deviceId: "your contact" });
    addItem(
      flare,
      "sos",
      isRecipient ? `✳ SOS from ${name}!` : `✳ SOS active · ${name}`,
      `${flare.prompt || "They need someone to talk to."} · ${countdownText(flare.expires_at)} remaining`,
      "Open SOS",
      () => openSosConversation(flare.id)
    );
  }
  for (const flare of matchedOpen) {
    const own = flare.sender_id === state.accountUserId;
    addItem(
      flare,
      "open",
      own ? "✳ Your flare was caught" : "✳ Signal matched",
      `Anonymous encrypted chat · ${countdownText(flare.expires_at)} remaining`,
      "Join chat",
      () => openFlareChat(flare)
    );
  }
  for (const [index, flare] of incomingOpen.entries()) {
    addItem(
      flare,
      "open",
      index === 0
        ? `✳ ${incomingOpen.length} Open Flare${incomingOpen.length === 1 ? "" : "s"} detected`
        : "✳ Open Frequency",
      `${flare.prompt || "Someone is open to a conversation."} · ${countdownText(flare.expires_at)} remaining`,
      "Catch Signal",
      () => catchOpenFlare(flare)
    );
  }
  for (const flare of ownOpen) {
    addItem(
      flare,
      "open",
      "✳ Open Frequency is live",
      `${flare.prompt || "Waiting for a signal."} · ${countdownText(flare.expires_at)} remaining`
    );
  }
  inbox.classList.toggle("hidden", inbox.childElementCount === 0);
  const urgent = sosRows.find((flare) => flare.recipient_id === state.accountUserId);
  if (urgent && document.hidden) {
    const peer = state.sosPeers.get(urgent.id);
    document.title = `✳ SOS from ${peer && peer.name || "Cloudless contact"}!`;
  } else {
    document.title = "Cloudless — Space For The Private You";
  }
}

function openFlareModal() {
  if (!state.data || !state.accountUserId) {
    showToast("Sign in and unlock a Cloudless ID before firing a flare.");
    return;
  }
  openModal({
    eyebrow: "SIGNAL FLARE",
    title: "Choose your frequency.",
    intro: "A quiet, visual way to reach someone. No pressure.",
    buttons: [{ label: "Cancel", action: closeModal }]
  });
  const options = document.createElement("div");
  options.className = "flare-mode-options";
  const open = document.createElement("button");
  open.className = "flare-mode-card open-mode";
  open.type = "button";
  open.innerHTML = "<span>✳ OPEN FREQUENCY</span><strong>Meet someone new</strong><small>Anonymous 1-on-1 · up to 20 minutes</small><em>3 flares / 24h</em>";
  open.addEventListener("click", openOpenFlareComposer);
  const sos = document.createElement("button");
  sos.className = "flare-mode-card sos-mode";
  sos.type = "button";
  sos.innerHTML = "<span>✳ SOS SIGNAL</span><strong>Reach a close contact</strong><small>Encrypted direct chat · active for 15 minutes</small><em>1 flare / 24h</em>";
  sos.addEventListener("click", openSosFlareComposer);
  options.append(open, sos);
  $("#modal-body").append(options);
}

function openOpenFlareComposer() {
  openModal({
    eyebrow: "OPEN FREQUENCY",
    title: "Send a little signal.",
    intro: "Your Cloudless ID stays private unless you both choose to reveal it.",
    fields: [{
      id: "open-flare-prompt",
      label: "Mood tag (optional)",
      placeholder: "can't sleep, down to talk music",
      maxLength: 40
    }],
    buttons: [
      { label: "Back", action: openFlareModal },
      { label: "Fire a Flare", primary: true, action: launchOpenFlare }
    ]
  });
}

async function launchOpenFlare() {
  let flare;
  try {
    if (!currentCloudlessIdIsOnline()) {
      throw new Error("Connect to live presence before firing an Open Frequency flare.");
    }
    const prompt = $("#open-flare-prompt").value.trim();
    flare = await flareRpc("create_open_flare", { prompt: prompt || null });
    closeModal();
  } catch (error) {
    showModalError(error.message);
    return;
  }
  refreshFlareInbox().catch((error) =>
    showToast(`Your flare is live, but the inbox could not refresh: ${error.message}`));
  showToast("Open Frequency is live.");
  return flare;
}

function openSosFlareComposer() {
  const contacts = state.data ? state.data.contacts : [];
  openModal({
    eyebrow: "SOS SIGNAL · VISUAL ONLY",
    title: "Reach someone you trust.",
    intro: contacts.length
      ? "Choose one saved contact. Your SOS stays active for 15 minutes."
      : "Add a Cloudless contact before sending an SOS.",
    fields: [{
      id: "sos-flare-note",
      label: "Short note (optional)",
      placeholder: "Could use someone right now",
      maxLength: 60
    }],
    buttons: [
      { label: "Back", action: openFlareModal },
      { label: "Send SOS", primary: true, action: launchSosFlare }
    ]
  });
  const wrapper = document.createElement("div");
  wrapper.className = "form-field";
  const label = document.createElement("label");
  label.htmlFor = "sos-flare-contact";
  label.textContent = "Send to";
  const select = document.createElement("select");
  select.id = "sos-flare-contact";
  select.className = "flare-contact-select";
  for (const contact of contacts) {
    const option = document.createElement("option");
    option.value = contact.deviceId;
    option.textContent = `${contactName(contact)} · ${contact.deviceId}`;
    select.append(option);
  }
  if (!contacts.length) select.disabled = true;
  wrapper.append(label, select);
  $("#modal-body").prepend(wrapper);
  if (!contacts.length) $("#modal-actions").lastElementChild.disabled = true;
}

async function launchSosFlare() {
  const recipientDeviceId = $("#sos-flare-contact").value;
  if (!recipientDeviceId) {
    showModalError("Choose one saved Cloudless contact.");
    return;
  }
  try {
    const { error: trustError } = await state.cloudClient.rpc("register_flare_contact", {
      contact_device_id: recipientDeviceId
    });
    if (trustError) throw new Error(trustError.message);
    const prompt = $("#sos-flare-note").value.trim();
    await flareRpc("create_sos_flare", {
      recipient_device_id: recipientDeviceId,
      prompt: prompt || null
    });
    closeModal();
  } catch (error) {
    showModalError(error.message);
    return;
  }
  refreshFlareInbox().catch((error) =>
    showToast(`SOS sent, but the inbox could not refresh: ${error.message}`));
  showToast("SOS sent. Your contact can open the encrypted chat for 15 minutes.");
}

async function catchOpenFlare(flare) {
  if (!currentCloudlessIdIsOnline()) {
    throw new Error("Connect to live presence before catching a flare.");
  }
  const matched = await flareRpc("catch_open_flare", { flare_id: flare.id });
  await openFlareChat(matched);
  refreshFlareInbox().catch((error) =>
    showToast(`The chat is open, but the flare list could not refresh: ${error.message}`));
}

async function openFlareChat(flare) {
  if (!flare || flare.mode !== "open" || flare.status !== "matched") return;
  if (state.flareMessageChannel) {
    await state.cloudClient.removeChannel(state.flareMessageChannel);
    state.flareMessageChannel = null;
  }
  state.activeFlare = { ...flare };
  state.flareMessages = [];
  state.flareMessageIds = new Set();
  state.flarePeerDeviceId = null;
  $("#flare-chat").classList.remove("hidden");
  renderFlareChat();
  await loadFlareMessages();
  const channel = state.cloudClient.channel(`flare-messages:${flare.id}`)
    .on("postgres_changes", {
      event: "INSERT",
      schema: "public",
      table: "flare_messages",
      filter: `flare_id=eq.${flare.id}`
    }, ({ new: row }) => {
      receiveFlareMessage(row).catch((error) =>
        showToast(`Could not decrypt a temporary chat message: ${error.message}`));
    })
    .subscribe((status, error) => {
      if (status === "CHANNEL_ERROR" || status === "TIMED_OUT") {
        showToast(`Temporary chat updates are unavailable: ${error && error.message || status}`);
      }
    });
  state.flareMessageChannel = channel;
  await loadFlareMessages();
  if (flare.sender_revealed && flare.recipient_revealed) {
    await revealFlarePeerProfile();
  }
  $("#flare-chat-input").focus();
}

async function loadFlareMessages() {
  if (!state.activeFlare) return;
  const { data, error } = await state.cloudClient.from("flare_messages")
    .select("id,sender_id,body,created_at")
    .eq("flare_id", state.activeFlare.id)
    .order("created_at", { ascending: true });
  if (error) throw new Error(`Could not load temporary chat messages: ${error.message}`);
  for (const row of data || []) await receiveFlareMessage(row);
}

async function getFlarePeerPublicKey(flare) {
  const { data, error } = await state.cloudClient.rpc("get_flare_peer_key", { flare_id: flare.id });
  if (error) throw new Error(error.message);
  return data;
}

async function deriveFlareEncryptionKey(sharedBits, salt, flareId, messageId, senderId, recipientId, usage) {
  const hkdfKey = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({
    name: "HKDF",
    hash: "SHA-256",
    salt,
    info: encoder.encode(`cloudless-flare:${flareId}:${messageId}:${senderId}:${recipientId}`)
  }, hkdfKey, { name: "AES-GCM", length: 256 }, false, [usage]);
}

async function encryptFlareMessage(flare, messageId, body) {
  const peerKey = await getFlarePeerPublicKey(flare);
  const senderId = state.accountUserId;
  const recipientId = flare.sender_id === senderId ? flare.recipient_id : flare.sender_id;
  const encryptFor = async (publicKey) => {
    const importedKey = await crypto.subtle.importKey(
      "jwk", publicKey, { name: "ECDH", namedCurve: "P-256" }, false, []
    );
    const ephemeral = await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
    );
    const sharedBits = await crypto.subtle.deriveBits(
      { name: "ECDH", public: importedKey }, ephemeral.privateKey, 256
    );
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveFlareEncryptionKey(
      sharedBits, salt, flare.id, messageId, senderId, recipientId, "encrypt"
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(body));
    return {
      ephemeralKey: await crypto.subtle.exportKey("jwk", ephemeral.publicKey),
      salt: toBase64(salt),
      iv: toBase64(iv),
      ciphertext: toBase64(ciphertext)
    };
  };
  return JSON.stringify({
    version: 1,
    sender: await encryptFor(state.data.users.profile.publicKey),
    recipient: await encryptFor(peerKey)
  });
}

async function receiveFlareMessage(row) {
  if (!state.activeFlare || !row || state.flareMessageIds.has(row.id)) return;
  const flare = state.activeFlare;
  if (row.sender_id !== flare.sender_id && row.sender_id !== flare.recipient_id) return;
  let packet;
  try {
    packet = JSON.parse(row.body);
  } catch {
    throw new Error("The encrypted message envelope is malformed.");
  }
  const envelope = packet && packet.version === 1
    ? row.sender_id === state.accountUserId ? packet.sender : packet.recipient
    : null;
  if (!envelope || !envelope.ephemeralKey ||
      typeof envelope.salt !== "string" || typeof envelope.iv !== "string" ||
      typeof envelope.ciphertext !== "string") {
    throw new Error("The encrypted message envelope is invalid.");
  }
  const ownProfile = state.data.users.profile;
  const privateKey = await crypto.subtle.importKey(
    "jwk", ownProfile.privateKey, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]
  );
  const ephemeralKey = await crypto.subtle.importKey(
    "jwk", envelope.ephemeralKey, { name: "ECDH", namedCurve: "P-256" }, false, []
  );
  const sharedBits = await crypto.subtle.deriveBits(
    { name: "ECDH", public: ephemeralKey }, privateKey, 256
  );
  const recipientId = row.sender_id === flare.sender_id ? flare.recipient_id : flare.sender_id;
  const key = await deriveFlareEncryptionKey(
    sharedBits, fromBase64(envelope.salt), flare.id, row.id, row.sender_id, recipientId, "decrypt"
  );
  const cleartext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(envelope.iv) }, key, fromBase64(envelope.ciphertext)
  );
  const body = decoder.decode(cleartext);
  if (!body.trim() || body.length > MAX_MESSAGE_LENGTH) {
    throw new Error("The message is empty or exceeds the size limit.");
  }
  state.flareMessageIds.add(row.id);
  state.flareMessages.push({
    id: row.id,
    senderId: row.sender_id,
    body,
    createdAt: row.created_at || nowIso()
  });
  state.flareMessages.sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
  renderFlareMessages();
}

async function sendFlareMessage(event) {
  event.preventDefault();
  const body = $("#flare-chat-input").value.trim();
  const flare = state.activeFlare;
  if (!body || !flare) return;
  const messageId = newId();
  try {
    const encryptedBody = await encryptFlareMessage(flare, messageId, body);
    const { data, error } = await state.cloudClient.from("flare_messages").insert({
      id: messageId,
      flare_id: flare.id,
      sender_id: state.accountUserId,
      body: encryptedBody
    }).select("id,sender_id,body,created_at").single();
    if (error) throw new Error(error.message);
    $("#flare-chat-input").value = "";
    if (!state.flareMessageIds.has(data.id)) {
      state.flareMessageIds.add(data.id);
      state.flareMessages.push({
        id: data.id,
        senderId: data.sender_id,
        body,
        createdAt: data.created_at || nowIso()
      });
      renderFlareMessages();
    }
  } catch (error) {
    showToast(`Could not send the encrypted temporary message: ${error.message}`);
  }
}

function renderFlareMessages() {
  const list = $("#flare-chat-messages");
  list.replaceChildren();
  if (!state.flareMessages.length) {
    const empty = document.createElement("p");
    empty.className = "flare-chat-empty";
    empty.textContent = "A quiet space for two. Say hello when you're ready.";
    list.append(empty);
    return;
  }
  for (const message of state.flareMessages) {
    const bubble = document.createElement("div");
    bubble.className = `flare-message${message.senderId === state.accountUserId ? " mine" : ""}`;
    bubble.append(document.createTextNode(message.body));
    const time = document.createElement("time");
    time.textContent = new Date(message.createdAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    bubble.append(time);
    list.append(bubble);
  }
  list.scrollTop = list.scrollHeight;
}

function renderFlareChat() {
  const flare = state.activeFlare;
  if (!flare) return;
  const remaining = Date.parse(flare.expires_at) - Date.now();
  if (remaining <= 0) {
    expireFlareNow(flare.id).catch((error) =>
      showToast(`Could not close the expired chat: ${error.message}`));
    return;
  }
  const isSender = flare.sender_id === state.accountUserId;
  $("#flare-chat-title").textContent = isSender ? "Signal-A ↔ Signal-B" : "Signal-B ↔ Signal-A";
  $("#flare-chat-timer").textContent = `${countdownText(flare.expires_at)} remaining`;
  const ownReveal = isSender ? flare.sender_revealed : flare.recipient_revealed;
  const mutualReveal = flare.sender_revealed && flare.recipient_revealed;
  const revealButton = $("#flare-reveal");
  revealButton.disabled = ownReveal;
  revealButton.textContent = ownReveal ? "Reveal sent" : "Reveal Cloudless ID";
  $("#flare-reveal-status").textContent = mutualReveal
    ? "You both chose to reveal your Cloudless IDs."
    : ownReveal
      ? "Your ID is ready to reveal if they choose too."
      : "Both people stay anonymous until you choose otherwise.";
  $("#flare-peer-profile").classList.toggle("hidden", !mutualReveal);
}

async function revealFlareIdentity() {
  const flare = state.activeFlare;
  if (!flare) return;
  try {
    const reveal = await flareRpc("reveal_flare_identity", { flare_id: flare.id });
    state.activeFlare = {
      ...flare,
      sender_revealed: reveal.sender_revealed,
      recipient_revealed: reveal.recipient_revealed
    };
    renderFlareChat();
    if (reveal.sender_revealed && reveal.recipient_revealed) await revealFlarePeerProfile();
  } catch (error) {
    showToast(`Could not reveal your Cloudless ID: ${error.message}`);
  }
}

async function revealFlarePeerProfile() {
  if (!state.activeFlare || state.flarePeerDeviceId) return;
  const deviceId = await flareRpc("get_flare_peer_device", { flare_id: state.activeFlare.id });
  await refreshPublicProfiles([deviceId]);
  state.flarePeerDeviceId = deviceId;
  const profile = state.publicProfiles.get(deviceId);
  const peer = $("#flare-peer-profile");
  peer.replaceChildren();
  const identity = document.createElement("span");
  identity.textContent = `${profile && profile.name || "Cloudless contact"} · ${deviceId}`;
  peer.append(identity);
  const add = document.createElement("button");
  add.className = "text-button";
  add.type = "button";
  add.textContent = "Add Contact";
  add.addEventListener("click", addFlarePeerContact);
  peer.append(add);
  peer.classList.remove("hidden");
}

async function addFlarePeerContact() {
  const deviceId = state.flarePeerDeviceId;
  if (!deviceId || !state.data) return;
  if (!state.data.contacts.some((contact) => contact.deviceId === deviceId)) {
    const profile = state.publicProfiles.get(deviceId);
    state.data.contacts.push({ deviceId, name: profile && profile.name || deviceId, updatedAt: nowIso() });
    try {
      await flareRpc("register_flare_contact", { contact_device_id: deviceId });
      await persistData();
    } catch (error) {
      state.data.contacts = state.data.contacts.filter((contact) => contact.deviceId !== deviceId);
      showToast(`Could not add this Cloudless contact: ${error.message}`);
      return;
    }
  }
  renderAll();
  showToast("Contact added.");
}

async function openSosConversation(flareId) {
  const flare = state.flares.find((item) => item.id === flareId);
  if (!flare) throw new Error("This SOS is no longer active.");
  const deviceId = state.sosPeers.get(flareId) && state.sosPeers.get(flareId).deviceId ||
    await flareRpc("get_flare_peer_device", { flare_id: flareId });
  if (!deviceId) throw new Error("The Cloudless contact could not be found.");
  if (!state.data.contacts.some((contact) => contact.deviceId === deviceId)) {
    const profile = state.publicProfiles.get(deviceId);
    state.data.contacts.push({
      deviceId,
      name: profile && profile.name || deviceId,
      updatedAt: nowIso()
    });
    try {
      await persistData();
    } catch (error) {
      state.data.contacts = state.data.contacts.filter((contact) => contact.deviceId !== deviceId);
      throw new Error(`Could not open the SOS conversation: ${error.message}`);
    }
  }
  switchView("messages");
  selectConversation(deviceId);
}

async function expireFlareNow(flareId) {
  if (state.expiringFlares.has(flareId)) return;
  state.expiringFlares.add(flareId);
  if (state.activeFlare && state.activeFlare.id === flareId) closeFlareChat();
  state.flares = state.flares.filter((flare) => flare.id !== flareId);
  state.sosPeers.delete(flareId);
  renderFlareInbox();
  renderContacts();
  renderChat();
  try {
    await flareRpc("expire_flare", { flare_id: flareId });
  } finally {
    state.expiringFlares.delete(flareId);
  }
}

async function closeFlareChat(removeChannel = true) {
  const channel = state.flareMessageChannel;
  state.flareMessageChannel = null;
  state.activeFlare = null;
  state.flareMessages = [];
  state.flareMessageIds.clear();
  state.flarePeerDeviceId = null;
  $("#flare-chat").classList.add("hidden");
  $("#flare-peer-profile").replaceChildren();
  if (removeChannel && channel && state.cloudClient) {
    try {
      await state.cloudClient.removeChannel(channel);
    } catch (error) {
      showToast(`Temporary chat closed, but its realtime channel could not be removed: ${error.message}`);
    }
  }
}

function tickFlareUi() {
  renderFlareInbox();
  document.querySelectorAll(".sos-contact-badge[data-expires-at]").forEach((badge) => {
    badge.textContent = `✳ SOS Active · ${countdownText(badge.dataset.expiresAt)}`;
  });
  if (state.activeFlare) renderFlareChat();
  else renderSosChatBanner();
  if (state.activeGroupId) renderChat();
  for (const flare of state.flares) {
    if (Date.parse(flare.expires_at) <= Date.now()) {
      expireFlareNow(flare.id).catch((error) =>
        showToast(`Could not expire a Signal Flare: ${error.message}`));
    }
  }
}

function renderSosChatBanner() {
  const banner = $("#sos-chat-banner");
  const flare = state.flares.find((item) => item.mode === "sos" &&
    Date.parse(item.expires_at) > Date.now() &&
    state.sosPeers.get(item.id) &&
    state.sosPeers.get(item.id).deviceId === state.activeContactId);
  if (!flare || state.activeGroupId || !state.activeContactId) {
    banner.classList.add("hidden");
    return;
  }
  const peer = state.sosPeers.get(flare.id);
  banner.textContent = `✳ SOS Active · ${countdownText(flare.expires_at)} · ${peer && peer.name || "Contact"}`;
  banner.classList.remove("hidden");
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
    if (state.conversationFilter === "groups" && !isGroup) return false;
    if (state.conversationFilter === "contacts" && isGroup) return false;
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
  syncMobileChatView(active);
  $("#chat-empty").classList.toggle("hidden", active);
  $("#chat-active").classList.toggle("hidden", !active);
  $("#contact-details").classList.toggle("hidden", !contact || !state.detailsOpen);
  $("#message-layout").classList.toggle("details-open", !!contact && state.detailsOpen);
  $("#chat-info").setAttribute("aria-expanded", String(!!contact && state.detailsOpen));
  $("#chat-info").textContent = group ? "Group Details" : "Open User File";
  $("#chat-info").setAttribute("aria-label", group ? "Group details" : "Open User File");
  $("#chat-empty-action").textContent = conversationEntries().length
    ? "Open a conversation"
    : "Add a contact";
  if (!active) {
    state.detailsOpen = false;
    $("#message-layout").classList.remove("details-open");
    renderSosChatBanner();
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
    const presence = state.presenceById.get(contact.deviceId);
    const status = $("#chat-status");
    status.classList.toggle("online", !!presence && presence.activity === "online");
    status.classList.toggle("idle", !!presence && presence.activity === "idle");
    status.querySelector("span").textContent = presenceLabel(presence);
    status.hidden = false;
    setAvatarElement($("#details-avatar"), contactName(contact), publicProfile && publicProfile.avatarData);
    $("#details-name").textContent = contactName(contact);
    $("#details-id").textContent = contact.deviceId;
    $("#details-bio").textContent = publicProfile && publicProfile.bio || "No bio shared.";
  }
  if (group) {
    $("#chat-status").hidden = true;
  }
  const gcLife = $("#gc-life");
  const dmVibe = $("#dm-vibe");
  gcLife.replaceChildren();
  dmVibe.replaceChildren();
  if (group) {
    const ownId = state.data.users.profile.deviceId;
    const life = window.useGcLife.getGcLife(messagesForGroup(group.id), ownId);
    for (let index = 0; index < 5; index += 1) {
      const bar = document.createElement("span");
      bar.className = `gc-bar${index < life.remainingLife ? " active" : ""}`;
      gcLife.append(bar);
    }
    if (life.remainingLife === 0) {
      gcLife.title = `Signal depleted — recharges in ${window.useGcLife.formatCountdown(life.rechargeMs)}`;
    } else {
      gcLife.title = `${life.remainingLife} of 5 signal bars remaining`;
    }
  } else if (contact) {
    const badges = window.calculateDmVibe(messagesFor(contact.deviceId));
    dmVibe.textContent = badges.join(" · ");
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
      const messageDate = new Date(message.timestamp);
      const today = new Date();
      const isToday = messageDate.toDateString() === today.toDateString();
      const isYesterday = messageDate.toDateString() === new Date(today.getTime() - 86400000).toDateString();
      const dayLabel = isToday ? "Today" : isYesterday ? "Yesterday" : date;
      divider.textContent = `${dayLabel}, ${formatTime(message.timestamp)}`;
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
    const deadDropPayload = message.kind === "dead_drop"
      ? (message.metadata && message.metadata.type === "dead_drop"
          ? message.metadata
          : (() => {
              try {
                return JSON.parse((message.body || "").replace(/^DEAD_DROP:/, ""));
              } catch { return null; }
            })())
      : null;
    if (deadDropPayload) {
      bubble.className = "message-bubble dead-drop-bubble";
      bubble.append(renderDeadDropCard(deadDropPayload));
    } else if (group && !mine) {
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
    if (!mine) {
      const profile = state.publicProfiles.get(message.senderId);
      const senderName = group ? displayMemberName(message.senderId) : contactName(contact);
      const avatar = document.createElement("span");
      avatar.className = "avatar message-avatar";
      avatar.setAttribute("aria-hidden", "true");
      setAvatarElement(avatar, senderName, profile && profile.avatarData);
      const content = document.createElement("div");
      content.className = "message-content";
      content.append(avatar, bubble);
      row.append(content, meta);
    } else {
      row.append(bubble, meta);
    }
    list.append(row);
  }
  if (conversationChanged || wasAtBottom) {
    list.scrollTop = list.scrollHeight;
  } else {
    list.scrollTop = previousScrollTop;
  }
  renderSosChatBanner();
  setComposerEnabled(!!state.data);
}

function syncMobileChatView(active = !!state.activeContactId || !!state.activeGroupId) {
  document.body.classList.toggle(
    "mobile-chat-active",
    window.matchMedia("(max-width: 767px)").matches && state.activeView === "messages" && active
  );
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
    const activeSos = state.flares.find((flare) => flare.mode === "sos" &&
      Date.parse(flare.expires_at) > Date.now() &&
      state.sosPeers.get(flare.id) &&
      state.sosPeers.get(flare.id).deviceId === contact.deviceId);
    row.className = `contact-row${activeSos ? " sos-active" : ""}`;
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
    if (activeSos) {
      const badge = document.createElement("span");
      badge.className = "contact-bio sos-contact-badge";
      badge.dataset.expiresAt = activeSos.expires_at;
      badge.textContent = `✳ SOS Active · ${countdownText(activeSos.expires_at)}`;
      copy.append(badge);
    }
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
    if (activeSos) {
      const sosButton = document.createElement("button");
      sosButton.className = "text-button sos-contact-button";
      sosButton.type = "button";
      sosButton.textContent = "Open SOS";
      sosButton.addEventListener("click", () => openSosConversation(activeSos.id)
        .catch((error) => showToast(error.message)));
      actions.append(sosButton);
    }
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
  dot.className = `presence-dot${variant ? ` ${variant}` : ""}`;
  dot.setAttribute("aria-hidden", "true");
  const label = document.createElement("span");
  label.textContent = presenceLabel(presence);
  indicator.append(dot, label);
  if (presence && presence.statusText) {
    const status = document.createElement("span");
    status.className = "presence-custom";
    status.textContent = `· ${presence.statusText}`;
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
    showToast(`Your status must be ${MAX_PROFILE_STATUS_LENGTH} characters or fewer.`);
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
    publishPresence().catch((error) => showToast(`Could not update your live status: ${error.message}`));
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
  if (state.activeDrawer) renderDrawerList(state.activeDrawer);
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
  if (!window.matchMedia("(max-width: 767px)").matches) $("#message-input").focus();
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
  if (!window.matchMedia("(max-width: 767px)").matches) $("#message-input").focus();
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
    const { error: trustError } = await state.cloudClient.rpc("register_flare_contact", {
      contact_device_id: id
    });
    refreshPublicProfiles([id]).catch((error) =>
      showToast(`Could not load this contact's profile: ${error.message}`));
    showToast(trustError
      ? `Contact added. SOS will be available once this ID is registered: ${trustError.message}`
      : "Contact added.");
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

async function openPublishResearchModal() {
  openModal({
    eyebrow: "RESEARCH",
    title: "Publish a research note",
    intro: "Share a concise note, source links, and tags.",
    fields: [
      { id: "research-title", label: "Title", type: "text", placeholder: "What did you discover?" },
      { id: "research-summary", label: "Markdown summary", multiline: true, placeholder: "Write a calm, useful summary…" },
      { id: "research-links", label: "Reference links", type: "text", placeholder: "Cloudless, https://example.com" },
      { id: "research-tags", label: "Tags", type: "text", placeholder: "privacy, web3, cryptography" }
    ],
    buttons: [
      { label: "Cancel" },
      {
        label: "Publish to Explore",
        primary: true,
        action: async () => publishResearch(true)
      }
    ]
  });
  const visibility = document.createElement("div");
  visibility.className = "form-field";
  const label = document.createElement("label");
  label.textContent = "Visibility";
  const select = document.createElement("select");
  select.id = "research-visibility";
  select.innerHTML = '<option value="public">Publish to Explore</option><option value="chat">Send to chat</option>';
  visibility.append(label, select);
  $("#modal-body").append(visibility);
}

async function publishResearch(_publicDefault) {
  const title = $("#research-title").value.trim();
  const summary = $("#research-summary").value.trim();
  if (!title || !summary) {
    showModalError("Add a title and summary.");
    return;
  }
  const linksText = $("#research-links").value.trim();
  const links = linksText
    ? linksText.split(",").map((item) => item.trim()).filter(Boolean).map((url, index) => ({
        label: /^https?:\/\//i.test(url) ? `Source ${index + 1}` : url,
        url: /^https?:\/\//i.test(url) ? url : `https://${url}`
      }))
    : [];
  const tags = $("#research-tags").value.split(",").map((tag) => tag.trim().toLowerCase()).filter(Boolean);
  if (!state.cloudClient || !state.accountUserId) {
    showModalError("Sign in before publishing research.");
    return;
  }
  try {
    const { data, error } = await state.cloudClient.from("research_posts").insert({
      author_id: state.accountUserId,
      title,
      summary,
      links,
      tags,
      is_public: $("#research-visibility").value === "public"
    }).select().single();
    if (error) throw error;
    closeModal();
    state.researchPosts = [data, ...state.researchPosts];
    renderResearchFeed();
    switchView("research");
    showToast("Research note published.");
  } catch (error) {
    showModalError(`Could not publish: ${error.message}`);
  }
}

async function loadPublicResearch() {
  if (!state.cloudClient) return;
  try {
    const { data, error } = await state.cloudClient
      .from("research_posts")
      .select("*")
      .eq("is_public", true)
      .order("created_at", { ascending: false });
    if (error) throw error;
    state.researchPosts = data || [];
    renderResearchFeed();
  } catch (error) {
    showToast(`Could not load research: ${error.message}`);
  }
}

function renderResearchFeed() {
  const feed = $("#research-feed");
  const tagsRoot = $("#research-tags");
  if (!feed || !tagsRoot) return;
  const search = ($("#research-search").value || "").trim().toLowerCase();
  const allTags = [...new Set(state.researchPosts.flatMap((post) => post.tags || []))];
  tagsRoot.replaceChildren();
  const allButton = document.createElement("button");
  allButton.type = "button";
  allButton.className = `research-tag${!state.researchTag ? " active" : ""}`;
  allButton.textContent = "All";
  allButton.addEventListener("click", () => { state.researchTag = ""; renderResearchFeed(); });
  tagsRoot.append(allButton);
  allTags.forEach((tag) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `research-tag${state.researchTag === tag ? " active" : ""}`;
    button.textContent = `#${tag}`;
    button.addEventListener("click", () => { state.researchTag = tag; renderResearchFeed(); });
    tagsRoot.append(button);
  });
  const filtered = state.researchPosts.filter((post) =>
    (!state.researchTag || (post.tags || []).includes(state.researchTag)) &&
    (!search || `${post.title} ${post.summary} ${(post.tags || []).join(" ")}`.toLowerCase().includes(search))
  );
  feed.replaceChildren();
  if (!filtered.length) {
    const empty = document.createElement("div");
    empty.className = "empty-research";
    empty.innerHTML = '<strong>No matching research posts.</strong><span>Try another tag or publish a note.</span>';
    feed.append(empty);
    return;
  }
  filtered.forEach((post) => {
    const card = document.createElement("article");
    card.className = "research-card";
    const title = document.createElement("h2");
    title.textContent = post.title;
    const summary = document.createElement("p");
    summary.textContent = post.summary;
    const links = document.createElement("div");
    links.className = "research-links";
    (post.links || []).forEach((link) => {
      const anchor = document.createElement("a");
      anchor.href = link.url;
      anchor.target = "_blank";
      anchor.rel = "noopener noreferrer";
      anchor.textContent = link.label || "Source";
      links.append(anchor);
    });
    card.append(title, summary, links);
    feed.append(card);
  });
}

function openDeadDropModal() {
  openModal({
    eyebrow: "ENCRYPTED NOTE",
    title: "Create a dead drop",
    intro: "The clue is visible. The hidden message opens only with the exact answer.",
    fields: [
      { id: "dead-drop-clue", label: "Clue", type: "text", placeholder: "The cafe where we spilled chai" },
      { id: "dead-drop-answer", label: "Secret answer", type: "password", placeholder: "A passphrase" },
      { id: "dead-drop-hidden", label: "Hidden message", multiline: true, placeholder: "Write the secret…" }
    ],
    buttons: [
      { label: "Cancel" },
      {
        label: "Encrypt & add",
        primary: true,
        action: async () => {
          const clue = $("#dead-drop-clue").value.trim();
          const answer = $("#dead-drop-answer").value;
          const hidden = $("#dead-drop-hidden").value.trim();
          if (!clue || !answer || !hidden) {
            showModalError("Add a clue, secret answer, and hidden message.");
            return;
          }
          try {
            const payload = await window.cryptoDeadDrop.encryptDeadDrop(clue, answer, hidden);
            state.pendingDeadDrop = payload;
            $("#message-input").value = `DEAD_DROP:${JSON.stringify(payload)}`;
            closeModal();
            $("#message-form").requestSubmit();
          } catch (error) {
            showModalError(`Could not encrypt the dead drop: ${error.message}`);
          }
        }
      }
    ]
  });
}

function renderDeadDropCard(payload) {
  const card = document.createElement("div");
  card.className = "dead-drop-card";
  const clue = document.createElement("span");
  clue.className = "dead-drop-clue";
  clue.textContent = `⌑ ${payload.clue}`;
  const unlock = document.createElement("div");
  unlock.className = "dead-drop-unlock";
  const input = document.createElement("input");
  input.type = "password";
  input.placeholder = "Secret answer";
  input.setAttribute("aria-label", "Secret answer");
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Unlock";
  unlock.append(input, button);
  const reveal = document.createElement("div");
  reveal.className = "dead-drop-reveal";
  reveal.hidden = true;
  button.addEventListener("click", async () => {
    try {
      const plaintext = await window.cryptoDeadDrop.decryptDeadDrop(payload, input.value);
      reveal.textContent = plaintext;
      reveal.hidden = false;
      input.disabled = true;
      button.disabled = true;
    } catch (_error) {
      card.classList.remove("shake");
      void card.offsetWidth;
      card.classList.add("shake");
    }
  });
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") button.click();
  });
  card.append(clue, unlock, reveal);
  return card;
}

async function sendMessage(event) {
  event.preventDefault();
  const body = $("#message-input").value.trim();
  const deadDropPayload = body.startsWith("DEAD_DROP:")
    ? (() => {
        try { return JSON.parse(body.slice("DEAD_DROP:".length)); }
        catch (_error) { return null; }
      })()
    : null;
  const contact = conversationContacts().find((item) => item.deviceId === state.activeContactId);
  const group = state.data && state.data.groups.find((item) => item.id === state.activeGroupId);
  if (!body || (!contact && !group) || !state.data) return;
  if (body.length > MAX_MESSAGE_LENGTH) {
    showToast(`Messages are limited to ${MAX_MESSAGE_LENGTH} characters.`);
    return;
  }
  try {
    if (group) {
      await sendGroupMessage(group, body, deadDropPayload);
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
      kind: deadDropPayload ? "dead_drop" : "text",
      metadata: deadDropPayload || {},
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

async function sendGroupMessage(group, body, deadDropPayload = null) {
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
    body,
    kind: deadDropPayload ? "dead_drop" : "text",
    metadata: deadDropPayload || {}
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
      metadata: deadDropPayload || {},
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
  const { error: flareDeviceError } = await state.cloudClient.rpc("set_flare_active_device", {
    device_id: identity.deviceId
  });
  if (flareDeviceError) throw new Error(`Could not prepare Signal Flare for this ID: ${flareDeviceError.message}`);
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
  await retryPendingGroupPackets();
  await acknowledgeQueuedCloudMessages(acknowledged);
}

async function sendCloudAcknowledgement(packet) {
  await sendCloudEvent(`device:${packet.senderId}`, "ack", {
    id: packet.id,
    senderId: state.data.users.profile.deviceId,
    recipientId: packet.senderId
  });
}

async function retryPendingGroupPackets() {
  for (const [packetId, entry] of [...state.pendingGroupPackets]) {
    try {
      if (await receiveCloudMessage(entry.packet)) {
        state.pendingGroupPackets.delete(packetId);
        await acknowledgeQueuedCloudMessages([packetId]);
      }
    } catch (error) {
      showToast(`Could not save an encrypted message: ${error.message}`);
    }
  }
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
      await retryPendingGroupPackets();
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
    await retryPendingGroupPackets();
    return true;
  }

  if (payload.type !== "group_message") {
    throw new Error("The encrypted group packet type is not supported.");
  }
  const group = state.data.groups.find((item) => item.id === payload.groupId);
  if (!group) {
    if (!state.pendingGroupPackets.has(packet.id)) {
      state.pendingGroupPackets.set(packet.id, { packet, payload });
      window.setTimeout(() => {
        retryPendingGroupPackets().catch((error) =>
          showToast(`Could not save an encrypted message: ${error.message}`));
      }, 750);
    }
    return false;
  }
  if (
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
    metadata: payload.metadata || {},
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
    const directDeadDrop = body.startsWith("DEAD_DROP:")
      ? (() => { try { return JSON.parse(body.slice("DEAD_DROP:".length)); } catch { return null; } })()
      : null;
    state.data.messages.push({
      id: packet.id,
      senderId: packet.senderId,
      recipientId: packet.recipientId,
      timestamp: packet.timestamp,
      body,
      kind: directDeadDrop ? "dead_drop" : "text",
      metadata: directDeadDrop || {},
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
  if (event.target.closest("#fire-flare")) openFlareModal();
  if (event.target.closest("#chat-fire-flare")) openFlareModal();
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
  if (event.target.closest("#mobile-chat-back")) {
    state.activeContactId = null;
    state.activeGroupId = null;
    state.detailsOpen = false;
    document.body.classList.remove("mobile-chat-active");
    renderConversations();
    renderChat();
  }
  if (event.target.closest("#insert-emoji")) {
    const input = $("#message-input");
    const start = input.selectionStart;
    const end = input.selectionEnd;
    input.setRangeText("🙂", start, end, "end");
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.focus();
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
      if (contact) {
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
}

async function initialize() {
  state.gcLifeTimer = window.setInterval(() => {
    if (state.activeGroupId) renderChat();
    tickFlareUi();
  }, 1000);
  document.addEventListener("click", handleClick);
  $("#flare-chat-close").addEventListener("click", () => closeFlareChat());
  $("#flare-reveal").addEventListener("click", revealFlareIdentity);
  $("#flare-chat-form").addEventListener("submit", sendFlareMessage);
  $("#flare-chat-input").addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      $("#flare-chat-form").requestSubmit();
    }
  });
  document.querySelectorAll("[data-conversation-filter]").forEach((button) => {
    button.addEventListener("click", () => {
      state.conversationFilter = button.dataset.conversationFilter;
      document.querySelectorAll("[data-conversation-filter]").forEach((filter) => {
        const selected = filter === button;
        filter.classList.toggle("active", selected);
        filter.setAttribute("aria-pressed", String(selected));
      });
      renderConversations();
    });
  });
  $("#landing-sign-in").addEventListener("click", () => openEmailSignInModal());
  $("#launch-app").addEventListener("click", () => openEmailSignInModal());
  document.addEventListener("pointerdown", notePresenceActivity, { passive: true });
  document.addEventListener("keydown", notePresenceActivity);
  $("#message-form").addEventListener("submit", sendMessage);
  $("#dead-drop-trigger").addEventListener("click", openDeadDropModal);
  $("#publish-research").addEventListener("click", openPublishResearchModal);
  $("#research-empty-publish").addEventListener("click", openPublishResearchModal);
  $("#research-search").addEventListener("input", renderResearchFeed);
  $("#open-settings").addEventListener("click", () => switchView("settings"));
  document.querySelectorAll("[data-drawer]").forEach((button) => {
    button.addEventListener("click", () => {
      if (button.dataset.drawer === "explore") {
        closeActiveDrawer();
        switchView("research");
        return;
      }
      setActiveDrawer(state.activeDrawer === button.dataset.drawer ? null : button.dataset.drawer);
    });
  });
  $("#drawer-close").addEventListener("click", closeActiveDrawer);
  $("#drawer-search").addEventListener("input", () => renderDrawerList(state.activeDrawer));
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
    if (event.key === "Escape" && state.activeDrawer) closeActiveDrawer();
    if (event.key === "Escape" && !$("#modal-backdrop").classList.contains("hidden")) closeModal();
    if (event.key === "Escape" && !$("#flare-chat").classList.contains("hidden")) closeFlareChat();
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      switchView("messages");
      $("#conversation-search").focus();
    }
  });
  window.addEventListener("resize", () => syncMobileChatView());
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
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      document.title = "Cloudless — Space For The Private You";
      refreshFlareInbox().catch((error) =>
        showToast(`Could not refresh Signal Flare activity: ${error.message}`));
    } else {
      renderFlareInbox();
    }
  });
  $("#settings-device-id").textContent = "Sign in to load a Cloudless ID";
  setComposerEnabled(false);
  try {
    const hasSession = await configureCloudClient();
    if (hasSession) {
      const restored = await restoreRememberedWorkspace();
      if (!restored) await beginCloudWorkspace();
    }
    await loadPublicResearch();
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
