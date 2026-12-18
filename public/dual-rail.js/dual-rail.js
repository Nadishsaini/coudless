(function () {
  "use strict";
  if (!/^\/app\/?$/.test(location.pathname)) return;
  document.body.classList.add("app-route");
  const shell = document.querySelector(".app-shell");
  const main = document.querySelector(".main-area");
  if (!shell || !main) return;
  const make = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text) node.textContent = text;
    return node;
  };
  const left = make("aside", "cloudless-left-rail");
  left.setAttribute("aria-label", "Workspace navigation");
  const drawer = make("aside", "cloudless-drawer");
  drawer.setAttribute("aria-label", "Conversation drawer");
  drawer.setAttribute("aria-hidden", "true");
  const drawerHead = make("div", "cloudless-drawer-head");
  const drawerTitle = make("strong", "", "Convos");
  const close = make("button", "", "×");
  close.type = "button";
  close.setAttribute("aria-label", "Close drawer");
  drawerHead.append(drawerTitle, close);
  const search = make("input", "cloudless-drawer-search");
  search.type = "search";
  search.placeholder = "Search";
  search.setAttribute("aria-label", "Search drawer");
  const list = make("div", "cloudless-drawer-list");
  drawer.append(drawerHead, search, list);
  const right = make("aside", "cloudless-right-rail");
  right.setAttribute("aria-label", "Workspace actions");
  const entries = [
    ["convos", "💬", "Convos"],
    ["groups", "👥", "Group Chats"],
    ["contacts", "📇", "Contacts"],
    ["explore", "🔭", "Explore Research"]
  ];
  const railButtons = new Map();
  entries.forEach(([key, icon, label]) => {
    const button = make("button", "cloudless-rail-button", icon);
    button.type = "button";
    button.title = label;
    button.setAttribute("aria-label", label);
    button.addEventListener("click", () => key === "explore" ? showResearch() : setDrawer(key));
    railButtons.set(key, button);
    left.append(button);
  });
  const publish = make("button", "cloudless-rail-button", "✍️");
  publish.type = "button";
  publish.title = "Publish Research";
  publish.setAttribute("aria-label", "Publish Research");
  publish.addEventListener("click", () => openPlaceholder("Publish Research", "A focused composer for a research note will live here."));
  const settings = make("button", "cloudless-rail-button", "⚙️");
  settings.type = "button";
  settings.title = "Settings";
  settings.setAttribute("aria-label", "Settings");
  settings.addEventListener("click", () => openPlaceholder("Profile & Key Management", "Profile and cryptographic key controls will live here."));
  right.append(publish, settings);
  shell.insertBefore(left, shell.firstChild);
  shell.insertBefore(drawer, main);
  shell.append(right);
  let research = document.getElementById("research-view");
  if (!research) {
    research = make("section", "view");
    research.id = "research-view";
    research.setAttribute("aria-label", "Explore Research");
    const content = make("div", "cloudless-research-placeholder");
    content.append(make("h1", "", "Explore Research"), make("p", "", "A quiet, chronological space for public research notes."));
    research.append(content);
    main.append(research);
  }
  let activeDrawer = null;
  let refreshTimer = 0;
  function entriesFor(kind) {
    if (typeof state === "undefined" || !state.data) return [];
    if (kind === "groups") return (state.data.groups || []).map((group) => ({
      title: group.name, subtitle: `${group.memberIds.length} members`, avatar: group.name[0] || "#",
      open: () => selectGroup(group.id)
    }));
    if (kind === "contacts") return (state.data.contacts || []).map((contact) => ({
      title: contactName(contact), subtitle: contact.deviceId, avatar: contactName(contact)[0] || "?",
      open: () => selectConversation(contact.deviceId)
    }));
    return conversationContacts().map((contact) => ({
      title: contactName(contact), subtitle: contact.deviceId, avatar: contactName(contact)[0] || "?",
      open: () => selectConversation(contact.deviceId)
    }));
  }
  function renderDrawer() {
    list.replaceChildren();
    const query = search.value.trim().toLowerCase();
    if (typeof state === "undefined" || !state.data) {
      list.append(make("div", "cloudless-drawer-empty", "Sign in to load your conversations."));
      return;
    }
    const rows = entriesFor(activeDrawer).filter((row) => `${row.title} ${row.subtitle}`.toLowerCase().includes(query));
    if (!rows.length) {
      const message = activeDrawer === "groups" ? "No group chats yet." : activeDrawer === "contacts" ? "No contacts yet." : "No conversations yet.";
      list.append(make("div", "cloudless-drawer-empty", message));
      return;
    }
    rows.forEach((row) => {
      const button = make("button", "cloudless-drawer-item");
      button.type = "button";
      const avatar = make("span", "cloudless-drawer-avatar", row.avatar);
      const copy = make("span", "cloudless-drawer-copy");
      copy.append(make("strong", "", row.title), make("span", "", row.subtitle));
      button.append(avatar, copy);
      button.addEventListener("click", () => { row.open(); setDrawer(null); });
      list.append(button);
    });
  }
  function setDrawer(kind) {
    activeDrawer = activeDrawer === kind ? null : kind;
    drawer.classList.toggle("open", !!activeDrawer);
    drawer.setAttribute("aria-hidden", String(!activeDrawer));
    railButtons.forEach((button, key) => button.classList.toggle("active", key === activeDrawer));
    if (activeDrawer) {
      drawerTitle.textContent = activeDrawer === "groups" ? "Group Chats" : activeDrawer === "contacts" ? "Contacts" : "Convos";
      search.value = "";
      renderDrawer();
    }
    if (refreshTimer) window.clearInterval(refreshTimer);
    if (activeDrawer) refreshTimer = window.setInterval(renderDrawer, 1500);
  }
  function showResearch() {
    setDrawer(null);
    switchView("research");
  }
  function openPlaceholder(title, description) {
    if (typeof openModal === "function") openModal({
      eyebrow: "CLOUDLESS WORKSPACE", title, intro: description,
      buttons: [{ label: "Close", action: closeModal }]
    });
  }
  close.addEventListener("click", () => setDrawer(null));
  search.addEventListener("input", renderDrawer);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && activeDrawer) setDrawer(null);
  });
  window.addEventListener("resize", () => {
    if (activeDrawer) renderDrawer();
  });
})();
