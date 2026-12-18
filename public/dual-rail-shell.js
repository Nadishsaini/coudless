(function () {
  "use strict";
  if (!/^\/app\/?$/.test(location.pathname)) return;
  document.body.classList.add("app-route");
  const shell = document.querySelector(".app-shell"), main = document.querySelector(".main-area");
  if (!shell || !main) return;
  const make = (tag, cls, text) => { const el = document.createElement(tag); if (cls) el.className = cls; if (text) el.textContent = text; return el; };
  const left = make("aside", "cloudless-left-rail"), drawer = make("aside", "cloudless-drawer"), right = make("aside", "cloudless-right-rail");
  left.setAttribute("aria-label", "Workspace navigation"); drawer.setAttribute("aria-label", "Conversation drawer"); drawer.setAttribute("aria-hidden", "true"); right.setAttribute("aria-label", "Workspace actions");
  const head = make("div", "cloudless-drawer-head"), title = make("strong", "", "Convos"), close = make("button", "", "×");
  close.type = "button"; close.setAttribute("aria-label", "Close drawer"); head.append(title, close);
  const search = make("input", "cloudless-drawer-search"); search.type = "search"; search.placeholder = "Search"; search.setAttribute("aria-label", "Search drawer");
  const list = make("div", "cloudless-drawer-list"); drawer.append(head, search, list);
  const rails = new Map();
  [["convos","💬","Convos"],["groups","👥","Group Chats"],["contacts","📇","Contacts"],["explore","🔭","Explore Research"]].forEach(([key,icon,label]) => {
    const button = make("button", "cloudless-rail-button", icon); button.type="button"; button.title=label; button.setAttribute("aria-label",label);
    button.addEventListener("click", () => key === "explore" ? showResearch() : setDrawer(key)); rails.set(key,button); left.append(button);
  });
  const publish=make("button","cloudless-rail-button","✍️"), settings=make("button","cloudless-rail-button","⚙️");
  publish.type=settings.type="button"; publish.title="Publish Research"; settings.title="Settings"; publish.setAttribute("aria-label",publish.title); settings.setAttribute("aria-label",settings.title);
  publish.addEventListener("click",()=>openPlaceholder("Publish Research","A focused composer for a research note will live here."));
  settings.addEventListener("click",()=>openPlaceholder("Profile & Key Management","Profile and cryptographic key controls will live here.")); right.append(publish,settings);
  shell.insertBefore(left,shell.firstChild); shell.insertBefore(drawer,main); shell.append(right);
  let research=document.getElementById("research-view");
  if(!research){research=make("section","view");research.id="research-view";research.setAttribute("aria-label","Explore Research");const content=make("div","cloudless-research-placeholder");content.append(make("h1","","Explore Research"),make("p","","A quiet, chronological space for public research notes."));research.append(content);main.append(research);}
  let active=null,timer=0;
  function rowsFor(kind){
    if(typeof state==="undefined"||!state.data)return[];
    if(kind==="groups")return(state.data.groups||[]).map(g=>({title:g.name,sub:`${g.memberIds.length} members`,avatar:g.name[0]||"#",open:()=>selectGroup(g.id)}));
    if(kind==="contacts")return(state.data.contacts||[]).map(c=>({title:contactName(c),sub:c.deviceId,avatar:contactName(c)[0]||"?",open:()=>selectConversation(c.deviceId)}));
    return conversationContacts().map(c=>({title:contactName(c),sub:c.deviceId,avatar:contactName(c)[0]||"?",open:()=>selectConversation(c.deviceId)}));
  }
  function render(){list.replaceChildren();if(typeof state==="undefined"||!state.data){list.append(make("div","cloudless-drawer-empty","Sign in to load your conversations."));return;}
    const q=search.value.trim().toLowerCase(),rows=rowsFor(active).filter(r=>`${r.title} ${r.sub}`.toLowerCase().includes(q));
    if(!rows.length){list.append(make("div","cloudless-drawer-empty",active==="groups"?"No group chats yet.":active==="contacts"?"No contacts yet.":"No conversations yet."));return;}
    rows.forEach(r=>{const b=make("button","cloudless-drawer-item"),a=make("span","cloudless-drawer-avatar",r.avatar),c=make("span","cloudless-drawer-copy");b.type="button";c.append(make("strong","",r.title),make("span","",r.sub));b.append(a,c);b.addEventListener("click",()=>{r.open();setDrawer(null);});list.append(b);});
  }
  function setDrawer(kind){active=active===kind?null:kind;drawer.classList.toggle("open",!!active);drawer.setAttribute("aria-hidden",String(!active));rails.forEach((b,k)=>b.classList.toggle("active",k===active));
    if(active){title.textContent=active==="groups"?"Group Chats":active==="contacts"?"Contacts":"Convos";search.value="";render();}if(timer)clearInterval(timer);if(active)timer=setInterval(render,1500);
  }
  function showResearch(){if(active)setDrawer(null);switchView("research");}
  function openPlaceholder(t,d){if(typeof openModal==="function")openModal({eyebrow:"CLOUDLESS WORKSPACE",title:t,intro:d,buttons:[{label:"Close",action:closeModal}]});}
  close.addEventListener("click",()=>setDrawer(null));search.addEventListener("input",render);
  document.addEventListener("keydown",e=>{if(e.key==="Escape"&&active)setDrawer(null);});
})();
