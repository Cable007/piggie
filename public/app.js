const $ = (id) => document.getElementById(id);
let currentMembers = [];

function message(target, text, good = false) {
  const el = $(target);
  el.textContent = text || "";
  el.style.color = good ? "#9ee6bd" : "#ffb5b5";
}
function showDashboard(user) {
  $("authPanel").classList.add("hidden");
  $("dashboard").classList.remove("hidden");
  $("logoutBtn").classList.remove("hidden");
  $("navUser").textContent = user.username;
  loadClan();
}
function showAuth() {
  $("authPanel").classList.remove("hidden");
  $("dashboard").classList.add("hidden");
  $("logoutBtn").classList.add("hidden");
  $("navUser").textContent = "";
}
async function api(url, options = {}) {
  const response = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}
document.querySelectorAll(".tab").forEach(button => button.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b === button));
  $("loginForm").classList.toggle("hidden", button.dataset.tab !== "login");
  $("registerForm").classList.toggle("hidden", button.dataset.tab !== "register");
  message("authMessage", "");
}));
$("loginForm").addEventListener("submit", async event => {
  event.preventDefault(); message("authMessage", "Signing in…", true);
  const form = new FormData(event.currentTarget);
  try {
    const result = await api("/api/login", { method: "POST", body: JSON.stringify(Object.fromEntries(form)) });
    showDashboard(result.user);
  } catch (error) { message("authMessage", error.message); }
});
$("registerForm").addEventListener("submit", async event => {
  event.preventDefault(); message("authMessage", "Creating account…", true);
  const form = new FormData(event.currentTarget);
  try {
    const result = await api("/api/register", { method: "POST", body: JSON.stringify(Object.fromEntries(form)) });
    showDashboard(result.user);
  } catch (error) { message("authMessage", error.message); }
});
$("logoutBtn").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" }).catch(() => {});
  showAuth();
});
async function loadClan() {
  try {
    const { clan } = await api("/api/clan");
    $("clanName").textContent = clan.name;
    $("clanDescription").textContent = clan.description;
    $("memberCount").textContent = clan.members.length;
    $("clanExp").textContent = Number(clan.exp || 0).toLocaleString();
    $("clanLevel").textContent = clan.level ?? "—";
    $("onlineCount").textContent = "—";
    currentMembers = clan.members;
    renderMembers();
  } catch (error) {
    message("globalMessage", error.message);
    if (error.message.includes("archived") || error.message.includes("log in")) showAuth();
  }
}
function renderMembers() {
  const search = $("memberSearch").value.toLowerCase();
  $("memberRows").innerHTML = "";
  currentMembers.filter(m => `${m.username} ${m.id}`.toLowerCase().includes(search)).forEach(member => {
    const tr = document.createElement("tr");
    const name = document.createElement("td");
    if (member.avatar) {
      const img = document.createElement("img"); img.className = "avatar";img.src = member.avatar.startsWith("http")
  ? member.avatar
  : `https://blacket.org${member.avatar.startsWith("/") ? "" : "/"}${member.avatar}`;; img.alt = ""; name.append(img);
    }
    name.append(document.createTextNode(member.username || "Unknown"));
    const id = document.createElement("td"); id.textContent = member.id || "—";
    tr.append(name, id); $("memberRows").append(tr);
  });
}
$("memberSearch").addEventListener("input", renderMembers);
(async () => {
  try { const result = await api("/api/me"); showDashboard(result.user); }
  catch { showAuth(); }
})();
