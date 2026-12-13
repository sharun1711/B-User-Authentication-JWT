const $ = (id) => document.getElementById(id);
const statusEl = $("status");

function setStatus(msg, isError = false) {
  statusEl.textContent = msg;
  statusEl.classList.toggle("error", isError);
}

// The login token lives in an HTTP-only cookie, so this script never touches it.
// fetch() sends the cookie automatically for same-origin requests.
async function api(url, options = {}) {
  let res;
  try {
    res = await fetch(url, { ...options, headers: { "Content-Type": "application/json", ...(options.headers || {}) } });
  } catch { throw new Error("Cannot reach the server. Please try again."); }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) { const err = new Error(body.error || `Request failed (${res.status})`); err.status = res.status; throw err; }
  return body;
}

function showAuth() { $("auth-view").hidden = false; $("app-view").hidden = true; }
function showApp(user) {
  $("user-name").textContent = user.name; // textContent: user text is never run as HTML
  $("auth-view").hidden = true;
  $("app-view").hidden = false;
  loadNotes();
}

function switchTab(toLogin) {
  $("login-form").hidden = !toLogin;
  $("register-form").hidden = toLogin;
  $("tab-login").classList.toggle("active", toLogin);
  $("tab-register").classList.toggle("active", !toLogin);
  setStatus("");
}
$("tab-login").addEventListener("click", () => switchTab(true));
$("tab-register").addEventListener("click", () => switchTab(false));

const formData = (form) => Object.fromEntries(new FormData(form));

async function login(email, password) {
  const { user } = await api("/api/auth/login", { method: "POST", body: JSON.stringify({ email, password }) });
  setStatus("");
  showApp(user);
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const { email, password } = formData(e.target);
  try { await login(email, password); e.target.reset(); }
  catch (err) { setStatus(err.message, true); }
});

$("register-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const data = formData(e.target);
  try {
    await api("/api/auth/register", { method: "POST", body: JSON.stringify(data) });
    await login(data.email, data.password); // log in straight after registering
    e.target.reset();
  } catch (err) { setStatus(err.message, true); }
});

$("logout-btn").addEventListener("click", async () => {
  try { await api("/api/auth/logout", { method: "POST" }); } catch {}
  $("notes").innerHTML = "";
  showAuth();
  switchTab(true);
  setStatus("You have been logged out.");
});

function renderNotes(notes) {
  const list = $("notes");
  list.innerHTML = "";
  if (!notes.length) {
    list.append(Object.assign(document.createElement("li"), { className: "empty", textContent: "No notes yet." }));
    return;
  }
  for (const n of notes) {
    const li = document.createElement("li");
    const span = Object.assign(document.createElement("span"), { textContent: n.text });
    const del = Object.assign(document.createElement("button"), { textContent: "Delete", className: "small danger" });
    del.addEventListener("click", () => removeNote(n.id));
    li.append(span, del);
    list.append(li);
  }
}

// If any protected request returns 401 the session is over: go back to the login screen.
function handleError(err) {
  if (err.status === 401) { showAuth(); setStatus(err.message, true); }
  else setStatus(err.message, true);
}

async function loadNotes() {
  try { renderNotes(await api("/api/notes")); } catch (err) { handleError(err); }
}
async function removeNote(id) {
  try { await api(`/api/notes/${id}`, { method: "DELETE" }); loadNotes(); } catch (err) { handleError(err); }
}
$("note-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const input = $("note-input");
  try { await api("/api/notes", { method: "POST", body: JSON.stringify({ text: input.value }) }); input.value = ""; loadNotes(); }
  catch (err) { handleError(err); }
});

// On page load, check whether the cookie already holds a valid login.
(async function init() {
  try { const { user } = await api("/api/auth/me"); showApp(user); }
  catch { showAuth(); }
})();
