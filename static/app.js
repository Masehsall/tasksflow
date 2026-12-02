const list = document.getElementById("task-list");
const form = document.getElementById("task-form");
const input = document.getElementById("task-input");
const errorBox = document.getElementById("error");
const CSRF = document.querySelector('meta[name="csrf-token"]').content;

// Every request carries the CSRF token; a 401 means the session expired.
async function api(url, options = {}) {
  const res = await fetch(url, {
    ...options,
    credentials: "same-origin",
    headers: { "X-CSRF-Token": CSRF, ...(options.headers || {}) },
  });
  if (res.status === 401) {
    window.location.href = "/login";
    throw new Error("Not logged in");
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    showError(body.error || `Request failed (${res.status})`);
    throw new Error(body.error);
  }
  showError("");
  return res;
}

function showError(msg) {
  errorBox.textContent = msg; // textContent, never innerHTML, so user data can't inject HTML
  errorBox.hidden = !msg;
}

async function loadTasks() {
  const tasks = await (await api("/api/tasks")).json();
  list.replaceChildren();
  for (const t of tasks) {
    const li = document.createElement("li");
    if (t.done) li.classList.add("done");

    const span = document.createElement("span");
    span.textContent = t.title;
    span.addEventListener("click", () => toggleTask(t.id));

    const del = document.createElement("button");
    del.textContent = "✕";
    del.setAttribute("aria-label", "Delete task");
    del.addEventListener("click", () => deleteTask(t.id));

    li.append(span, del);
    list.append(li);
  }
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const title = input.value.trim();
  if (!title) return;
  try {
    await api("/api/tasks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title }),
    });
    input.value = "";
    loadTasks();
  } catch {}
});

async function toggleTask(id) {
  try { await api(`/api/tasks/${id}`, { method: "PATCH" }); loadTasks(); } catch {}
}

async function deleteTask(id) {
  try { await api(`/api/tasks/${id}`, { method: "DELETE" }); loadTasks(); } catch {}
}

loadTasks().catch(() => {});
