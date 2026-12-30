const authView = document.getElementById("auth-view");
const dashboardView = document.getElementById("dashboard-view");
const tabLogin = document.getElementById("tab-login");
const tabSignup = document.getElementById("tab-signup");
const loginForm = document.getElementById("login-form");
const signupForm = document.getElementById("signup-form");
const logoutBtn = document.getElementById("logout-btn");

const dropZone = document.getElementById("drop-zone");
const fileInput = document.getElementById("file-input");
const browseBtn = document.getElementById("browse-btn");
const uploadCategory = document.getElementById("upload-category");
const uploadFolder = document.getElementById("upload-folder");
const folderPills = document.getElementById("folder-pills");
const newFolderBtn = document.getElementById("new-folder-btn");

const searchInput = document.getElementById("search-input");
const categoryPills = document.getElementById("category-pills");
const docsGrid = document.getElementById("docs-grid");
const emptyState = document.getElementById("empty-state");
const docCountEl = document.getElementById("doc-count");
const totalSizeEl = document.getElementById("total-size");

const previewModal = document.getElementById("preview-modal");
const modalBackdrop = document.getElementById("modal-backdrop");
const modalClose = document.getElementById("modal-close");
const modalTitle = document.getElementById("modal-title");
const modalBody = document.getElementById("modal-body");

let currentUser = null;
let activeCategory = "All";
let activeFolder = "all";
let searchQuery = "";
let foldersList = [];
let clerkInstance = null;

async function apiFetch(url, options = {}) {
  const headers = new Headers(options.headers || {});
  if (clerkInstance && clerkInstance.session) {
    const token = await clerkInstance.session.getToken();
    if (token) headers.set("Authorization", `Bearer ${token}`);
  }
  return fetch(url, { ...options, headers });
}

const CATEGORIES = ["Identity", "Financial", "Medical", "Education", "Work", "Other"];

function showToast(message, type = "success") {
  const container = document.getElementById("toast-container");
  const toast = document.createElement("div");
  toast.className = `toast ${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 3500);
}

function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
}

function formatDate(iso) {
  return new Date(iso).toLocaleDateString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
}

function getExt(filename) {
  const parts = filename.split(".");
  return parts.length > 1 ? parts.pop().slice(0, 4) : "FILE";
}

// Auth Tab Switching
tabLogin.addEventListener("click", () => {
  tabLogin.classList.add("active");
  tabSignup.classList.remove("active");
  loginForm.classList.remove("hidden");
  signupForm.classList.add("hidden");
});

tabSignup.addEventListener("click", () => {
  tabSignup.classList.add("active");
  tabLogin.classList.remove("active");
  signupForm.classList.remove("hidden");
  loginForm.classList.add("hidden");
});

// Auth Actions
loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const email = document.getElementById("login-email").value.trim();
  const password = document.getElementById("login-password").value;
  try {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Login failed");
    enterDashboard(data.user);
    showToast("Welcome back!");
  } catch (err) {
    showToast(err.message, "error");
  }
});

signupForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const name = document.getElementById("signup-name").value.trim();
  const email = document.getElementById("signup-email").value.trim();
  const password = document.getElementById("signup-password").value;
  try {
    const res = await fetch("/api/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, email, password }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Signup failed");
    enterDashboard(data.user);
    showToast("Account created!");
  } catch (err) {
    showToast(err.message, "error");
  }
});

logoutBtn.addEventListener("click", async () => {
  await fetch("/api/logout", { method: "POST" });
  currentUser = null;
  dashboardView.classList.add("hidden");
  authView.classList.remove("hidden");
  showToast("Signed out");
});

function enterDashboard(user) {
  currentUser = user;
  document.getElementById("user-name").textContent = user.name;
  document.getElementById("user-avatar").textContent = user.name.charAt(0).toUpperCase();
  authView.classList.add("hidden");
  dashboardView.classList.remove("hidden");
  loadFolders().then(loadDocuments);
}

async function loadFolders() {
  try {
    const res = await apiFetch("/api/folders");
    if (!res.ok) return;
    const data = await res.json();
    foldersList = data.folders || [];
    renderFolders();
  } catch {
    // ignore
  }
}

function renderFolders() {
  // Update upload folder dropdown
  const prevUploadVal = uploadFolder.value;
  uploadFolder.innerHTML = `<option value="">Unfiled</option>`;
  for (const f of foldersList) {
    const opt = document.createElement("option");
    opt.value = String(f.id);
    opt.textContent = f.name;
    uploadFolder.appendChild(opt);
  }
  if ([...uploadFolder.options].some((o) => o.value === prevUploadVal)) {
    uploadFolder.value = prevUploadVal;
  }

  // Update folder filter pills
  folderPills.innerHTML = `
    <button class="pill ${activeFolder === "all" ? "active" : ""}" data-folder="all" type="button">All Files</button>
    <button class="pill ${activeFolder === "unfiled" ? "active" : ""}" data-folder="unfiled" type="button">Unfiled</button>
  `;
  for (const f of foldersList) {
    const wrap = document.createElement("div");
    wrap.className = `folder-pill-wrap ${activeFolder === String(f.id) ? "active" : ""}`;
    wrap.innerHTML = `
      <button class="pill" data-folder="${f.id}" type="button">📁 ${f.name} (${f.doc_count})</button>
      <button class="folder-del-btn" data-del-folder="${f.id}" title="Delete folder" type="button">×</button>
    `;
    folderPills.appendChild(wrap);
  }
}

// Documents Loading & Rendering
async function loadDocuments() {
  const params = new URLSearchParams();
  if (activeCategory !== "All") params.set("category", activeCategory);
  if (activeFolder !== "all") params.set("folder_id", activeFolder);
  if (searchQuery) params.set("q", searchQuery);

  try {
    const res = await apiFetch(`/api/documents?${params.toString()}`);
    if (res.status === 401) {
      dashboardView.classList.add("hidden");
      authView.classList.remove("hidden");
      return;
    }
    const data = await res.json();
    renderDocuments(data.documents || []);
  } catch {
    showToast("Failed to load documents", "error");
  }
}

function renderDocuments(docs) {
  docsGrid.innerHTML = "";
  const totalBytes = docs.reduce((sum, d) => sum + d.size_bytes, 0);
  docCountEl.textContent = `${docs.length} document${docs.length === 1 ? "" : "s"}`;
  totalSizeEl.textContent = `${formatBytes(totalBytes)} used`;

  if (docs.length === 0) {
    emptyState.classList.remove("hidden");
    return;
  }
  emptyState.classList.add("hidden");

  for (const doc of docs) {
    const card = document.createElement("div");
    card.className = "doc-card";
    const canPreview =
      doc.mime_type.startsWith("image/") ||
      doc.mime_type === "application/pdf" ||
      doc.mime_type.startsWith("text/");

    const catOptions = CATEGORIES.map(
      (c) => `<option value="${c}" ${doc.category === c ? "selected" : ""}>${c}</option>`
    ).join("");
    const folderOptions = [
      `<option value="" ${!doc.folder_id ? "selected" : ""}>Unfiled</option>`,
      ...foldersList.map(
        (f) =>
          `<option value="${f.id}" ${doc.folder_id === f.id ? "selected" : ""}>📁 ${f.name}</option>`
      ),
    ].join("");

    card.innerHTML = `
      <div class="doc-top">
        <div class="doc-icon">${getExt(doc.original_name)}</div>
        <div class="doc-info">
          <div class="doc-name" title="${doc.original_name}">${doc.original_name}</div>
          <div class="doc-meta">${formatBytes(doc.size_bytes)} • ${formatDate(doc.created_at)}</div>
          <div class="doc-selects">
            <select class="doc-select cat-select" title="Change document type">${catOptions}</select>
            <select class="doc-select folder-select" title="Move to folder">${folderOptions}</select>
          </div>
        </div>
      </div>
      <div class="doc-actions">
        ${canPreview ? `<button class="btn btn-ghost btn-sm preview-btn" type="button">Preview</button>` : ""}
        <button class="btn btn-ghost btn-sm download-btn" type="button">Download</button>
        <button class="btn btn-danger-ghost btn-sm delete-btn" type="button">Delete</button>
      </div>
    `;

    card.querySelector(".cat-select").addEventListener("change", (e) => {
      updateDocument(doc.id, { category: e.target.value });
    });
    card.querySelector(".folder-select").addEventListener("change", (e) => {
      updateDocument(doc.id, { folder_id: e.target.value || null });
    });

    if (canPreview) {
      card.querySelector(".preview-btn").addEventListener("click", () => openPreview(doc));
    }
    card.querySelector(".download-btn").addEventListener("click", () => downloadDocument(doc));
    card.querySelector(".delete-btn").addEventListener("click", () => deleteDocument(doc.id));
    docsGrid.appendChild(card);
  }
}

// File Upload
browseBtn.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => {
  if (fileInput.files.length > 0) uploadFiles(fileInput.files);
  fileInput.value = "";
});

dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("dragover");
});

dropZone.addEventListener("dragleave", () => {
  dropZone.classList.remove("dragover");
});

dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("dragover");
  if (e.dataTransfer.files.length > 0) {
    uploadFiles(e.dataTransfer.files);
  }
});

async function uploadFiles(files) {
  const formData = new FormData();
  formData.append("category", uploadCategory.value);
  if (uploadFolder.value) {
    formData.append("folder_id", uploadFolder.value);
  }
  for (const f of files) {
    formData.append("file", f);
  }

  try {
    const res = await apiFetch("/api/documents", {
      method: "POST",
      body: formData,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Upload failed");
    showToast(`Uploaded ${data.documents.length} file(s)`);
    loadFolders().then(loadDocuments);
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function updateDocument(id, payload) {
  try {
    const res = await apiFetch(`/api/documents/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error("Update failed");
    showToast("Updated");
    loadFolders().then(loadDocuments);
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function deleteDocument(id) {
  if (!confirm("Delete this document permanently?")) return;
  try {
    const res = await apiFetch(`/api/documents/${id}`, { method: "DELETE" });
    if (!res.ok) throw new Error("Delete failed");
    showToast("Document deleted");
    loadDocuments();
  } catch (err) {
    showToast(err.message, "error");
  }
}

// Preview Modal & Download
async function downloadDocument(doc) {
  try {
    const res = await apiFetch(`/api/documents/${doc.id}/download`);
    if (!res.ok) throw new Error("Download failed");
    const blob = await res.blob();
    const blobUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = blobUrl;
    a.download = doc.original_name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  } catch (err) {
    showToast(err.message, "error");
  }
}

async function openPreview(doc) {
  modalTitle.textContent = doc.original_name;
  modalBody.innerHTML = `<p style="color: var(--text-muted);">Loading preview...</p>`;
  previewModal.classList.remove("hidden");

  try {
    const res = await apiFetch(`/api/documents/${doc.id}/download?inline=1`);
    if (!res.ok) throw new Error("Could not load preview");
    const blob = await res.blob();
    const blobUrl = URL.createObjectURL(blob);
    modalBody.innerHTML = "";
    if (doc.mime_type.startsWith("image/")) {
      const img = document.createElement("img");
      img.src = blobUrl;
      img.alt = doc.original_name;
      modalBody.appendChild(img);
    } else {
      const iframe = document.createElement("iframe");
      iframe.src = blobUrl;
      modalBody.appendChild(iframe);
    }
  } catch (err) {
    modalBody.innerHTML = `<p style="color: #fca5a5;">${err.message}</p>`;
  }
}

function closePreview() {
  previewModal.classList.add("hidden");
  modalBody.innerHTML = "";
}

modalClose.addEventListener("click", closePreview);
modalBackdrop.addEventListener("click", closePreview);

// Search & Filter
searchInput.addEventListener("input", () => {
  searchQuery = searchInput.value.trim();
  loadDocuments();
});

categoryPills.addEventListener("click", (e) => {
  const pill = e.target.closest(".pill");
  if (!pill) return;
  categoryPills.querySelectorAll(".pill").forEach((p) => p.classList.remove("active"));
  pill.classList.add("active");
  activeCategory = pill.dataset.cat;
  loadDocuments();
});

newFolderBtn.addEventListener("click", async () => {
  const name = prompt("Enter new folder name:");
  if (!name || !name.trim()) return;
  try {
    const res = await apiFetch("/api/folders", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: name.trim() }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Could not create folder");
    showToast(`Folder "${data.folder.name}" created`);
    loadFolders();
  } catch (err) {
    showToast(err.message, "error");
  }
});

folderPills.addEventListener("click", async (e) => {
  const delBtn = e.target.closest("[data-del-folder]");
  if (delBtn) {
    const fid = delBtn.dataset.delFolder;
    if (!confirm("Delete this folder? Files inside will become Unfiled.")) return;
    try {
      const res = await apiFetch(`/api/folders/${fid}`, { method: "DELETE" });
      if (!res.ok) throw new Error("Failed to delete folder");
      if (activeFolder === fid) activeFolder = "all";
      showToast("Folder deleted");
      loadFolders().then(loadDocuments);
    } catch (err) {
      showToast(err.message, "error");
    }
    return;
  }

  const pill = e.target.closest("[data-folder]");
  if (!pill) return;
  activeFolder = pill.dataset.folder;
  renderFolders();
  loadDocuments();
});

// Init
(async function init() {
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }
  const urlParams = new URLSearchParams(window.location.search);
  const err = urlParams.get("error");
  if (err) {
    showToast(err, "error");
    window.history.replaceState({}, "", "/");
  }

  try {
    const cfgRes = await fetch("/api/config");
    const cfg = await cfgRes.json();
    if (cfg.clerkPublishableKey) {
      const googleBtn = document.querySelector(".btn-google");
      if (googleBtn) {
        googleBtn.addEventListener("click", async (e) => {
          e.preventDefault();
          try {
            if (!clerkInstance) {
              await new Promise((resolve, reject) => {
                const script = document.createElement("script");
                script.src = "https://cdn.jsdelivr.net/npm/@clerk/clerk-js@latest/dist/clerk.browser.js";
                script.setAttribute("data-clerk-publishable-key", cfg.clerkPublishableKey);
                script.crossOrigin = "anonymous";
                script.onload = resolve;
                script.onerror = reject;
                document.head.appendChild(script);
              });
              clerkInstance = window.Clerk;
              await clerkInstance.load();
            }
            if (clerkInstance.user) {
              enterDashboard({
                name: clerkInstance.user.fullName || clerkInstance.user.primaryEmailAddress?.emailAddress || "User",
              });
            } else {
              clerkInstance.redirectToSignIn({ redirectUrl: window.location.href });
            }
          } catch {
            showToast("Could not open Clerk Sign-In", "error");
          }
        });
      }
    }
  } catch {
    // ignore
  }

  try {
    const res = await fetch("/api/me");
    if (res.ok) {
      const data = await res.json();
      enterDashboard(data.user);
      return;
    }
  } catch {
    // ignore
  }
  authView.classList.remove("hidden");
})();
