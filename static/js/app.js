"use strict";

function getCsrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute("content") : "";
}

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) {
      continue;
    }
    if (key === "className") {
      node.className = value;
    } else if (key === "textContent") {
      node.textContent = value;
    } else if (key === "dataset") {
      for (const [dKey, dVal] of Object.entries(value)) {
        node.dataset[dKey] = String(dVal);
      }
    } else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (value === true) {
      node.setAttribute(key, "");
    } else {
      node.setAttribute(key, String(value));
    }
  }

  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) {
      continue;
    }
    if (child instanceof Node) {
      node.appendChild(child);
    } else {
      node.appendChild(document.createTextNode(String(child)));
    }
  }
  return node;
}

function clearEl(node) {
  if (node) {
    node.replaceChildren();
  }
}

async function apiFetch(url, options = {}) {
  const opts = { ...options };
  const method = (opts.method || "GET").toUpperCase();
  const headers = new Headers(opts.headers || {});

  if (method !== "GET" && method !== "HEAD") {
    headers.set("X-CSRF-Token", getCsrfToken());
  }
  opts.headers = headers;

  const response = await fetch(url, opts);
  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json")
    ? await response.json()
    : { status: response.ok ? "success" : "error", message: await response.text() };

  if (response.status === 401 && data.message === "Authentication required") {
    window.location.href = "/login";
    throw new Error("Session expired. Redirecting to login.");
  }

  if (!response.ok || data.status === "error" || data.success === false) {
    throw new Error(data.message || `Request failed (${response.status})`);
  }
  return data;
}

function showToast(message, type = "success") {
  const container = document.getElementById("toastContainer");
  if (!container) {
    return;
  }

  const bgMap = {
    success: "text-bg-success",
    danger: "text-bg-danger",
    warning: "text-bg-warning",
    info: "text-bg-primary",
  };
  const iconMap = {
    success: "bi-check-circle-fill",
    danger: "bi-exclamation-triangle-fill",
    warning: "bi-exclamation-circle-fill",
    info: "bi-info-circle-fill",
  };

  const closeBtn = el("button", {
    type: "button",
    className: "btn-close btn-close-white me-2 m-auto",
    "data-bs-dismiss": "toast",
    "aria-label": "Close",
  });

  const toastEl = el(
    "div",
    {
      className: `toast align-items-center border-0 ${bgMap[type] || bgMap.info}`,
      role: "alert",
      "aria-live": "assertive",
      "aria-atomic": "true",
    },
    [
      el("div", { className: "d-flex" }, [
        el("div", { className: "toast-body d-flex align-items-center gap-2" }, [
          el("i", { className: `bi ${iconMap[type] || iconMap.info}` }),
          el("span", { textContent: message }),
        ]),
        closeBtn,
      ]),
    ]
  );

  container.appendChild(toastEl);
  const toast = new bootstrap.Toast(toastEl, { delay: 4000 });
  toastEl.addEventListener("hidden.bs.toast", () => toastEl.remove());
  toast.show();
}

function confirmDialog(title, message) {
  const modalEl = document.getElementById("sharedConfirmModal");
  if (!modalEl) {
    return Promise.resolve(window.confirm(message));
  }
  document.getElementById("sharedConfirmTitle").textContent = title;
  document.getElementById("sharedConfirmBody").textContent = message;

  return new Promise((resolve) => {
    const confirmBtn = document.getElementById("sharedConfirmOkBtn");
    const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
    let settled = false;

    const onConfirm = () => {
      settled = true;
      modal.hide();
      cleanup();
      resolve(true);
    };

    const onHidden = () => {
      if (!settled) {
        cleanup();
        resolve(false);
      }
    };

    function cleanup() {
      confirmBtn.removeEventListener("click", onConfirm);
      modalEl.removeEventListener("hidden.bs.modal", onHidden);
    }

    confirmBtn.addEventListener("click", onConfirm);
    modalEl.addEventListener("hidden.bs.modal", onHidden);
    modal.show();
  });
}

function promptDialog(title, label, defaultValue = "") {
  const modalEl = document.getElementById("sharedPromptModal");
  if (!modalEl) {
    return Promise.resolve(window.prompt(label, defaultValue));
  }
  const titleEl = document.getElementById("sharedPromptTitle");
  const labelEl = document.getElementById("sharedPromptLabel");
  const inputEl = document.getElementById("sharedPromptInput");
  const okBtn = document.getElementById("sharedPromptOkBtn");
  const formEl = document.getElementById("sharedPromptForm");

  titleEl.textContent = title;
  labelEl.textContent = label;
  inputEl.value = defaultValue;

  return new Promise((resolve) => {
    const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
    let settled = false;

    const onSubmit = (e) => {
      e.preventDefault();
      const val = inputEl.value.trim();
      if (!val) {
        return;
      }
      settled = true;
      modal.hide();
      cleanup();
      resolve(val);
    };

    const onHidden = () => {
      if (!settled) {
        cleanup();
        resolve(null);
      }
    };

    function cleanup() {
      formEl.removeEventListener("submit", onSubmit);
      okBtn.removeEventListener("click", onSubmit);
      modalEl.removeEventListener("hidden.bs.modal", onHidden);
    }

    formEl.addEventListener("submit", onSubmit);
    okBtn.addEventListener("click", onSubmit);
    modalEl.addEventListener("hidden.bs.modal", onHidden);
    modal.show();
    setTimeout(() => inputEl.focus(), 150);
  });
}

function setButtonLoading(btn, isLoading, loadingText = "Working...") {
  if (!btn) {
    return;
  }
  if (isLoading) {
    if (!btn.dataset.originalText) {
      btn.dataset.originalText = btn.textContent.trim();
    }
    btn.disabled = true;
    clearEl(btn);
    btn.appendChild(
      el("span", { className: "spinner-border spinner-border-sm me-2", role: "status", "aria-hidden": "true" })
    );
    btn.appendChild(document.createTextNode(loadingText));
  } else {
    btn.disabled = false;
    if (btn.dataset.originalText) {
      btn.textContent = btn.dataset.originalText;
    }
  }
}

function renderEmptyState(container, iconClass, message) {
  clearEl(container);
  container.appendChild(
    el("div", { className: "empty-state" }, [
      el("i", { className: `bi ${iconClass}` }),
      el("p", { className: "mb-0", textContent: message }),
    ])
  );
}

function initSidebarMobile() {
  const toggleBtn = document.getElementById("sidebarToggleBtn");
  const sidebar = document.getElementById("appSidebar");
  const backdrop = document.getElementById("sidebarBackdrop");
  if (!toggleBtn || !sidebar || !backdrop) {
    return;
  }
  const close = () => {
    sidebar.classList.remove("open");
    backdrop.classList.remove("show");
  };
  toggleBtn.addEventListener("click", () => {
    sidebar.classList.toggle("open");
    backdrop.classList.toggle("show");
  });
  backdrop.addEventListener("click", close);
}

function initPasswordToggles() {
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) {
        return;
      }
      const isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      const icon = btn.querySelector("i");
      if (icon) {
        icon.className = isHidden ? "bi bi-eye-slash" : "bi bi-eye";
      }
    });
  });
}

function initCopyButtons() {
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const target = document.getElementById(targetId);
      if (!target || !navigator.clipboard) {
        return;
      }
      try {
        await navigator.clipboard.writeText(target.textContent.trim());
        showToast("Command copied to clipboard", "info");
      } catch (_err) {
        showToast("Unable to copy command", "warning");
      }
    });
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initSidebarMobile();
  initPasswordToggles();
  initCopyButtons();

  const pendingToast = sessionStorage.getItem("pendingToast");
  if (pendingToast) {
    sessionStorage.removeItem("pendingToast");
    try {
      const parsed = JSON.parse(pendingToast);
      if (parsed && parsed.message) {
        showToast(parsed.message, parsed.type || "success");
      }
    } catch (_err) {
      // Ignore malformed stored toast
    }
  }
});
