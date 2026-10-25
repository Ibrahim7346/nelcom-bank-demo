const money = n => new Intl.NumberFormat("en-NG", {
  style: "currency",
  currency: "NGN",
  minimumFractionDigits: 2,
  maximumFractionDigits: 2
}).format(Number(n));

function show(id, message, type = "info") {
  const el = document.getElementById(id);
  el.textContent = message;
  el.className = "notice show " + type;
}

async function api(url, options = {}) {
  const response = await fetch(url, {
    credentials: "same-origin",
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(options.headers || {})
    }
  });

  const data = await response.json().catch(() => ({}));

  if (response.status === 401 || response.status === 403) {
    window.location.href = "/auth";
    throw new Error("Please log in again.");
  }

  if (!response.ok) {
    throw new Error(data.error || data.message || "Request failed.");
  }

  return data;
}

function updateProfileAvatar(avatarUrl) {
  const avatar = document.getElementById("profileAvatar");
  if (!avatar) return;

  avatar.replaceChildren();

  if (avatarUrl) {
    const image = document.createElement("img");
    image.src = avatarUrl;
    image.alt = "Profile picture";
    image.onerror = () => {
      avatar.replaceChildren();
      avatar.textContent = "👤";
    };
    avatar.appendChild(image);
  } else {
    avatar.textContent = "👤";
  }
}

let allTransactions = [];

function filterAndRenderTransactions() {
  const search = (document.getElementById("historySearch")?.value || "")
    .trim().toLowerCase();
  const status = document.getElementById("historyStatus")?.value || "all";

  const filtered = allTransactions.filter(tx => {
    const haystack = [
      tx.bank,
      tx.id,
      tx.account_last4,
      tx.status
    ].join(" ").toLowerCase();

    const matchesSearch = haystack.includes(search);
    const matchesStatus = status === "all" ||
      String(tx.status || "").toUpperCase() === "SIMULATED_NOT_SENT";

    return matchesSearch && matchesStatus;
  });

  renderTransactions(filtered);
}

function renderTransactions(rows) {
  const history = document.getElementById("history");
  history.replaceChildren();

  if (!rows.length) {
    const empty = document.createElement("div");
    empty.className = "transaction";
    empty.textContent = "No transactions match your search.";
    history.appendChild(empty);
    return;
  }

  for (const tx of rows) {
    const item = document.createElement("div");
    item.className = "transaction";

    const row = document.createElement("div");
    row.className = "tx-row";

    const title = document.createElement("strong");
    title.textContent = "Simulated transfer · " + (tx.bank || "Unknown bank");

    const value = document.createElement("span");
    value.className = "negative";
    value.textContent = "−" + money(tx.amount);

    row.append(title, value);

    const meta = document.createElement("div");
    meta.className = "tx-meta";

    const last4 = String(tx.account_last4 || "----").slice(-4);
    const date = tx.created_at
      ? new Date(tx.created_at).toLocaleString()
      : "Date unavailable";

    meta.textContent =
      "•••• " + last4 + " · " + date + " · SIMULATED — NOT SENT";

    const reference = document.createElement("div");
    reference.className = "tx-meta";
    reference.textContent = "Reference: " + (tx.id || "Unavailable");

    const receiptButton = document.createElement("button");
    receiptButton.type = "button";
    receiptButton.className = "secondary";
    receiptButton.textContent = "View receipt";
    receiptButton.addEventListener("click", () => {
      navigateToView("transferPanel");
      renderTransferReceipt(tx);
      document.getElementById("receiptPanel")?.scrollIntoView({
        behavior: "smooth",
        block: "center"
      });
    });

    item.append(row, meta, reference, receiptButton);
    history.appendChild(item);
  }
}

document.getElementById("historySearch")?.addEventListener(
  "input", filterAndRenderTransactions
);
document.getElementById("historyStatus")?.addEventListener(
  "change", filterAndRenderTransactions
);

async function refreshDashboard() {
  const [user, transactions] = await Promise.all([
    api("/api/me"),
    api("/api/transactions")
  ]);

  document.getElementById("balance").textContent = money(user.balance);
  document.getElementById("txCount").textContent = transactions.length;

  allTransactions = transactions;
  filterAndRenderTransactions();

  let accountLabel = document.getElementById("accountEmail");

  if (!accountLabel) {
    accountLabel = document.createElement("span");
    accountLabel.id = "accountEmail";
    accountLabel.style.fontSize = "0.85rem";

    const topbar = document.querySelector(".topbar");
    if (topbar) topbar.appendChild(accountLabel);
  }

  accountLabel.textContent = user.email + " · DEMO";

  const displayNameInput = document.getElementById("displayNameInput");
  if (displayNameInput) {
    displayNameInput.value = user.display_name || user.email.split("@")[0];
  }

  const displayName = document.getElementById("profileDisplayName");
  const profileEmail = document.getElementById("profileEmail");

  if (displayName) {
    displayName.textContent = user.display_name || user.email.split("@")[0];
  }
  if (profileEmail) {
    profileEmail.textContent = user.email;
  }

  updateProfileAvatar(
    user.avatar_filename
      ? "/api/profile/avatar/" + encodeURIComponent(user.avatar_filename)
      : null
  );

  let logoutButton = document.getElementById("logoutButton");

  if (!logoutButton) {
    logoutButton = document.createElement("button");
    logoutButton.id = "logoutButton";
    logoutButton.type = "button";
    logoutButton.className = "secondary";
    logoutButton.textContent = "Log out";

    document.querySelector(".topbar")?.appendChild(logoutButton);

    logoutButton.addEventListener("click", async () => {
      try {
        await api("/api/logout", { method: "POST" });
        window.location.href = "/auth";
      } catch (error) {
        show("transferNotice", error.message, "warn");
      }
    });
  }
}


const avatarForm = document.getElementById("avatarForm");

if (avatarForm) {
  avatarForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    const input = document.getElementById("avatarInput");
    const notice = document.getElementById("avatarNotice");
    const submitButton = avatarForm.querySelector('button[type="submit"]');
    const file = input.files?.[0];

    if (!file) {
      show("avatarNotice", "Choose an image first.", "error");
      return;
    }

    if (file.size > 3 * 1024 * 1024) {
      show("avatarNotice", "Image must be 3 MB or smaller.", "error");
      return;
    }

    submitButton.disabled = true;
    show("avatarNotice", "Uploading picture…", "info");

    try {
      const formData = new FormData();
      formData.append("avatar", file);

      const response = await fetch("/api/profile/avatar", {
        method: "POST",
        credentials: "same-origin",
        body: formData
      });

      const result = await response.json().catch(() => ({}));

      if (response.status === 401 || response.status === 403) {
        window.location.href = "/auth";
        return;
      }

      if (!response.ok) {
        throw new Error(result.error || "Could not upload picture.");
      }

      updateProfileAvatar(result.avatar_url + "?t=" + Date.now());
      input.value = "";
      show("avatarNotice", result.message || "Profile picture updated.", "success");
      await refreshDashboard();
    } catch (error) {
      show("avatarNotice", error.message || "Could not upload picture.", "error");
    } finally {
      submitButton.disabled = false;
    }
  });
}

const removeAvatarButton = document.getElementById("removeAvatar");

if (removeAvatarButton) {
  removeAvatarButton.addEventListener("click", async () => {
    const notice = document.getElementById("avatarNotice");
    removeAvatarButton.disabled = true;
    show("avatarNotice", "Removing picture…", "info");

    try {
      const result = await api("/api/profile/avatar", { method: "DELETE" });
      updateProfileAvatar(null);
      const input = document.getElementById("avatarInput");
      if (input) input.value = "";
      show("avatarNotice", result.message || "Profile picture removed.", "success");
      await refreshDashboard();
    } catch (error) {
      show("avatarNotice", error.message || "Could not remove picture.", "error");
    } finally {
      removeAvatarButton.disabled = false;
    }
  });
}

const profileForm = document.getElementById("profileForm");

if (profileForm) {
  profileForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    const input = document.getElementById("displayNameInput");
    const notice = document.getElementById("profileNotice");
    const button = profileForm.querySelector('button[type="submit"]');
    const display_name = input.value.trim();

    if (!display_name || display_name.length > 60) {
      notice.textContent = "Enter a display name between 1 and 60 characters.";
      notice.className = "notice error";
      return;
    }

    button.disabled = true;
    notice.textContent = "Saving profile…";
    notice.className = "notice info";

    try {
      const result = await api("/api/profile", {
        method: "PATCH",
        body: JSON.stringify({ display_name })
      });

      notice.textContent = result.message || "Profile updated successfully.";
      notice.className = "notice success";

      await refreshDashboard();
    } catch (error) {
      notice.textContent = error.message || "Could not save profile.";
      notice.className = "notice error";
    } finally {
      button.disabled = false;
    }
  });
}


document.getElementById("lookup").addEventListener("click", () => {
  const bank = document.getElementById("bank").value;
  const account = document.getElementById("account").value.trim();

  if (!bank || !/^\d{10}$/.test(account)) {
    show("lookupNotice",
      "Choose a bank and enter a 10-digit demo account number.",
      "warn");
    return;
  }

  document.getElementById("recipientName").value = "";

  show("lookupNotice",
    "Demo only: no bank API was contacted, and the account holder was not verified.",
    "warn");
});


function renderTransferReceipt(transaction) {
  const panel = document.getElementById("receiptPanel");
  if (!panel || !transaction) return;

  const safe = value => String(value ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;",
    '"': "&quot;", "'": "&#39;"
  })[c]);

  const amount = Number(transaction.amount);
  const amountText = Number.isFinite(amount)
    ? new Intl.NumberFormat("en-NG", {
        style: "currency", currency: "NGN"
      }).format(amount)
    : "Unavailable";

  const date = transaction.created_at
    ? new Date(transaction.created_at)
    : null;
  const dateText = date && !Number.isNaN(date.getTime())
    ? date.toLocaleString()
    : "Unavailable";

  panel.innerHTML = `
    <div class="nelcom-receipt">
      <h2>NELCOM Demo Receipt</h2>
      <p><strong>SIMULATED — NOT SENT</strong></p>
      <p>No money was transferred. This is not proof of a real payment.</p>
      <hr>
      <p><strong>Amount:</strong> ${safe(amountText)}</p>
      <p><strong>Bank:</strong> ${safe(transaction.bank || "Unavailable")}</p>
      <p><strong>Recipient account:</strong> •••• ${safe(transaction.account_last4 || "----")}</p>
      <p><strong>Reference:</strong> ${safe(transaction.id || "Unavailable")}</p>
      <p><strong>Date:</strong> ${safe(dateText)}</p>
      <p><strong>Status:</strong> SIMULATED — NOT SENT</p>
      <button type="button" id="printReceiptButton">Print / Save as PDF</button>
      <button type="button" id="closeReceiptButton">Close receipt</button>
    </div>`;

  panel.hidden = false;

  document.getElementById("printReceiptButton").addEventListener("click", () => {
    document.body.classList.add("nelcom-printing-receipt");
    window.print();
  });

  document.getElementById("closeReceiptButton").addEventListener("click", () => {
    panel.hidden = true;
  });
}

window.addEventListener("afterprint", () => {
  document.body.classList.remove("nelcom-printing-receipt");
});

document.getElementById("transferForm").addEventListener("submit", async event => {
  event.preventDefault();

  const amount = document.getElementById("amount").value;
  const bank = document.getElementById("bank").value;
  const account = document.getElementById("account").value.trim();

  if (!bank || !/^\d{10}$/.test(account)) {
    show("transferNotice",
      "Choose a bank and enter a valid 10-digit demo account number.",
      "warn");
    return;
  }

  try {
    const result = await api("/api/simulate-transfer", {
      method: "POST",
      body: JSON.stringify({ amount, bank, account })
    });

    show("transferNotice",
      "SIMULATION ONLY: " + result.message +
      " Your demo balance was updated; no real money was sent.",
      "success");
    if (result.transaction) {
      renderTransferReceipt(result.transaction);
    }


    document.getElementById("transferForm").reset();
    document.getElementById("recipientName").value = "";

    await refreshDashboard();
  } catch (error) {
    show("transferNotice", error.message, "warn");
  }
});

document.getElementById("replenishBalance").addEventListener("click", async () => {
  const confirmed = window.confirm(
    "Restore your demo balance to ₦5,000.00? Transaction history will be preserved."
  );
  if (!confirmed) return;

  try {
    const result = await api("/api/replenish-demo-balance", {
      method: "POST"
    });

    await refreshDashboard();
    show("settingsDemoNotice", result.message, "success");
  } catch (error) {
    show("settingsDemoNotice", error.message, "warn");
  }
});

document.getElementById("reset").addEventListener("click", async () => {
  try {
    await api("/api/reset-demo", { method: "POST" });

    document.getElementById("transferForm").reset();
    document.getElementById("recipientName").value = "";
    document.getElementById("lookupNotice").className = "notice";
    document.getElementById("transferNotice").className = "notice";

    await refreshDashboard();
    show("transferNotice",
      "Your demo transaction history has been cleared.",
      "success");
  } catch (error) {
    show("transferNotice", error.message, "warn");
  }
});

refreshDashboard().catch(error => {
  show("transferNotice", error.message, "warn");
});

// Sidebar navigation: switch between existing dashboard sections.
function navigateToView(targetId, options = {}) {
  const target = document.getElementById(targetId);
  if (!target) return;

  const views = {
    dashboardTop: {
      title: "Dashboard",
      subtitle: "Welcome to your NELCOM banking laboratory."
    },
    accountsPanel: {
      title: "My Accounts",
      subtitle: "Coming soon: planned bank-account integration features."
    },
    transferPanel: {
      title: "Transfers",
      subtitle: "Test transfers safely in the NELCOM simulation."
    },
    historyPanel: {
      title: "Transactions",
      subtitle: "Search and review simulated transactions and receipts."
    },
    beneficiariesPanel: {
      title: "Beneficiaries",
      subtitle: "Manage fictional recipients saved for testing."
    },
    settingsPanel: {
      title: "Settings",
      subtitle: "Review your demo account and security information."
    }
  };

  const view = views[targetId];
  if (!view) return;

  const isDashboard = targetId === "dashboardTop";
  const isTransferArea =
    targetId === "transferPanel" || targetId === "historyPanel";

  const cards = document.querySelector(".cards");
  const transferPanel = document.getElementById("transferPanel");
  const historyPanel = document.getElementById("historyPanel");
  const sectionGrid = transferPanel?.closest(".section-grid");

  if (cards) cards.style.display = isDashboard ? "" : "none";

  const panelViews = [
    "accountsPanel",
    "beneficiariesPanel",
    "settingsPanel"
  ];

  panelViews.forEach(id => {
    const panel = document.getElementById(id);
    if (panel) panel.style.display = id === targetId ? "" : "none";
  });

  if (transferPanel) {
    transferPanel.style.display =
      targetId === "transferPanel" ? "" : "none";
  }

  if (historyPanel) {
    historyPanel.style.display =
      targetId === "historyPanel" ? "" : "none";
  }

  if (sectionGrid) {
    sectionGrid.style.display = isTransferArea ? "" : "none";
  }

  const heading = document.querySelector("#dashboardTop h1");
  const subtitle = document.querySelector("#dashboardTop .subtitle");
  if (heading) heading.textContent = view.title;
  if (subtitle) subtitle.textContent = view.subtitle;

  document.querySelectorAll(".nav-item[data-target]").forEach(nav => {
    const active = nav.dataset.target === targetId;
    nav.classList.toggle("active", active);
    nav.setAttribute("aria-current", active ? "page" : "false");
  });

  if (options.scroll !== false) {
    document.getElementById("dashboardTop")?.scrollIntoView({
      behavior: "smooth",
      block: "start"
    });
  }
}

document.querySelectorAll(".nav-item[data-target]").forEach(item => {
  item.addEventListener("click", () => {
    navigateToView(item.dataset.target);
  });

  item.addEventListener("keydown", event => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      navigateToView(item.dataset.target);
    }
  });
});

// Start on the dashboard while preserving the existing page and API.
navigateToView("dashboardTop", { scroll: false });

// Demo beneficiaries: stored in SQLite through the Flask API.
const beneficiaryForm = document.getElementById("beneficiaryForm");
const beneficiaryList = document.getElementById("beneficiaryList");
const beneficiaryNotice = document.getElementById("beneficiaryNotice");
const savedBeneficiarySelect = document.getElementById("savedBeneficiary");

let demoBeneficiaries = [];

function showBeneficiaryNotice(message, type = "info") {
  beneficiaryNotice.textContent = message;
  beneficiaryNotice.className = `notice show ${type}`;
}

function renderBeneficiaries() {
  beneficiaryList.replaceChildren();

  if (demoBeneficiaries.length === 0) {
    beneficiaryList.textContent = "No demo beneficiaries saved yet.";
    return;
  }

  demoBeneficiaries.forEach(person => {
    const row = document.createElement("div");
    row.className = "transaction";

    const title = document.createElement("strong");
    title.textContent = person.name;

    const details = document.createElement("div");
    details.className = "tx-meta";
    details.textContent =
      `${person.bank} · •••• ${person.account_last4} · Demo only`;

    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "secondary";
    remove.textContent = "Remove";

    remove.addEventListener("click", async () => {
      remove.disabled = true;

      try {
        const response = await fetch(
          `/api/beneficiaries/${encodeURIComponent(person.id)}`,
          { method: "DELETE" }
        );
        const result = await response.json();

        if (!response.ok) {
          throw new Error(result.error || "Could not remove beneficiary.");
        }

        showBeneficiaryNotice(result.message || "Demo beneficiary removed.");
        await loadBeneficiaries();
      } catch (error) {
        showBeneficiaryNotice(error.message, "warn");
        remove.disabled = false;
      }
    });

    row.append(title, details, remove);
    beneficiaryList.appendChild(row);
  });
}
function renderSavedBeneficiaryOptions() {
  savedBeneficiarySelect.replaceChildren();

  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = "Choose a saved recipient (optional)";
  savedBeneficiarySelect.appendChild(placeholder);

  demoBeneficiaries.forEach(person => {
    const option = document.createElement("option");
    option.value = person.id;
    option.textContent =
      `${person.name} — ${person.bank} · •••• ${person.account_last4}`;

    savedBeneficiarySelect.appendChild(option);
  });
}
async function loadBeneficiaries() {
  beneficiaryList.textContent = "Loading demo beneficiaries...";

  try {
    const response = await fetch("/api/beneficiaries");
    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Could not load beneficiaries.");
    }

    demoBeneficiaries = result;
    renderBeneficiaries();
    renderSavedBeneficiaryOptions();
  } catch (error) {
    demoBeneficiaries = [];
    beneficiaryList.textContent = "Could not load beneficiaries. Please refresh or log in again.";
    console.error("Loading beneficiaries failed:", error);
  }
}

beneficiaryForm.addEventListener("submit", async event => {
  event.preventDefault();

  const name = document.getElementById("beneficiaryName").value.trim();
  const account = document.getElementById("beneficiaryAccount").value.trim();
  const bank = document.getElementById("beneficiaryBank").value;

  if (!name || !/^[0-9]{10}$/.test(account) || !bank) {
    showBeneficiaryNotice(
      "Enter a name, bank and 10-digit fictional demo account number.",
      "warn"
    );
    return;
  }

  const submitButton = beneficiaryForm.querySelector('button[type="submit"]');
  submitButton.disabled = true;

  try {
    const response = await fetch("/api/beneficiaries", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, account, bank })
    });

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Could not save beneficiary.");
    }

    beneficiaryForm.reset();
    showBeneficiaryNotice(
      result.message || "Demo beneficiary saved. No real account was checked."
    );
    await loadBeneficiaries();
  } catch (error) {
    showBeneficiaryNotice(error.message, "warn");
  } finally {
    submitButton.disabled = false;
  }
});
savedBeneficiarySelect.addEventListener("change", async () => {
  const beneficiaryId = savedBeneficiarySelect.value;

  if (!beneficiaryId) {
    document.getElementById("recipientName").value = "";
    show(
      "lookupNotice",
      "Choose a saved recipient or enter demo account details manually.",
      "info"
    );
    return;
  }

  savedBeneficiarySelect.disabled = true;

  try {
    const response = await fetch(
      `/api/beneficiaries/${encodeURIComponent(beneficiaryId)}/details`
    );

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Could not load beneficiary details.");
    }

    document.getElementById("bank").value = result.bank;
    document.getElementById("account").value = result.account;
    document.getElementById("recipientName").value = result.name;

    show(
      "lookupNotice",
      "Saved demo recipient selected. No bank account was verified.",
      "info"
    );
  } catch (error) {
    show("lookupNotice", error.message, "warn");
  } finally {
    savedBeneficiarySelect.disabled = false;
  }
});
loadBeneficiaries();


// My Accounts: placeholder until an authorized bank-data provider is integrated.
const connectBankButton = document.getElementById("connectBankButton");

if (connectBankButton) {
  connectBankButton.addEventListener("click", () => {
    show(
      "connectBankNotice",
      "Bank connection is not available yet. No bank was contacted and no account data was accessed. Never enter your bank password, PIN, or OTP here.",
      "info"
    );
  });
}


document.getElementById("viewTransactionsButton")?.addEventListener("click", () => {
  navigateToView("historyPanel");
});
