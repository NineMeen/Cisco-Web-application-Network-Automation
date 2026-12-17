"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const root = document.getElementById("dhcpRoot");
  const deviceP = root.dataset.deviceP;
  const deviceSelect = document.getElementById("device_id");
  const dhcpForm = document.getElementById("dhcpForm");
  const createBtn = document.getElementById("createDhcpBtn");
  const dhcpPoolList = document.getElementById("dhcpPoolList");
  const excludedAddressesList = document.getElementById("excludedAddressesList");
  const editModalEl = document.getElementById("editDHCPModal");
  const editDHCPForm = document.getElementById("editDHCPForm");
  const saveEditBtn = document.getElementById("saveEditDHCP");
  const editModal = bootstrap.Modal.getOrCreateInstance(editModalEl);

  function openEditDHCPModal(pool) {
    document.getElementById("editOldPoolName").value = pool.name;
    document.getElementById("editPoolName").value = pool.name;
    document.getElementById("editNetworkAddress").value = pool.network || "";
    document.getElementById("editSubnetMask").value = pool.subnet || "";
    document.getElementById("editDefaultRouter").value = pool.default_router || "";
    document.getElementById("editDnsServer").value = pool.dns_server || "";
    document.getElementById("editDomainName").value = pool.domain_name || "";
    document.getElementById("editLeaseTime").value = pool.lease_time
      ? pool.lease_time.split(" ")[0]
      : "";
    editModal.show();
  }

  function renderDHCPPoolsUI(data) {
    clearEl(dhcpPoolList);
    clearEl(excludedAddressesList);

    const pools = data.pools || [];
    if (pools.length === 0) {
      renderEmptyState(dhcpPoolList, "bi-diagram-3", "No DHCP pools configured on this device.");
    } else {
      pools.forEach((pool) => {
        const card = el("div", { className: "border rounded-3 p-3 mb-3 bg-light" }, [
          el("div", { className: "d-flex justify-content-between align-items-center mb-2" }, [
            el("h6", { className: "mb-0 fw-bold", textContent: pool.name }),
            el("div", { className: "btn-group btn-group-sm" }, [
              el("button", {
                type: "button",
                className: "btn btn-outline-primary",
                textContent: "Edit",
                onClick: () => openEditDHCPModal(pool),
              }),
              el("button", {
                type: "button",
                className: "btn btn-outline-danger",
                textContent: "Delete",
                onClick: () => deletePool(pool.name),
              }),
            ]),
          ]),
          el("div", { className: "row g-2 small text-secondary" }, [
            el("div", { className: "col-sm-6 mono-val", textContent: `Network: ${pool.network || "Not set"}` }),
            el("div", { className: "col-sm-6 mono-val", textContent: `Mask: ${pool.subnet || "Not set"}` }),
            el("div", { className: "col-sm-6 mono-val", textContent: `Gateway: ${pool.default_router || "Not set"}` }),
            el("div", { className: "col-sm-6 mono-val", textContent: `DNS: ${pool.dns_server || "Not set"}` }),
            el("div", { className: "col-sm-6", textContent: `Domain: ${pool.domain_name || "Not set"}` }),
            el("div", { className: "col-sm-6", textContent: `Lease: ${pool.lease_time || "Not set"}` }),
          ]),
        ]);
        dhcpPoolList.appendChild(card);
      });
    }

    const excluded = data.excluded || [];
    if (excluded.length === 0) {
      renderEmptyState(excludedAddressesList, "bi-slash-circle", "No excluded addresses configured.");
    } else {
      excluded.forEach((item) => {
        const addr = item.address ? item.address : `${item.start} - ${item.end}`;
        excludedAddressesList.appendChild(
          el("div", { className: "d-flex justify-content-between align-items-center border rounded-3 px-3 py-2 mb-2 bg-light" }, [
            el("span", { className: "mono-val small fw-medium", textContent: addr }),
            el("button", {
              type: "button",
              className: "btn btn-sm btn-outline-danger",
              textContent: "Delete",
              onClick: () => deleteExcludedAddress(addr),
            }),
          ])
        );
      });
    }
  }

  async function loadDHCPPools() {
    const deviceId = deviceSelect.value;
    if (!deviceId) {
      renderEmptyState(dhcpPoolList, "bi-diagram-3", "Select a device to load DHCP pools.");
      renderEmptyState(excludedAddressesList, "bi-slash-circle", "Select a device to load excluded addresses.");
      return;
    }

    try {
      const data = await apiFetch(
        `/get_dhcp_pools?device_id=${encodeURIComponent(deviceId)}&device_p=${encodeURIComponent(deviceP)}`
      );
      renderDHCPPoolsUI(data);
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function deletePool(poolName) {
    const confirmed = await confirmDialog(
      "Delete DHCP Pool",
      `Are you sure you want to delete DHCP pool "${poolName}"?`
    );
    if (!confirmed) {
      return;
    }

    try {
      const data = await apiFetch("/delete_dhcp_pool", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          device_id: deviceSelect.value,
          pool_name: poolName,
          device_p: deviceP,
        }),
      });
      showToast(data.message || "DHCP pool deleted", "success");
      await loadDHCPPools();
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function deleteExcludedAddress(excludedAddress) {
    const confirmed = await confirmDialog(
      "Remove Excluded Address",
      `Remove excluded address "${excludedAddress}"?`
    );
    if (!confirmed) {
      return;
    }

    try {
      const data = await apiFetch("/delete_excluded_address", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          device_id: deviceSelect.value,
          excluded_address: excludedAddress,
          device_p: deviceP,
        }),
      });
      showToast(data.message || "Excluded address deleted", "success");
      await loadDHCPPools();
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  dhcpForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const currentDeviceId = deviceSelect.value;
    if (!currentDeviceId) {
      showToast("Please select a device first.", "warning");
      return;
    }

    const formData = new FormData(dhcpForm);
    formData.append("device_id", currentDeviceId);
    formData.append("device_p", deviceP);

    const excluded = document
      .getElementById("excludedAddresses")
      .value.split("\n")
      .map((line) => line.trim())
      .filter(Boolean);
    excluded.forEach((entry) => formData.append("excludedAddresses[]", entry));

    setButtonLoading(createBtn, true, "Creating...");
    try {
      const data = await apiFetch("/create_dhcp_pool", { method: "POST", body: formData });
      showToast(data.message || "DHCP pool created", "success");
      dhcpForm.reset();
      deviceSelect.value = currentDeviceId;
      await loadDHCPPools();
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(createBtn, false);
    }
  });

  editDHCPForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const formData = new FormData(editDHCPForm);
    formData.append("device_id", deviceSelect.value);
    formData.append("device_p", deviceP);

    setButtonLoading(saveEditBtn, true, "Saving...");
    try {
      const data = await apiFetch("/edit_dhcp_pool", { method: "POST", body: formData });
      showToast(data.message || "DHCP pool updated", "success");
      editModal.hide();
      await loadDHCPPools();
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(saveEditBtn, false);
    }
  });

  deviceSelect.addEventListener("change", loadDHCPPools);
  if (deviceSelect.value) {
    loadDHCPPools();
  }
});
