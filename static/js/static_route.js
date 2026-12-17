"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const root = document.getElementById("staticRouteRoot");
  const deviceP = root.dataset.deviceP;
  const deviceSelect = document.getElementById("device_id");
  const routingTable = document.getElementById("routingTable");
  const form = document.getElementById("staticRouteForm");
  const submitBtn = document.getElementById("addRouteBtn");
  const refreshBtn = document.getElementById("refreshRoutesBtn");

  async function updateRoutingTable() {
    const deviceId = deviceSelect.value;
    if (!deviceId) {
      routingTable.textContent = "No device selected.";
      return;
    }
    routingTable.textContent = "Loading routing table...";
    try {
      const data = await apiFetch(
        `/get_routing_table?device_id=${encodeURIComponent(deviceId)}&device_p=${encodeURIComponent(deviceP)}`
      );
      routingTable.textContent = data.routing_table || "(empty output)";
    } catch (err) {
      routingTable.textContent = `Error: ${err.message}`;
      showToast(err.message, "danger");
    }
  }

  deviceSelect.addEventListener("change", updateRoutingTable);
  refreshBtn.addEventListener("click", updateRoutingTable);

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const formData = new FormData(form);
    formData.append("device_p", deviceP);
    setButtonLoading(submitBtn, true, "Applying...");

    try {
      const data = await apiFetch("/configure_static_route", {
        method: "POST",
        body: formData,
      });
      showToast(data.message || "Static route configured", "success");
      if (data.routing_table) {
        routingTable.textContent = data.routing_table;
      }
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(submitBtn, false);
    }
  });

  if (deviceSelect.value) {
    updateRoutingTable();
  }
});
