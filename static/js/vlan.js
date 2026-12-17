"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const root = document.getElementById("vlanRoot");
  const deviceP = root.dataset.deviceP;
  const deviceSelect = document.getElementById("device_id");
  const vlanTableBody = document.getElementById("vlanTableBody");
  const createVlanForm = document.getElementById("create-vlan-form");
  const createBtn = document.getElementById("createVlanBtn");

  async function loadVlans() {
    const deviceId = deviceSelect.value;
    clearEl(vlanTableBody);
    if (!deviceId) {
      vlanTableBody.appendChild(
        el("tr", {}, [
          el("td", { colspan: "4", className: "text-center text-secondary py-4", textContent: "Select a switch to load VLANs." }),
        ])
      );
      return;
    }

    try {
      const data = await apiFetch(
        `/get_vlans?device_id=${encodeURIComponent(deviceId)}&device_p=${encodeURIComponent(deviceP)}`
      );
      const vlans = data.vlans || [];
      if (vlans.length === 0) {
        vlanTableBody.appendChild(
          el("tr", {}, [
            el("td", { colspan: "4", className: "text-center text-secondary py-4", textContent: "No VLANs found." }),
          ])
        );
        return;
      }

      vlans.forEach((vlan) => {
        const editBtn = el("button", {
          type: "button",
          className: "btn btn-sm btn-outline-warning",
          textContent: "Edit",
          onClick: () => handleEditVlan(vlan.id, vlan.name),
        });
        const deleteBtn = el("button", {
          type: "button",
          className: "btn btn-sm btn-outline-danger",
          textContent: "Delete",
          onClick: () => handleDeleteVlan(vlan.id),
        });

        vlanTableBody.appendChild(
          el("tr", {}, [
            el("td", { className: "mono-val fw-semibold", textContent: vlan.id }),
            el("td", { textContent: vlan.name }),
            el("td", { className: "mono-val small text-secondary", textContent: vlan.ports || "—" }),
            el("td", { className: "text-end" }, [
              el("div", { className: "btn-group btn-group-sm" }, [editBtn, deleteBtn]),
            ]),
          ])
        );
      });
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function handleEditVlan(vlanId, currentName) {
    const newName = await promptDialog(
      `Rename VLAN ${vlanId}`,
      "New VLAN Name",
      currentName
    );
    if (!newName) {
      return;
    }

    const formData = new FormData();
    formData.append("device_id", deviceSelect.value);
    formData.append("device_p", deviceP);
    formData.append("vlan_id", vlanId);
    formData.append("new_name", newName);

    try {
      const data = await apiFetch("/edit_vlan", { method: "POST", body: formData });
      showToast(data.message || "VLAN updated", "success");
      await loadVlans();
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function handleDeleteVlan(vlanId) {
    const confirmed = await confirmDialog(
      "Delete VLAN",
      `Are you sure you want to delete VLAN ${vlanId}?`
    );
    if (!confirmed) {
      return;
    }

    const formData = new FormData();
    formData.append("device_id", deviceSelect.value);
    formData.append("device_p", deviceP);
    formData.append("vlan_id", vlanId);

    try {
      const data = await apiFetch("/delete_vlan", { method: "POST", body: formData });
      showToast(data.message || "VLAN deleted", "success");
      await loadVlans();
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  createVlanForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!deviceSelect.value) {
      showToast("Please select a switch first.", "warning");
      return;
    }
    const formData = new FormData(createVlanForm);
    formData.append("device_id", deviceSelect.value);
    formData.append("device_p", deviceP);
    setButtonLoading(createBtn, true, "Creating...");

    try {
      const data = await apiFetch("/create_vlan", { method: "POST", body: formData });
      showToast(data.message || "VLAN created", "success");
      createVlanForm.reset();
      await loadVlans();
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(createBtn, false);
    }
  });

  deviceSelect.addEventListener("change", loadVlans);
  loadVlans();
});
