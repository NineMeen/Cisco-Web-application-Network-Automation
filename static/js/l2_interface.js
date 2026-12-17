"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const root = document.getElementById("l2InterfaceRoot");
  const deviceP = root.dataset.deviceP;
  const endpoint = deviceP === "sl3_device" ? "/get_interfaces_sw3" : "/get_interfaces";

  const deviceSelect = document.getElementById("device_id");
  const interfaceSelect = document.getElementById("interface");
  const vlanSelect = document.getElementById("vlan");
  const portSecurityCheckbox = document.getElementById("port_security");
  const portSecurityOptions = document.getElementById("portSecurityOptions");
  const form = document.getElementById("interfaceConfigForm");
  const interfaceList = document.getElementById("interface_list");
  const submitBtn = document.getElementById("configPortBtn");

  portSecurityCheckbox.addEventListener("change", () => {
    portSecurityOptions.classList.toggle("d-none", !portSecurityCheckbox.checked);
  });

  async function updateInterfaceList() {
    const deviceId = deviceSelect.value;
    if (!deviceId) {
      renderEmptyState(interfaceList, "bi-ethernet", "Select a device to inspect switchports.");
      return;
    }

    try {
      const data = await apiFetch(
        `${endpoint}?device_id=${encodeURIComponent(deviceId)}&device_p=${encodeURIComponent(deviceP)}`
      );

      clearEl(interfaceSelect);
      interfaceSelect.appendChild(el("option", { value: "", textContent: "Select an interface" }));

      clearEl(vlanSelect);
      vlanSelect.appendChild(el("option", { value: "", textContent: "Select a VLAN" }));
      (data.vlans || []).forEach((vlan) => {
        vlanSelect.appendChild(
          el("option", { value: vlan.id, textContent: `${vlan.id} - ${vlan.name}` })
        );
      });

      clearEl(interfaceList);
      if (!data.interfaces || data.interfaces.length === 0) {
        renderEmptyState(interfaceList, "bi-ethernet", "No interfaces found on this switch.");
        return;
      }

      data.interfaces.forEach((intf) => {
        interfaceSelect.appendChild(
          el("option", { value: intf.name, textContent: `${intf.name} - ${intf.status}` })
        );

        const isConnected = (intf.status || "").toLowerCase() === "connected";
        const removeBtn = el("button", {
          type: "button",
          className: "btn btn-sm btn-outline-danger w-100 mt-2",
          textContent: `Reset VLAN on ${intf.name}`,
          onClick: () => deleteVlan(intf.name, intf.vlan),
        });

        interfaceList.appendChild(
          el("div", { className: "interface-tile" }, [
            el("div", { className: "d-flex justify-content-between align-items-center mb-2" }, [
              el("span", { className: "fw-semibold", textContent: intf.name }),
              el("span", {
                className: `status-badge ${isConnected ? "status-up" : "status-down"}`,
                textContent: intf.status,
              }),
            ]),
            el("div", { className: "small text-secondary mb-1", textContent: `VLAN: ${intf.vlan || "N/A"}` }),
            el("div", { className: "small text-secondary", textContent: `Duplex/Speed: ${intf.duplex} / ${intf.speed}` }),
            removeBtn,
          ])
        );
      });
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function deleteVlan(interfaceName, vlanId) {
    const confirmed = await confirmDialog(
      "Reset Access VLAN",
      `Remove VLAN ${vlanId} from interface ${interfaceName} and reset to VLAN 1?`
    );
    if (!confirmed) {
      return;
    }

    const formData = new FormData();
    formData.append("device_id", deviceSelect.value);
    formData.append("interface", interfaceName);
    formData.append("vlan", vlanId);
    formData.append("device_p", deviceP);

    try {
      const data = await apiFetch("/delete_vlan_from_interface", {
        method: "POST",
        body: formData,
      });
      showToast(data.message || "VLAN removed successfully", "success");
      await updateInterfaceList();
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const formData = new FormData(form);
    formData.append("device_p", deviceP);
    setButtonLoading(submitBtn, true, "Applying...");

    try {
      const data = await apiFetch("/configure_interface", {
        method: "POST",
        body: formData,
      });
      showToast(data.message || "Interface configured successfully", "success");
      await updateInterfaceList();
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(submitBtn, false);
    }
  });

  deviceSelect.addEventListener("change", updateInterfaceList);
  if (deviceSelect.value) {
    updateInterfaceList();
  }
});
