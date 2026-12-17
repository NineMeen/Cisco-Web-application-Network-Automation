"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const root = document.getElementById("l3InterfaceRoot");
  const deviceP = root.dataset.deviceP;
  const deviceSelect = document.getElementById("deviceSelect");
  const interfaceForm = document.getElementById("interfaceForm");
  const interfaceSelect = document.getElementById("interfaceSelect");
  const interfaceOverview = document.getElementById("interfaceOverview");
  const isSubinterface = document.getElementById("isSubinterface");
  const vlanConfig = document.getElementById("vlanConfig");
  const vlanIdInput = document.getElementById("vlanId");
  const applyBtn = document.getElementById("applyIntfBtn");

  isSubinterface.addEventListener("change", () => {
    vlanConfig.classList.toggle("d-none", !isSubinterface.checked);
    vlanIdInput.required = isSubinterface.checked;
  });

  async function loadInterfaces() {
    const deviceId = deviceSelect.value;
    if (!deviceId) {
      interfaceForm.classList.add("d-none");
      renderEmptyState(interfaceOverview, "bi-ethernet", "Select a device to inspect its interfaces.");
      return;
    }

    try {
      const data = await apiFetch(
        `/get_interfaces?device_id=${encodeURIComponent(deviceId)}&device_p=${encodeURIComponent(deviceP)}`
      );
      clearEl(interfaceSelect);
      interfaceSelect.appendChild(el("option", { value: "", textContent: "Select an interface" }));
      clearEl(interfaceOverview);

      if (!data.interfaces || data.interfaces.length === 0) {
        renderEmptyState(interfaceOverview, "bi-ethernet", "No interfaces returned from device.");
      } else {
        data.interfaces.forEach((intf) => {
          interfaceSelect.appendChild(
            el("option", {
              value: intf.name,
              textContent: `${intf.name} — ${intf.ip_address || "Unassigned"} (${intf.status})`,
            })
          );

          const isUp = (intf.status || "").toLowerCase() === "up";
          interfaceOverview.appendChild(
            el("div", { className: "interface-tile" }, [
              el("div", { className: "d-flex justify-content-between align-items-center mb-2" }, [
                el("span", { className: "fw-semibold", textContent: intf.name }),
                el("span", {
                  className: `status-badge ${isUp ? "status-up" : "status-down"}`,
                  textContent: intf.status || "unknown",
                }),
              ]),
              el("div", {
                className: "mono-val small text-secondary",
                textContent: intf.ip_address || "Unassigned",
              }),
            ])
          );
        });
      }

      interfaceForm.classList.remove("d-none");
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  deviceSelect.addEventListener("change", loadInterfaces);

  interfaceForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const formData = new FormData(interfaceForm);
    formData.append("device_id", deviceSelect.value);
    formData.append("interfaceType", isSubinterface.checked ? "subinterface" : "interface");
    formData.append("device_p", deviceP);

    setButtonLoading(applyBtn, true, "Applying...");
    try {
      const data = await apiFetch("/router/configure_interface", {
        method: "POST",
        body: formData,
      });
      showToast(data.message || "Configuration applied successfully", "success");
      await loadInterfaces();
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(applyBtn, false);
    }
  });
});
