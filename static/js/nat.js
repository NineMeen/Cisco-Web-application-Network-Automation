"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const root = document.getElementById("natRoot");
  const deviceP = root.dataset.deviceP;
  const deviceSelect = document.getElementById("deviceSelect");
  const interfaceList = document.getElementById("interfaceList");
  const natForm = document.getElementById("natForm");
  const interfaceNameInput = document.getElementById("interfaceName");
  const createNatRuleForm = document.getElementById("createNatRuleForm");
  const natRuleList = document.getElementById("natRuleList");
  const outsideInterface = document.getElementById("outsideInterface");
  const aclSelect = document.getElementById("aclSelect");
  const applyNatBtn = document.getElementById("applyNatBtn");
  const createNatRuleBtn = document.getElementById("createNatRuleBtn");

  function displayInterfaces(interfaces) {
    clearEl(interfaceList);
    clearEl(outsideInterface);

    if (!interfaces || interfaces.length === 0) {
      interfaceList.appendChild(
        el("span", { className: "text-secondary small", textContent: "No interfaces found." })
      );
      return;
    }

    interfaces.forEach((intf) => {
      const btn = el("button", {
        type: "button",
        className: "btn btn-sm btn-outline-primary",
        textContent: `${intf.name} (${intf.ip_address || "No IP"} · ${intf.status})`,
        onClick: () => {
          natForm.classList.remove("d-none");
          interfaceNameInput.value = intf.name;
        },
      });
      interfaceList.appendChild(btn);

      outsideInterface.appendChild(el("option", { value: intf.name, textContent: intf.name }));
    });
  }

  async function updateAclList(deviceId) {
    const data = await apiFetch(
      `/get_acl_rules?device_id=${encodeURIComponent(deviceId)}&device_p=${encodeURIComponent(deviceP)}`
    );
    clearEl(aclSelect);
    const aclNames = Object.keys(data.acl_groups || {});
    if (aclNames.length === 0) {
      aclSelect.appendChild(el("option", { value: "", textContent: "No ACLs found on device" }));
      return;
    }
    aclNames.forEach((aclName) => {
      aclSelect.appendChild(el("option", { value: aclName, textContent: aclName }));
    });
  }

  async function updateNatRules(deviceId) {
    const data = await apiFetch(
      `/get_nat_rules?device_id=${encodeURIComponent(deviceId)}&device_p=${encodeURIComponent(deviceP)}`
    );
    const rules = data.nat_rules || [];
    clearEl(natRuleList);

    if (rules.length === 0) {
      renderEmptyState(natRuleList, "bi-arrow-left-right", "No active NAT translations on device.");
      return;
    }

    const tbody = el(
      "tbody",
      {},
      rules.map((rule) =>
        el("tr", {}, [
          el("td", { className: "mono-val", textContent: rule.inside_global }),
          el("td", { className: "mono-val", textContent: rule.inside_local }),
          el("td", { className: "mono-val", textContent: rule.outside_local }),
          el("td", { className: "mono-val", textContent: rule.outside_global }),
        ])
      )
    );

    natRuleList.appendChild(
      el("table", { className: "table noc-table" }, [
        el("thead", {}, [
          el("tr", {}, [
            el("th", { textContent: "Inside Global" }),
            el("th", { textContent: "Inside Local" }),
            el("th", { textContent: "Outside Local" }),
            el("th", { textContent: "Outside Global" }),
          ]),
        ]),
        tbody,
      ])
    );
  }

  deviceSelect.addEventListener("change", async () => {
    const deviceId = deviceSelect.value;
    if (!deviceId) {
      clearEl(interfaceList);
      interfaceList.appendChild(
        el("span", { className: "text-secondary small", textContent: "Select a device to view interfaces." })
      );
      natForm.classList.add("d-none");
      clearEl(outsideInterface);
      clearEl(aclSelect);
      renderEmptyState(natRuleList, "bi-arrow-left-right", "Select a device to inspect NAT translations.");
      return;
    }

    try {
      const intfData = await apiFetch(
        `/get_interfaces?device_id=${encodeURIComponent(deviceId)}&device_p=${encodeURIComponent(deviceP)}`
      );
      displayInterfaces(intfData.interfaces);
      await Promise.all([updateAclList(deviceId), updateNatRules(deviceId)]);
    } catch (err) {
      showToast(err.message, "danger");
    }
  });

  natForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const formData = new FormData(natForm);
    formData.append("device_id", deviceSelect.value);
    formData.append("device_p", deviceP);
    setButtonLoading(applyNatBtn, true, "Applying...");

    try {
      const data = await apiFetch("/configure_nat", { method: "POST", body: formData });
      showToast(data.message || "NAT configured", "success");
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(applyNatBtn, false);
    }
  });

  createNatRuleForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!deviceSelect.value) {
      showToast("Please select a device first.", "warning");
      return;
    }
    const formData = new FormData(createNatRuleForm);
    formData.append("device_id", deviceSelect.value);
    formData.append("device_p", deviceP);
    setButtonLoading(createNatRuleBtn, true, "Creating...");

    try {
      const data = await apiFetch("/create_nat_rule", { method: "POST", body: formData });
      showToast(data.message || "NAT rule created", "success");
      await updateNatRules(deviceSelect.value);
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(createNatRuleBtn, false);
    }
  });
});
