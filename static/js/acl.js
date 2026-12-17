"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const root = document.getElementById("aclRoot");
  const deviceP = root.dataset.deviceP;

  const deviceSelect = document.getElementById("device_id");
  const aclForm = document.getElementById("acl_form");
  const addAclRuleBtn = document.getElementById("addAclRuleBtn");
  const aclList = document.getElementById("acl_list");
  const interfaceList = document.getElementById("interface_list");
  const interfaceSelect = document.getElementById("interface_select");
  const aclSelect = document.getElementById("acl_select");
  const directionSelect = document.getElementById("direction_select");
  const applyAclBtn = document.getElementById("apply_acl_btn");

  const editModalEl = document.getElementById("editRuleModal");
  const editRuleModal = bootstrap.Modal.getOrCreateInstance(editModalEl);
  const editRuleForm = document.getElementById("editRuleForm");
  const saveEditButton = document.getElementById("saveEditButton");

  const sourceElements = {
    type: document.getElementById("source_type"),
    ip: document.getElementById("source_ip"),
    wildcard: document.getElementById("source_wildcard"),
  };
  const destElements = {
    type: document.getElementById("destination_type"),
    ip: document.getElementById("destination_ip"),
    wildcard: document.getElementById("destination_wildcard"),
  };
  const editSourceElements = {
    type: document.getElementById("editSourceType"),
    ip: document.getElementById("editSourceIP"),
    wildcard: document.getElementById("editSourceWildcard"),
  };
  const editDestElements = {
    type: document.getElementById("editDestinationType"),
    ip: document.getElementById("editDestinationIP"),
    wildcard: document.getElementById("editDestinationWildcard"),
  };

  const aclExpandedState = {};
  let aclRules = {};

  function updateEndpointVisibility(elements) {
    const selectedType = elements.type.value;
    elements.ip.classList.toggle("d-none", selectedType === "any");
    elements.wildcard.classList.toggle("d-none", selectedType !== "network");
  }

  [sourceElements, destElements, editSourceElements, editDestElements].forEach((group) => {
    group.type.addEventListener("change", () => updateEndpointVisibility(group));
    updateEndpointVisibility(group);
  });

  function setIPTypeAndValues(ipString, elements) {
    const value = ipString || "any";
    if (value === "any") {
      elements.type.value = "any";
      elements.ip.value = "";
    } else if (value.startsWith("host")) {
      elements.type.value = "host";
      elements.ip.value = value.split(" ")[1] || "";
    } else {
      const [ip, wildcard] = value.split(" ");
      elements.type.value = "network";
      elements.ip.value = ip || "";
      if (wildcard) {
        elements.wildcard.value = wildcard;
      }
    }
    updateEndpointVisibility(elements);
  }

  function renderAclGroups(aclGroups) {
    clearEl(aclList);
    const entries = Object.entries(aclGroups || {});
    if (entries.length === 0) {
      renderEmptyState(aclList, "bi-shield-check", "No ACL rules found on this device.");
      return;
    }

    entries.forEach(([aclName, rules]) => {
      const isExpanded = Boolean(aclExpandedState[aclName]);
      const bodyDiv = el("div", { className: isExpanded ? "" : "d-none" });

      const headerBtn = el(
        "button",
        {
          type: "button",
          className: "acl-group-header",
          onClick: () => {
            aclExpandedState[aclName] = !aclExpandedState[aclName];
            bodyDiv.classList.toggle("d-none", !aclExpandedState[aclName]);
          },
        },
        [
          el("span", { textContent: aclName }),
          el("span", { className: "badge text-bg-primary", textContent: `${rules.length} rules` }),
        ]
      );

      const tbody = el(
        "tbody",
        {},
        rules.map((rule, index) => {
          const actionBtns = [];
          if (index > 0) {
            actionBtns.push(
              el("button", {
                type: "button",
                className: "btn btn-outline-secondary",
                textContent: "▲",
                title: "Move up",
                onClick: () => moveRule(aclName, rule.sequence, "up"),
              })
            );
          }
          if (index < rules.length - 1) {
            actionBtns.push(
              el("button", {
                type: "button",
                className: "btn btn-outline-secondary",
                textContent: "▼",
                title: "Move down",
                onClick: () => moveRule(aclName, rule.sequence, "down"),
              })
            );
          }
          actionBtns.push(
            el("button", {
              type: "button",
              className: "btn btn-outline-primary",
              textContent: "Edit",
              onClick: () => openEditModal(aclName, rule),
            }),
            el("button", {
              type: "button",
              className: "btn btn-outline-danger",
              textContent: "Delete",
              onClick: () => deleteRule(aclName, rule.sequence),
            })
          );

          const isPermit = (rule.action || "").toLowerCase() === "permit";
          return el("tr", {}, [
            el("td", { className: "mono-val", textContent: rule.sequence }),
            el("td", {}, [
              el("span", {
                className: `status-badge ${isPermit ? "badge-permit" : "badge-deny"}`,
                textContent: rule.action,
              }),
            ]),
            el("td", { className: "mono-val text-uppercase small", textContent: rule.protocol }),
            el("td", { className: "mono-val small", textContent: rule.source_ip }),
            el("td", { className: "mono-val small", textContent: rule.destination_ip }),
            el("td", { className: "text-end" }, [
              el("div", { className: "btn-group btn-group-sm" }, actionBtns),
            ]),
          ]);
        })
      );

      bodyDiv.appendChild(
        el("div", { className: "table-responsive" }, [
          el("table", { className: "table noc-table" }, [
            el("thead", {}, [
              el("tr", {}, [
                el("th", { textContent: "Seq" }),
                el("th", { textContent: "Action" }),
                el("th", { textContent: "Protocol" }),
                el("th", { textContent: "Source" }),
                el("th", { textContent: "Destination" }),
                el("th", { className: "text-end", textContent: "Actions" }),
              ]),
            ]),
            tbody,
          ]),
        ])
      );

      aclList.appendChild(el("div", { className: "acl-group-card" }, [headerBtn, bodyDiv]));
    });
  }

  async function updateACLRules() {
    const deviceId = deviceSelect.value;
    if (!deviceId) {
      aclRules = {};
      renderEmptyState(aclList, "bi-shield-check", "Select a device to view ACL rules.");
      return;
    }

    try {
      const data = await apiFetch(
        `/get_acl_rules?device_id=${encodeURIComponent(deviceId)}&device_p=${encodeURIComponent(deviceP)}`
      );
      aclRules = data.acl_groups || {};
      renderAclGroups(aclRules);
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function updateInterfaceList() {
    const deviceId = deviceSelect.value;
    clearEl(interfaceSelect);
    clearEl(aclSelect);

    if (!deviceId) {
      renderEmptyState(interfaceList, "bi-ethernet", "Select a device to view interface ACL bindings.");
      return;
    }

    try {
      const data = await apiFetch(
        `/get_interfaces?device_id=${encodeURIComponent(deviceId)}&device_p=${encodeURIComponent(deviceP)}`
      );
      clearEl(interfaceList);

      const interfaces = data.interfaces || [];
      const apps = data.acl_applications || [];
      if (interfaces.length === 0) {
        renderEmptyState(interfaceList, "bi-ethernet", "No interfaces returned from device.");
      } else {
        interfaces.forEach((intf) => {
          interfaceSelect.appendChild(el("option", { value: intf.name, textContent: intf.name }));

          const applied = apps.filter((a) => a.interface === intf.name);
          const bindingNodes = applied.map((acl) =>
            el("div", { className: "d-flex justify-content-between align-items-center bg-light rounded px-2 py-1 mt-2 small" }, [
              el("span", {
                className: "mono-val",
                textContent: `${acl.acl_name} (${acl.direction === "in" ? "inbound" : "outbound"})`,
              }),
              el("button", {
                type: "button",
                className: "btn btn-sm btn-link text-danger p-0 text-decoration-none",
                textContent: "Remove",
                onClick: () => deleteAppliedAcl(intf.name, acl.acl_name, acl.direction),
              }),
            ])
          );

          const isUp = (intf.status || "").toLowerCase() === "up";
          interfaceList.appendChild(
            el("div", { className: "interface-tile" }, [
              el("div", { className: "d-flex justify-content-between align-items-center mb-1" }, [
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
              ...bindingNodes,
            ])
          );
        });
      }

      const seenAcls = new Set();
      (data.acl_rules || []).forEach((rule) => {
        if (rule.acl_name && !seenAcls.has(rule.acl_name)) {
          seenAcls.add(rule.acl_name);
          aclSelect.appendChild(el("option", { value: rule.acl_name, textContent: rule.acl_name }));
        }
      });
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  function openEditModal(aclName, rule) {
    document.getElementById("editAclName").value = aclName;
    document.getElementById("editSequence").value = rule.sequence;
    document.getElementById("editAction").value = (rule.action || "permit").toLowerCase();

    const editProtocol = document.getElementById("editProtocol");
    const protoTarget = (rule.protocol || "").toLowerCase();
    const idx = Array.from(editProtocol.options).findIndex(
      (opt) => opt.value.toLowerCase() === protoTarget
    );
    editProtocol.selectedIndex = idx >= 0 ? idx : 0;

    setIPTypeAndValues(rule.source_ip, editSourceElements);
    setIPTypeAndValues(rule.destination_ip, editDestElements);
    editRuleModal.show();
  }

  async function moveRule(aclName, sequence, direction) {
    const formData = new FormData();
    formData.append("device_id", deviceSelect.value);
    formData.append("acl_name", aclName);
    formData.append("sequence", sequence);
    formData.append("direction", direction);
    formData.append("device_p", deviceP);

    try {
      const data = await apiFetch("/move_rule", { method: "POST", body: formData });
      showToast(data.message || "Rule moved", "success");
      await updateACLRules();
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function deleteRule(aclName, sequence) {
    const confirmed = await confirmDialog(
      "Delete ACL Rule",
      `Delete sequence ${sequence} from ACL ${aclName}?`
    );
    if (!confirmed) {
      return;
    }

    const formData = new FormData();
    formData.append("device_id", deviceSelect.value);
    formData.append("acl_name", aclName);
    formData.append("sequence", sequence);
    formData.append("device_p", deviceP);

    try {
      const data = await apiFetch("/delete_acl_rule", { method: "POST", body: formData });
      showToast(data.message || "Rule deleted", "success");
      await updateACLRules();
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function deleteAppliedAcl(interfaceName, aclName, direction) {
    const confirmed = await confirmDialog(
      "Remove ACL Binding",
      `Remove ACL ${aclName} (${direction}) from interface ${interfaceName}?`
    );
    if (!confirmed) {
      return;
    }

    const formData = new FormData();
    formData.append("device_id", deviceSelect.value);
    formData.append("interface", interfaceName);
    formData.append("acl_name", aclName);
    formData.append("direction", direction);
    formData.append("device_p", deviceP);

    try {
      const data = await apiFetch("/delete_applied_acl", { method: "POST", body: formData });
      showToast(data.message || "ACL removed from interface", "success");
      await updateInterfaceList();
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  aclForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const currentDeviceId = deviceSelect.value;
    if (!currentDeviceId) {
      showToast("Please select a device first.", "warning");
      return;
    }

    const formData = new FormData(aclForm);
    formData.append("device_id", currentDeviceId);
    formData.append("device_p", deviceP);
    setButtonLoading(addAclRuleBtn, true, "Adding...");

    try {
      const data = await apiFetch("/acl_config", { method: "POST", body: formData });
      showToast(data.message || "ACL rule added", "success");
      aclForm.reset();
      deviceSelect.value = currentDeviceId;
      updateEndpointVisibility(sourceElements);
      updateEndpointVisibility(destElements);
      await Promise.all([updateACLRules(), updateInterfaceList()]);
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(addAclRuleBtn, false);
    }
  });

  saveEditButton.addEventListener("click", async () => {
    const formData = new FormData(editRuleForm);
    formData.append("device_id", deviceSelect.value);
    formData.append("device_p", deviceP);

    if (formData.get("source_type") === "any") {
      formData.set("source_ip", "any");
      formData.delete("source_wildcard");
    } else if (formData.get("source_type") === "host") {
      formData.set("source_ip", (formData.get("source_ip") || "").split(" ")[0]);
      formData.delete("source_wildcard");
    } else {
      formData.set("source_ip", (formData.get("source_ip") || "").split(" ")[0]);
    }

    if (formData.get("destination_type") === "any") {
      formData.set("destination_ip", "any");
      formData.delete("destination_wildcard");
    } else if (formData.get("destination_type") === "host") {
      formData.set("destination_ip", (formData.get("destination_ip") || "").split(" ")[0]);
      formData.delete("destination_wildcard");
    } else {
      formData.set("destination_ip", (formData.get("destination_ip") || "").split(" ")[0]);
    }

    setButtonLoading(saveEditButton, true, "Saving...");
    try {
      const data = await apiFetch("/edit_acl_rule", { method: "POST", body: formData });
      showToast(data.message || "Rule updated", "success");
      editRuleModal.hide();
      await updateACLRules();
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(saveEditButton, false);
    }
  });

  applyAclBtn.addEventListener("click", async () => {
    const intf = interfaceSelect.value;
    const acl = aclSelect.value;
    const dir = directionSelect.value;
    if (!deviceSelect.value || !intf || !acl || !dir) {
      showToast("Please select a device, interface, ACL, and direction.", "warning");
      return;
    }

    const formData = new FormData();
    formData.append("device_id", deviceSelect.value);
    formData.append("interface", intf);
    formData.append("acl_name", acl);
    formData.append("direction", dir);
    formData.append("device_p", deviceP);

    setButtonLoading(applyAclBtn, true, "Applying...");
    try {
      const data = await apiFetch("/apply_acl", { method: "POST", body: formData });
      showToast(data.message || "ACL applied", "success");
      await updateInterfaceList();
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(applyAclBtn, false);
    }
  });

  deviceSelect.addEventListener("change", () => {
    updateACLRules();
    updateInterfaceList();
  });
});
