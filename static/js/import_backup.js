"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const root = document.getElementById("importBackupRoot");
  const deviceP = root.dataset.deviceP;
  const form = document.getElementById("importBackupForm");
  const submitBtn = document.getElementById("importSubmitBtn");

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const deviceId = document.getElementById("device_id").value;
    if (!deviceId) {
      showToast("Please select a target device.", "warning");
      return;
    }

    const confirmed = await confirmDialog(
      "Confirm Configuration Import",
      "Are you sure you want to apply this backup configuration to the live device? This will overwrite running settings."
    );
    if (!confirmed) {
      return;
    }

    const formData = new FormData(form);
    formData.append("device_p", deviceP);
    setButtonLoading(submitBtn, true, "Importing...");

    try {
      const data = await apiFetch("/import_backup", {
        method: "POST",
        body: formData,
      });
      showToast(data.message || "Backup imported successfully", "success");
      form.reset();
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      setButtonLoading(submitBtn, false);
    }
  });
});
