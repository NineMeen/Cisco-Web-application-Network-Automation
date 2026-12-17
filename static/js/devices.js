"use strict";

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".delete-device-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.deviceId;
      const category = btn.dataset.deviceCategory;
      const hostname = btn.dataset.deviceHostname;
      const ip = btn.dataset.deviceIp;

      const confirmed = await confirmDialog(
        "Confirm Delete Device",
        `Are you sure you want to delete ${hostname} (${ip})?`
      );
      if (!confirmed) {
        return;
      }

      setButtonLoading(btn, true, "Deleting...");
      try {
        const data = await apiFetch(
          `/devices/delete/${encodeURIComponent(id)}?device_p=${encodeURIComponent(category)}`,
          { method: "POST" }
        );
        sessionStorage.setItem("pendingToast", JSON.stringify({
          message: data.message || "Device deleted",
          type: "success",
        }));
        window.location.reload();
      } catch (err) {
        setButtonLoading(btn, false);
        showToast(err.message, "danger");
      }
    });
  });
});
