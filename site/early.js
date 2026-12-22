// Runs before the first paint so a saved theme doesn't flash.
try {
  const look = JSON.parse(localStorage.getItem("repx-look"));
  if (look && /^[a-z]+\/[a-z]+$/.test(look.theme)) {
    document.documentElement.dataset.palette = look.theme;
    document.documentElement.dataset.theme = look.theme.split("/")[0];
  }
} catch { /* storage is off, or nothing was saved */ }
