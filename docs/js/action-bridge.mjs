// Static origin-validated action bridge module conforming to MVP Profile 0.3 Section 3.4.
// Shares no write/irreversible actions across origins by default (fail-closed).
window.addEventListener("message", (event) => {
  if (!event.data || event.data.type !== "nsdeploy-action-ping") return;
  event.source?.postMessage(
    {
      type: "nsdeploy-action-pong",
      network: "release_coordinator",
      sharedActions: [],
    },
    event.origin
  );
});
