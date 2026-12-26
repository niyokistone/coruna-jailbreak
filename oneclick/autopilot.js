/*
 * coruna-oneclick-autopilot
 * Optional autopilot asset for your own self-hosted Coruna upstream. Upload it
 * to your origin and let your page load it with data-coruna-oneclick. No
 * credentials or upstream addresses are embedded in this file.
 *
 * Behavior: wait for the existing Coruna page, select full mode, arm its P3
 * checkbox, accept only its confirmation dialog, and click Run once. The
 * later stage/reboot is observed by the dashboard backend, never by this JS.
 */
(function () {
  "use strict";
  if (window.__corunaOneclickAutopilot) { return; }
  window.__corunaOneclickAutopilot = true;

  var started = Date.now();
  var clicked = false;
  var originalConfirm = window.confirm.bind(window);
  window.confirm = function (message) {
    if (!clicked) { return originalConfirm(message); }
    return true;
  };

  function attempt() {
    if (clicked) { return; }
    var full = document.querySelector('input[name="mode"][value="full"]');
    var arm = document.getElementById("armCheck");
    var run = document.getElementById("runBtn");
    if (!full || !arm || !run) {
      if (Date.now() - started < 25000) { setTimeout(attempt, 250); }
      return;
    }
    if (!full.checked) { full.click(); }
    if (!arm.checked) { arm.click(); }
    if (run.disabled) {
      if (Date.now() - started < 25000) { setTimeout(attempt, 250); }
      return;
    }
    clicked = true;
    run.click();
  }

  // The historical verified autopilot used a 1500 ms initial settle delay.
  setTimeout(attempt, 1500);
})();
