// Small progressive-enhancement script. Kept in a separate file (not inline)
// so the Content-Security-Policy can forbid inline scripts.
document.addEventListener("submit", function (event) {
  var form = event.target;
  var message = form.getAttribute("data-confirm");
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});

// Size dashboard bars from data attributes. Setting style via the DOM is
// allowed by the CSP, whereas inline style="" attributes would be blocked.
document.querySelectorAll("[data-width]").forEach(function (el) {
  el.style.width = Math.max(0, Math.min(100, parseInt(el.getAttribute("data-width"), 10) || 0)) + "%";
});
