document.addEventListener("submit", function (event) {
  var form = event.target;
  var message = form.getAttribute("data-confirm");
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});

document.querySelectorAll("[data-width]").forEach(function (el) {
  el.style.width = Math.max(0, Math.min(100, parseInt(el.getAttribute("data-width"), 10) || 0)) + "%";
});
