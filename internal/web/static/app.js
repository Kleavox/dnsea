document.addEventListener("click", (event) => {
  const target = event.target instanceof Element ? event.target : null;
  if (!target) return;
  const opener = target.closest("[data-open]");
  if (opener) {
    opener.closest("details")?.removeAttribute("open");
    document.getElementById(opener.getAttribute("data-open"))?.showModal();
    return;
  }
  const confirmer = target.closest("[data-confirm]");
  if (confirmer) {
    const dialog = document.getElementById(confirmer.getAttribute("data-confirm"));
    if (dialog) {
      event.preventDefault();
      dialog.showModal();
    }
    return;
  }
  const closer = target.closest("[data-close]");
  if (closer) {
    closer.closest("dialog")?.close();
    return;
  }
  const sharer = target.closest("[data-share]");
  if (sharer) {
    if (typeof navigator.share === "function") {
      navigator.share({ url: sharer.getAttribute("data-share") }).catch(() => {});
    }
    return;
  }
  const copier = target.closest("[data-copy]");
  if (copier) {
    const label = (copier.dataset.label ||= copier.textContent);
    const show = (text) => {
      copier.textContent = text;
      setTimeout(() => {
        copier.textContent = label;
      }, 1500);
    };
    navigator.clipboard.writeText(copier.getAttribute("data-copy")).then(
      () => show("Copied"),
      () => show("Copy failed"),
    );
  }
});

for (const time of document.querySelectorAll("time[data-local]")) {
  const at = new Date(time.getAttribute("datetime"));
  if (!Number.isNaN(at.getTime())) {
    time.textContent = at.toLocaleString(undefined, {
      dateStyle: "medium",
      timeStyle: "short",
    });
  }
}

if (typeof navigator.share === "function") {
  for (const sharer of document.querySelectorAll("[data-share]")) {
    sharer.hidden = false;
  }
}
