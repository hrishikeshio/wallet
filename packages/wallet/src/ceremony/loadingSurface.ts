/** Immediate, dismissible feedback while the trusted cross-origin UI loads. */
export const createCeremonyLoadingSurface = (
  document: Document,
  close: () => void,
  idOrigin: string
) => {
  const loading = document.createElement("div")
  loading.dataset.sliceWalletLoading = ""
  Object.assign(loading.style, {
    position: "absolute",
    inset: "0",
    display: "grid",
    placeItems: "center",
    background: "#10182866",
    backdropFilter: "blur(4px)",
    font: "15px/1.5 system-ui, sans-serif",
    color: "#111827"
  })
  loading.innerHTML = `<section style="position:relative;box-sizing:border-box;width:min(520px,calc(100vw - 24px));padding:80px 24px;border-radius:24px;background:#fff;text-align:center;box-shadow:0 24px 80px #10182826">
    <button type="button" aria-label="Close sign-in" style="position:absolute;right:16px;top:16px;width:36px;height:36px;border:0;border-radius:50%;background:#f4f5f8;color:#667085;font:26px system-ui;cursor:pointer">×</button>
    <div role="status" aria-label="Loading Slice ID" style="position:relative;width:112px;height:112px;margin:auto">
      <img alt="Slice ID" width="112" height="112" style="display:block;width:100%;height:100%" />
      <span aria-hidden="true" style="position:absolute;inset:0;pointer-events:none;overflow:hidden"><span style="display:block;position:absolute;inset:-20%;background:linear-gradient(110deg,transparent 30%,#fff9 48%,transparent 66%);transform:translateX(-110%)"></span></span>
    </div>
  </section>`
  const logo = new URL("/id-logo-black.svg", idOrigin).href
  const img = loading.querySelector("img")
  if (img) img.src = logo
  const sweep = loading.querySelector("span[aria-hidden]")?.firstElementChild
  const motion = document.defaultView?.matchMedia(
    "(prefers-reduced-motion: reduce)"
  )
  let animation: Animation | undefined
  const updateMotion = () => {
    animation?.cancel()
    if (!motion?.matches)
      animation = sweep?.animate?.(
        [
          { transform: "translateX(-110%)", offset: 0 },
          { transform: "translateX(110%)", offset: 0.65 },
          { transform: "translateX(110%)", offset: 1 }
        ],
        { duration: 2400, iterations: Infinity, easing: "ease-in-out" }
      )
  }
  updateMotion()
  motion?.addEventListener?.("change", updateMotion)
  const dismiss = loading.querySelector("button")
  if (dismiss) dismiss.onclick = close
  loading.addEventListener("click", (event) => {
    if (event.target === loading) close()
  })
  return {
    element: loading,
    destroy: () => {
      motion?.removeEventListener?.("change", updateMotion)
      animation?.cancel()
      loading.remove()
    }
  }
}
