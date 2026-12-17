const el = id => document.getElementById(id);
const status = value => { el("status").textContent = value; };
async function call(path, payload) {
  const options = payload === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
  };
  const response = await fetch("/api/" + path, options);
  const result = await response.json();
  if (!response.ok) throw Error(result.error || "Could not complete the request.");
  return result;
}
function showVerified() {
  el("request").hidden = true;
  el("start").hidden = true;
  el("sign-out").hidden = false;
  status("Demo credential verified. No investor records are connected.");
}
if (document.querySelector('[data-screen="portal"]')) {
  let generation = 0;
  let checkTimer;
  const reset = () => {
    clearTimeout(checkTimer);
    generation += 1;
    el("request").hidden = true;
    el("start").hidden = false;
    el("start").disabled = false;
    el("sign-out").hidden = true;
  };
  async function poll(id, run) {
    if (run !== generation) return;
    try {
      const result = await call("check", { id });
      if (run !== generation) {
        if (result.status === "verified") await call("sign-out", {});
        return;
      }
      if (result.status === "verified") return showVerified();
      if (result.status === "expired") {
        reset();
        return status("The verification expired. Start a new request.");
      }
      checkTimer = setTimeout(() => poll(id, run), 1250);
    } catch {
      reset();
      status("Could not check verification. Start a new request.");
    }
  }
  el("start").addEventListener("click", async () => {
    el("start").disabled = true;
    status("Starting verification…");
    const run = ++generation;
    try {
      const x = await call("pairing", {});
      if (run !== generation) return;
      el("qr").src = x.qr;
      el("approval").href = x.approvalUrl;
      el("code").textContent = x.code;
      el("start").hidden = true;
      el("request").hidden = false;
      status("Waiting for approval. The code expires in two minutes.");
      checkTimer = setTimeout(() => poll(x.id, run), 1250);
    } catch (error) {
      reset();
      status(error.message);
    }
  });
  el("cancel").addEventListener("click", async () => {
    reset();
    el("start").disabled = true;
    try { await call("cancel", {}); status("Verification cancelled."); }
    catch { status("Could not cancel on the server. The request will expire."); }
    finally { el("start").disabled = false; }
  });
  el("sign-out").addEventListener("click", async () => {
    try { await call("sign-out", {}); reset(); status("Demo session cleared."); }
    catch { status("Could not clear the demo session. Try again."); }
  });
  call("session").then(result => {
    if (generation === 0 && result.status === "verified") showVerified();
  }).catch(() => status("Could not check the demo session."));
} else {
  const id = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  const form = el("approve-form");
  if (!id) {
    form.hidden = true;
    status("Open a verification link from the support portal first.");
  }
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const button = form.querySelector("button");
    button.disabled = true;
    try {
      await call("demo-approve", { id, code: el("confirmation").value });
      form.hidden = true;
      status("Approved. Return to the support portal.");
    } catch (error) {
      status(error.message);
      button.disabled = false;
    }
  });
}
