const root = document.querySelector("#root"),
  dialog = document.querySelector("dialog"),
  notice = document.querySelector("#notice");
let data,
  page = "Connections",
  q = "",
  messageTimer;
const claimKey = "relay-confirm";
if (/^#confirm=[a-f0-9]{64}$/.test(location.hash)) {
  sessionStorage.setItem(claimKey, location.hash.slice(9));
  history.replaceState(null, "", "/");
}
const icons = {
  logo: "M3 6h11l-3-3m3 3-3 3 M21 18H10l3-3m-3 3 3 3 M21 6a3 3 0 1 0 0 .1 M3 18a3 3 0 1 1 0 .1",
  Connections:
    "M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2m3 6a5 5 0 0 0-7 0l-3 3a5 5 0 1 0 7 7l2-2",
  Computers: "M3 4h18v13H3z M12 17v4M8 21h8",
  Staff: "M12 12a4 4 0 1 0 0-8 4 4 0 1 0 0 8 M4 21a8 7 0 0 1 16 0",
  Activity: "M2 12h5l3-8 4 16 3-8h5",
  Fleet: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  Traffic: "M4 20v-6m8 6V4m8 16V9",
  Host: "M3 4h18v6H3z M3 14h18v6H3zM6 7h1m-1 10h1",
};
const icon = (k) =>
  '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="' +
  icons[k] +
  '"/></svg>';
const brand = '<div class="brand"><span class="logo">' + icon("logo") + "</span>508 Relay</div>";
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
const date = (t) =>
  t
    ? new Date(t).toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "numeric",
        minute: "2-digit",
      })
    : "No traffic yet";
const bytes = (b) => {
  let i = 0;
  while (b >= 1024 && i < 4) {
    b /= 1024;
    i++;
  }
  return Number(b.toFixed(1)) + " " + ["B", "KB", "MB", "GB", "TB"][i];
};
const chip = (text, style = "") => '<span class="chip ' + style + '">' + esc(text) + "</span>";
const user = (id) => data.users.find((u) => u.id === id)?.name ?? id.slice(0, 10);
const device = (id) => data.devices.find((d) => d.id === id);
const title = (p) => device(p.client).name + " → " + device(p.host).name;
const btn = (name, action, id = "", style = "tiny") =>
  '<button class="' +
  style +
  '" data-action="' +
  action +
  '" data-id="' +
  esc(id) +
  '">' +
  name +
  "</button>";
function show(text) {
  notice.textContent = text;
  notice.hidden = false;
  clearTimeout(messageTimer);
  messageTimer = setTimeout(() => (notice.hidden = true), 5000);
}
async function api(path, input) {
  const r = await fetch(
    "/v1/" + path,
    input
      ? {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-csrf": data.csrf,
            "idempotency-key": crypto.randomUUID(),
          },
          body: JSON.stringify(input),
        }
      : {},
  );
  const result = await r.json();
  if (!r.ok) throw Error(result.error);
  return result;
}
function login() {
  const denied = location.search === "?denied";
  root.innerHTML =
    '<section class="login">' +
    brand +
    "<h1>Connect your computers</h1><p>" +
    (denied
      ? "This account needs a 508 Relay invitation. Ask your team administrator about access, or try another account."
      : "Sign in to connect your own devices and manage private routes. Access is by invitation.") +
    '</p><a class="primary btn" href="/login">Continue with 508.dev →</a></section>';
}
function metric(key, label, value) {
  return (
    '<section class="metric"><div>' +
    icon(key) +
    label +
    "</div><b>" +
    esc(value) +
    "</b></section>"
  );
}
function line(k, name, desc) {
  return (
    '<div class="line"><span class="icon">' +
    icon(k) +
    "</span><div><h3>" +
    esc(name) +
    "</h3><p>" +
    esc(desc) +
    "</p></div></div>"
  );
}
const col = (s, sub) => '<div class="column">' + esc(s) + "<p>" + esc(sub) + "</p></div>";
const find = (...fields) => fields.join(" ").toLowerCase().includes(q.toLowerCase());
function list() {
  const fleet = page === "Fleet";
  if (page === "Staff")
    return data.users
      .filter((u) => find(u.name))
      .map(
        (u) =>
          '<div class="row">' +
          line("Staff", u.name, u.id.slice(0, 10)) +
          col(bytes(usage(data.pairs.filter((p) => p.owner === u.id)).month), "This month") +
          col(u.cap + " / " + u.streams, "Devices / streams") +
          chip(
            u.blocked
              ? "Suspended"
              : !u.staff && !u.admin
                ? "Removed"
                : u.until < Date.now()
                  ? "Inactive"
                  : "Enabled",
            u.blocked || u.until < Date.now() ? "warn" : "ok",
          ) +
          '<div class="actions">' +
          btn("Limits", "limits", u.id) +
          (u.id === data.user.id
            ? ""
            : btn(
                u.blocked ? "Restore" : "Suspend",
                u.blocked ? "restore" : "suspend",
                u.id,
                "tiny danger",
              )) +
          "</div></div>",
      )
      .join("");
  if (page === "Activity")
    return data.events
      .filter((e) => find(user(e.actor), e.action, e.target))
      .map(
        (e) =>
          '<div class="row">' +
          line("Activity", e.action, user(e.actor)) +
          "<code>" +
          esc(e.target.slice(0, 12)) +
          "</code>" +
          col(date(e.at), "Local time") +
          "</div>",
      )
      .join("");
  if (page === "Computers")
    return data.devices
      .filter((d) => d.owner === data.user.id && find(d.name, d.role))
      .map(
        (d) =>
          '<div class="row">' +
          line(
            d.role === "host" ? "Host" : "Computers",
            d.name,
            d.role === "host" ? "Linux host" : "Desktop client",
          ) +
          col(date(d.expires), "Certificate expiry") +
          chip(
            d.disabled ? "Retired" : d.expires < Date.now() ? "Expired" : "Confirmed",
            d.disabled ? "" : "ok",
          ) +
          btn("Details", "device", d.id) +
          "</div>",
      )
      .join("");
  return data.pairs
    .filter((p) => (fleet || p.owner === data.user.id) && find(title(p), p.state, user(p.owner)))
    .map((p) => {
      const v = usage([p]),
        own = p.owner === data.user.id;
      const live = data.stats.find((s) => s.id === p.id)?.connections || 0;
      const status =
        p.state === "active"
          ? live
            ? chip("Relaying", "ok")
            : chip(data.stats.some((s) => s.id === p.id) ? "Approved" : "Inactive")
          : p.state === "pending"
            ? chip("Pending", "warn")
            : chip(p.state);
      return (
        '<div class="row">' +
        line("Connections", title(p), fleet ? user(p.owner) : date(v.last)) +
        col(bytes(v.today), "Today") +
        col(bytes(v.month), "This month") +
        status +
        '<div class="actions">' +
        (p.state === "pending" && own
          ? btn("Review", "approve", p.id, "tiny primary")
          : btn("Details", "details", p.id)) +
        "</div></div>"
      );
    })
    .join("");
}
function usage(pairs) {
  const ids = new Set(pairs.map((p) => p.id)),
    day = new Date().toISOString().slice(0, 10);
  let today = 0,
    month = 0,
    last = 0,
    rate = 0,
    peak = 0;
  for (const r of data.usage)
    if (ids.has(r.pair)) {
      if (r.day === day) today += r.bytes;
      if (r.day.startsWith(day.slice(0, 7))) month += r.bytes;
      last = Math.max(last, r.last);
      peak = Math.max(peak, r.peak);
      rate = Math.max(rate, r.rate ?? 0);
    }
  return { today, month, last, peak, rate };
}
function rows() {
  const content = list();
  document.querySelector("#rows").innerHTML =
    content ||
    '<p class="empty">' +
      (q
        ? "No matches. Try another search."
        : "Nothing here yet. Confirm both computers to connect them.") +
      "</p>";
}
function render() {
  const staff = data.user.staff,
    admin = data.user.admin,
    ownId = data.user.id;
  if (!staff && page === "Connections") page = "Fleet";
  const fleet = ["Staff", "Fleet", "Activity"].includes(page);
  const pairs = data.pairs.filter((p) => fleet || p.owner === ownId);
  const stats = data.stats.filter((s) => pairs.some((p) => p.id === s.id));
  const total = stats.reduce((n, s) => n + s.connections, 0),
    v = usage(pairs);
  const nav = (name) =>
    '<button class="' +
    (name === page ? "selected" : "") +
    '" data-page="' +
    name +
    '">' +
    icon(name) +
    name +
    "</button>";
  const description = {
    Connections: "Approve links between your own computers.",
    Computers: "Verify device identities and check certificate expiry.",
    Fleet: "Monitor encrypted relay traffic across your team.",
    Staff: "Manage access and per-person limits.",
    Activity: "The latest 100 access changes.",
  };
  const warnings = [...new Set(data.alerts)];
  const expiring = data.devices.filter(
    (d) => !d.disabled && d.expires < Date.now() + 7 * 86400000 && (fleet || d.owner === ownId),
  ).length;
  if (expiring) warnings.push(expiring + " certificates expire within seven days or have expired.");
  root.innerHTML =
    "<aside>" +
    brand +
    "<nav>" +
    (staff ? nav("Connections") + nav("Computers") : "") +
    (admin ? "<small>Administration</small>" + nav("Fleet") + nav("Staff") + nav("Activity") : "") +
    '</nav><footer><span class="avatar">' +
    esc(data.user.name[0].toUpperCase()) +
    "</span><div><b>" +
    esc(data.user.name) +
    "</b><br>" +
    btn("Sign out", "logout") +
    "</div></footer></aside><main><header><div><h1>" +
    page +
    "</h1><p>" +
    description[page] +
    '</p></div><div class="line">' +
    chip(data.healthy ? "Relay online" : "Relay unavailable", data.healthy ? "ok" : "warn") +
    (!fleet
      ? btn("+ Add computer", "add", "", "") + btn("Pair computers", "request", "", "primary")
      : "") +
    "</div></header>" +
    warnings.map((w) => '<div class="alert">' + esc(w) + "</div>").join("") +
    '<section class="stats">' +
    metric("Activity", "Live streams", total) +
    metric("Connections", "Pending", pairs.filter((p) => p.state === "pending").length) +
    metric("Traffic", "Today", bytes(v.today)) +
    metric("Traffic", "This month", bytes(v.month)) +
    '</section><section class="panel"><div class="inline"><h2>' +
    {
      Connections: "Your pairs",
      Fleet: "All pairs",
      Staff: "Team members",
      Activity: "Audit log",
      Computers: "Your computers",
    }[page] +
    '</h2><input type="search" id="filter" placeholder="Search ' +
    page.toLowerCase() +
    '…" aria-label="Search" value="' +
    esc(q) +
    '"></div><div id="rows"></div></section><p class="summary">Relay traffic only · UTC totals · Peak per pair over 31 days: ' +
    v.peak +
    " streams · " +
    bytes(v.rate) +
    "/s · " +
    stats.reduce((n, s) => n + s.devices, 0) +
    " devices on broker</p></main>";
  rows();
  document.querySelector("#filter").oninput = (e) => {
    q = e.target.value;
    rows();
  };
}
const detail = (d) =>
  "<p>" + esc(d.name) + " · " + esc(d.role) + "</p><code>" + esc(d.pin) + "</code>";
function modal(title, html, buttons) {
  dialog.innerHTML =
    "<h2>" +
    esc(title) +
    "</h2>" +
    html +
    "<footer>" +
    btn("Cancel", "cancel") +
    buttons +
    "</footer>";
  if (!dialog.open) dialog.showModal();
}
let claim;
async function load() {
  try {
    data = await api("overview");
  } catch {
    login();
    return;
  }
  render();
  const secret = sessionStorage.getItem(claimKey);
  if (secret && !dialog.open) {
    try {
      claim = await api("claim", { secret });
      modal(
        "Confirm this computer",
        detail(claim) +
          "<p>Check the fingerprint on the device. Confirm only a computer you control.</p>",
        btn("Confirm device", "confirm", claim.id, "primary"),
      );
    } catch (e) {
      sessionStorage.removeItem(claimKey);
      show(e.message);
    }
  }
}
async function action(a, id) {
  if (a === "logout") {
    await api("logout", {});
    sessionStorage.clear();
    location.replace("/");
    return;
  }
  if (a === "cancel") {
    dialog.close();
    sessionStorage.removeItem(claimKey);
    return;
  }
  if (a === "add")
    return modal(
      "Add a computer",
      "<p>On your Mac, open 508 Code → Settings → Environments → Add Environment → 508 Relay. Choose Register this Mac.</p><p>On Linux, run the host enrollment tool. Open its private confirmation link and verify the device fingerprint. Return here to pair both computers.</p>",
      "",
    );
  const d = device(id),
    p = data.pairs.find((p) => p.id === id);
  if (a === "device")
    return modal(
      d.name,
      detail(d) +
        "<p>To rotate, retire this identity and register a new one. Retirement revokes its connection.</p>",
      d.disabled
        ? ""
        : btn("Start rotation", "rotate", id) + btn("Retire device", "retire", id, "danger"),
    );
  if (a === "request") {
    const options = (role) =>
      data.devices
        .filter(
          (x) =>
            x.owner === data.user.id &&
            x.role === role &&
            !x.disabled &&
            x.expires > Date.now() &&
            !data.pairs.some(
              (p) => ["pending", "active"].includes(p.state) && [p.client, p.host].includes(x.id),
            ),
        )
        .map((x) => '<option value="' + x.id + '">' + esc(x.name) + "</option>")
        .join("");
    const h = options("host"),
      c = options("client");
    return modal(
      "Pair computers",
      h && c
        ? '<label>From<select id="client">' +
            c +
            '</select></label><label>To<select id="host">' +
            h +
            "</select></label>"
        : "<p>Confirm an unused Mac and Linux host first. Each pair needs its own device identities.</p>",
      h && c ? btn("Review pair", "create", "", "primary") : "",
    );
  }
  if (a === "details" || a === "approve") {
    const owns = p.owner === data.user.id;
    const actions =
      p.state === "pending"
        ? btn("Reject", "reject", id, "danger") +
          (owns ? btn("Approve pair", "authorize", id, "primary") : "")
        : p.state === "active"
          ? btn("Disconnect", "disconnect", id) + btn("Revoke", "revoke", id, "danger")
          : "";
    return modal(
      title(p),
      detail(device(p.client)) +
        detail(device(p.host)) +
        "<p>Broker · " +
        esc(data.broker) +
        "</p><code>" +
        esc(data.brokerPin) +
        "</code>" +
        "<p>Only the owner can approve. Disconnect pauses the grant. Revocation retires both identities. 508 Code still requires its own permission.</p>",
      actions,
    );
  }
  if (a === "limits") {
    const u = data.users.find((x) => x.id === id);
    return modal(
      "Limits for " + u.name,
      '<label>Devices<input type="number" id="cap" min="1" max="64" value="' +
        u.cap +
        '"></label><label>Concurrent streams<input type="number" id="streams" min="1" max="64" value="' +
        u.streams +
        '"></label>',
      btn("Save", "save", id, "primary"),
    );
  }
  if (["suspend", "restore", "revoke", "retire", "rotate"].includes(a))
    return modal(
      a[0].toUpperCase() + a.slice(1) + " " + (p ? title(p) : d ? d.name : user(id)) + "?",
      a === "rotate"
        ? "<p>Retire this certificate and close the connection now. Register a replacement device and verify its new fingerprint to resume.</p>"
        : a === "restore"
          ? "<p>Access still requires current group membership. Old grants remain revoked.</p>"
          : "<p>Managed connections will close. This does not revoke separate SSH or application sessions.</p>",
      btn("Confirm", "yes-" + a, id, "danger"),
    );
  let input = { action: a.replace(/^yes-/, ""), target: id };
  if (a === "create")
    input = {
      action: "request",
      target: document.querySelector("#host").value,
      client: document.querySelector("#client").value,
    };
  if (a === "save")
    input = {
      action: "limits",
      target: id,
      cap: +document.querySelector("#cap").value,
      streams: +document.querySelector("#streams").value,
    };
  if (a === "confirm") input.secret = sessionStorage.getItem(claimKey);
  if (a === "authorize")
    input = { action: "approve", target: id, pins: [device(p.client).pin, device(p.host).pin] };
  const result = await api("actions", input);
  sessionStorage.removeItem(claimKey);
  dialog.close();
  await load();
  if (a === "create") return action("approve", result.id);
  show(a === "authorize" ? "Approved. Confirm trust in 508 Code." : "Saved");
}
document.onclick = async (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  if (b.dataset.page) {
    page = b.dataset.page;
    q = "";
    render();
    return;
  }
  b.disabled = true;
  try {
    await action(b.dataset.action, b.dataset.id);
  } catch (err) {
    dialog.close();
    show(err.message);
    await load();
  } finally {
    b.disabled = false;
  }
};
dialog.oncancel = () => sessionStorage.removeItem(claimKey);
await load();
setInterval(() => {
  if (data && !dialog.open && !document.hidden && document.activeElement?.id !== "filter")
    void load();
}, 10000);
