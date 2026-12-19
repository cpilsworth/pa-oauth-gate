import { setup } from "./services";
import { el as $ } from "./dom";
import type { Action } from "../src/events";
import type { State } from "../src/domain";
import { model } from "../src/catalogue";
import { labels, paths, isAction } from "../src/events";
import { initial, advance } from "../src/engine";
const byId = new Map(
  model.machines.flatMap((m) => m.transitions.map((t) => [t.id, t])),
);
const titles = [
  "Guided · From sign-in to cancellation",
  "Guided · Disconnect before commit",
  ...model.scenarios.map((c) => c.id + " · " + c.property),
  "Sandbox · Build a journey",
];
let events: Action[] = [],
  pos = 0,
  scene = 0,
  timer: ReturnType<typeof setInterval> | null = null,
  edits: [Action[], number][] = [],
  states: State[] = [];
function stop() {
  clearInterval(timer ?? undefined);
  timer = null;
  $("play").textContent = "▶ Play";
}
function build() {
  stop();
  let last = initial();
  states = [last];
  for (const e of events) {
    last = advance(last, e);
    states.push(last);
  }
  render();
}
function load(i: number) {
  scene = i;
  events = (paths[i] ?? "").split(" ").filter(isAction);
  pos = 0;
  edits = [];
  $<HTMLSelectElement>("scene").value = String(i);
  build();
}
function seek(n: number) {
  stop();
  pos = Math.max(0, Math.min(events.length, n));
  render();
}
function edit(k?: Action) {
  if (events.length >= 500 && k) return;
  edits.push([events.slice(), pos]);
  if (k) events.splice(pos++, 0, k);
  else events.splice(pos);
  build();
}
const node = (name: string, val: string, cls = "") =>
  '<div class="node ' +
  cls +
  '"><span class=tag>' +
  name +
  "</span><strong>" +
  val +
  "</strong></div>";
const kv = (name: string, v: string | number) =>
  "<div class=kv><span>" + name + "</span><b>" + v + "</b></div>";
const colour = (x: string) =>
  /403|400|503|Blocked|Invalid|Cancelled|Rejected|Closed|Failed/.test(x)
    ? "bad"
    : /401|302|202|Step up|Waiting|No approval|Reconciling/.test(x)
      ? "warn"
      : /Idle|None|Out|Absent/.test(x)
        ? ""
        : "active";
function render() {
  const current = states[pos];
  if (!current) throw Error("No state at step " + pos);
  const s: State = current; // declared type keeps the narrowing inside lane()
  const c = model.scenarios[scene - 2],
    live = ["Live", "Extending"].includes(s.G);
  $("count").textContent = "Step " + pos + " / " + events.length;
  $("clock").textContent = "T + " + s.n + " min";
  $<HTMLInputElement>("scrub").max = String(events.length);
  $<HTMLInputElement>("scrub").value = String(pos);
  $<HTMLInputElement>("scrub").disabled = !events.length;
  $<HTMLButtonElement>("back").disabled = !pos;
  $<HTMLButtonElement>("next").disabled = $<HTMLButtonElement>(
    "fork",
  ).disabled = pos == events.length;
  $<HTMLButtonElement>("play").disabled = !events.length;
  $<HTMLButtonElement>("undo").disabled = !edits.length;
  const upcoming = events[pos];
  $("up").textContent = upcoming ? "Next · " + labels[upcoming] : "End of run";
  const arrow = "<div class=line></div>";
  function lane(a: boolean) {
    let x = a ? s.a : s.b,
      y = a ? s.G : s.H;
    return (
      "<div class=lane><b>" +
      (a ? "Personal agent" : "Customer") +
      "</b><small>" +
      (a ? "P1 · PAP API" : "C1 · Browser") +
      "</small>" +
      arrow +
      node(a ? "OAuth grant · G" : "OIDC session · H", y, colour(y)) +
      arrow +
      node("Latest request", x, colour(x)) +
      "</div>"
    );
  }
  $("graph").innerHTML =
    "<div class=lanes>" +
    lane(false) +
    lane(true) +
    "</div><div class=shared>" +
    node(
      "Order O42 · Transaction T",
      (s.T == "Done"
        ? "Order cancelled"
        : s.T == "Cancelled"
          ? "Order open · Approval void"
          : s.commits && s.T != "Failed"
            ? "Order pending"
            : "Order open") +
        " · " +
        s.commits +
        " commit" +
        (s.commits == 1 ? "" : "s"),
      colour(s.T),
    ) +
    "</div>";
  $("result").innerHTML =
    "<div class=row><h2>" +
    ((s.event && labels[s.event]) || "Ready to replay") +
    "</h2>" +
    s.ids.map((id) => "<span class=pill>" + id + "</span>").join("") +
    "</div><p>" +
    s.note +
    "</p>" +
    (s.ids.length
      ? "<small>" +
        s.moves
          .map(
            ([, f, t]) =>
              "<span class=move>" + f + " → <b>" + t + "</b></span>",
          )
          .join(" ") +
        "</small>"
      : "");
  $("info").innerHTML =
    "<span class=tag>Direct access</span>" +
    kv("Browser account", s.H == "In" ? "C1" : "Signed out") +
    kv(
      "Assurance",
      s.H == "In"
        ? s.mfa > s.n
          ? "Fresh MFA"
          : "Standard"
        : s.H == "Elevating"
          ? "Challenge"
          : "—",
    ) +
    "<hr><span class=tag>Delegated access</span>" +
    kv("PAP session", "S" + s.sid + (s.ended ? " · Ended" : " · Available")) +
    kv("Grant version", s.v ? "v" + s.v + " · " + s.G : "—") +
    kv(
      "Token",
      !s.send
        ? "Omitted"
        : !live
          ? "Revoked"
          : s.until <= s.n
            ? "Expired"
            : "C1 · " + (s.until - s.n) + " min left",
    ) +
    kv(
      "Scopes",
      !live ? "None" : s.wide ? "orders:read, orders:cancel" : "orders:read",
    ) +
    kv(
      "Approval",
      s.T == "Approved" ? "Approved · " + (s.limit - s.n) + " min" : s.T,
    ) +
    "<hr>" +
    kv("Last actor · A", s.A) +
    kv("Requested account", s.subject || "—") +
    kv("Decision · D", s.A == "Rejected" ? "Skipped" : s.D);
  $("log").innerHTML = ["Start", ...events.map((e) => labels[e])]
    .map(
      (v, i) =>
        '<button data-i="' +
        i +
        '" class="' +
        (i == pos ? "now" : "") +
        '"><small>' +
        String(i).padStart(2, "0") +
        "  " +
        states[i]?.ids.join(" ") +
        "</small>" +
        v +
        "</button>",
    )
    .join("");
  $("result").innerHTML +=
    "<hr><div class=tag>Checks at this step</div>" +
    (s.ids.length
      ? s.ids
          .map(
            (id) =>
              "<p><code>" +
              id +
              "</code> &nbsp;" +
              byId.get(id)?.guard +
              "</p>",
          )
          .join("")
      : "<p>Choose an event to inspect the rules it triggers.</p>");
  const l = $("log"),
    b = l.children[pos],
    first = l.children[0];
  if (b instanceof HTMLElement && first instanceof HTMLElement)
    l.scrollLeft = b.offsetLeft - first.offsetLeft - l.clientWidth / 2 + 80;
  $("goal").textContent = c
    ? "Reference · " +
      c.stimulus +
      ". Expected — " +
      c.expected +
      (scene === 15 ? " (Submissions run sequentially.)" : "")
    : scene == paths.length - 1
      ? "Build a run using the controls above. Branch here removes the remaining steps."
      : "Try disconnecting immediately after confirmation. Check whether the browser can still read O42.";
  $("rules").innerHTML = model.machines
    .map(
      (m) =>
        "<h2 class=pad>" +
        m.id +
        " · " +
        m.name +
        "</h2><table><tr><th>Rule</th><th>From</th><th>Event</th><th>Guard</th><th>To</th><th>Effect</th></tr>" +
        m.transitions
          .map(
            (t) =>
              '<tr class="' +
              (s.ids.includes(t.id) ? "focus" : "") +
              '">' +
              [
                t.id,
                t.sources.join(" / "),
                t.event,
                t.guard,
                t.target,
                t.effect,
              ]
                .map((x) => "<td>" + x + "</td>")
                .join("") +
              "</tr>",
          )
          .join("") +
        "</table>",
    )
    .join("");
}
$("scene").innerHTML = titles
  .map((x, i) => '<option value="' + i + '">' + x + "</option>")
  .join("");
const sceneSelect = $<HTMLSelectElement>("scene");
sceneSelect.onchange = () => load(+sceneSelect.value);
$("event").innerHTML = Object.entries(labels)
  .map(([k, v]) => '<option value="' + k + '">' + v + "</option>")
  .join("");
$("actions").innerHTML = (
  ["disconnect", "drop", "expire", "tick", "guest", "read"] as const
)
  .map((k) => '<button data-k="' + k + '">' + labels[k] + "</button>")
  .join("");
$("actions").onclick = (e) => {
  const k = e.target instanceof HTMLElement ? e.target.dataset["k"] : undefined;
  if (isAction(k)) edit(k);
};
$("apply").onclick = () => {
  const k = $<HTMLSelectElement>("event").value;
  if (isAction(k)) edit(k);
};
$("fork").onclick = () => edit();
$("undo").onclick = () => {
  const previous = edits.pop();
  if (!previous) return;
  [events, pos] = previous;
  build();
};
$("log").onclick = (e) => {
  const button =
    e.target instanceof Element ? e.target.closest("button") : null;
  if (button) seek(+(button.dataset["i"] ?? NaN));
};
const scrub = $<HTMLInputElement>("scrub");
scrub.oninput = () => seek(+scrub.value);
$("reset").onclick = () => load(scene);
$("next").onclick = () => seek(pos + 1);
$("back").onclick = () => seek(pos - 1);
$("play").onclick = () => {
  if (timer) return stop();
  if (pos == events.length) pos = 0;
  $("play").textContent = "Ⅱ Pause";
  render();
  timer = setInterval(() => {
    pos++;
    if (pos >= events.length) stop();
    render();
  }, 1450);
};
$("ex").onclick = () => {
  let a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob(
      [
        JSON.stringify(
          {
            format: "access-0.3",
            scene,
            events,
            pos,
            trace: states.slice(0, pos + 1),
          },
          null,
          2,
        ),
      ],
      { type: "application/json" },
    ),
  );
  a.download = "access-run.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
$("im").onclick = () => $("file").click();
const fileInput = $<HTMLInputElement>("file");
fileInput.onchange = async () => {
  try {
    const f = fileInput.files?.[0];
    if (!f || f.size > 2000000) throw Error();
    const parsed: unknown = JSON.parse(await f.text());
    if (typeof parsed !== "object" || parsed === null) throw Error();
    const o = parsed as Record<string, unknown>;
    const list = o["events"];
    if (!Array.isArray(list)) throw Error();
    const items: unknown[] = list;
    const actions = items.filter(isAction);
    const newScene = o["scene"],
      newPos = o["pos"];
    if (
      (o["format"] !== "access-0.1" && o["format"] !== "access-0.3") ||
      typeof newScene !== "number" ||
      !Number.isInteger(newScene) ||
      (!paths[newScene] && newScene !== paths.length - 1) ||
      items.length > 500 ||
      actions.length !== items.length ||
      typeof newPos !== "number" ||
      !Number.isInteger(newPos) ||
      newPos < 0 ||
      newPos > items.length
    )
      throw Error();
    events = actions;
    scene = newScene;
    pos = newPos;
    edits = [];
    sceneSelect.value = String(scene);
    $("message").textContent = "";
    build();
  } catch {
    $("message").textContent =
      "Choose a valid simulator JSON log with up to 500 events.";
  }
  fileInput.value = "";
};
load(0);
setup(stop);
