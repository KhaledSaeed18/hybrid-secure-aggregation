// The demonstration page. It shows what /api/run has returned and decides nothing itself.
"use strict";

const SVG = "http://www.w3.org/2000/svg";
const IMAGE_SIDE = 28;

// The drawing, in the units of the viewBox. One column for each client, one for the sum.
const WIDTH = 960;
const HEIGHT = 590;
const COLUMNS = { 1: 85, 2: 222, 3: 359, 4: 496, 5: 633, sum: 830 };
const TILE = 92;
const SERVER_TILE_Y = 40;
const CLIENT_TILE_Y = 330;
const SERVER_EDGE = 172;     // where the server's side ends
const CLIENT_EDGE = 296;     // where the clients' side begins
const MASK_Y = 474;          // where the arcs start
const SIGN_Y = SERVER_TILE_Y + 56;  // the plus and equals signs
const PACKET = { width: 30, height: 20 };

const TRAVEL_MS = 700;
const PAUSE_MS = 1300;

const STOPPED_STATES = ["stopped", "left out"];  // the states of a client that end with an ABORT
const $ = (id) => document.getElementById(id);

let run = null;        // the answer of /api/run
let position = -1;     // the last step that has happened; -1 before the first one
let playing = false;
let animation = 0;     // increases when a movement must stop


// Small helpers

function svg(name, attributes = {}, text = "") {
  const element = document.createElementNS(SVG, name);
  for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, value);
  element.textContent = text;
  return element;
}

function label(x, y, words, className = "") {
  return svg("text", { class: className, x, y }, words);
}

function html(name, text = "", className = "") {
  const element = document.createElement(name);
  element.textContent = text;
  element.className = className;
  return element;
}

// Turn 784 values into a picture. shade gives the grey value, 0 (black) to 255, of one value.
function picture(values, shade) {
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = IMAGE_SIDE;
  const context = canvas.getContext("2d");
  const pixels = context.createImageData(IMAGE_SIDE, IMAGE_SIDE);
  values.forEach((value, i) => {
    const grey = shade(value);
    pixels.data.set([grey, grey, grey, 255], 4 * i);
  });
  context.putImageData(pixels, 0, 0);
  return canvas.toDataURL();
}

const ink = (value) => 255 * (1 - value);  // a digit is black on white
const noise = (value) => value;


// What has happened after the current step

function firstStep(message) {
  return run.steps.findIndex((step) => step.message === message);
}

function hasHappened(message) {
  const first = firstStep(message);
  return first >= 0 && first <= position;
}

// A lost client is noticed at the first message that comes from the others only.
function isMissing(client) {
  return client.state === "lost" && run.steps.slice(0, position + 1).some(
    (step) => step.clients.length > 1 && !step.clients.includes(client.id));
}

function hasStopped(client) {
  return run.steps.slice(0, position + 1).some(
    (step) => step.message === "ABORT" && step.clients.includes(client.id));
}

const atEnd = () => position === run.steps.length - 1;


// Drawing. Every step draws the whole stage again, so going back needs no extra code.

function draw() {
  const stage = $("stage");
  stage.replaceChildren($("stage-title"));
  stage.append(
    band("server-side", 0, SERVER_EDGE),
    band("client-side", CLIENT_EDGE, HEIGHT),
    label(16, 25, "The server receives", "side"),
    label(16, CLIENT_EDGE + 24, "Private to each client", "side"),
  );
  run.pairs.forEach((pair) => stage.append(maskArc(pair)));
  run.clients.forEach((client) => drawColumn(stage, client));
  drawSum(stage);
  drawLegend(stage);
  stage.append(svg("g", { id: "packets" }));
}

function band(className, top, bottom) {
  return svg("rect", { class: className, x: 0, y: top, width: WIDTH, height: bottom - top });
}

function tile(x, y, className, source) {
  const group = svg("g");
  const place = { x: x - TILE / 2, y, width: TILE, height: TILE };
  group.append(svg("rect", { ...place, class: `tile ${className}` }));
  if (source) {
    const frame = svg("rect", { ...place, class: `tile ${className}`, "fill-opacity": 0 });
    // The frame again, because the picture covers half of it.
    group.append(svg("image", { ...place, href: source }), frame);
  }
  return group;
}

function drawColumn(stage, client) {
  const x = COLUMNS[client.id];
  const uploaded = hasHappened("MASKED_UPDATE") && client.upload;
  const rigged = hasHappened("ROUND_MSG") && client.rigged;
  const missing = isMissing(client);

  const lane = { x1: x, x2: x, y1: SERVER_EDGE, y2: CLIENT_EDGE };
  stage.append(svg("line", { ...lane, class: missing ? "lane lost" : "lane" }));
  stage.append(tile(x, SERVER_TILE_Y, "", uploaded ? picture(client.upload, noise) : null));
  stage.append(label(x, SERVER_TILE_Y + TILE + 19, `upload ${client.id}`, "small"));
  if (client.id < 5) stage.append(label(x + 68.5, SIGN_Y, "+", "sign"));

  const own = tile(x, CLIENT_TILE_Y, rigged ? "different" : "", picture(client.image, ink));
  if (missing) own.setAttribute("class", "lost");
  const [words, className] = clientWords(client, rigged, missing);
  stage.append(
    own,
    label(x, CLIENT_TILE_Y + TILE + 18, `client ${client.id}`),
    label(x, CLIENT_TILE_Y + TILE + 35, words, className),
  );
}

function clientWords(client, rigged, missing) {
  if (missing) return ["connection lost", "small"];
  if (hasStopped(client) && STOPPED_STATES.includes(client.state)) return [client.state, "small"];
  if (rigged) return ["got a rigged message", "small warning"];
  if (run.scenario.attack && client.id === run.target) return ["attacked", "small warning"];
  return ["", "small"];
}

function drawSum(stage) {
  const x = COLUMNS.sum;
  const done = hasHappened("RESULT");
  const found = done && run.result.sum_equals_target_update;
  const source = done && run.rebuilt ? picture(run.rebuilt, ink) : null;
  stage.append(label((COLUMNS[5] + x) / 2, SIGN_Y, "=", "sign"));
  stage.append(tile(x, SERVER_TILE_Y, found ? "found" : "", source));
  let words = "what the server can read";
  if (done && !run.rebuilt) {
    words = "only the sum";
    stage.append(label(x, SERVER_TILE_Y + 42, "exact sum"));
    stage.append(label(x, SERVER_TILE_Y + 62, `of ${run.result.uploads}`));
  } else if (found) {
    words = run.scenario.rounds > 1
      ? "first sum minus this one" : `the image of client ${run.target}`;
  } else if (done) {
    words = "noise";
  } else if (atEnd()) {
    words = "nothing: there is no sum";
  }
  stage.append(label(x, SERVER_TILE_Y + TILE + 19, words, found ? "small warning" : "small"));
}

function maskClass(pair) {
  if (!hasHappened("RESULT") && !atEnd()) return "mask";
  return pair.state === "remain" ? "mask remain" : "mask gone";
}

function maskArc(pair) {
  const [x1, x2] = pair.clients.map((id) => COLUMNS[id]);
  const depth = 26 * (pair.clients[1] - pair.clients[0]);
  const curve = `M ${x1} ${MASK_Y} A ${(x2 - x1) / 2} ${depth} 0 0 0 ${x2} ${MASK_Y}`;
  const arc = svg("path", { class: maskClass(pair), d: curve });
  if (!hasHappened("KEY_LIST")) arc.setAttribute("visibility", "hidden");
  return arc;
}

function drawLegend(stage) {
  const states = new Set(run.pairs.map((pair) => pair.state));
  const x = 742;
  const rows = [];
  if (!hasHappened("KEY_LIST")) {
    // no masks yet
  } else if (hasHappened("RESULT")) {
    const removed = states.has("removed");
    rows.push(["mask gone", removed ? "masks cancelled or removed" : "masks that cancel"]);
    if (states.has("remain")) rows.push(["mask remain", "masks that do not cancel"]);
  } else {
    rows.push(atEnd() ? ["mask gone", "masks never used"] : ["mask", "a mask for each pair"]);
  }
  rows.forEach(([className, words], i) => {
    const y = MASK_Y + 24 + 26 * i;
    stage.append(svg("line", { class: className, x1: x, x2: x + 34, y1: y, y2: y }));
    stage.append(label(x + 42, y + 4, words, "small left"));
  });
}

function drawSteps() {
  $("steps").replaceChildren(...run.steps.map((step, i) => {
    const button = html("button");
    button.type = "button";
    button.append(html("span", step.message), html("span", step.size.toLocaleString("en"), "size"));
    if (i <= position) {
      button.classList.add("done");
      if (step.message === "ROUND_MSG" && step.same === false) button.classList.add("different");
    }
    if (i === position) {
      button.classList.add("current");
      button.setAttribute("aria-current", "step");
    }
    button.addEventListener("click", () => { pause(); jump(i); });
    const item = html("li");
    item.append(button);
    return item;
  }));
}

function drawReading() {
  const verdict = atEnd();
  $("note").className = verdict ? "verdict" : "";
  if (verdict) $("note").textContent = run.conclusion;
  else if (position >= 0) $("note").textContent = run.steps[position].note;
  else $("note").textContent = introduction();
  $("facts").replaceChildren(...(verdict ? facts() : []).map(([name, value]) => {
    const row = html("div");
    row.append(html("dt", name), html("dd", value));
    return row;
  }));
}

function introduction() {
  const second = run.scenario.rounds > 1
    ? " This scenario has two rounds. The first one was normal, and this is the second." : "";
  return `${run.scenario.title}. Each client holds a private image. `
    + `Press Play to follow the round.${second}`;
}

function facts() {
  const result = run.result;
  const yesNo = (value) => (value ? "yes" : "no");
  return [
    ["Uploads received", result.uploads, String],
    ["Sum is the true sum", result.sum_equals_true_sum, yesNo],
    [`Update of client ${run.target} found`, result.sum_equals_target_update, yesNo],
    ["Largest pixel error", result.reconstruction_error, (value) => value.toFixed(3)],
    ["Evidence records", result.evidence_records, String],
    ["As the design predicts", result.as_expected, yesNo],
  ].filter(([, value]) => value !== null)  // null: there was nothing to compare
    .map(([name, value, inWords]) => [name, inWords(value)]);
}

function drawAll() {
  draw();
  drawSteps();
  drawReading();
  $("back").disabled = position < 0;
  $("next").disabled = $("end").disabled = atEnd();
  $("play").disabled = false;
  $("play").textContent = playing ? "Pause" : atEnd() ? "Replay" : "Play";
}


// Moving through the round

function jump(to) {
  animation += 1;
  position = to;
  drawAll();
}

function pause() {
  playing = false;
}

function packet(step, client) {
  const different = step.message === "ROUND_MSG" && client.rigged;
  const group = svg("g", { class: different ? "packet different" : "packet" });
  if (step.message === "MASKED_UPDATE" && client.upload) {
    const place = { x: -22, y: -22, width: 44, height: 44 };
    group.append(svg("image", { ...place, href: picture(client.upload, noise) }));
  } else {
    group.append(svg("rect", { x: -PACKET.width / 2, y: -PACKET.height / 2, ...PACKET, rx: 3 }));
  }
  return group;
}

// Let the messages of one step travel. Resolves to false if something else was started.
function travel(step) {
  const mine = ++animation;
  const packets = step.clients.map((id) => {
    const element = packet(step, run.clients.find((client) => client.id === id));
    $("packets").append(element);
    return [COLUMNS[id], element];
  });
  const [from, to] = step.from_server ? [SERVER_EDGE, CLIENT_EDGE] : [CLIENT_EDGE, SERVER_EDGE];
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  return new Promise((resolve) => {
    let start = null;
    function frame(now) {
      if (mine !== animation) return resolve(false);
      start ??= now;
      const part = still ? 1 : Math.min(1, (now - start) / TRAVEL_MS);
      const y = from + (to - from) * part;
      packets.forEach(([x, element]) => element.setAttribute("transform", `translate(${x} ${y})`));
      if (part < 1) requestAnimationFrame(frame);
      else resolve(true);
    }
    requestAnimationFrame(frame);
  });
}

async function advance() {
  if (atEnd()) return false;
  const next = position + 1;
  if (!(await travel(run.steps[next]))) return false;
  jump(next);
  return true;
}

async function play() {
  if (playing) {
    pause();
    jump(position);
    return;
  }
  playing = true;
  if (atEnd()) position = -1;
  drawAll();
  while (playing && (await advance())) {
    if (atEnd()) break;
    const mine = animation;
    await new Promise((resolve) => setTimeout(resolve, PAUSE_MS));
    if (mine !== animation) return;  // somebody else has taken over
  }
  if (atEnd()) {
    pause();
    drawAll();
  }
}


// Talking to the server

async function getJson(path) {
  const response = await fetch(path);
  const answer = await response.json();
  if (!response.ok) throw new Error(answer.error);
  return answer;
}

async function load() {
  pause();
  animation += 1;
  const target = new FormData($("setup")).get("target") ?? "1";
  const query = new URLSearchParams({ scenario: $("scenario").value, target });
  $("run").disabled = true;
  $("run").textContent = "Running";
  try {
    run = await getJson(`/api/run?${query}`);
    jump(-1);
    return true;
  } catch (error) {
    $("note").className = "";
    $("note").textContent = `The round could not be run (${error.message}). `
      + "Check that run_web.py is still running, then try again.";
    return false;
  } finally {
    $("run").disabled = false;
    $("run").textContent = "Run scenario";
  }
}

function fillSetup(scenarios) {
  const groups = Map.groupBy(scenarios, (scenario) => scenario.group);
  for (const [name, members] of groups) {
    const group = html("optgroup");
    group.label = name;
    group.append(...members.map((scenario) => new Option(scenario.title, scenario.name)));
    $("scenario").append(group);
  }
  for (let id = 1; id <= 5; id += 1) {
    const choice = html("label", String(id));
    const input = html("input");
    Object.assign(input, { type: "radio", name: "target", value: id, checked: id === 1 });
    choice.prepend(input);
    $("targets").append(choice);
  }
  const attacks = new Map(scenarios.map((scenario) => [scenario.name, scenario.attack]));
  const update = () => { $("targets").disabled = attacks.get($("scenario").value) === null; };
  $("scenario").addEventListener("change", update);
  update();
}

function connectControls() {
  $("setup").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (await load()) play();
  });
  $("play").addEventListener("click", play);
  $("next").addEventListener("click", () => { pause(); advance(); });
  $("back").addEventListener("click", () => { pause(); jump(position - 1); });
  $("end").addEventListener("click", () => { pause(); jump(run.steps.length - 1); });
  document.addEventListener("keydown", (event) => {
    if (!run || event.target.matches("select, input")) return;
    if (event.key === "ArrowRight" && !atEnd()) $("next").click();
    if (event.key === "ArrowLeft" && position >= 0) $("back").click();
  });
}

async function begin() {
  try {
    fillSetup(await getJson("/api/scenarios"));
  } catch (error) {
    $("note").textContent = `The scenarios could not be loaded (${error.message}). `
      + "Start run_web.py again and reload the page.";
    return;
  }
  connectControls();
  load();
}

begin();
