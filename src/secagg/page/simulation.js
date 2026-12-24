// The simulation page: the controls, the list of messages and the words below the picture.
// It shows what a round has given and decides nothing itself.
import { $, changeIcon, html, icon, loadIcons } from "./dom.js";
import { Round } from "./round.js";
import { getIndex, getRound } from "./rounds.js";
import { MESSAGE_ICONS, Stage, watchLayout } from "./stage.js";

const PAUSE_MS = 1500;        // between two steps
const SPEEDS = [1, 2, 0.5];
const ONE_COLUMN = matchMedia("(max-width: 60rem)");  // as in simulation.css

let scenarios = [];
let runWords = "Run scenario";  // on the public site, where nothing runs: "Show scenario"
let round = null;             // the round on the screen
let stage = null;
let speed = SPEEDS[0];
let moving = false;           // the messages of the next step are on their way
let playing = false;
let turn = 0;                 // increases when a running play() must give up


// The words and the lists around the picture

function showSteps() {
  $("steps").replaceChildren(...round.steps.map((step, i) => {
    const button = html("button");
    button.type = "button";
    button.append(
      icon(MESSAGE_ICONS[step.message]),
      html("span", step.message, "name"),
      html("span", step.size.toLocaleString("en"), "size"));
    button.addEventListener("click", () => { pause(); jump(i); });
    const item = html("li");
    item.append(button);
    return item;
  }));
}

// The step that the reader looks at: the one on its way, or else the last one that arrived.
const currentStep = () => (moving ? round.position + 1 : round.position);

function updateSteps() {
  $("steps").querySelectorAll("button").forEach((button, i) => {
    const step = round.steps[i];
    const arrived = i <= round.position;
    button.classList.toggle("done", arrived);
    button.classList.toggle(
      "different", arrived && step.message === "ROUND_MSG" && step.same === false);
    button.classList.toggle("current", i === currentStep());
    if (i === currentStep()) button.setAttribute("aria-current", "step");
    else button.removeAttribute("aria-current");
  });
}

function say(words, { kind = "", iconName = null } = {}) {
  $("note").className = kind;
  $("note").replaceChildren(...(iconName ? [icon(iconName)] : []), html("span", words));
  $("retry").hidden = kind !== "error";
}

function updateReading() {
  const current = currentStep();
  if (round.atEnd) {
    const { icon: iconName, warning } = round.outcome;
    say(round.conclusion, { kind: warning ? "verdict warning" : "verdict", iconName });
  } else {
    say(current >= 0 ? round.steps[current].note : introduction());
  }
  $("facts").replaceChildren(...(round.atEnd ? facts() : []).map(([name, value]) => {
    const row = html("div");
    row.append(html("dt", name), html("dd", value));
    return row;
  }));
}

function introduction() {
  const second = round.scenario.rounds > 1
    ? " This scenario has two rounds. The first one was normal, and this is the second." : "";
  return `${round.scenario.title}. Each client holds a private image. `
    + `Press Play to follow the round.${second}`;
}

function facts() {
  const result = round.result;
  const yesNo = (value) => (value ? "yes" : "no");
  return [
    ["Uploads received", result.uploads, String],
    ["Sum is the true sum", result.sum_equals_true_sum, yesNo],
    [`Update of client ${round.target} found`, result.sum_equals_target_update, yesNo],
    ["Images rebuilt", result.images_rebuilt,
      (value) => `${value.length} of ${round.clients.length}`],
    ["Largest pixel error", result.reconstruction_error, (value) => value.toFixed(3)],
    ["Evidence records", result.evidence_records, String],
    ["As the design predicts", result.as_expected, yesNo],
  ].filter(([, value]) => value !== null)  // null: there was nothing to compare
    .map(([name, value, inWords]) => [name, inWords(value)]);
}

function setButton(id, iconName, words) {
  changeIcon($(id), iconName);
  $(id).querySelector("span").textContent = words;
}

function updateButtons() {
  $("back").disabled = round.position < 0;
  $("next").disabled = $("end").disabled = round.atEnd;
  $("play").disabled = false;
  if (playing) setButton("play", "pause", "Pause");
  else if (round.atEnd) setButton("play", "rotate-ccw", "Replay");
  else setButton("play", "play", "Play");
}

function update() {
  stage.update();
  updateAround();
}

function updateAround() {
  updateSteps();
  updateReading();
  updateButtons();
}


// Moving through the round

function jump(to) {
  stage.stop();
  moving = false;
  round.position = to;
  round.addedUp = false;
  update();
}

function pause() {
  turn += 1;
  playing = false;
}

// Show the next step with its movement. Resolves to false if something else was started.
async function advance() {
  const step = round.steps[round.position + 1];
  moving = true;
  updateAround();
  if (step.message === "RESULT") {
    if (!(await stage.addUp(speed))) return false;
    round.addedUp = true;
    stage.update();
  }
  if (!(await stage.travel(step, speed))) return false;
  jump(round.position + 1);
  return true;
}

// On a small screen the buttons are always there, but the picture may not be.
function showStage() {
  if (!ONE_COLUMN.matches) return;
  const { top, bottom } = $("stage-area").getBoundingClientRect();
  const buttons = $("messages").querySelector(".transport");
  const fixed = getComputedStyle(buttons).position === "fixed";
  if (top >= 0 && bottom <= (fixed ? buttons.offsetTop : innerHeight)) return;
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  $("stage-area").scrollIntoView({ behavior: still ? "auto" : "smooth" });
}

// The drawing for another size of the screen, at the same step and with the same masks in front.
function redraw() {
  if (round === null) return;
  const { chosen } = stage;
  pause();
  stage.stop();
  stage = new Stage(round);
  if (chosen) stage.choose(chosen);
  jump(round.position);
}

async function play() {
  showStage();
  if (round.atEnd) jump(-1);
  const mine = ++turn;
  playing = true;
  while (await advance()) {
    if (round.atEnd) {
      pause();
      updateButtons();
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, PAUSE_MS / speed));
    if (mine !== turn) return;
  }
}

function playOrPause() {
  if (!playing) {
    play();
    return;
  }
  pause();
  jump(round.position);
}

function next() {
  pause();
  if (moving) jump(round.position + 1);  // a second press does not wait for the movement
  else advance();
}

function back() {
  pause();
  jump(moving ? round.position : round.position - 1);
}

function showResult() {
  pause();
  jump(round.last);
}

function changeSpeed() {
  speed = SPEEDS[(SPEEDS.indexOf(speed) + 1) % SPEEDS.length];
  $("speed").querySelector("span").textContent = `Speed ${speed}×`;
}


// Choosing and running a scenario

// What the controls say. The target counts only in a scenario that has one.
function choice() {
  const target = $("targets").disabled ? "1" : new FormData($("setup")).get("target");
  return { scenario: $("scenario").value, target };
}

// Is the round on the screen the one that the controls name?
function isCurrent() {
  const { scenario, target } = choice();
  return round !== null && round.scenario.name === scenario && String(round.target) === target;
}

// Lock the picture and the messages while they do not belong to the controls.
function lock(locked) {
  $("stage-area").inert = $("messages").inert = locked;
}

function choiceChanged() {
  const scenario = scenarios.find(({ name }) => name === $("scenario").value);
  $("targets").disabled = scenario.attack === null;
  if ($("run").disabled) return;  // load() looks again when the answer is there
  showChoice();
}

function showChoice() {
  if (round === null) return;
  pause();
  jump(round.position);
  lock(!isCurrent());
  if (isCurrent()) return;
  const { title } = scenarios.find(({ name }) => name === $("scenario").value);
  say(`Press ${runWords} to see “${title}”${$("targets").disabled
    ? "" : ` against client ${choice().target}`}.`);
  $("facts").replaceChildren();
}

// Get a round of the chosen scenario. Resolves to true when it is ready to play.
async function load() {
  if (round) {
    pause();
    jump(round.position);
  }
  lock(true);
  const { scenario, target } = choice();
  $("run").disabled = true;
  setButton("run", "refresh-cw", "Loading");
  let failure = null;
  try {
    round = new Round(await getRound(scenario, target));
    stage = new Stage(round);
    showSteps();
    jump(-1);
    // A reload shows the same scenario.
    history.replaceState(null, "", `#${new URLSearchParams({ scenario, target })}`);
  } catch (error) {
    failure = error;
  }
  $("run").disabled = false;
  setButton("run", "refresh-cw", runWords);
  showChoice();
  if (failure) say(failure.message, { kind: "error", iconName: "triangle-alert" });
  return failure === null && isCurrent();
}

async function runAndPlay() {
  if (await load()) play();
}

function fillSetup() {
  const groups = Map.groupBy(scenarios, (scenario) => scenario.group);
  for (const [name, members] of groups) {
    const group = html("optgroup");
    group.label = name;
    group.append(...members.map((scenario) => new Option(scenario.title, scenario.name)));
    $("scenario").append(group);
  }
  for (let id = 1; id <= 5; id += 1) {
    const button = html("label", String(id));
    const input = html("input");
    Object.assign(input, { type: "radio", name: "target", value: id, checked: id === 1 });
    button.prepend(input);
    $("targets").append(button);
  }
}

// Take the choice from the address, if it names one that exists.
function readAddress() {
  const wanted = new URLSearchParams(location.hash.slice(1));
  if (scenarios.some(({ name }) => name === wanted.get("scenario"))) {
    $("scenario").value = wanted.get("scenario");
  }
  for (const input of $("targets").querySelectorAll("input")) {
    if (input.value === wanted.get("target")) input.checked = true;
  }
}

function connectControls() {
  $("setup").addEventListener("submit", (event) => {
    event.preventDefault();
    runAndPlay();
  });
  $("setup").addEventListener("change", choiceChanged);
  $("play").addEventListener("click", playOrPause);
  $("next").addEventListener("click", next);
  $("back").addEventListener("click", back);
  $("end").addEventListener("click", showResult);
  for (const id of ["back", "next", "end"]) $(id).addEventListener("click", showStage);
  $("speed").addEventListener("click", changeSpeed);
  document.addEventListener("keydown", pressKey);
  watchLayout(redraw);
}

const KEYS = { ArrowRight: "next", ArrowLeft: "back", End: "end", " ": "play" };

function pressKey(event) {
  if (!(event.key in KEYS) || $("messages").inert) return;
  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  if (event.target.matches("select, input")) return;
  if (event.key === " " && event.target.matches("button, [role=button]")) return;  // it presses that
  event.preventDefault();
  $(KEYS[event.key]).click();  // does nothing while the button is disabled
}

// Say whether the rounds are new or recorded.
function showSource(recorded) {
  if (recorded === null) {
    $("source").textContent = "Every round is new and runs on this computer";
    return;
  }
  const day = new Date(recorded).toLocaleDateString(
    "en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
  $("source").textContent = `Recordings of real rounds, made on ${day}`;
  runWords = "Show scenario";
}

async function begin() {
  try {
    const index = await getIndex();
    scenarios = index.scenarios;
    showSource(index.recorded);
  } catch (error) {
    say(error.message, { kind: "error", iconName: "triangle-alert" });
    return;
  }
  fillSetup();
  readAddress();
  connectControls();
  choiceChanged();
  load();
}

$("retry").addEventListener("click", () => (scenarios.length ? runAndPlay() : begin()));
loadIcons().catch(() => {});  // without icons the page still has all its words
begin();
