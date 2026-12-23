// The first page: a real round as its picture, masks to play with, and three attacks compared.
import { $, html, icon, ink, loadIcons, picture } from "./dom.js";
import { Round } from "./round.js";
import { getRound } from "./rounds.js";
import { Stage, watchLayout } from "./stage.js";

const TARGET = 3;           // the attacked client in the text
const MODULUS = 1000;       // of the example with three clients
const FIRST_VALUES = [7, 5, 9];
const SPEED = 0.6;          // of the one movement at the top


// The round at the top. It plays its last part once: the uploads and the sum.

async function showRound() {
  const round = new Round(await getRound("honest", 1));
  let stage = new Stage(round);
  watchLayout(() => {
    stage.stop();
    stage = new Stage(round);
    stage.update();
  });
  const show = (message) => {
    round.position = round.steps.findIndex((step) => step.message === message);
    stage.update();
  };
  show("FINGERPRINT_LIST");
  const upload = round.steps.find((step) => step.message === "MASKED_UPDATE");
  await stage.travel(upload, SPEED);
  show("MASKED_UPDATE");
  await stage.addUp(SPEED);
  show("RESULT");
}


// The masks to play with. masks[0] is shared by clients 1 and 2, then 1 and 3, then 2 and 3.
// signs says who adds a mask and who subtracts it.

const SIGNS = [[1, 1, 0], [-1, 0, 1], [0, -1, -1]];
let masks = [];

const wrap = (value) => ((value % MODULUS) + MODULUS) % MODULUS;
const digits = (value) => String(value).padStart(3, "0");

function drawMasks() {
  masks = [...crypto.getRandomValues(new Uint32Array(3))].map((value) => value % MODULUS);
  updateMasks();
}

function makeMasks() {
  $("masks").tBodies[0].append(...FIRST_VALUES.map((value, i) => {
    const input = html("input");
    Object.assign(input, { type: "number", min: 0, max: 99, value });
    input.setAttribute("aria-label", `Private value of client ${i + 1}`);
    const name = html("th", String(i + 1));
    name.scope = "row";
    const own = html("td");
    own.append(input);
    const row = html("tr");
    row.append(name, own, html("td"), html("td"));
    return row;
  }));
  $("masks").addEventListener("input", updateMasks);
  $("draw").addEventListener("click", drawMasks);
  drawMasks();
}

function updateMasks() {
  let trueSum = 0;
  let serverSum = 0;
  [...$("masks").tBodies[0].rows].forEach((row, i) => {
    const { valueAsNumber } = row.querySelector("input");
    const value = Number.isInteger(valueAsNumber) ? wrap(valueAsNumber) : 0;
    const upload = wrap(SIGNS[i].reduce((sum, sign, k) => sum + sign * masks[k], value));
    row.cells[2].textContent = SIGNS[i].map((sign, k) => [sign, masks[k]])
      .filter(([sign]) => sign !== 0)
      .map(([sign, mask]) => `${sign > 0 ? "+" : "−"} ${digits(mask)}`).join("  ");
    row.cells[3].textContent = digits(upload);
    trueSum += value;
    serverSum += upload;
  });
  $("true-sum").textContent = wrap(trueSum);
  $("server-sum").textContent = wrap(serverSum);
}


// The same attack three times: what the server can read in the end

async function showOutcome(element) {
  const round = new Round(await getRound(element.dataset.round, TARGET));
  round.position = round.last;
  const { words, icon: iconName } = round.outcome;
  if (round.rebuilt) {
    const image = html("img");
    image.alt = words;
    image.src = picture(round.rebuilt, ink);
    element.append(image);
  }
  const badge = html("span", "", "badge");
  badge.append(icon(iconName));
  element.append(badge);
  element.classList.toggle("found", round.isFound);
}


makeMasks();
loadIcons().catch(() => {});  // without icons the page still has all its words
showRound().catch((error) => { $("round-words").textContent = error.message; });
document.querySelectorAll(".reading").forEach((element) => showOutcome(element).catch(() => {}));
