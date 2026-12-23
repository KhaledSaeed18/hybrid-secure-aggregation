// The picture of the round. Its elements are made once for each round. After that, update()
// sets every one of them from the state of the round, so going back needs no code of its own,
// and the style sheet can turn each change into a smooth one.
import { $, changeIcon, icon, ink, noise, picture, svg } from "./dom.js";

// The drawing, in the units of the viewBox. One column for each client, one for the sum.
const WIDTH = 960;
const HEIGHT = 590;
const COLUMNS = { 1: 85, 2: 222, 3: 359, 4: 496, 5: 633, sum: 830 };
const TILE = 92;
const RING = 5;              // from a tile to the ring that shows the keyboard focus
const SERVER_TILE_Y = 40;
const CLIENT_TILE_Y = 330;
const SERVER_EDGE = 172;     // where the server's side ends
const CLIENT_EDGE = 296;     // where the clients' side begins
const MASK_Y = 474;          // where the arcs start
const SIGN_Y = SERVER_TILE_Y + 56;  // the plus and equals signs
const LEGEND_X = 742;
const PACKET = { width: 36, height: 28 };

const TRAVEL_MS = 800;
const ADD_MS = 1000;
const STAGGER = 0.06;        // each column starts a little later than the one before

export const MESSAGE_ICONS = {
  ROUND_START: "flag",
  KEY_ADVERT: "key-round",
  KEY_LIST: "key-round",
  ROUND_MSG: "file-text",
  FINGERPRINT: "fingerprint-pattern",
  FINGERPRINT_LIST: "list-checks",
  MASKED_UPDATE: "grid-3x3",
  RESULT: "sigma",
  ABORT: "ban",
  SHARES: "puzzle",
  SHARE_LIST: "puzzle",
  SURVIVORS: "users",
  SURVIVOR_SIG: "signature",
  UNMASK_REQUEST: "lock-open",
  UNMASK_SHARES: "puzzle",
};

const slowInAndOut = (part) => (1 - Math.cos(Math.PI * part)) / 2;

function label(x, y, words = "", className = "") {
  return svg("text", { class: className, x, y }, words);
}

function band(className, top, bottom) {
  return svg("rect", { class: className, x: 0, y: top, width: WIDTH, height: bottom - top });
}

// A frame with a picture that can be shown or hidden, and a round badge at its corner.
class Tile {
  constructor(x, y, source = null) {
    const place = { x: x - TILE / 2, y, width: TILE, height: TILE };
    this.frame = svg("rect", { ...place, class: "tile" });
    this.badge = svg("g", { class: "badge", transform: `translate(${x + TILE / 2} ${y + 4})` });
    this.badge.append(
      svg("circle", { r: 13 }), icon("ban", { x: -8, y: -8, width: 16, height: 16 }));
    this.element = svg("g");
    this.element.append(svg("rect", { ...place, class: "paper" }));
    if (source) {
      this.image = svg("image", { ...place, href: source });
      this.element.append(this.image);
    }
    this.element.append(this.frame, this.badge);
  }

  showImage(shown) {
    this.image?.classList.toggle("shown", shown);
  }

  // about is null or an object with an icon, and with warning set if it is one.
  showBadge(about) {
    this.badge.classList.toggle("shown", about !== null);
    if (!about) return;
    this.badge.classList.toggle("warning", about.warning === true);
    changeIcon(this.badge, about.icon);
  }
}

export class Stage {
  constructor(round) {
    this.round = round;
    this.movement = 0;       // increases when a movement must stop
    this.chosen = null;      // the client whose masks stay in front
    this.packets = svg("g");
    this.legend = svg("g");
    this.arcs = round.pairs.map((pair) => this.makeArc(pair));
    this.columns = round.clients.map((client) => this.makeColumn(client));
    this.sum = this.makeSum();
    $("stage").replaceChildren(
      $("stage-title"),
      band("server-side", 0, SERVER_EDGE),
      band("client-side", CLIENT_EDGE, HEIGHT),
      label(16, 22, "The server receives", "side"),
      label(16, CLIENT_EDGE + 19, "Private to each client", "side"),
      ...this.arcs.map(({ element }) => element),
      ...this.columns.map(({ element }) => element),
      this.sum.element,
      this.legend,
      this.packets,
    );
  }

  makeArc(pair) {
    const [x1, x2] = pair.clients.map((id) => COLUMNS[id]);
    const depth = 26 * (pair.clients[1] - pair.clients[0]);
    const curve = `M ${x1} ${MASK_Y} A ${(x2 - x1) / 2} ${depth} 0 0 0 ${x2} ${MASK_Y}`;
    return { pair, element: svg("path", { class: "mask", d: curve }) };
  }

  makeColumn(client) {
    const x = COLUMNS[client.id];
    const lane = svg("line", { class: "lane", x1: x, x2: x, y1: SERVER_EDGE, y2: CLIENT_EDGE });
    const source = client.upload ? picture(client.upload, noise) : null;
    const upload = new Tile(x, SERVER_TILE_Y, source);
    const own = new Tile(x, CLIENT_TILE_Y, picture(client.image, ink));
    own.showImage(true);
    const words = label(x, CLIENT_TILE_Y + TILE + 35);
    const element = svg("g");
    element.append(
      lane, upload.element, label(x, SERVER_TILE_Y + TILE + 19, `upload ${client.id}`, "small"),
      own.element, label(x, CLIENT_TILE_Y + TILE + 18, `client ${client.id}`), words);
    if (client.id < 5) element.append(label(x + 68.5, SIGN_Y, "+", "sign"));
    this.makeButton(own.element, client.id);
    return { client, element, lane, upload, own, words, source };
  }

  // Pointing at a client shows which four masks are its own. Pressing it, with a pointer or a
  // key, keeps them in front until it is pressed again.
  makeButton(element, id) {
    const size = TILE + 2 * RING;
    element.prepend(svg("rect", {
      class: "ring", x: COLUMNS[id] - size / 2, y: CLIENT_TILE_Y - RING, width: size, height: size }));
    const attributes = {
      class: "client", role: "button", tabindex: 0,
      "aria-label": `Show only the masks of client ${id}`, "aria-pressed": false };
    for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
    element.addEventListener("pointerenter", () => this.pointAt(id));
    element.addEventListener("pointerleave", () => this.pointAt(this.chosen));
    element.addEventListener("click", () => this.choose(id));
    element.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      if (!event.repeat) this.choose(id);
    });
  }

  choose(id) {
    this.chosen = this.chosen === id ? null : id;
    this.columns.forEach(({ client, own }) => {
      own.element.setAttribute("aria-pressed", client.id === this.chosen);
    });
    this.pointAt(this.chosen);
  }

  makeSum() {
    const x = COLUMNS.sum;
    const { rebuilt, result } = this.round;
    const tile = new Tile(x, SERVER_TILE_Y, rebuilt ? picture(rebuilt, ink) : null);
    const words = label(x, SERVER_TILE_Y + TILE + 19);
    const exact = svg("g", { class: "exact" });
    exact.append(
      label(x, SERVER_TILE_Y + 42, "exact sum"),
      label(x, SERVER_TILE_Y + 62, `of ${result.uploads}`));
    const element = svg("g", { class: "sum" });
    element.append(
      label((COLUMNS[5] + x) / 2, SIGN_Y, "=", "sign"), tile.element, exact, words);
    return { element, tile, words, exact };
  }

  // Set everything from the state of the round.
  update() {
    this.packets.replaceChildren();
    this.arcs.forEach((arc) => this.updateArc(arc));
    this.columns.forEach((column) => this.updateColumn(column));
    this.updateSum();
    this.updateLegend();
  }

  updateArc({ pair, element }) {
    const over = this.round.sumIsKnown || this.round.atEnd;
    element.classList.toggle("shown", this.round.hasHappened("KEY_LIST"));
    element.classList.toggle("gone", over && pair.state !== "remain");
    element.classList.toggle("remain", over && pair.state === "remain");
  }

  updateColumn({ client, lane, upload, own, words }) {
    const missing = this.round.isMissing(client);
    const about = this.round.about(client);
    lane.classList.toggle("lost", missing);
    own.element.classList.toggle("lost", missing);
    own.frame.classList.toggle(
      "different", this.round.hasHappened("ROUND_MSG") && client.rigged);
    own.showBadge(about);
    upload.showImage(this.round.hasHappened("MASKED_UPDATE"));
    words.textContent = about?.words ?? "";
    words.setAttribute("class", about?.warning ? "small warning" : "small");
  }

  updateSum() {
    const { round, sum } = this;
    const outcome = round.outcome;
    sum.tile.showImage(round.sumIsKnown);
    sum.tile.showBadge(outcome);
    sum.tile.frame.classList.toggle("found", round.isFound);
    sum.exact.classList.toggle("shown", round.sumIsKnown && !round.rebuilt);
    sum.words.textContent = outcome?.words ?? "what the server can read";
    sum.words.setAttribute("class", outcome?.warning ? "small warning" : "small");
  }

  updateLegend() {
    this.legend.replaceChildren(...this.legendRows().flatMap(([className, words], i) => {
      const y = MASK_Y + 24 + 26 * i;
      return [
        svg("line", { class: `${className} shown`, x1: LEGEND_X, x2: LEGEND_X + 34, y1: y, y2: y }),
        label(LEGEND_X + 42, y + 4, words, "small left"),
      ];
    }));
  }

  legendRows() {
    const { round } = this;
    if (!round.hasHappened("KEY_LIST")) return [];
    if (round.sumIsKnown) {
      const states = new Set(round.pairs.map((pair) => pair.state));
      const removed = states.has("removed");
      const rows = [["mask gone", removed ? "masks cancelled or removed" : "masks that cancel"]];
      if (states.has("remain")) rows.push(["mask remain", "masks that do not cancel"]);
      return rows;
    }
    return [round.atEnd ? ["mask gone", "masks never used"] : ["mask", "a mask for each pair"]];
  }

  pointAt(id) {
    this.arcs.forEach(({ pair, element }) => {
      element.classList.toggle("aside", id !== null && !pair.clients.includes(id));
    });
  }

  // Movements. Each one resolves to false if something else was started meanwhile.

  stop() {
    this.movement += 1;
    this.packets.replaceChildren();
  }

  // Move the items for some time. place(item, part) puts one of them at a part from 0 to 1.
  move(items, duration, place) {
    this.stop();
    this.packets.append(...items.map(({ element }) => element));
    const mine = this.movement;
    const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const share = 1 - STAGGER * (items.length - 1);  // of the time, for one item
    return new Promise((resolve) => {
      let start = null;
      const frame = (now) => {
        if (mine !== this.movement) return resolve(false);
        start ??= now;
        const part = still ? 1 : Math.min(1, (now - start) / duration);
        items.forEach((item, i) => {
          const own = Math.min(1, Math.max(0, (part - STAGGER * i) / share));
          place(item, slowInAndOut(own));
        });
        return part < 1 ? requestAnimationFrame(frame) : resolve(true);
      };
      requestAnimationFrame(frame);
    });
  }

  // Let the messages of one step travel between the clients and the server.
  travel(step, speed) {
    const columns = this.columns.filter(({ client }) => step.clients.includes(client.id));
    const items = columns.map((column) => this.makePacket(step, column));
    return this.move(items, TRAVEL_MS / speed, ({ element, x, isUpload }, part) => {
      let [from, to] = [CLIENT_EDGE, SERVER_EDGE];
      if (step.from_server) [from, to] = [to, from];
      if (isUpload) to = SERVER_TILE_Y + TILE / 2;  // it grows into its place in the sum
      const scale = isUpload ? 0.4 + 0.6 * part : 1;
      const y = from + (to - from) * part;
      element.setAttribute("transform", `translate(${x} ${y}) scale(${scale})`);
    });
  }

  makePacket(step, { client, source }) {
    const x = COLUMNS[client.id];
    if (step.message === "MASKED_UPDATE" && source) {
      return { x, isUpload: true, element: this.makeCopy(source) };
    }
    const different = step.message === "ROUND_MSG" && client.rigged;
    const element = svg("g", { class: different ? "packet different" : "packet" });
    const { width, height } = PACKET;
    element.append(
      svg("rect", { x: -width / 2, y: -height / 2, width, height, rx: 5 }),
      icon(MESSAGE_ICONS[step.message], { x: -9, y: -9, width: 18, height: 18 }));
    return { x, isUpload: false, element };
  }

  // A copy of an uploaded picture, centred at 0 0.
  makeCopy(source) {
    const element = svg("g", { class: "copy" });
    element.append(
      svg("image", { x: -TILE / 2, y: -TILE / 2, width: TILE, height: TILE, href: source }));
    return element;
  }

  // Let the server add the uploads: a copy of each one slides into the place of the sum.
  addUp(speed) {
    const y = SERVER_TILE_Y + TILE / 2;
    const items = this.columns.filter(({ source }) => source).reverse().map(
      ({ client, source }) => ({ x: COLUMNS[client.id], element: this.makeCopy(source) }));
    return this.move(items, ADD_MS / speed, ({ element, x }, part) => {
      element.setAttribute("transform", `translate(${x + (COLUMNS.sum - x) * part} ${y})`);
      element.setAttribute("opacity", 1 - 0.5 * part);
    });
  }
}
