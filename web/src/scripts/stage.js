// The picture of the round. Its elements are made once for each round. After that, update()
// sets every one of them from the state of the round, so going back needs no code of its own,
// and the style sheet can turn each change into a smooth one.
import { $, changeIcon, icon, ink, noise, picture, svg } from "./dom.js";

// The drawing comes in three layouts. Each one has its own viewBox, so that the words in it are
// large enough to read at the size at which it is shown. The clients stand side by side in all
// of them. On a phone the sum stands above the uploads, and not to the right of them.
const LAYOUTS = {
  wide: {
    width: 960, height: 590, tile: 92, columns: [85, 137],  // the first one, and the step
    uploadY: 40, serverEdge: 172, clientEdge: 296, clientY: 330, maskY: 474, maskDepth: 26,
    sum: { x: 830, y: 40, size: 92, words: [830, 151], sign: [731.5, 96] },
    label: 18, words: 35, line: 15, wrap: 40, legend: [742, 498, 26],
  },
  medium: {
    width: 640, height: 393, tile: 72, columns: [52, 92],
    uploadY: 32, serverEdge: 130, clientEdge: 168, clientY: 206, maskY: 332, maskDepth: 13,
    sum: { x: 555, y: 28, size: 80, words: [555, 124], sign: [487, 77] },
    label: 17, words: 32, line: 14, wrap: 12, legend: [434, 344, 22],
  },
  tall: {
    width: 360, height: 468, tile: 56, columns: [34, 71],
    uploadY: 122, serverEdge: 202, clientEdge: 236, clientY: 272, maskY: 380, maskDepth: 11,
    sum: { x: 38, y: 30, size: 64, words: [86, 67], sign: [38, 107] },
    label: 15, words: 29, line: 13, wrap: 10, legend: [8, 440, 17],
  },
};
const PHONE = matchMedia("(max-width: 34rem)");
const WIDE_FROM = 900;       // pixels

const RING = 5;              // from a tile to the ring that shows the keyboard focus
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

// The words in lines of at most so many characters.
function fold(words, most) {
  const lines = [];
  for (const word of words.split(" ")) {
    const longer = `${lines.at(-1)} ${word}`;
    if (lines.length && longer.length <= most) lines.splice(-1, 1, longer);
    else lines.push(word);
  }
  return lines;
}

function layoutName() {
  if (PHONE.matches) return "tall";
  return $("stage").parentElement.clientWidth < WIDE_FROM ? "medium" : "wide";
}

// Call back when another layout fits better, for example when a phone has been turned.
export function watchLayout(callback) {
  let name = layoutName();
  new ResizeObserver(() => {
    if (name === layoutName()) return;
    name = layoutName();
    callback();
  }).observe($("stage").parentElement);
}

// A frame with a picture that can be shown or hidden, and a round badge at its corner.
class Tile {
  constructor(x, y, size, source = null) {
    const place = { x: x - size / 2, y, width: size, height: size };
    this.frame = svg("rect", { ...place, class: "tile" });
    this.badge = svg("g", { class: "badge", transform: `translate(${x + size / 2} ${y + 4})` });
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
    const name = layoutName();
    this.layout = LAYOUTS[name];
    const { width, height, serverEdge, clientEdge } = this.layout;
    this.packets = svg("g");
    this.legend = svg("g");
    this.arcs = round.pairs.map((pair) => this.makeArc(pair));
    this.columns = round.clients.map((client) => this.makeColumn(client));
    this.sum = this.makeSum();
    $("stage").setAttribute("viewBox", `0 0 ${width} ${height}`);
    $("stage").setAttribute("class", name);
    $("stage").replaceChildren(
      $("stage-title"),
      this.makeBand("server-side", 0, serverEdge),
      this.makeBand("client-side", clientEdge, height),
      label(8, 18, "The server receives", "side"),
      label(8, clientEdge + 18, "Private to each client", "side"),
      ...this.arcs.map(({ element }) => element),
      ...this.columns.map(({ element }) => element),
      this.sum.element,
      this.legend,
      this.packets,
    );
  }

  xOf(id) {
    const [first, step] = this.layout.columns;
    return first + step * (id - 1);
  }

  // Wider than the drawing, so that it also fills a frame of another shape.
  makeBand(className, top, bottom) {
    const { width } = this.layout;
    return svg("rect", {
      class: className, x: -width, y: top, width: 3 * width, height: bottom - top });
  }

  makeArc(pair) {
    const { maskY, maskDepth } = this.layout;
    const [x1, x2] = pair.clients.map((id) => this.xOf(id));
    const depth = maskDepth * (pair.clients[1] - pair.clients[0]);
    const curve = `M ${x1} ${maskY} A ${(x2 - x1) / 2} ${depth} 0 0 0 ${x2} ${maskY}`;
    return { pair, element: svg("path", { class: "mask", d: curve }) };
  }

  makeColumn(client) {
    const { tile, columns, uploadY, clientY, serverEdge, clientEdge, ...at } = this.layout;
    const x = this.xOf(client.id);
    const lane = svg("line", { class: "lane", x1: x, x2: x, y1: serverEdge, y2: clientEdge });
    const source = client.upload ? picture(client.upload, noise) : null;
    const upload = new Tile(x, uploadY, tile, source);
    const own = new Tile(x, clientY, tile, picture(client.image, ink));
    own.showImage(true);
    const words = label(x, clientY + tile + at.words);
    const element = svg("g");
    element.append(
      lane, upload.element, label(x, uploadY + tile + at.label, `upload ${client.id}`, "small"),
      own.element, label(x, clientY + tile + at.label, `client ${client.id}`), words);
    if (client.id < 5) {
      element.append(label(x + columns[1] / 2, uploadY + tile / 2, "+", "sign"));
    }
    this.makeButton(own.element, client.id);
    return { client, element, lane, upload, own, words, source };
  }

  makeSum() {
    const { x, y, size, words: wordsAt, sign } = this.layout.sum;
    const { rebuilt, result } = this.round;
    const tile = new Tile(x, y, size, rebuilt ? picture(rebuilt, ink) : null);
    const words = label(...wordsAt);
    const exact = svg("g", { class: "exact" });
    exact.append(
      label(x, y + size / 2 - 4, "exact sum"),
      label(x, y + size / 2 + 14, `of ${result.uploads}`));
    const element = svg("g", { class: "sum" });
    element.append(label(...sign, "=", "sign"), tile.element, exact, words);
    return { element, tile, words, exact };
  }

  // Pointing at a client shows which four masks are its own. Pressing it, with a pointer or a
  // key, keeps them in front until it is pressed again.
  makeButton(element, id) {
    const { tile, clientY } = this.layout;
    const size = tile + 2 * RING;
    element.prepend(svg("rect", {
      class: "ring", x: this.xOf(id) - size / 2, y: clientY - RING, width: size, height: size }));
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
    this.write(words, about?.words ?? "");
    words.setAttribute("class", about?.warning ? "small warning" : "small");
  }

  // Put the words into a label, in as many lines as its column needs.
  write(element, words) {
    const { wrap, line } = this.layout;
    const x = element.getAttribute("x");
    element.replaceChildren(...fold(words, wrap).map(
      (part, i) => svg("tspan", { x, dy: i ? line : 0 }, i ? ` ${part}` : part)));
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
    const [x, top, step] = this.layout.legend;
    this.legend.replaceChildren(...this.legendRows().flatMap(([className, words], i) => {
      const y = top + step * i;
      return [
        svg("line", { class: `${className} shown`, x1: x, x2: x + 26, y1: y, y2: y }),
        label(x + 32, y + 4, words, "small left"),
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
    const { serverEdge, clientEdge, uploadY, tile } = this.layout;
    const columns = this.columns.filter(({ client }) => step.clients.includes(client.id));
    const items = columns.map((column) => this.makePacket(step, column));
    return this.move(items, TRAVEL_MS / speed, ({ element, x, isUpload }, part) => {
      let [from, to] = [clientEdge, serverEdge];
      if (step.from_server) [from, to] = [to, from];
      if (isUpload) to = uploadY + tile / 2;  // it grows into its place in the sum
      const scale = isUpload ? 0.4 + 0.6 * part : 1;
      const y = from + (to - from) * part;
      element.setAttribute("transform", `translate(${x} ${y}) scale(${scale})`);
    });
  }

  makePacket(step, { client, source }) {
    const x = this.xOf(client.id);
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
    const { tile } = this.layout;
    const element = svg("g", { class: "copy" });
    element.append(
      svg("image", { x: -tile / 2, y: -tile / 2, width: tile, height: tile, href: source }));
    return element;
  }

  // Let the server add the uploads: a copy of each one slides into the place of the sum.
  addUp(speed) {
    const { tile, uploadY, sum } = this.layout;
    const from = uploadY + tile / 2;
    const to = sum.y + sum.size / 2;
    const items = this.columns.filter(({ source }) => source).reverse().map(
      ({ client, source }) => ({ x: this.xOf(client.id), element: this.makeCopy(source) }));
    return this.move(items, ADD_MS / speed, ({ element, x }, part) => {
      const at = `${x + (sum.x - x) * part} ${from + (to - from) * part}`;
      element.setAttribute("transform", `translate(${at})`);
      element.setAttribute("opacity", 1 - 0.5 * part);
    });
  }
}
