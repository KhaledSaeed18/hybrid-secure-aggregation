// Small helpers to make elements, icons and pictures.

const SVG = "http://www.w3.org/2000/svg";
const IMAGE_SIDE = 28;

export const $ = (id) => document.getElementById(id);

export function svg(name, attributes = {}, text = "") {
  const element = document.createElementNS(SVG, name);
  for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, value);
  element.textContent = text;
  return element;
}

export function html(name, text = "", className = "") {
  const element = document.createElement(name);
  element.textContent = text;
  element.className = className;
  return element;
}

// An icon of icons.svg. Words always stand next to it, so a screen reader skips it.
export function icon(name, attributes = {}) {
  const element = svg("svg", { class: "icon", "aria-hidden": "true", ...attributes });
  element.append(svg("use", { href: `#icon-${name}` }));
  return element;
}

export function changeIcon(element, name) {
  element.querySelector("use").setAttribute("href", `#icon-${name}`);
}

// The icons are put into the page itself, so they stay when the server has been stopped.
export async function loadIcons() {
  const answer = await fetch("/icons.svg");
  const icons = new DOMParser().parseFromString(await answer.text(), "image/svg+xml");
  icons.documentElement.id = "icons";
  document.body.prepend(document.importNode(icons.documentElement, true));
}

// Turn 784 values into a picture. shade gives the grey value, 0 (black) to 255, of one value.
export function picture(values, shade) {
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

export const ink = (value) => 255 * (1 - value);  // a digit is black on white
export const noise = (value) => value;
