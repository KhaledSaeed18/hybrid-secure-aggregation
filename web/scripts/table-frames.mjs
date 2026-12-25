// Puts every table of the documentation into a frame of its own. The table can then fill the
// whole width, and one that is too wide scrolls in its frame and not with the page.
export function tableFrames() {
  return function frame(node) {
    node.children = node.children?.map((child) => {
      if (child.tagName !== "table") {
        frame(child);
        return child;
      }
      return {
        type: "element", tagName: "div", properties: { className: ["table-frame"] },
        children: [child],
      };
    });
  };
}
