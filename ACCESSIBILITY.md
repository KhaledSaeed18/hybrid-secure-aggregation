# Accessibility

The [web site](https://secagg.khaledsaeed.tech/), its simulation and its documentation should be usable by everyone, with or without a mouse, and whether or not a person can see colours or motion. The aim is WCAG 2.2, level AA. The site has been checked by hand and with scripts. This page does not claim full conformance.

## What works

- **Keyboard.** All links, fields and buttons can be reached with Tab, and the focus is clearly outlined. In the simulation the arrow keys move one step, the space bar plays and pauses, and End jumps to the result. Each client in the drawing is a button: Enter or the space bar shows only the masks of that client, and pressing it again shows all.
- **Names.** Every control has a text label. Pictures that carry meaning have a text alternative, and decorative icons are hidden from screen readers.
- **The result in words.** The simulation writes what the server can read as text, in a region that screen readers announce when it changes.
- **Motion.** If your system asks for reduced motion, the pages do not animate.
- **Light and dark.** Every page has both. The site follows the setting of your system until you press the switch in the bar at the top, and it remembers that choice in your browser.
- **Contrast.** Main text and buttons have a contrast of at least 5.5 to 1, in the light and in the dark theme. A test calculates it.
- **Formulas and figures.** A formula in the documentation has a second form, MathML, that a screen reader can read. Every figure has a text alternative, and the page around it says the same in words or in a table.
- **Text size.** The pages fit without sideways scrolling at 200% zoom on a window 1,280 pixels wide, and on screens from 320 pixels. The drawing has its own layout for phones and for tablets. The buttons for a finger are at least 40 pixels wide and high.

## Known limits

- The drawing of the round has a short description and labels for its parts, but its movements are not described one by one; the list of messages and the result in words cover part of it.
- Which masks belong to a client is shown by lines only. A screen reader learns that the button is pressed, but not where the lines go. Every client shares one mask with each of the other four.
- On a phone held sideways, or a screen 320 pixels wide, the smallest words inside the drawing are about 10 pixels high. The text next to it or below it says the same about the result.
- The simulation needs JavaScript. The overview can be read without it.
- The documentation is newer than the rest and has had only a short check: its layout on a computer and a phone, its light and dark colours, and its search. In the dark theme its figures are shown with light and dark exchanged; the two screenshots stay light. The search needs JavaScript. On a phone, wide tables, long formulas and code scroll sideways by themselves, and the text inside the figures is small.
- The site has not been tested by people who use a screen reader every day.

## Where it was checked

Current Google Chrome on macOS, at several window sizes. Other browsers should work but have not been checked in the same way.

The command-line programs print plain text and need no pointer. The two diagrams in the README are pictures; `scripts/show_round.py --scenario NAME` prints the same flow as text.

## Report a barrier

Open an [accessibility issue](https://github.com/KhaledSaeed18/hybrid-secure-aggregation/issues/new?template=accessibility.yml). Say what you wanted to do, what stopped you, and which browser and assistive technology you use. A barrier is treated as a bug.
