---
title: "Run the web site yourself"
description: "The simulation with live rounds instead of recordings, on your own computer."
---

The [public simulation](/simulation.html) shows recordings. On your computer every round is new. Build the pages once, with [Node.js](https://nodejs.org) 22.23.4 or later:

```bash
npm --prefix web ci
```

```bash
npm --prefix web run build
```

Then start the site. This part needs Python only, and no key files:

```bash
python scripts/run_web.py --open
```

It serves the site on `127.0.0.1` and loads nothing from the internet. Ctrl-C stops it, and `--port N` chooses another port than 8000.

## Using the simulation

- Pick a scenario and, for an attack, the target.
- The **arrow keys** move one step, the **space bar** plays and pauses, and **End** jumps to the result.
- Pointing at a client shows its four masks. Pressing it keeps them in front.
- The arcs are the masks. An arc that fades has cancelled. An arc that stays has not.

## What to look at

1. `honest`: watch the arcs disappear and the sum appear.
2. `attack`: the same picture until the end, and then the private image on the right.
3. `attack-defence-a`: four arcs stay, and the result is noise.
4. `attack-defence-b`: the round stops before any upload.
5. `same-model`: everything looks honest, and a private image appears all the same.
