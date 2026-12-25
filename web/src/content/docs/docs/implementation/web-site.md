---
title: "The web site and its simulation"
description: "What the simulation shows, why it is real, and why the public site is a recording."
---

A round is hard to follow in a terminal. The [simulation](/simulation.html) shows it: you pick a scenario and the attacked client, and follow every message.

<figure><img src="/figures/web-attack.jpg" alt="The simulation after an attack without a defence: five uploads that look like noise, and on the right the picture of the target that the server computed." loading="lazy"><figcaption>After an attack without a defence. The server reads the picture of its target.</figcaption></figure>

<figure><img src="/figures/web-defence-a.jpg" alt="The simulation after the same attack against defence A: the masks of the target stay visible, and the result on the right is noise." loading="lazy"><figcaption>The same attack against defence A. The masks of the target do not cancel.</figcaption></figure>

Each client has a column. Its private picture is below, its upload arrives above, and the row of the server reads like a sum: five uploads that look like noise, and on the right what the server can make of their total. The arcs between the clients are the pair masks. They fade when they cancel and stay visible when they do not.

## What is shown is real

Every picture comes from a round with the client and the server of the protocol. The picture of an upload is made from the first 784 numbers that the server received. The picture on the right is the output of the attack's own reconstruction, also when a defence has made it useless. The verdict comes from the same function as the one of `run_demo.py`.

## It adds no way to the keys

The round runs in one process with signing keys made in memory. The site needs no key file and no password, and no key or mask is part of an answer.

## The public site is a recording

A server on the internet that starts programs for strangers would be a risk without a benefit. The public site therefore consists of plain files. `build_site.py` runs all 67 combinations of scenario and target once, and refuses to write the site if one of them does not end as the design predicts. This happens again after every change of the published code. The simulation says that it shows recordings, and from which day.

On your own computer, every run is a new round.

## The local web server does little

It listens on the loopback address, answers only GET requests for a fixed list of files, and refuses a foreign `Host` field, which stops a trick called DNS rebinding. The pages load nothing from the internet: no fonts, no scripts, no counters. The only thing the site stores is your choice between light and dark, in your own browser. A *content security policy* in every page makes the browser enforce this.

## One look for all pages

The home page, the simulation and the documentation share one style file with the colours, the typeface and the bar at the top. One button in the bar switches between light and dark on the whole site. Until you press it, the site follows the setting of your system.

## How it is built

The pages are an Astro project in the folder `web/` of the repository, and the documentation uses the theme Starlight. The formulas are turned into HTML during the build. The [reference pages](/docs/reference/design-spec.html) are made from the documents in the repository at every build, so they cannot differ from them.
