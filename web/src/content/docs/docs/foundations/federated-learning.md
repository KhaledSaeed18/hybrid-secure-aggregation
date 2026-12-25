---
title: "Federated learning"
description: "Training one shared model without collecting the data, and the algorithm that does it."
---

Machine learning usually begins by collecting data in one place. Often that is impossible. Hospitals, banks and phone users hold data that is private or protected by law. Yet a model trained on all of it would be better than a model trained on any one part.

*Federated learning* turns the arrangement around. The data stays where it is, and the model travels ([McMahan et al., 2017](/docs/project/references.html#mcmahan2017); [Kairouz et al., 2021](/docs/project/references.html#kairouz2021)).

## Who takes part

- **The clients** hold the data. A client may be a phone, a hospital or a bank. In this project it is a program that holds one picture of a digit.
- **The server** holds the shared model and coordinates the work. It never sees the data.

The *model* is nothing but a long list of numbers, its *parameters* or *weights*. We write the whole list as $w$. In this project it has $D = 25{,}450$ numbers. *Training* means changing these numbers a little, again and again, so that the model makes fewer mistakes.

## One round

The work proceeds in rounds.

<figure><img src="/figures/federated-round.svg" width="400" height="196" alt="A server sends the model w to three clients. Each client trains on its own data and sends back only its update. The server averages the updates and starts again." loading="lazy"><figcaption>One round of federated learning. The data never leaves a client.</figcaption></figure>

1. The server sends the current model $w$ to the clients.
2. Each client $i$ trains on its own data for a short time and gets a slightly different model $w_i$.
3. It sends back only the difference, the *update* $u_i = w_i - w$.
4. The server averages the updates, adds the average to the model, and starts the next round.

## Federated averaging

This algorithm is called *federated averaging*, or FedAvg. In general the clients hold different amounts of data. If client $i$ has $n_i$ samples and all clients together have $N$, the new model is

$$
w_{\text{new}} \;=\; w + \sum_{i=1}^{n} \frac{n_i}{N}\, u_i .
$$

In this project every client has exactly one sample, so all weights are equal and the formula becomes a plain average:

$$
w_{\text{new}} \;=\; w + \frac{1}{n} \sum_{i=1}^{n} u_i .
$$

Look at what the server really uses. It needs $\sum_i u_i$, the **sum** of the updates. It never needs a single $u_i$. The whole project is built on this observation.

## How a client computes its update

The client measures how wrong the model is on its own data with a number called the *loss*, $L(w)$. The *gradient* $\nabla L(w)$ is the list of all partial derivatives: for every weight, it says how fast the loss grows when this weight grows. Taking a small step in the opposite direction makes the loss smaller. With a step size $\eta$, the *learning rate*, one step gives

$$
u_i \;=\; -\,\eta\, \nabla L_i(w).
$$

A client may take several steps before it reports. These are *local steps*. Each step starts from the weights that the step before has left, and the update is the total change:

$$
u^{(1)} = -\eta\, \nabla L_i(w), \qquad
u^{(s+1)} = u^{(s)} - \eta\, \nabla L_i\!\left(w + u^{(s)}\right).
$$

More local steps mean fewer rounds of communication, which was the main reason to invent the algorithm. In this project the server may ask for 1 to 10 steps, and 1 is the default.

## What federated learning protects, and what not

The data never leaves the client, and that is a real gain. But the update leaves, and the update was computed from the data. Is it safe to show it to the server? The [answer is no](/docs/foundations/updates-leak.html). To see why, we first need to look at the [model](/docs/foundations/neural-network.html) itself.
