// One round, as the file rounds.js has got it, and how far the reader has come in it.

export class Round {
  position = -1;       // the last step that has happened; -1 before the first one
  addedUp = false;     // true while the RESULT is on its way: the server knows the sum already

  constructor(answer) {
    Object.assign(this, answer);  // scenario, target, steps, clients, pairs, result, ...
  }

  get last() {
    return this.steps.length - 1;
  }

  get atEnd() {
    return this.position === this.last;
  }

  get past() {
    return this.steps.slice(0, this.position + 1);
  }

  hasHappened(message) {
    return this.past.some((step) => step.message === message);
  }

  get sumIsKnown() {
    return this.addedUp || this.hasHappened("RESULT");
  }

  // The server's sum has given away the update of the attacked client, or, when every client
  // got the same rigged model, the image of the attacked client.
  get isFound() {
    return this.sumIsKnown && (this.result.sum_equals_target_update === true
      || (this.result.images_rebuilt ?? []).includes(this.target));
  }

  // The same rigged model went to every client (design section 12d).
  get sameModel() {
    return this.scenario.attack === "same_model";
  }

  // A lost client is noticed at the first message that comes from the others only.
  isMissing(client) {
    return client.state === "lost" && this.past.some(
      (step) => step.clients.length > 1 && !step.clients.includes(client.id));
  }

  hasStopped(client) {
    return this.past.some(
      (step) => step.message === "ABORT" && step.clients.includes(client.id));
  }

  // What to say about a client: the words, an icon, and whether it is a warning.
  about(client) {
    if (this.isMissing(client)) return { words: "connection lost", icon: "unplug" };
    if (this.hasStopped(client)) {
      if (client.state === "stopped") return { words: "stopped", icon: "octagon-x" };
      if (client.state === "left out") return { words: "left out", icon: "user-minus" };
    }
    if (this.hasHappened("ROUND_MSG") && this.sameModel) {
      return { words: "rigged model", icon: "triangle-alert", warning: true };
    }
    if (this.hasHappened("ROUND_MSG") && client.rigged) {
      return { words: "rigged message", icon: "triangle-alert", warning: true };
    }
    if (this.scenario.attack && client.id === this.target) {
      return { words: "attacked", icon: "crosshair", warning: true };
    }
    return null;
  }

  // What the server can read in the end, in the same form. Null before the end.
  get outcome() {
    if (this.isFound) {
      const words = this.scenario.rounds > 1
        ? "first sum minus this one" : `the image of client ${this.target}`;
      return { words, icon: "eye", warning: true };
    }
    if (this.sumIsKnown && (this.result.images_rebuilt ?? []).length > 0) {
      return { words: "other clients' images", icon: "eye", warning: true };
    }
    if (this.sumIsKnown && this.sameModel) {
      return { words: "no single image", icon: "shield-check" };
    }
    if (this.sumIsKnown) {
      return { words: this.rebuilt ? "noise" : "only the sum", icon: "shield-check" };
    }
    if (this.atEnd) return { words: "nothing: there is no sum", icon: "ban" };
    return null;
  }
}
