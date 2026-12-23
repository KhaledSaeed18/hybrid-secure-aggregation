// Asks for rounds. On this computer the program answers with a new round. On the public site
// the same names are files with recorded ones.

const ANSWER_MS = 60_000;  // a round takes a few seconds, also on a slow computer

const isLocal = ["127.0.0.1", "localhost"].includes(location.hostname);

async function getJson(name) {
  try {
    const response = await fetch(`rounds/${name}.json`, { signal: AbortSignal.timeout(ANSWER_MS) });
    if (!response.ok) throw new Error(`status ${response.status}`);
    return await response.json();
  } catch {
    throw new Error(isLocal
      ? "The program run_web.py does not answer. Check that it is still running in the terminal."
      : "The recording could not be loaded. Check your connection.");
  }
}

// The scenarios, and the day of the recording, or null if every round is new.
export const getIndex = () => getJson("index");

export const getRound = (scenario, target) => getJson(`${scenario}-${target}`);
