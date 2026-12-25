// Clean-up of last resort.
//
// A run normally stops its server, removes its temporary directory and drops
// its database when the worker's fixtures are torn down. A run that is
// interrupted while they are still being set up, or interrupted twice, or
// whose tear-down takes too long, does not get that far. The actions
// registered here then run while the process exits, newest first. They must
// not wait for anything.
//
// A closed terminal (SIGHUP), SIGTERM and SIGQUIT would end the process at
// once and skip all this, so they are turned into an ordinary exit. Where the
// test runner listens for such a signal itself, that is left to it.
//
// Nothing runs if the process is killed outright (SIGKILL). The README says
// what to remove by hand then.

import * as os from 'node:os';

const pending: Array<() => void> = [];
let hooked = false;

function hook(): void {
  hooked = true;
  process.on('exit', () => {
    for (const act of pending.splice(0).reverse()) {
      try {
        act();
      } catch {
        // Nothing more can be done while exiting; the others still get a turn.
      }
    }
  });
  for (const signal of ['SIGHUP', 'SIGTERM', 'SIGQUIT'] as const) {
    if (process.listenerCount(signal) > 0) continue;
    process.on(signal, () => process.exit(128 + os.constants.signals[signal]));
  }
}

/**
 * Registers an action to run if the process exits before it is withdrawn.
 * Returns the function that withdraws it.
 */
export function lastResort(action: () => void): () => void {
  if (!hooked) hook();
  pending.push(action);
  return () => {
    const at = pending.indexOf(action);
    if (at >= 0) pending.splice(at, 1);
  };
}
