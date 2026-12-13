#!/usr/bin/env node
// Entry point. Node 22.18+ runs the TypeScript sources directly (type stripping),
// so there is no build step and no runtime dependency.
import { main } from '../src/cli.ts';

main(process.argv.slice(2)).then(
  (code) => {
    if (typeof code === 'number') process.exitCode = code;
  },
  (err) => {
    process.stderr.write(`nutus: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  },
);
