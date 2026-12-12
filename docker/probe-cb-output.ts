// Reads a Contract Builder `--json` document on stdin and fails unless it is a
// real build document. Used by the image build as its proof that the pinned
// engine actually runs inside the container.
//
// The document's `exitCode` is the task-contract fixture's own verdict, so the
// probe asserts the shape of the document (the adapter's classification), not
// that the CLI exited 0.

const raw = await Bun.stdin.text();

let document: unknown;
try {
  document = JSON.parse(raw);
} catch (error) {
  console.error(`CB stdout is not one JSON document: ${(error as Error).message}`);
  process.exit(1);
}

if (document === null || typeof document !== "object" || Array.isArray(document)) {
  console.error("CB stdout is not a JSON object");
  process.exit(1);
}

const record = document as Record<string, unknown>;
if (record.kind === "error") {
  console.error(`CB produced an error document instead of a build result: ${JSON.stringify(record.error)}`);
  process.exit(1);
}
if (typeof record.exitCode !== "number" || !("blockedBy" in record)) {
  console.error("CB JSON is neither a build result nor an error document");
  process.exit(1);
}

console.log(
  `build document parsed: exitCode=${String(record.exitCode)} blockedBy=${JSON.stringify(record.blockedBy)}`,
);