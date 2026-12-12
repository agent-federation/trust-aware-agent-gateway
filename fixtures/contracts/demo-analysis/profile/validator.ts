// Profile-owned policy checks for the demo task contract (duck-typed, no engine imports).
export const validate = async (_model, ctx) => {
  const view = ctx.view;
  const findings = [];
  const text = (value) => (typeof value === "string" ? value : "");

  // Rule 1: every invocation must reference a declared task.
  const taskIds = new Set(view.tasks.map((task) => task.id));
  for (const invocation of view.invocations) {
    if (invocation.targetTask === null || !taskIds.has(invocation.targetTask)) {
      findings.push({
        code: "demo.invocation.unknown-task",
        entityId: invocation.id,
        location: { file: "invocation.yml", pointer: "" },
        data: { id: invocation.id, task: invocation.targetTask ?? "" },
      });
    }
    // Rule 2: the invocation payload kind must match the task's declared input kind.
    const task = view.tasks.find((candidate) => candidate.id === invocation.targetTask);
    if (task !== undefined && task.inputKind !== invocation.payloadKind) {
      findings.push({
        code: "demo.invocation.payload-kind-mismatch",
        entityId: invocation.id,
        location: { file: "invocation.yml", pointer: "" },
        data: { id: invocation.id, expected: task.inputKind, actual: invocation.payloadKind },
      });
    }
  }

  // Rule 3: every task must be referenced by at least one invocation.
  for (const task of view.tasks) {
    if (task.invocationIds.length === 0) {
      findings.push({
        code: "demo.task.missing-invocation",
        entityId: task.id,
        location: { file: "contract.yml", pointer: "" },
        data: { id: task.id },
      });
    }
  }

  void text;
  return findings;
};
