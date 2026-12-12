// Repository-root path confinement (Issue #45, invariant IV).
//
// A runtime registry may point at an evidence document. That pointer is the one
// place where a data file can reach the filesystem, so it is the one place that
// must not be able to reach outside the repository:
//
// - absolute paths are refused (the file names a repository-relative path);
// - `..` traversal is refused before resolution, so the intent is rejected even
//   when the result would still land inside the root;
// - the resolved path is checked against the root on a path boundary, so
//   `/repo-evil` is not "inside" `/repo`;
// - symlinks are resolved with realpath and the RESOLVED path is re-checked, so
//   a link pointing outside the root is caught even though the literal path
//   looks innocent;
// - the read happens through a handle whose real path is verified, closing the
//   window between "the path is safe" and "the file is read" (TOCTOU).
//
// Anything that fails these checks is an error, never a silently skipped entry:
// a registry that half-loads is worse than one that refuses to load.

import { closeSync, constants, fstatSync, openSync, readFileSync, realpathSync } from "node:fs";
import path from "node:path";

export class PathGuardError extends Error {
  constructor(
    message: string,
    public readonly reason:
      | "absolute"
      | "traversal"
      | "outside-root"
      | "symlink-escape"
      | "not-a-regular-file"
      | "unreadable",
  ) {
    super(message);
    this.name = "PathGuardError";
  }
}

/** True when `candidate` is `root` or lives under it, on a path boundary. */
function isInside(root: string, candidate: string): boolean {
  const relative = path.relative(root, candidate);
  // "" means equal; a leading ".." means outside; an absolute relative means a
  // different drive/root.
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

/**
 * Resolves a repository-relative pointer and returns its real path, or throws
 * `PathGuardError`. Pure resolution: no file is read here.
 *
 * @param repoRoot absolute path of the repository root (it is resolved itself,
 *   so a symlinked checkout root works).
 * @param relativePath the value from the registry.
 */
export function resolveInsideRoot(repoRoot: string, relativePath: string): string {
  if (typeof relativePath !== "string" || relativePath.trim().length === 0) {
    throw new PathGuardError("evidence path must be a non-empty string", "unreadable");
  }
  const value = relativePath.trim();

  if (path.isAbsolute(value) || /^[A-Za-z]:[\\/]/.test(value)) {
    throw new PathGuardError(
      `evidence path "${value}" is absolute; it must be repository-relative`,
      "absolute",
    );
  }
  // Reject traversal by intent, before resolution: `a/../../b.json` is refused
  // even when it would happen to land back inside the root.
  const segments = value.split(/[\\/]+/);
  if (segments.includes("..")) {
    throw new PathGuardError(`evidence path "${value}" contains a ".." segment`, "traversal");
  }

  const root = realpathSync(repoRoot);
  const candidate = path.resolve(root, value);
  if (!isInside(root, candidate)) {
    throw new PathGuardError(`evidence path "${value}" resolves outside the repository root`, "outside-root");
  }

  let resolved: string;
  try {
    resolved = realpathSync(candidate);
  } catch {
    throw new PathGuardError(`evidence path "${value}" does not exist`, "unreadable");
  }
  // The symlink check: a link inside the root that points outside is caught
  // here, on the resolved path, not on the literal one.
  if (!isInside(root, resolved)) {
    throw new PathGuardError(
      `evidence path "${value}" resolves outside the repository root after symlink resolution`,
      "symlink-escape",
    );
  }
  return resolved;
}

/**
 * Resolves and reads a repository-relative file in one step, verifying the
 * identity of the file actually opened.
 *
 * The path is resolved once; the file is then opened and its real path is taken
 * from the OPEN handle (`/proc/self/fd/...` on Linux), so a symlink swapped in
 * between resolution and open cannot redirect the read outside the root. The
 * descriptor's target is what gets re-checked and what gets read.
 */
export function readFileInsideRoot(repoRoot: string, relativePath: string): string {
  const resolved = resolveInsideRoot(repoRoot, relativePath);

  let fd: number;
  try {
    // O_NOFOLLOW: refuse to follow a symlink planted at the final component
    // after we resolved, rather than reading through it.
    fd = openSync(resolved, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new PathGuardError(
      `evidence path "${relativePath}" could not be opened (${code ?? "unknown"})`,
      code === "ELOOP" ? "symlink-escape" : "unreadable",
    );
  }

  try {
    if (!fstatSync(fd).isFile()) {
      throw new PathGuardError(`evidence path "${relativePath}" is not a regular file`, "not-a-regular-file");
    }
    // Identify the file by the descriptor, not by the path we resolved.
    const openedPath = realpathSync(`/proc/self/fd/${String(fd)}`);
    const root = realpathSync(repoRoot);
    if (!isInside(root, openedPath)) {
      throw new PathGuardError(
        `evidence path "${relativePath}" opened a file outside the repository root`,
        "symlink-escape",
      );
    }
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}
