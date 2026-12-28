import { isTauri, native } from "./tauri.js";

export type LogLevel = "ERROR" | "WARN" | "INFO" | "DEBUG" | "TRACE";

interface LogEntry {
  timestamp: string;
  level: LogLevel;
  message: string;
}

const entries: LogEntry[] = [];
const listeners = new Set<() => void>();
let hooksInstalled = false;

function sanitizeMessage(message: string): string {
  const withoutKeys = message.replace(
    /-----BEGIN [^\r\n]*PRIVATE KEY[^\r\n]*-----[\s\S]*?-----END [^\r\n]*PRIVATE KEY[^\r\n]*-----/g,
    "[privater Schlüssel entfernt]",
  );
  const withoutSecrets = withoutKeys.replace(
    /\b(password|passwort|token|secret|recovery[ -]?code)\b(\s*[:=]\s*)[^\r\n,;]*/gi,
    "$1$2[sensible Daten entfernt]",
  );
  const singleLine = withoutSecrets.replace(/[\r\n]+/g, " ");
  const safe = /<\/?[a-zA-Z_][^>]*>/.test(singleLine)
    ? "[XML-/Stanza-Inhalte entfernt]"
    : singleLine;
  return safe.slice(0, 4000);
}

export function logLine(message: string, level: LogLevel = "INFO", forwardToNative = true): void {
  const entry: LogEntry = {
    timestamp: new Date().toISOString(),
    level,
    message: sanitizeMessage(message),
  };
  entries.push(entry);
  if (entries.length > 1000) entries.splice(0, entries.length - 1000);
  for (const listener of listeners) listener();
  if (forwardToNative && isTauri()) void native.loggingWrite(level, entry.message).catch(() => undefined);
  const line = `[${entry.timestamp}] [${level}] ${entry.message}`;
  if (level === "ERROR") console.error(line);
  else console.log(line);
}

export function logError(context: string, error: unknown): void {
  const condition = typeof error === "object" && error !== null && "condition" in error
    ? (error as { condition?: unknown }).condition
    : undefined;
  const message = typeof condition === "string" && condition
    ? condition
    : error instanceof Error ? error.message : String(error);
  logLine(`${context}: ${message}`, "ERROR");
}

export function getLogText(): string {
  return entries
    .map((entry) => `[${entry.timestamp}] [${entry.level}] ${entry.message}`)
    .join("\n");
}

export function onLog(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function installErrorHooks(): void {
  if (hooksInstalled || typeof window === "undefined") return;
  hooksInstalled = true;
  window.addEventListener("error", (event) => {
    logLine(`Window error: ${event.message}`, "ERROR");
  });
  window.addEventListener("unhandledrejection", (event) => {
    const reason = event.reason instanceof Error ? event.reason.message : String(event.reason);
    logLine(`Unhandled promise rejection: ${reason}`, "ERROR");
  });
}
