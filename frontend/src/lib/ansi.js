// Removes terminal colour and cursor codes (ANSI escape sequences) so shell output reads as plain text in the dashboard.

/** @param {unknown} text */
export function stripAnsi(text) {
  return String(text ?? '')
    .replace(/\x1b\[[0-9;]*[A-Za-z]/g, '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '');
}
