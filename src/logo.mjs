// The Enclawed Code mark as terminal art: the Enclawed shield and claws, with
// </> on the lock (assets/brand/enclawed-code-mark.svg). 22 columns wide.
export const CODE_MARK = Object.freeze([
  "    ▄▄▄▄██████▄▄▄▄",
  "██▀█▀████████████▀█▀██",
  "█▀   ███▀▄▄▄▄▀███   ▀█",
  "█   ▄█▀▀ ▀▀▀▀ ▀▀█▄   █",
  "█  ▄██   </>    ██▄  █",
  "▀█  ██          ██  █▀",
  " ▀█▄ ▀█▄▄▄▄▄▄▄▄█▀ ▄█▀",
  "   ▀█▄▄▀██████▀▄▄█▀",
  "      ▀▀█▄▄▄▄█▀▀",
  "          ▀▀",
]);

const BLUE = "\x1b[38;2;2;132;199m"; // #0284C7, the brand color
const RESET = "\x1b[0m";

/** The mark with `lines` of text beside it (from its fourth row), colored when `color`. */
export function markWith(lines, { color = false } = {}) {
  return CODE_MARK.map((row, i) => {
    const text = lines[i - 3] ?? "";
    const art = color ? `${BLUE}${row.padEnd(22)}${RESET}` : row.padEnd(22);
    return `${art}   ${text}`.trimEnd();
  }).join("\n");
}
