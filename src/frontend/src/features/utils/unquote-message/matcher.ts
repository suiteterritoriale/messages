/**
 * Finds patterns in text in a time proportional to its length, whatever the
 * text, where a regular expression with several `.{1,500}` backtracks for
 * seconds on a crafted one.
 *
 * A pattern is a list of steps. From the last step to the first, one pass over
 * the text marks the positions from which the rest of the pattern matches: no
 * position is tried twice for a step.
 */

/** A set of characters, as a bit of what `classify` gives. */
export const ANY = 1;
/** `.` */
export const DOT = 2;
/** `\s` */
export const SPACE = 4;
/** `[^\S\r\n]` */
export const INLINE_SPACE = 8;
/** `\S` */
export const NON_SPACE = 16;
/** `\d` */
export const DIGIT = 32;
/** `[^\r\n]` */
export const IN_LINE = 64;
export const DASH = 128;
export const UNDERSCORE = 256;
export const GREATER_THAN = 512;

type Step =
    | { literals: string[] }
    | { chars: number; min: number; max: number }
    | { either: Step[][] }
    | { boundary: "start" | "end" };

export type Pattern = { steps: Step[]; ignoreCase: boolean };

/** One of `literals`, as it is. */
export const text = (...literals: string[]): Step => ({ literals });
/** `min` to `max` characters of the set `chars`. */
export const some = (chars: number, min = 1, max = min): Step => ({ chars, min, max });
/** One of several lists of steps. */
export const either = (...options: Step[][]): Step => ({ either: options });
/** The steps, or nothing. */
export const maybe = (...steps: Step[]): Step => either(steps, []);
/** `^` and `$` with the flag `m`. */
export const LINE_START: Step = { boundary: "start" };
export const LINE_END: Step = { boundary: "end" };

export const pattern = (...steps: Step[]): Pattern => ({ steps, ignoreCase: false });
/** A pattern whose texts are found whatever their case, as with the flag `i`. */
export const patternIgnoringCase = (...steps: Step[]): Pattern => ({ steps: steps.map(foldStep), ignoreCase: true });

/** `value` with one case, each character staying at its index. */
const fold = (value: string): string =>
    value.replace(/[a-z\u0080-\uffff]/g, (char) => {
        const upper = char.toUpperCase();
        return upper.length === 1 && (char < "\u0080" || upper >= "\u0080") ? upper : char;
    });

function foldStep(step: Step): Step {
    if ("literals" in step) return { literals: step.literals.map(fold) };
    if ("either" in step) return { either: step.either.map((steps) => steps.map(foldStep)) };
    return step;
}

const isLineBreak = (char: string) => char === "\n" || char === "\r" || char === "\u2028" || char === "\u2029";

function classify(value: string): Uint16Array {
    const classes = new Uint16Array(value.length);
    for (let index = 0; index < value.length; index += 1) {
        const char = value[index];
        const isCrOrLf = char === "\n" || char === "\r";
        const isSpace = /\s/.test(char);
        classes[index] = ANY
            | (isLineBreak(char) ? 0 : DOT)
            | (isSpace ? SPACE : NON_SPACE)
            | (isSpace && !isCrOrLf ? INLINE_SPACE : 0)
            | (char >= "0" && char <= "9" ? DIGIT : 0)
            | (isCrOrLf ? 0 : IN_LINE)
            | (char === "-" ? DASH : 0)
            | (char === "_" ? UNDERSCORE : 0)
            | (char === ">" ? GREATER_THAN : 0);
    }
    return classes;
}

type Input = { value: string; raw: string; classes: Uint16Array };

/** The positions from which `step` leads to one of `ends`. */
function startsOf(step: Step, ends: Uint8Array, input: Input): Uint8Array {
    const { value, raw, classes } = input;
    const starts = new Uint8Array(ends.length);
    if ("literals" in step) {
        for (const literal of step.literals) {
            for (let index = value.indexOf(literal); index !== -1; index = value.indexOf(literal, index + 1)) {
                if (ends[index + literal.length]) starts[index] = 1;
            }
        }
    } else if ("chars" in step) {
        // The end of the run of such characters at `index`, and the nearest
        // of `ends` at least `min` further.
        let runEnd = value.length;
        let nearest = Infinity;
        for (let index = value.length; index >= 0; index -= 1) {
            if (index < value.length && !(classes[index] & step.chars)) runEnd = index;
            if (ends[index + step.min]) nearest = index + step.min;
            if (nearest <= runEnd && nearest - index <= step.max) starts[index] = 1;
        }
    } else if ("either" in step) {
        for (const steps of step.either) {
            const found = startsOfAll(steps, ends, input);
            for (let index = 0; index < starts.length; index += 1) starts[index] |= found[index];
        }
    } else {
        for (let index = 0; index < starts.length; index += 1) {
            if (!ends[index]) continue;
            const beside = step.boundary === "start" ? index - 1 : index;
            if (beside < 0 || beside >= raw.length || isLineBreak(raw[beside])) starts[index] = 1;
        }
    }
    return starts;
}

const startsOfAll = (steps: Step[], ends: Uint8Array, input: Input): Uint8Array =>
    steps.reduceRight((reached, step) => startsOf(step, reached, input), ends);

/**
 * The index of the first match of any of `patterns` in `value`, that of the
 * equivalent regular expressions, or -1.
 */
export function findFirst(patterns: readonly Pattern[], value: string): number {
    const folded = fold(value);
    let classes: Uint16Array | undefined;
    let first = -1;
    for (const { steps, ignoreCase } of patterns) {
        const searched = ignoreCase ? folded : value;
        // Most patterns stop here, for lack of one of their texts.
        const isPossible = steps.every((step) =>
            !("literals" in step) || step.literals.some((literal) => searched.includes(literal)));
        if (!isPossible) continue;
        classes ??= classify(value);
        const everywhere = new Uint8Array(value.length + 1).fill(1);
        const index = startsOfAll(steps, everywhere, { value: searched, raw: value, classes }).indexOf(1);
        if (index !== -1 && (first === -1 || index < first)) first = index;
    }
    return first;
}
