/** A value whose texts were normalized once by `StringHelper.toSearchable`. */
export type Searchable<T> = {
    value: T;
    texts: string[];
};

/** How well a value matches a search, the best first. */
const SEARCH_RANK = {
    TEXT_START: 0,
    WORD_START: 1,
    INSIDE_A_WORD: 2,
    NO_MATCH: 3,
} as const;

/**
 * Helper class for string operations.
 */
export class StringHelper {
    /**
     * Lowercase a string and remove accents to ease string comparison for search purposes.
     * Also replaces common ligatures (e.g., œ → oe, æ → ae, ß → ss).
     */
    static normalizeForSearch(str: string) {
        const ligatureMap: Record<string, string> = {
            'œ': 'oe',
            'æ': 'ae',
            'ß': 'ss',
        };
        return str
            .toLowerCase()
            .replace(/[œŒæÆß]/g, match => ligatureMap[match] || match)
            .normalize("NFD").replace(/[\u0300-\u036f]/g, "");
    }

    /**
     * Prepare a value to be searched by `search`, its texts normalized once
     * rather than on each search.
     * @param value The value the search returns.
     * @param texts The texts it is searched by, such as a name and an address.
     * @returns The value along with its normalized texts.
     */
    static toSearchable<T>(value: T, ...texts: (string | null | undefined)[]): Searchable<T> {
        return {
            value,
            texts: texts.flatMap((text) => text ? [StringHelper.normalizeForSearch(text)] : []),
        };
    }

    /**
     * Search values by every word of a query, case and accents aside, the best
     * matches first: a text starting with the query, then every word of the
     * query starting a word of a text, then the others. The given order holds
     * among matches as good.
     * @param searchables The values to search, as `toSearchable` prepared them.
     * @param query The query typed.
     * @returns The values matching every word of the query, the best ones first.
     */
    static search<T>(searchables: Searchable<T>[], query: string): T[] {
        return searchables
            .map((searchable) => ({ value: searchable.value, rank: StringHelper.searchRank(searchable, query) }))
            .filter(({ rank }) => rank !== SEARCH_RANK.NO_MATCH)
            .sort((a, b) => a.rank - b.rank)
            .map(({ value }) => value);
    }

    /**
     * How well a value matches a query, as `search` ranks it: the lower, the
     * better. A value matching no word of the query ranks after all others;
     * an empty query is matched by every value, alike.
     * @param searchable The value, as `toSearchable` prepared it.
     * @param query The query typed.
     * @returns The rank of the value, to compare with the ranks of others.
     */
    static searchRank<T>({ texts }: Searchable<T>, query: string): number {
        const words = StringHelper.normalizeForSearch(query).split(/\s+/).filter(Boolean);
        if (words.length === 0) return SEARCH_RANK.TEXT_START;
        if (!words.every((word) => texts.some((text) => text.includes(word)))) return SEARCH_RANK.NO_MATCH;
        return StringHelper.rankSearchMatch(texts, words, words.join(" "));
    }

    /**
     * Whether texts match a query as `search` matches a value: every word of
     * the query in one of them, case and accents aside. Every text matches
     * an empty query.
     * @param query The query typed.
     * @param texts The texts, such as a name and an address.
     * @returns Whether they match.
     */
    static matchesSearch(query: string, ...texts: (string | null | undefined)[]): boolean {
        return StringHelper.searchRank(StringHelper.toSearchable(null, ...texts), query) !== SEARCH_RANK.NO_MATCH;
    }

    /**
     * Sort values by how well they match a query, as `search` ranks them,
     * then alphabetically by their first text, case and accents aside.
     * Unlike `search`, a value matching no word of the query is kept, last:
     * found by another of its texts, say.
     * @param values The values to sort.
     * @param query The query typed.
     * @param texts The texts of a value, its label first, such as a name then an address.
     * @returns The values, sorted.
     */
    static sortBySearch<T>(values: T[], query: string, texts: (value: T) => (string | null | undefined)[]): T[] {
        return values
            .map((value) => {
                const searchable = StringHelper.toSearchable(value, ...texts(value));
                return { value, rank: StringHelper.searchRank(searchable, query), label: searchable.texts[0] ?? "" };
            })
            .sort((a, b) => a.rank - b.rank || a.label.localeCompare(b.label))
            .map(({ value }) => value);
    }

    private static rankSearchMatch(texts: string[], words: string[], wholeQuery: string) {
        if (texts.some((text) => text.startsWith(wholeQuery))) return SEARCH_RANK.TEXT_START;
        if (words.every((word) => texts.some((text) => StringHelper.startsAWord(text, word)))) {
            return SEARCH_RANK.WORD_START;
        }
        return SEARCH_RANK.INSIDE_A_WORD;
    }

    // Words are told apart by anything but a letter or a digit: spaces, but
    // also the dots, dashes or @ of an address.
    private static startsAWord(text: string, word: string) {
        for (let index = text.indexOf(word); index !== -1; index = text.indexOf(word, index + 1)) {
            if (index === 0 || !/[\p{L}\p{N}]/u.test(text[index - 1])) return true;
        }
        return false;
    }
}

export default StringHelper;
