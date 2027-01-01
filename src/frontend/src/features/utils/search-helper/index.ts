import SearchFiltersMap from "@/features/i18n/search-filters-map.json";

const KEYS_FLATTEN = Object.entries(SearchFiltersMap).reduce((acc, [, keys]) => {
    Object.entries(keys).forEach(([key, values]) => {
        if (!acc[key]) {
            acc[key] = [];
        }
        acc[key] = [...acc[key], ...values];
    });
    return acc;
}, {} as Record<string, string[]>);

const KEYS_SINGLE = Object.fromEntries(Object.entries(KEYS_FLATTEN).filter(([key]) => key.includes('_')));
const KEYS_PAIR = Object.fromEntries(Object.entries(KEYS_FLATTEN).filter(([key]) => !key.includes('_')));

const findKey = (keys: Record<string, string[]>, localizedKey: string) =>
    Object.keys(keys).find((key) => keys[key].includes(localizedKey))!;

export class SearchHelper {
    static parseSearchQuery = (query: string): Record<string, string | boolean> => {
        const result: Record<string, string | boolean> = {};
        // Filters are whole words. Pairs, of the form from:"value", are removed
        // first: a value can hold anything but quotes.
        const regex_keys_pair = new RegExp(`(^|\\s)(${Object.values(KEYS_PAIR).flat().join('|')}):"([^"]*)"`, 'g');
        const regex_keys_single = new RegExp(`(^|\\s)(${Object.values(KEYS_SINGLE).flat().join('|')})(?=\\s|$)`, 'g');

        const rawText = query
            .replace(regex_keys_pair, (_match, space, localizedKey, value) => {
                result[findKey(KEYS_PAIR, localizedKey)] = value;
                return space;
            })
            // Single values (e.g "is:unread", "in:trash")
            .replace(regex_keys_single, (_match, space, localizedKey) => {
                const key = findKey(KEYS_SINGLE, localizedKey);
                if (key.startsWith('in_')) result['in'] = key.split('_')[1];
                else result[key] = true;
                return space;
            })
            .trim();

        if (rawText) {
            result.text = rawText;
        }

        return result;
    }


    static serializeSearchFormData = (data: FormData, language: string = 'en-US'): string => {
        const i18nFiltersMap = SearchFiltersMap[language as keyof typeof SearchFiltersMap] ?? SearchFiltersMap['en-US'];
        const isFiltersMapKey = (key: string): key is keyof typeof i18nFiltersMap => i18nFiltersMap.hasOwnProperty(key);

        return Array.from(data.entries()).reduce((acc, [key, value]) => {
            if (key === 'text') return acc;
            if (key.startsWith('is_')) {
                if (value !== 'true' || !isFiltersMapKey(key)) return acc;
                return `${i18nFiltersMap[key][0]} ${acc}`;
            }
            if (key === 'in') {
                const filterKey = key.concat('_', value.toString());
                if (value === 'all_messages' ||  !isFiltersMapKey(filterKey)) return acc;
                return `${i18nFiltersMap[filterKey][0]} ${acc}`;
            }
            // A quote would end the value.
            const unquoted = (value as string).replace(/"/g, '');
            if (unquoted.trim() && isFiltersMapKey(key)) {
                return `${i18nFiltersMap[key][0]}:"${unquoted}" ${acc}`;
            }
            return acc;
        }, data.get('text') as string).trim();
    }
}
