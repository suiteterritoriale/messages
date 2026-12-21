import { useEffect, useMemo, useState } from "react";
import { keepPreviousData, useQueryClient } from "@tanstack/react-query";
import {
    AddressBookEntry,
    addressBookSearchResponse,
    getAddressBookSearchQueryKey,
    useAddressBookSearch,
} from "@/features/api/gen";
import { useConfig } from "@/features/providers/config";
import { useDebounceCallback } from "@/hooks/use-debounce-callback";
import { StringHelper } from "@/features/utils/string-helper";
import { isAddressBookAddressee } from "./use-group-members-pick";

// The address book is searched by Contacts, through the server: once the
// user pauses, and from two characters on, as a single one matches nearly
// everyone.
export const ADDRESS_BOOK_SEARCH_DELAY = 200;
export const ADDRESS_BOOK_MIN_QUERY_LENGTH = 2;
// How long the suggestions wait for Contacts once it is asked.
export const ADDRESS_BOOK_WAIT_DELAY = 400;
// Leaves room for the mailbox's own correspondents among the options.
const ADDRESS_BOOK_SEARCH_LIMIT = 6;
const ADDRESS_BOOK_STALE_TIME = 60 * 1000;

const isWritable = (entry: AddressBookEntry) => entry.kind === "group" || isAddressBookAddressee(entry);

export type AddressBookSuggestions = {
    /** What is typed, trimmed. */
    query: string;
    /** To be told what is typed. */
    changeQuery: (value: string) => void;
    /** Whether anything is suggested for what is typed. */
    suggests: boolean;
    /** The people and groups of the address book to list, best first. */
    entries: AddressBookEntry[];
    /** Whether the mailbox's own correspondents are listed yet. */
    listsMailbox: boolean;
    /**
     * Whether the mailbox's correspondents come first: Contacts was late or
     * failed, its entries go after them instead of pushing them down.
     */
    listsMailboxFirst: boolean;
    /** Whether the list waits for Contacts to answer its first search. */
    isLoading: boolean;
};

/**
 * The suggestions of the address book for what is typed, and how to list
 * them with the mailbox's own correspondents.
 *
 * With Contacts, nothing is suggested below ADDRESS_BOOK_MIN_QUERY_LENGTH
 * characters: the mailbox's correspondents, listed alone, would change
 * names once the address book is searched. Contacts answers through the
 * server, later than the mailbox's correspondents are found: the first
 * search waits for it, rather than changing the list under the user's
 * eyes. Once Contacts answered, typing on narrows what is listed, from
 * both sources, while Contacts is asked again. Past
 * ADDRESS_BOOK_WAIT_DELAY, or once Contacts failed, the mailbox's
 * correspondents are listed first, and stay first until the field is
 * cleared, what Contacts answers late going after them.
 */
export const useAddressBookSuggestions = (): AddressBookSuggestions => {
    const config = useConfig();
    const queryClient = useQueryClient();
    const [query, setQuery] = useState("");
    const [requestedQuery, setRequestedQuery] = useState("");
    const requestLater = useDebounceCallback(setRequestedQuery, ADDRESS_BOOK_SEARCH_DELAY);
    // Contacts was late or failed before it first answered: the mailbox's
    // correspondents come first until the field is cleared.
    const [hasGivenUp, setHasGivenUp] = useState(false);
    // Contacts answered since the field was last cleared.
    const [hasAnswered, setHasAnswered] = useState(false);
    const isSearchable = config.CONTACTS_ENABLED && query.length >= ADDRESS_BOOK_MIN_QUERY_LENGTH;

    const changeQuery = (value: string) => {
        const next = value.trim();
        setQuery(next);
        if (next.length >= ADDRESS_BOOK_MIN_QUERY_LENGTH) {
            requestLater(next);
        } else {
            requestLater.cancel();
            setRequestedQuery(next);
            // A new search: Contacts gets its chance again, and is waited for.
            setHasGivenUp(false);
            setHasAnswered(false);
        }
    };

    const search = useAddressBookSearch(
        { q: requestedQuery, limit: ADDRESS_BOOK_SEARCH_LIMIT },
        {
            query: {
                enabled: config.CONTACTS_ENABLED && requestedQuery.length >= ADDRESS_BOOK_MIN_QUERY_LENGTH,
                staleTime: ADDRESS_BOOK_STALE_TIME,
                // Contacts unavailable, the mailbox's own suggestions are
                // enough: no point in insisting, nor in telling, while the
                // user types.
                retry: false,
                meta: { noGlobalError: true },
                placeholderData: keepPreviousData,
            },
        }
    );
    // Found already for what is typed (typed before, then erased) needs no
    // waiting for the debounced request.
    const answered = isSearchable
        ? queryClient.getQueryData<addressBookSearchResponse>(
            getAddressBookSearchQueryKey({ q: query, limit: ADDRESS_BOOK_SEARCH_LIMIT })
        )
        : undefined;
    const freshEntries = answered?.status === 200 ? answered.data : undefined;
    const hasFailed = isSearchable && requestedQuery === query && search.isError;
    const isLoading = isSearchable && !freshEntries && !hasFailed;
    // A failure is not waited for, for what is typed or was typed before.
    if (isSearchable && search.isError && !hasAnswered && !hasGivenUp) setHasGivenUp(true);
    if (isSearchable && !isLoading && !hasAnswered) setHasAnswered(true);

    useEffect(() => {
        // Only the first search is waited for: past its answer, the list
        // keeps its layout.
        if (!isLoading || hasGivenUp || hasAnswered) return undefined;
        const timer = setTimeout(() => setHasGivenUp(true), ADDRESS_BOOK_WAIT_DELAY);
        return () => clearTimeout(timer);
        // From the request on: the debounce is not Contacts' delay.
    }, [isLoading, hasGivenUp, hasAnswered, requestedQuery]);

    // Found for what was typed before, shown until the entries for what is
    // typed now come: only those still matching it.
    const previousEntries = search.data?.status === 200 ? search.data.data : undefined;
    const entries = useMemo(() => {
        if (!isSearchable || hasFailed) return [];
        if (freshEntries) return freshEntries.filter(isWritable);
        if (!previousEntries) return [];
        return StringHelper.search(
            previousEntries
                .filter(isWritable)
                .map((entry) => StringHelper.toSearchable(entry, entry.name, ...entry.emails)),
            query
        );
    }, [isSearchable, hasFailed, freshEntries, previousEntries, query]);

    return {
        query,
        changeQuery,
        // The mailbox's correspondents, listed alone, would change names
        // once the address book is searched.
        suggests: !config.CONTACTS_ENABLED || query.length >= ADDRESS_BOOK_MIN_QUERY_LENGTH,
        entries,
        listsMailbox: !isLoading || hasGivenUp || hasAnswered,
        listsMailboxFirst: isSearchable && hasGivenUp,
        // Narrowing what Contacts answered is not told: the list stays.
        isLoading: isLoading && !hasAnswered,
    };
};
