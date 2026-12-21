import { useQueryClient } from "@tanstack/react-query";
import {
    AddressBookEntry,
    addressBookFindContactResponse,
    getAddressBookFindContactQueryKey,
    getAddressBookSearchQueryKey,
    useAddressBookFindContact,
} from "@/features/api/gen";
import { useConfig } from "@/features/providers/config";

// The address book changes from Messages through the popover itself, which
// updates what it found: other changes, made in Contacts, show up after this.
const LOOKUP_STALE_TIME = 5 * 60 * 1000;

export type AddressBookContact = {
    /** Whether the address book is being looked up. */
    isLoading: boolean;
    /**
     * The contact holding the address, null when there is none, undefined
     * when the address book is not to be looked up or cannot be.
     */
    entry: AddressBookEntry | null | undefined;
};

/** The contact of the user's address book holding *email*, if any. */
export const useAddressBookContact = (email: string, enabled = true): AddressBookContact => {
    const config = useConfig();
    const isEnabled = Boolean(config.CONTACTS_ENABLED) && enabled;
    const lookup = useAddressBookFindContact(
        { email },
        {
            query: {
                enabled: isEnabled,
                staleTime: LOOKUP_STALE_TIME,
                // Contacts unavailable: the popover goes without it, telling
                // nothing.
                retry: false,
                meta: { noGlobalError: true },
            },
        }
    );
    return {
        isLoading: isEnabled && lookup.isPending,
        entry: isEnabled && lookup.data?.status === 200 ? lookup.data.data.contact : undefined,
    };
};

/**
 * Remembers *entry* as the contact holding *email*, as the server answered
 * a change of the address book: the suggestions are searched again.
 */
export const useRememberAddressBookContact = () => {
    const queryClient = useQueryClient();
    return (email: string, entry: AddressBookEntry) => {
        queryClient.setQueryData<addressBookFindContactResponse>(
            getAddressBookFindContactQueryKey({ email }),
            { status: 200, data: { contact: entry }, headers: new Headers() }
        );
        void queryClient.invalidateQueries({ queryKey: getAddressBookSearchQueryKey() });
    };
};
