import { CorrespondentSuggestion, contactsListResponse, getContactsListQueryKey, Mailbox, useContactsList, useContactsPartialUpdate } from "@/features/api/gen";
import { ComboBox, ComboBoxPendingChip, ComboBoxProps } from "../combobox";
import { ReactNode, useMemo } from "react";
import { getUserColor, IconSize, IconType, ModalSize, Option, useModals } from "@gouvfr-lasuite/ui-components";
import { Hide, Show } from "@gouvfr-lasuite/ui-components/icons";
import { Controller, useFormContext } from "react-hook-form";
import MailHelper from "@/features/utils/mail-helper";
import { StringHelper } from "@/features/utils/string-helper";
import clsx from "clsx";
import { useQueryClient } from "@tanstack/react-query";
import { Trans, useTranslation } from "react-i18next";
import { Icon } from "@/features/ui/components/icon";
import { ContactAvatar } from "@/features/ui/components/contact-avatar";
import { HIDE_SUGGESTION_CONFIRMED_KEY } from "@/features/config/constants";
import { AddressBookAddressee, isAddressBookAddressee, useGroupMembersPick } from "./use-group-members-pick";
import { useAddressBookSuggestions } from "./use-address-book-suggestions";

type RhfContactComboBoxProps = Omit<ComboBoxProps, 'options' | 'onOptionPick' | 'pendingChips' | 'liveStatus'> & {
    name: string;
    // The mailbox the message is written from: its contacts are suggested,
    // and hidden or shown for everyone using it.
    mailbox: Pick<Mailbox, "id" | "email"> | undefined;
    // Colours the field footer as a warning (Cunningham's Field only knows
    // error / success); the items themselves come through `textItems`.
    warning?: boolean;
    // Told the names of the recipients picked from a suggestion, by address.
    onRecipientsNamed?: (names: Record<string, string>) => void;
    // All the recipients of the message, in every field: the members of a
    // group picked here who are already there are left out.
    getRecipients?: () => string[];
    // Told as the members of a group picked here start and stop coming: the
    // message is not to be sent without them.
    onGroupMembersPendingChange?: (isPending: boolean) => void;
};

type ContactsListQueryKey = ReturnType<typeof getContactsListQueryKey>;

const CONTACTS_STALE_TIME = 5 * 60 * 1000;
const HIDDEN_SUGGESTIONS_LIMIT = 5;

// Hiding a suggestion stands for everyone using the mailbox: told once a
// session, unless the browser refuses to remember it.
const isHidingConfirmed = () => {
    try {
        return sessionStorage.getItem(HIDE_SUGGESTION_CONFIRMED_KEY) !== null;
    } catch {
        return false;
    }
};
const rememberHidingConfirmed = () => {
    try {
        sessionStorage.setItem(HIDE_SUGGESTION_CONFIRMED_KEY, "true");
    } catch {
        // Asked again next time.
    }
};

type SuggestionRowProps = {
    avatar: ReactNode;
    name?: string | null;
    // Under the name: the address, or what a group holds.
    detail: string;
};

/** The row of a suggestion, laid out as a UserRow, whose avatar cannot show a photo. */
const SuggestionRow = ({ avatar, name, detail }: SuggestionRowProps) => (
    <div className="c__user-row">
        {avatar}
        <div className="c__user-row__info">
            <span className="c__user-row__name">{name}</span>
            <span className={clsx("c__user-row__email", { "has-only-email": !name })}>{detail}</span>
        </div>
    </div>
);

type Addressee = { name?: string | null, email: string, photoUrl?: string | null };

const toOption = ({ name, email, photoUrl }: Addressee): Option => ({
    label: email,
    value: email,
    render: () => (
        <SuggestionRow
            avatar={<ContactAvatar fullName={MailHelper.displayName(name) || email} photoUrl={photoUrl} size="small" />}
            name={MailHelper.displayName(name)}
            detail={email}
        />
    ),
});

// A group is picked through an option of its own, never written to.
const GROUP_OPTION_PREFIX = "group:";

/** A suggestion, from the address book or the mailbox. */
type Suggestion = {
    option: Option;
    // What its row shows: a name, else an address.
    name?: string | null;
    email?: string | null;
    // Listed once: an address, or a group.
    key: string;
};

/**
 * The suggestions matching what is typed best first, then in alphabetical
 * order of their name, else their address, wherever they come from.
 */
const sortSuggestions = (suggestions: Suggestion[], query: string) => StringHelper
    .sortBySearch(suggestions, query, ({ name, email }) => [name, email])
    .map(({ option }) => option);

/**
 * Each address or group once: the first suggestion of it, as Contacts ranks
 * them, such as when several cards of the address book hold an address.
 */
const uniqueSuggestions = (suggestions: Suggestion[]) => {
    const listed = new Set<string>();
    return suggestions.filter(({ key }) => {
        if (listed.has(key)) return false;
        listed.add(key);
        return true;
    });
};

const toSuggestion = (contact: Addressee): Suggestion => ({
    option: toOption(contact),
    name: contact.name,
    email: contact.email,
    key: MailHelper.addressKey(contact.email),
});

/**
 * The suggestions of a person of the address book, one an address, for
 * what is typed: the addresses matching it along with their name, so every
 * one when their name does. When none does, Contacts found the person by
 * what Messages does not see, such as their company: every address again.
 * The preferred address comes first.
 */
const personSuggestions = (person: AddressBookAddressee, query: string): Suggestion[] => {
    const matching = person.emails.filter((email) => StringHelper.matchesSearch(query, person.name, email));
    return (matching.length > 0 ? matching : person.emails)
        .map((email) => toSuggestion({ name: person.name, email, photoUrl: person.photo_url }));
};

export const RhfContactComboBox = ({ warning = false, mailbox, onRecipientsNamed, getRecipients, onGroupMembersPendingChange, ...props }: RhfContactComboBoxProps) => {
    const { t } = useTranslation();
    const modals = useModals();
    const { control, setValue } = useFormContext();
    const addressBook = useAddressBookSuggestions();
    const searchQuery = addressBook.query;
    const queryClient = useQueryClient();
    const groupMembers = useGroupMembersPick({
        name: props.name,
        getRecipients,
        onRecipientsNamed,
        onPendingChange: onGroupMembersPendingChange,
    });
    const contactsQuery = useContactsList({ mailbox_id: mailbox?.id }, {
        query: {
            enabled: !!mailbox?.id,
            // The whole list is fetched at once, so it is not worth refetching
            // on every composer opening or tab focus. Sending a message, the
            // only way to add a suggestion, invalidates it.
            staleTime: CONTACTS_STALE_TIME,
        }
    });
    const updateListedContact = (
        queryKey: ContactsListQueryKey,
        id: string,
        update: (contact: CorrespondentSuggestion) => CorrespondentSuggestion,
    ) => {
        queryClient.setQueryData<contactsListResponse>(queryKey, (list) => list && {
            ...list,
            data: list.data.map((contact) => contact.id === id ? update(contact) : contact),
        });
    };
    // Hidden or shown at once, then replaced by the contact the server answers
    // with: the whole list is not fetched again for it. Only that contact gets
    // back to its previous state if the server refuses, another one hidden
    // meanwhile staying hidden.
    const updateContactMutation = useContactsPartialUpdate({
        mutation: {
            onMutate: async ({ id, data, params }) => {
                const queryKey = getContactsListQueryKey({ mailbox_id: params?.mailbox_id });
                await queryClient.cancelQueries({ queryKey });
                const previous = queryClient.getQueryData<contactsListResponse>(queryKey)
                    ?.data.find((contact) => contact.id === id);
                updateListedContact(queryKey, id, (contact) => ({
                    ...contact,
                    is_suggested: data.is_suggested ?? contact.is_suggested,
                }));
                return { queryKey, previous };
            },
            // Hiding an address of the domain gives the mailbox a contact of
            // its own for it, under another id.
            onSuccess: ({ data: updated }, { id }, context) => {
                updateListedContact(context.queryKey, id, () => updated);
            },
            onError: (_error, { id }, context) => {
                const previous = context?.previous;
                if (previous) updateListedContact(context.queryKey, id, () => previous);
            },
        },
    });
    // The whole list is fetched once and searched here, for suggestions that
    // come up as the user types: normalized once, not on each keystroke.
    const searchableContacts = useMemo(
        () => (contactsQuery.data?.data ?? []).map(
            (contact) => StringHelper.toSearchable(contact, contact.name, contact.email)
        ),
        [contactsQuery.data?.data]
    );
    // Matched as the server does: every word, in the name or the address,
    // case and accents aside. Only the first suggestions are offered, so the
    // ones starting with what is typed come first.
    const contacts = useMemo(
        () => StringHelper.search(searchableContacts, searchQuery),
        [searchableContacts, searchQuery]
    );

    const addressBookEntries = addressBook.entries;
    const addressBookPeople = useMemo(() => addressBookEntries.filter(isAddressBookAddressee), [addressBookEntries]);
    const groupsByValue = useMemo(
        () => new Map(
            addressBookEntries
                .filter((entry) => entry.kind === "group")
                .map((group) => [`${GROUP_OPTION_PREFIX}${group.id}`, group])
        ),
        [addressBookEntries]
    );
    // Every address the people found hold: the mailbox offers no hiding of
    // a suggestion the address book makes.
    const addressBookKeys = useMemo(
        () => new Set(addressBookPeople.flatMap((person) => person.emails.map((email) => MailHelper.addressKey(email)))),
        [addressBookPeople]
    );
    const isInAddressBook = (email: string) => addressBookKeys.has(MailHelper.addressKey(email));

    const contactsOptions = useMemo(
        () => {
            if (!addressBook.suggests) return [];
            const addressBookSuggestions = uniqueSuggestions(addressBookEntries.flatMap((entry): Suggestion[] => isAddressBookAddressee(entry) ? personSuggestions(entry, searchQuery) : [{
                option: {
                    label: entry.name,
                    value: `${GROUP_OPTION_PREFIX}${entry.id}`,
                    render: () => (
                        <SuggestionRow
                            avatar={
                                <span className={clsx("c__avatar small c__combobox__group-avatar", getUserColor(entry.name))} aria-hidden="true">
                                    <Icon name="group" type={IconType.FILLED} size={IconSize.SMALL} />
                                </span>
                            }
                            name={entry.name}
                            detail={t("Group of {{count}} members", { count: entry.members_count ?? 0 })}
                        />
                    ),
                },
                name: entry.name,
                key: `${GROUP_OPTION_PREFIX}${entry.id}`,
            }]));
            if (!addressBook.listsMailbox) return sortSuggestions(addressBookSuggestions, searchQuery);
            const mailboxSuggestions = contacts.filter(contact => contact.is_suggested).map(toSuggestion);
            if (addressBook.listsMailboxFirst) {
                // Contacts was late: what it found goes after the mailbox's
                // correspondents, which are not pushed down.
                const listed = new Set(mailboxSuggestions.map(({ key }) => key));
                return [
                    ...sortSuggestions(mailboxSuggestions, searchQuery),
                    ...sortSuggestions(addressBookSuggestions.filter(({ key }) => !listed.has(key)), searchQuery),
                ];
            }
            // The address book holds the name the user gave: its suggestion
            // is the one listed for an address the mailbox knows too.
            const listed = new Set(addressBookSuggestions.map(({ key }) => key));
            return sortSuggestions([
                ...addressBookSuggestions,
                ...mailboxSuggestions.filter(({ key }) => !listed.has(key)),
            ], searchQuery);
        },
        [addressBookEntries, addressBook.suggests, addressBook.listsMailbox, addressBook.listsMailboxFirst, contacts, searchQuery, t]
    );

    // Hidden suggestions only show up when searched for, and the combobox
    // offers them only once no other suggestion matches: a few of them, once
    // the recipients already there are left out.
    const hiddenOptions = useMemo(
        () => searchQuery && addressBook.suggests
            ? sortSuggestions(
                contacts
                    .filter(contact => !contact.is_suggested && !addressBookKeys.has(MailHelper.addressKey(contact.email)))
                    .map(toSuggestion),
                searchQuery
            )
            : [],
        [contacts, searchQuery, addressBook.suggests, addressBookKeys]
    );

    // The name a suggestion shows goes with the recipient picked from it:
    // the mailbox may not know this correspondent by any name yet. The
    // address book's first, as listed, over the mailbox's.
    const namesByAddress = useMemo(
        () => {
            const names = new Map<string, string>();
            [
                ...addressBookPeople.flatMap((person) => person.emails.map((email) => ({ name: person.name, email }))),
                ...contacts,
            ].forEach(({ name, email }) => {
                const key = MailHelper.addressKey(email);
                if (name && !names.has(key)) names.set(key, name);
            });
            return names;
        },
        [contacts, addressBookPeople]
    );
    const handleOptionPick = (option: Option) => {
        const group = option.value ? groupsByValue.get(option.value) : undefined;
        if (group) {
            void groupMembers.pick(group);
            return true;
        }
        const email = option.value;
        const name = email ? namesByAddress.get(MailHelper.addressKey(email)) : undefined;
        if (email && name) onRecipientsNamed?.({ [MailHelper.normalizeEmailDomain(email)]: name });
        return false;
    };

    const pendingChips: ComboBoxPendingChip[] = groupMembers.pending
        .filter(({ isShown }) => isShown)
        .map(({ group }) => ({
            key: group.id,
            label: group.name,
            status: t("Adding the members of {{group}}…", { group: group.name }),
            cancelLabel: t("Stop adding the members of {{group}}", { group: group.name }),
            onCancel: () => groupMembers.cancel(group.id),
        }));

    const contactsByEmail = useMemo(
        () => new Map(contacts.map(contact => [contact.email, contact])),
        [contacts]
    );

    // For the mailbox the suggestion is listed for: an address of its domain
    // is only hidden or shown for it through that one.
    const setSuggested = (contact: CorrespondentSuggestion, from: Pick<Mailbox, "id">, isSuggested: boolean) => {
        updateContactMutation.mutate({
            id: contact.id,
            data: { is_suggested: isSuggested },
            params: { mailbox_id: from.id },
        });
    };

    const hideContact = async (contact: CorrespondentSuggestion, from: Pick<Mailbox, "id" | "email">) => {
        if (!isHidingConfirmed()) {
            const decision = await modals.confirmationModal({
                titleIcon: <Icon icon={Hide} />,
                title: t("Hide this suggestion?"),
                size: ModalSize.MEDIUM,
                children: (
                    <p>
                        <Trans
                            i18nKey="{{email}} <strong>will no longer be suggested to the people using {{mailbox}}</strong>. It will be suggested again if you write to it."
                            values={{ email: contact.email, mailbox: from.email }}
                        />
                    </p>
                ),
            });
            if (decision !== "yes") return;
            rememberHidingConfirmed();
        }
        setSuggested(contact, from, false);
    };

    const getOptionAction: ComboBoxProps["getOptionAction"] = (option) => {
        const contact = option.value ? contactsByEmail.get(option.value) : undefined;
        // Offered from the address book, hiding it from the mailbox's
        // suggestions would not take it out of the menu.
        if (!mailbox || !contact?.can_change_suggestion || isInAddressBook(contact.email)) return undefined;
        if (contact.is_suggested) {
            return {
                label: t("Hide from suggestions", { email: contact.email }),
                icon: <Icon icon={Hide} />,
                onAction: () => hideContact(contact, mailbox),
            };
        }
        return {
            label: t("Show in suggestions", { email: contact.email }),
            icon: <Icon icon={Show} />,
            onAction: () => setSuggested(contact, mailbox, true),
        };
    };

    return (
        <Controller
            control={control}
            name={props.name}
            render={({ field, fieldState }) => {
                // A caller-provided error state (e.g. a limit computed across
                // several fields) must win over the field's own validation.
                const hasError = !!fieldState.error || props.state === "error";
                return (
                <ComboBox
                    {...field}
                    {...props}
                    className={clsx(props.className, { "c__combobox--warning": warning })}
                    clearable
                    state={hasError ? "error" : "default"}
                    aria-invalid={hasError}
                    value={field.value}
                    valueValidator={MailHelper.isValidEmail}
                    splitValues={MailHelper.splitAddressList}
                    valueTransformer={MailHelper.normalizeEmailDomain}
                    onChange={(value) => setValue(props.name, value, { shouldDirty: true })}
                    onInputChange={addressBook.changeQuery}
                    options={contactsOptions}
                    loadingMessage={addressBook.isLoading ? t("Searching your contacts…") : undefined}
                    onOptionPick={handleOptionPick}
                    pendingChips={pendingChips}
                    liveStatus={groupMembers.announcement}
                    fallbackSection={{ title: t("Hidden suggestions"), options: hiddenOptions, limit: HIDDEN_SUGGESTIONS_LIMIT }}
                    getOptionAction={getOptionAction}
                />
                );
            }}
        />
    )
}
