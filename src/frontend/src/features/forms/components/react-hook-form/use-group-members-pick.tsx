import { AddressBookEntry, addressBookGroupMembers } from "@/features/api/gen";
import { addToast, ToasterItem } from "@/features/ui/components/toaster";
import MailHelper from "@/features/utils/mail-helper";
import { useFormContext } from "react-hook-form";
import { useTranslation } from "react-i18next";

/** A person or an organization of the address book that can be written to. */
export type AddressBookAddressee = AddressBookEntry & { email: string };

export const isAddressBookAddressee = (entry: AddressBookEntry): entry is AddressBookAddressee =>
    entry.kind !== "group" && !!entry.email;

// Members without an address named in the notice, the others counted.
const NAMED_MEMBERS_LIMIT = 5;

type UseGroupMembersPickOptions = {
    /** The recipient field the members are added to. */
    name: string;
    /** All the recipients of the message: a member already there is left out. */
    getRecipients?: () => string[];
    onRecipientsNamed?: (names: Record<string, string>) => void;
};

/**
 * Turns a group of the address book into its members, added to a recipient
 * field: the message goes to each of them, never to the group, so sending it
 * asks nothing of Contacts. The members show up in the field: only who could
 * not be added is told to the user.
 */
export const useGroupMembersPick = ({ name, getRecipients, onRecipientsNamed }: UseGroupMembersPickOptions) => {
    const { t } = useTranslation();
    const { getValues, setValue } = useFormContext();

    return async (group: AddressBookEntry) => {
        let response;
        try {
            response = await addressBookGroupMembers(group.id);
        } catch {
            response = undefined;
        }
        if (response?.status !== 200) {
            addToast(
                <ToasterItem type="error">
                    <span>{t("The members of {{group}} could not be fetched.", { group: group.name })}</span>
                </ToasterItem>
            );
            return;
        }
        const { members, count } = response.data;

        const people = members.filter(isAddressBookAddressee);
        const addresses = MailHelper.uniqueAddresses(
            people.map((person) => MailHelper.normalizeEmailDomain(person.email))
        );
        const fieldRecipients: string[] = getValues(name) ?? [];
        const listed = new Set(
            [...fieldRecipients, ...(getRecipients?.() ?? [])].map((email) => MailHelper.addressKey(email))
        );
        const added = addresses.filter((email) => !listed.has(MailHelper.addressKey(email)));
        onRecipientsNamed?.(Object.fromEntries(
            people
                .filter((person) => person.name)
                .map((person) => [MailHelper.normalizeEmailDomain(person.email), person.name])
        ));
        if (added.length > 0) {
            setValue(name, [...fieldRecipients, ...added], { shouldDirty: true });
        }

        const withoutAddress = members.filter((member) => !member.email);
        const unnamed = withoutAddress.length - NAMED_MEMBERS_LIMIT;
        const notListed = count - members.length;
        if (withoutAddress.length === 0 && notListed === 0) return;
        const notices = [
            t("{{count}} members of {{group}} added.", { count: added.length, group: group.name }),
            addresses.length > added.length && t("{{count}} already among the recipients.", {
                count: addresses.length - added.length,
            }),
            withoutAddress.length > 0 && t("{{count}} without an address, not added: {{names}}.", {
                count: withoutAddress.length,
                names: [
                    ...withoutAddress.slice(0, NAMED_MEMBERS_LIMIT).map((member) => member.name),
                    ...(unnamed > 0 ? [t("{{count}} others", { count: unnamed })] : []),
                ].join(", "),
            }),
            notListed > 0 && t("{{count}} more not added: a message cannot have that many recipients.", {
                count: notListed,
            }),
        ].filter((notice): notice is string => !!notice);
        addToast(
            <ToasterItem type="warning">
                <span>{notices.join(" ")}</span>
            </ToasterItem>
        );
    };
};
