import { AddressBookEntry, addressBookGroupMembers } from "@/features/api/gen";
import { addToast, ToasterItem } from "@/features/ui/components/toaster";
import MailHelper from "@/features/utils/mail-helper";
import { useEffect, useRef, useState } from "react";
import { useFormContext } from "react-hook-form";
import { useLiveAnnouncement } from "../combobox/use-live-announcement";
import { useTranslation } from "react-i18next";

/** A person or an organization of the address book that can be written to. */
export type AddressBookAddressee = AddressBookEntry & { email: string };

export const isAddressBookAddressee = (entry: AddressBookEntry): entry is AddressBookAddressee =>
    entry.kind !== "group" && !!entry.email;

// Members without an address named in the notice, the others counted.
const NAMED_MEMBERS_LIMIT = 5;
// The members Contacts answers with at once come without a word: past
// this, the field tells it is fetching them.
const PENDING_GROUP_DELAY = 300;

export type PendingGroup = {
    group: AddressBookEntry;
    // Shown once its members are long enough to come.
    isShown: boolean;
};

type UseGroupMembersPickOptions = {
    /** The recipient field the members are added to. */
    name: string;
    /** All the recipients of the message: a member already there is left out. */
    getRecipients?: () => string[];
    onRecipientsNamed?: (names: Record<string, string>) => void;
    /** Called as members start and stop being fetched for the field. */
    onPendingChange?: (isPending: boolean) => void;
};

/**
 * Turns a group of the address book into its members, added to a recipient
 * field: the message goes to each of them, never to the group, so sending it
 * asks nothing of Contacts. The members show up in the field: only who could
 * not be added is told to the user, and the others to assistive technologies
 * (`announcement`). Until they come, the group is pending: the user can give
 * it up, and the field going away gives it up.
 */
export const useGroupMembersPick = ({ name, getRecipients, onRecipientsNamed, onPendingChange }: UseGroupMembersPickOptions) => {
    const { t } = useTranslation();
    const { getValues, setValue } = useFormContext();
    const [pending, setPending] = useState<PendingGroup[]>([]);
    const [announcement, announce] = useLiveAnnouncement();
    // What gives up fetching the members of each pending group, by its id.
    const controllersRef = useRef(new Map<string, AbortController>());

    const showPending = (groupId: string) => setPending((groups) => groups.map(
        (entry) => entry.group.id === groupId ? { ...entry, isShown: true } : entry
    ));

    /**
     * The members of *group*: null when they cannot be fetched, undefined
     * when the user gave them up, or when they are on their way already.
     */
    const fetchMembers = async (group: AddressBookEntry) => {
        // Picked again while its members are on their way: added once.
        if (controllersRef.current.has(group.id)) return undefined;
        const controller = new AbortController();
        controllersRef.current.set(group.id, controller);
        setPending((groups) => [...groups, { group, isShown: false }]);
        onPendingChange?.(true);
        const timer = setTimeout(() => showPending(group.id), PENDING_GROUP_DELAY);
        try {
            const response = await addressBookGroupMembers(group.id, { signal: controller.signal });
            return controller.signal.aborted ? undefined : response;
        } catch {
            return controller.signal.aborted ? undefined : null;
        } finally {
            clearTimeout(timer);
            controllersRef.current.delete(group.id);
            setPending((groups) => groups.filter((entry) => entry.group.id !== group.id));
            onPendingChange?.(controllersRef.current.size > 0);
        }
    };

    const pick = async (group: AddressBookEntry) => {
        const response = await fetchMembers(group);
        if (response === undefined) return;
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
        // No one left out: no toast, the chips that appear say it to the eye.
        // Assistive technologies, which would have read a toast out, are told.
        if (withoutAddress.length === 0 && notListed === 0) {
            announce(notices.join(" "));
            return;
        }
        addToast(
            <ToasterItem type="warning">
                <span>{notices.join(" ")}</span>
            </ToasterItem>
        );
    };

    /** Gives up adding the members of a pending group. */
    const cancel = (groupId: string) => controllersRef.current.get(groupId)?.abort();

    // The field going away, with its composer say, takes no member anymore.
    useEffect(() => {
        const controllers = controllersRef.current;
        return () => controllers.forEach((controller) => controller.abort());
    }, []);

    return { pick, pending, cancel, announcement };
};
