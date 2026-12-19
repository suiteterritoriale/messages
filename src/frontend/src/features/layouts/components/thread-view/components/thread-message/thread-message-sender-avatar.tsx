import { Correspondent } from "@/features/api/gen";
import { ContactAvatar } from "@/features/ui/components/contact-avatar";
import { useAddressBookContact } from "@/features/ui/components/contact-chip/use-address-book-contact";
import MailHelper from "@/features/utils/mail-helper";

type ThreadMessageSenderAvatarProps = {
    sender: Pick<Correspondent, "name" | "email">;
    // Whether the address book of the user is looked up for the photo of the
    // sender.
    withPhoto: boolean;
};

/**
 * The avatar of the sender of a message, with the photo of their contact if
 * the address book of the user holds one. The address book is looked up once
 * an address, whatever the number of messages of the thread.
 */
export const ThreadMessageSenderAvatar = ({ sender, withPhoto }: ThreadMessageSenderAvatarProps) => {
    const addressBook = useAddressBookContact(sender.email, withPhoto);

    return (
        <ContactAvatar
            fullName={MailHelper.displayName(sender.name) || sender.email}
            photoUrl={addressBook.entry?.photo_url}
        />
    );
};
