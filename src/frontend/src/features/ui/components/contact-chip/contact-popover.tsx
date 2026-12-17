import { Correspondent } from "@/features/api/gen";
import { Button, IconSize, IconType, Spinner } from "@gouvfr-lasuite/ui-components";
import { Icon } from "@/features/ui/components/icon";
import { ContactAvatar } from "@/features/ui/components/contact-avatar";
import { Popover, PopoverProps } from "react-aria-components";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import clsx from "clsx";
import { handle } from "@/features/utils/errors";
import MailHelper from "@/features/utils/mail-helper";
import { useConfig } from "@/features/providers/config";
import { useAuth } from "@/features/auth";
import { AddressBookContactForm } from "./address-book-contact-form";
import { useAddressBookContact, type AddressBookContact } from "./use-address-book-contact";
import type { ContactChipDeliveryStatus, ContactChipDeliveryAction } from "./index";

type ContactPopoverProps = PopoverProps & {
    contact: Pick<Correspondent, "name" | "email">;
    senderUserName?: string | null;
    deliveryStatus?: ContactChipDeliveryStatus;
    deliveryActions?: ContactChipDeliveryAction[];
    // An address the caller knows as the user's, such as the mailbox they
    // read, not to be added to their own contacts.
    isUser?: boolean;
    // A sender whose address the message may have forged: what the address
    // book holds for it would vouch for them.
    isUntrustedSender?: boolean;
};

type StatusVariant = 'error' | 'warning' | 'neutral';

const getStatusConfig = (
    status: ContactChipDeliveryStatus['status'],
    t: (key: string) => string
): { icon: string; variant: StatusVariant; label: string } | null => {
    switch (status) {
        case 'undelivered':
            return { icon: 'error', variant: 'error', label: t('Delivery failed') };
        case 'delivering':
            return { icon: 'schedule', variant: 'warning', label: t('Delivering') };
        case 'cancelled':
            return { icon: 'cancel', variant: 'neutral', label: t('Delivery cancelled') };
        // Don't show anything for delivered - keep it discreet
        default:
            return null;
    }
};

export const ContactPopover = ({ contact, senderUserName, deliveryStatus, deliveryActions, isUser = false, isUntrustedSender = false, ...popoverProps }: ContactPopoverProps) => (
    <Popover {...popoverProps}>
        {/* Only rendered while open: the address book is not looked up
            for every chip of a thread. */}
        <ContactCard
            contact={contact}
            senderUserName={senderUserName}
            deliveryStatus={deliveryStatus}
            deliveryActions={deliveryActions}
            isUser={isUser}
            isUntrustedSender={isUntrustedSender}
        />
    </Popover>
);

type ContactCardProps = Omit<ContactPopoverProps, keyof PopoverProps>;

const ContactCard = ({ contact, senderUserName, deliveryStatus, deliveryActions, isUser = false, isUntrustedSender = false }: ContactCardProps) => {
    const { t } = useTranslation();
    const [copied, setCopied] = useState(false);
    const [isAdding, setIsAdding] = useState(false);
    const { user } = useAuth();
    // Whatever chip it is opened from: Contacts refuses to add the address
    // of the user's account to their own contacts.
    const isOwnAddress = isUser || (!!user?.email && MailHelper.isSameAddress(contact.email, user.email));
    const addressBook = useAddressBookContact(contact.email, !isOwnAddress && !isUntrustedSender);
    const timeoutRef = useRef<NodeJS.Timeout | null>(null);

    const handleCopy = async (event: React.MouseEvent<HTMLButtonElement>) => {
        event.preventDefault();
        event.stopPropagation();
        try {
            await navigator.clipboard.writeText(contact.email);
            setCopied(true);
            timeoutRef.current = setTimeout(() => setCopied(false), 1000);
        } catch (error) {
            handle(new Error('Failed to copy email.'), { extra: { error } });
        }
    };

    // Cleanup timeout on unmount
    useEffect(() => () => {
        if (timeoutRef.current) {
            clearTimeout(timeoutRef.current);
        }
    }, []);

    const statusConfig = deliveryStatus ? getStatusConfig(deliveryStatus.status, t) : null;
    const showDeliverySection = statusConfig !== null;

    // The name the user gave in their address book, else the one the mailbox
    // knows the address by.
    const name = addressBook.entry?.name || MailHelper.displayName(contact.name);
    const avatar = <ContactAvatar fullName={name || contact.email} photoUrl={addressBook.entry?.photo_url} size="large" />;
    const email = (
        <button type="button" className="contact-popover__identity-email" onClick={handleCopy}>
            <span>{contact.email}</span>
            <Icon name={copied ? 'check' : 'copy'} className="contact-popover__copy-icon" type={IconType.OUTLINED} size={IconSize.SMALL} />
        </button>
    );

    return (
        <div className="contact-popover">
            {isAdding && addressBook.entry === null ? (
                // The name to add the address under, edited in place.
                <AddressBookContactForm
                    contact={contact}
                    avatar={avatar}
                    email={email}
                    onClose={() => setIsAdding(false)}
                />
            ) : (
                <div className="contact-popover__identity">
                    {avatar}
                    <div className="contact-popover__identity-info">
                        <p title={name || contact.email}>
                            <strong className="contact-popover__identity-name">{name || MailHelper.splitEmail(contact.email)?.[0] || contact.email}</strong>
                        </p>
                        {email}
                    </div>
                    <AddressBookActions addressBook={addressBook} onAdd={() => setIsAdding(true)} />
                </div>
            )}
            {addressBook.entry && <ContactCardLink contactId={addressBook.entry.id} />}
            {senderUserName && (
                <div className="contact-popover__sender-user">
                    <Icon name="person" type={IconType.FILLED} size={IconSize.SMALL} className="contact-popover__sender-user-icon" />
                    <span>{t('Sent by {{name}}', { name: senderUserName })}</span>
                </div>
            )}
            {showDeliverySection && statusConfig && (
                <div className="contact-popover__delivery">
                    <div className="contact-popover__delivery-row">
                        <div className="contact-popover__delivery-info">
                            <Icon
                                name={statusConfig.icon}
                                type={IconType.OUTLINED}
                                size={IconSize.SMALL}
                                className={clsx("contact-popover__delivery-icon", `contact-popover__delivery-icon--${statusConfig.variant}`)}
                            />
                            <span className="contact-popover__delivery-label">{statusConfig.label}</span>
                        </div>
                        {deliveryActions && deliveryActions.length > 0 && (
                        <div className="contact-popover__delivery-actions">
                            {deliveryActions.map((action, index) => (
                                <Button
                                    key={index}
                                    size="nano"
                                    color="neutral"
                                    variant="secondary"
                                    onClick={action.onClick}
                                >
                                    {action.label}
                                </Button>
                            ))}
                        </div>
                        )}
                    </div>
                    {deliveryStatus?.message && (
                        <details className="contact-chip__delivery-logs">
                            <summary>{t('Show logs')}</summary>
                            <pre>{deliveryStatus.message}</pre>
                        </details>
                    )}
                </div>
            )}
        </div>
    );
};

type AddressBookActionsProps = {
    addressBook: AddressBookContact;
    onAdd: () => void;
};

/**
 * Whether the address book of the user holds the address, once it is known:
 * if not, the user can add it.
 */
const AddressBookActions = ({ addressBook, onAdd }: AddressBookActionsProps) => {
    const { t } = useTranslation();

    if (addressBook.isLoading) {
        // In the room of the action, so that nothing moves once it is known.
        return (
            <span className="contact-popover__identity-actions contact-popover__identity-actions--pending" role="img" aria-label={t("Loading…")}>
                <Spinner size="sm" />
            </span>
        );
    }
    const { entry } = addressBook;
    if (entry === undefined) return null;

    return (
        <div className="contact-popover__identity-actions">
            {entry === null && (
                <Button
                    size="small"
                    color="neutral"
                    variant="tertiary"
                    aria-label={t("Add to contacts")}
                    title={t("Add to contacts")}
                    icon={<Icon name="person_add" type={IconType.OUTLINED} size={IconSize.SMALL} />}
                    onClick={onAdd}
                />
            )}
            {entry && (
                <span className="contact-popover__in-contacts" title={t("In your contacts")} aria-label={t("In your contacts")} role="img">
                    <Icon name="how_to_reg" type={IconType.OUTLINED} size={IconSize.SMALL} />
                </span>
            )}
        </div>
    );
};

/**
 * The full card of a contact in Contacts, where it is edited.
 */
const ContactCardLink = ({ contactId }: { contactId: string }) => {
    const { t } = useTranslation();
    const { CONTACTS_FRONTEND_URL } = useConfig();

    if (!CONTACTS_FRONTEND_URL) return null;

    return (
        // The system browser, from the mobile app too.
        <Button
            className="contact-popover__contact-card-link"
            size="small"
            color="neutral"
            variant="secondary"
            fullWidth
            href={`${CONTACTS_FRONTEND_URL.replace(/\/+$/, "")}/contacts/${encodeURIComponent(contactId)}`}
            target="_blank"
            rel="noopener noreferrer"
            icon={<Icon name="open_in_new" type={IconType.OUTLINED} size={IconSize.SMALL} />}
        >
            {t("View contact card")}
        </Button>
    );
};
