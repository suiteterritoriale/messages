import { useState } from "react";
import clsx from "clsx";
import { UserAvatar } from "@gouvfr-lasuite/ui-components";

type ContactAvatarProps = {
    fullName: string;
    photoUrl?: string | null;
    size?: "xsmall" | "small" | "medium" | "large";
};

/**
 * The avatar of a contact: their photo, over their initials. The initials
 * show until the photo loads, and stay when it cannot, such as once the URL
 * Contacts signed expires.
 */
export const ContactAvatar = ({ fullName, photoUrl, size = "medium" }: ContactAvatarProps) => {
    // By URL: the one Contacts signs again is tried in turn.
    const [loadedUrl, setLoadedUrl] = useState<string | null>(null);
    const [failedUrl, setFailedUrl] = useState<string | null>(null);
    // A photo known as the avatar shows, such as on a popover opened again,
    // appears at once: only one it waits for fades in, and only once.
    const [fadesIn] = useState(!photoUrl);

    return (
        <span className="contact-avatar">
            <UserAvatar fullName={fullName} size={size} />
            {photoUrl && photoUrl !== failedUrl && (
                <img
                    className={clsx("contact-avatar__photo", {
                        "contact-avatar__photo--fade-in": fadesIn,
                        "contact-avatar__photo--hidden": fadesIn && loadedUrl === null,
                        "contact-avatar__photo--loaded": photoUrl === loadedUrl,
                    })}
                    src={photoUrl}
                    alt=""
                    // The page of Messages showing it is none of the host's business.
                    referrerPolicy="no-referrer"
                    decoding="async"
                    onLoad={() => setLoadedUrl(photoUrl)}
                    onError={() => setFailedUrl(photoUrl)}
                />
            )}
        </span>
    );
};
