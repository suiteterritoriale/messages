import { useRef, useState } from "react";

/**
 * The text of a live region, and what tells it a message.
 *
 * A live region only tells a change of its text: the same message twice in a
 * row gets a trailing no-break space every other time, so that it is told
 * again.
 */
export const useLiveAnnouncement = () => {
    const [announcement, setAnnouncement] = useState("");
    const announcedTwiceRef = useRef(false);

    const announce = (message: string) => {
        announcedTwiceRef.current = !announcedTwiceRef.current;
        setAnnouncement(message + (announcedTwiceRef.current ? "\u00a0" : ""));
    };

    return [announcement, announce] as const;
};
