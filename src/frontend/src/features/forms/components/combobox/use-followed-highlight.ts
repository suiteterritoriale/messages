import { useLayoutEffect, useRef } from "react";
import { Option } from "@gouvfr-lasuite/ui-components";
import { optionValue } from "./values";

type UseFollowedHighlightParams = {
    /** The options of the menu, in the order downshift numbers them. */
    menuItems: Option[],
    inputValue: string,
    isOpen: boolean,
    highlightedIndex: number,
    setHighlightedIndex: (index: number) => void,
};

/**
 * Keeps the highlight on its option while the others change without the user
 * typing, such as when a server answers late. Downshift highlights a
 * position: Enter or Tab would pick the option that took it, not the one the
 * user saw highlighted. Nothing is highlighted once that option is gone,
 * unless the user took it out: the next one is then, as they expect.
 *
 * Typing starts over from the first option, as downshift does.
 */
export const useFollowedHighlight = ({ menuItems, inputValue, isOpen, highlightedIndex, setHighlightedIndex }: UseFollowedHighlightParams) => {
    const followedRef = useRef<{ value: string, index: number, inputValue: string } | null>(null);
    const takenOutRef = useRef<string | null>(null);

    /** Tells that the user acted on `option`, which may take it out. */
    const letGo = (option: Option) => {
        takenOutRef.current = optionValue(option);
    };

    // Not a plain effect: a key could be pressed before it runs.
    useLayoutEffect(() => {
        const highlighted = isOpen ? menuItems[highlightedIndex] : undefined;
        const value = highlighted && optionValue(highlighted);
        const followed = followedRef.current;
        if (followed?.inputValue !== inputValue) takenOutRef.current = null;
        const isReplaced = isOpen && followed !== null
            && followed.inputValue === inputValue
            && followed.index === highlightedIndex
            && followed.value !== value;
        if (isReplaced) {
            const index = menuItems.findIndex((item) => optionValue(item) === followed.value);
            if (index !== -1 || takenOutRef.current !== followed.value) {
                followedRef.current = index === -1 ? null : { ...followed, index };
                setHighlightedIndex(index);
                return;
            }
            takenOutRef.current = null;
        }
        followedRef.current = value === undefined ? null : { value, index: highlightedIndex, inputValue };
    }, [menuItems, inputValue, isOpen, highlightedIndex, setHighlightedIndex]);

    return { letGo };
};
