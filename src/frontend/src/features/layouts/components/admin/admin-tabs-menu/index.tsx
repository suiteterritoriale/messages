import { ReactNode, useState } from "react";
import { Button, DropdownMenu, IconSize, IconType } from "@gouvfr-lasuite/ui-components";
import { ChevronDown } from "@gouvfr-lasuite/ui-components/icons";
import { Icon } from "@/features/ui/components/icon";

export type AdminTabsMenuItem = {
    id: string;
    label: string;
    subText?: string;
    icon: string;
    isCurrent: boolean;
    onSelect: () => void;
};

type AdminTabsMenuProps = {
    items: AdminTabsMenuItem[];
    /** Shown next to the current tab in the trigger, e.g. an alert. */
    adornment?: ReactNode;
};

/**
 * The admin tabs as a menu, for small screens where a tab bar would not fit.
 * The trigger shows the current tab.
 */
export const AdminTabsMenu = ({ items, adornment }: AdminTabsMenuProps) => {
    const [isOpen, setIsOpen] = useState(false);
    const current = items.find((item) => item.isCurrent) ?? items[0];
    const options = items.map((item) => ({
        id: item.id,
        label: item.label,
        subText: item.subText,
        icon: <Icon name={item.icon} type={IconType.OUTLINED} size={IconSize.MEDIUM} className="admin-tabs-menu__icon" />,
        isChecked: item.isCurrent,
        callback: item.onSelect,
    }));

    return (
        <div className="admin-tabs-menu">
            <DropdownMenu isOpen={isOpen} onOpenChange={setIsOpen} options={options}>
                <Button
                    className="admin-tabs-menu__trigger"
                    color="neutral"
                    variant="bordered"
                    fullWidth
                    icon={<ChevronDown size="small" />}
                    iconPosition="right"
                    aria-haspopup="menu"
                    aria-expanded={isOpen}
                    onClick={() => setIsOpen((open) => !open)}
                >
                    <span className="admin-tabs-menu__current">
                        {current && <Icon name={current.icon} type={IconType.OUTLINED} size={IconSize.MEDIUM} />}
                        <span className="admin-tabs-menu__current-label">{current?.label}</span>
                        {adornment}
                    </span>
                </Button>
            </DropdownMenu>
        </div>
    );
};
