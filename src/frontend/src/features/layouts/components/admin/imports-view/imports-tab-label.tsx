import { useTranslation } from "react-i18next";
import { Badge } from "@gouvfr-lasuite/ui-components";
import { Icon } from "@/features/ui/components/icon";
import { useImportsStats } from "./use-imports-stats";

type FailedImportsBadgeProps = {
    count: number;
    label: string;
};

/** How many imports failed, as an alert. */
export const FailedImportsBadge = ({ count, label }: FailedImportsBadgeProps) => (
    <Badge type="danger" className="admin-imports__failed-badge" title={label}>
        <Icon name="error" size={12} />
        <span aria-hidden="true">{count}</span>
        <span className="c__offscreen">{label}</span>
    </Badge>
);

type ImportsTabLabelProps = {
    maildomainId: string;
};

/** The Imports tab name, with how many imports are in progress and, as an
 * alert, how many failed. */
export const ImportsTabLabel = ({ maildomainId }: ImportsTabLabelProps) => {
    const { t } = useTranslation();
    const { inProgress, failed, inProgressLabel, failedLabel } = useImportsStats(maildomainId);

    return (
        <span className="admin-imports__tab-label">
            {t("Imports")}
            {inProgress > 0 && (
                <Badge type="neutral" title={inProgressLabel}>
                    <span aria-hidden="true">{inProgress}</span>
                    <span className="c__offscreen">{inProgressLabel}</span>
                </Badge>
            )}
            {failed > 0 && <FailedImportsBadge count={failed} label={failedLabel} />}
        </span>
    );
};
