import { useTranslation } from "react-i18next";
import { useMaildomainsImportsStatsRetrieve } from "@/features/api/gen";
import { ADMIN_IMPORTS_POLL_INTERVAL } from "@/hooks/use-imports-poller";

/**
 * How many imports of a domain are in progress and how many failed, with
 * their labels.
 *
 * @param maildomainId The domain whose imports are counted.
 * @param enabled Whether to fetch the counts at all.
 * @returns The counts, 0 until fetched, and their labels.
 */
export const useImportsStats = (maildomainId: string, enabled = true) => {
    const { t } = useTranslation();
    const { data } = useMaildomainsImportsStatsRetrieve(maildomainId, {
        query: {
            enabled: enabled && Boolean(maildomainId),
            // Imports in progress end or fail without the admin doing anything.
            refetchInterval: (query) =>
                (query.state.data?.data.in_progress ?? 0) > 0 ? ADMIN_IMPORTS_POLL_INTERVAL : false,
        },
        // Background status poll: let foreground requests win the wire.
        request: { priority: "low" },
    });
    const inProgress = data?.data.in_progress ?? 0;
    const failed = data?.data.failed ?? 0;

    return {
        inProgress,
        failed,
        inProgressLabel: t("{{count}} imports in progress", { count: inProgress }),
        failedLabel: t("{{count}} failed imports", { count: failed }),
    };
};
