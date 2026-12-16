import { AppLayout } from "@/features/layouts/components/main/layout";
import { SKIP_LINK_TARGET_ID } from "@/features/ui/components/skip-link";
import { Breadcrumbs } from "@/features/ui/components/breadcrumbs";
import { Link, useNavigate } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";
import { AdminMailDomainProvider, useAdminMailDomain } from "@/features/providers/admin-maildomain";
import useAbility, { Abilities } from "@/hooks/use-ability";
import { FEATURE_KEYS, useFeatureFlag } from "@/hooks/use-feature";
import { useDocumentTitle } from "@/hooks/use-document-title";
import { ErrorPage } from "@/features/ui/components/error-page";
import { Toaster } from "@/features/ui/components/toaster";
import { Badge, IconSize, IconType, useResponsive } from "@gouvfr-lasuite/ui-components";
import { Icon } from "@/features/ui/components/icon";
import { useTheme } from "@/features/providers/theme";
import { LayoutProvider } from "@/features/layouts/components/layout-context";
import { FailedImportsBadge, ImportsTabLabel } from "@/features/layouts/components/admin/imports-view/imports-tab-label";
import { useImportsStats } from "@/features/layouts/components/admin/imports-view/use-imports-stats";
import { AdminTabsMenu } from "@/features/layouts/components/admin/admin-tabs-menu";

type AdminTab = {
  id: string;
  label: string;
  /** The label in the tab bar, when it says more than the text. */
  content?: React.ReactNode;
  /** Under the label in the mobile menu. */
  subText?: string;
  to:
    | "/domain/$maildomainId"
    | "/domain/$maildomainId/dns"
    | "/domain/$maildomainId/signatures"
    | "/domain/$maildomainId/imports"
    | "/domain/$maildomainId/refused-recipients";
  icon: string;
};

type AdminLayoutProps = {
  children: React.ReactNode;
  currentTab?: string;
  actions?: React.ReactNode;
};

function AdminLayoutContent({
  children,
  currentTab,
  actions
}: AdminLayoutProps) {
  const { t } = useTranslation();
  const { selectedMailDomain } = useAdminMailDomain();
  const canViewDomainAdmin = useAbility(Abilities.CAN_VIEW_DOMAIN_ADMIN);
  const canImport = useAbility(Abilities.CAN_IMPORT_MAILDOMAIN_MESSAGES, selectedMailDomain);
  const isRefusedRecipientsEnabled = useFeatureFlag(FEATURE_KEYS.MAILDOMAIN_REFUSED_RECIPIENTS);
  const navigate = useNavigate();
  const { isMobile } = useResponsive();
  // The Imports tab label fetches them itself; the mobile menu needs them as text.
  const importsStats = useImportsStats(selectedMailDomain?.id ?? "", canImport && isMobile);
  const tabLabels: Record<string, string> = {
    addresses: t("Addresses"),
    dns: t("DNS"),
    signatures: t("Signatures"),
    imports: t("Imports"),
    "refused-recipients": t("Refused recipients"),
  };
  const domainName = selectedMailDomain?.name || selectedMailDomain?.id;

  // The domain only exists inside `AdminMailDomainProvider`, so the title of
  // every admin route is set here rather than in the routes themselves.
  useDocumentTitle(
    domainName ?? t("Maildomains management"),
    domainName && currentTab && tabLabels[currentTab]
  );

  // Build breadcrumb items
  const breadcrumbItems = [
    {
      content: (
        <Link to="/" className="c__breadcrumbs__button" title={t("Back to your inbox")}>
          <span className="c__breadcrumbs__avatar">
            <Icon name="mail" type={IconType.OUTLINED} size={IconSize.MEDIUM} />
          </span>
        </Link>
      )
    },
    {
      content: (
        <Link to="/domain" className="c__breadcrumbs__button">
          {t("Maildomains management")}
        </Link>
      )
    }
  ];

  if (selectedMailDomain) {
    breadcrumbItems.push({
      content: (
        <Link to="/domain/$maildomainId" params={{ maildomainId: selectedMailDomain.id }} className="c__breadcrumbs__button">
          {selectedMailDomain.name || selectedMailDomain.id}
        </Link>
      )
    });

    // Add current page to breadcrumbs if not on main addresses page
    if (currentTab && currentTab !== "addresses") {
      breadcrumbItems.push({
        content: (
          <span className="c__breadcrumbs__button active">
            {tabLabels[currentTab]}
          </span>
        )
      });
    }
  }

  const importsSubText = [
    importsStats.inProgress > 0 ? importsStats.inProgressLabel : null,
    importsStats.failed > 0 ? importsStats.failedLabel : null,
  ].filter((text) => text !== null).join(", ") || undefined;

  // Build tabs if we're in a domain
  const tabs: AdminTab[] = selectedMailDomain ? [
      {
          id: "addresses",
          label: tabLabels.addresses,
          content: <div>{tabLabels.addresses} <Badge type="neutral">{selectedMailDomain.mailbox_count}</Badge></div>,
          subText: t("{{count}} addresses", { count: Number(selectedMailDomain.mailbox_count) }),
          to: "/domain/$maildomainId" as const,
          icon: "inbox"
      },
    { id: "dns", label: tabLabels.dns, to: "/domain/$maildomainId/dns" as const, icon: "dns" },
    { id: "signatures", label: tabLabels.signatures, to: "/domain/$maildomainId/signatures" as const, icon: "drive_file_rename_outline" },
    ...(canImport ? [{
        id: "imports",
        label: tabLabels.imports,
        content: <ImportsTabLabel maildomainId={selectedMailDomain.id} />,
        subText: importsSubText,
        to: "/domain/$maildomainId/imports" as const,
        icon: "move_to_inbox",
    }] : []),
    ...(isRefusedRecipientsEnabled ? [{
        id: "refused-recipients",
        label: tabLabels["refused-recipients"],
        to: "/domain/$maildomainId/refused-recipients" as const,
        icon: "unsubscribe",
    }] : []),
  ] : [];
  const menuItems = tabs.map((tab) => ({
    id: tab.id,
    label: tab.label,
    subText: tab.subText,
    icon: tab.icon,
    isCurrent: currentTab === tab.id,
    onSelect: () => navigate({ to: tab.to, params: { maildomainId: selectedMailDomain!.id } }),
  }));

  if (!canViewDomainAdmin) {
    return <ErrorPage statusCode={403} />;
  }

  return (
    <div id={SKIP_LINK_TARGET_ID} className="admin-page">
      <div className="admin-page__header">
        <div className="admin-page__breadcrumbs">
          <Breadcrumbs items={breadcrumbItems} />
        </div>

        {actions && (
          <div className="admin-page__actions">
            {actions}
          </div>
        )}
      </div>
      <section className="admin-page__body">
        {tabs.length > 0 && (isMobile ? (
          <AdminTabsMenu
            items={menuItems}
            adornment={importsStats.failed > 0 && (
              <FailedImportsBadge count={importsStats.failed} label={importsStats.failedLabel} />
            )}
          />
        ) : (
          <div className="admin-page__tabs">
            {tabs.map((tab) => (
              <Link
                key={tab.id}
                to={tab.to}
                params={{ maildomainId: selectedMailDomain!.id }}
                className={`admin-page__tab ${currentTab === tab.id ? "admin-page__tab--active" : ""}`}
              >
                {tab.icon && <Icon name={tab.icon} type={IconType.OUTLINED} size={IconSize.MEDIUM} />}
                {tab.content ?? tab.label}
              </Link>
            ))}
          </div>
        ))}

        <div className="admin-page__content">
          {children}
        </div>
      </section>
    </div>
  );
}

export function AdminLayout(props: AdminLayoutProps) {
  const { theme, variant } = useTheme();
  const { t } = useTranslation();

  return (
    <LayoutProvider>
      <AppLayout
        isLeftPanelOpen={false}
        setIsLeftPanelOpen={() => { }}
        leftPanelContent={null}
        hideSearch
        hideLeftPanelOnDesktop={true}
        icon={<Link to="/"><img src={`/images/${theme}/app-logo-${variant}.svg`} alt={t("logo")} height={40} /></Link>}
      >
        <AdminMailDomainProvider>
          <AdminLayoutContent {...props} />
          <Toaster />
        </AdminMailDomainProvider>
      </AppLayout>
    </LayoutProvider>
  );
}
