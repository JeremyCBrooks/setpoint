"""Hosted suites and their neighbours in the sample catalog: each label belongs to one product."""
import unittest

import setpoint as sa
from .test_rules import NOW, days_ago, finding, shipped

FAMILY = ["Microsoft 365", "Microsoft Office", "Exchange Server", "SharePoint", "Azure", "Entra", "Windows",
          "Microsoft (other products)", "GitHub", "GitHub Enterprise Server", "GitLab", "Mimecast", "Veeam Backup",
          "Jenkins", "Cisco (other products)"]


def setUpModule():
    unittest.enterModuleContext(sa.clock_set(NOW))


class Labels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.conf = shipped(FAMILY)

    def owners(self, vendor, label):
        """({confirmed product names}, {possible product names}) for one affected-product label."""
        found = list(sa.product_evidence(finding(pairs=[(vendor, label)]), self.conf["products"]))
        return ({p["name"] for p, _, _, status in found if status == "confirmed"},
                {p["name"] for p, _, _, status in found if status != "confirmed"})

    def test_hosted_suite_labels_belong_to_microsoft_365_alone(self):
        for label in ("Microsoft 365 Copilot", "Microsoft 365 Admin Center", "M365 Copilot for Desktop",
                      "Microsoft Teams for Desktop", "OneDrive for Windows", "Microsoft Exchange Online",
                      "Microsoft SharePoint Online", "Microsoft Purview eDiscovery"):
            with self.subTest(label=label):
                self.assertEqual(self.owners("Microsoft", label), ({"Microsoft 365"}, set()))

    def test_desktop_apps_and_servers_keep_their_own_product(self):
        cases = {"Microsoft 365 Apps for Enterprise for 64-bit Systems": "Microsoft Office",
                 "Microsoft Office 365 for Mac": "Microsoft Office",
                 "Microsoft Office 2019, Microsoft 365 Apps for Enterprise, Microsoft Office LTSC 2021": "Microsoft Office",
                 "Microsoft 365 Word Copilot": "Microsoft Office",
                 "Microsoft Exchange Server 2019 Cumulative Update 15": "Exchange Server",
                 "Microsoft SharePoint Server Subscription Edition": "SharePoint",
                 "Microsoft Dynamics 365 (on-premises) version 9.1": "Microsoft (other products)",
                 "Microsoft Copilot Studio": "Microsoft (other products)"}
        for label, owner in cases.items():
            with self.subTest(label=label):
                self.assertEqual(self.owners("Microsoft", label), ({owner}, set()))

    def test_azure_components_stay_under_the_one_azure_product(self):
        for label in ("Azure App Service for Linux", "Azure Web Apps", "Azure API Management (APIM)",
                      "Azure Storage", "Azure Storage Explorer", "Azure Key Vault"):
            with self.subTest(label=label):
                self.assertEqual(self.owners("Microsoft", label), ({"Azure"}, set()))

    def test_another_vendors_product_naming_the_suite_is_not_the_suite(self):
        self.assertEqual(self.owners("Veeam", "Backup for Microsoft 365"), ({"Veeam Backup"}, set()))
        self.assertEqual(self.owners("Cisco", "Cisco Webex Teams"), ({"Cisco (other products)"}, set()))

    def test_github_service_tools_and_self_hosted_server_are_separate(self):
        cases = {("GitHub", "GitHub Desktop"): "GitHub",
                 ("GitHub, Inc.", "Copilot"): "GitHub",
                 ("GitHub", "GitHub Enterprise Cloud"): "GitHub",
                 ("Microsoft", "GitHub Copilot Chat"): "GitHub",
                 ("Microsoft", "GitHub Copilot CLI for Windows"): "GitHub",
                 ("Microsoft", "GitHub Copilot Plugin for JetBrains IDEs"): "GitHub",
                 ("GitHub", "GitHub Enterprise Server"): "GitHub Enterprise Server",
                 ("GitHub", "Enterprise Server"): "GitHub Enterprise Server",
                 ("GitHub", "GitHub Enterprise < 2.8.7"): "GitHub Enterprise Server",
                 ("Microsoft", "GitHub Repo: Zero Shot scFoundation"): "Microsoft (other products)",
                                  ("GitLab", "GitLab CE/EE"): "GitLab",
                 ("Jenkins Project", "Jenkins GitHub Plugin"): "Jenkins"}
        for (vendor, label), owner in cases.items():
            with self.subTest(vendor=vendor, label=label):
                self.assertEqual(self.owners(vendor, label), ({owner}, set()))

    def test_third_party_action_is_only_a_possible_github_match(self):
        for vendor, label in (("tj-actions", "changed-files GitHub Action"), ("reviewdog", "action-setup GitHub Action"),
                              ("Example", "Deploy helper for GitHub Actions")):
            with self.subTest(label=label):
                self.assertEqual(self.owners(vendor, label), (set(), {"GitHub"}))
        self.assertEqual(self.owners("Example", "GitHub mirror tool"), (set(), set()))
        # A distribution package that merely has the word in its name belongs to no one here.
        self.assertEqual(self.owners("Microsoft", "azl4 golang-github-jwt-4 4.2.0-14.azl4 on Azure Linux 4.0"), (set(), set()))

    def test_mimecast_matches_by_vendor(self):
        self.assertEqual(self.owners("Mimecast", "Mimecast for Outlook"), ({"Mimecast"}, set()))
        self.assertEqual(self.owners("Mimecast Services Limited", "Synchronization Engine"), ({"Mimecast"}, set()))
        self.assertEqual(self.owners("Example", "Connector for Mimecast"), (set(), set()))


class OracleAutonomous(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.conf = shipped()

    def alerts(self, vendor, label, exploited=True):
        row = finding(pairs=[(vendor, label)], cvss=9.1,
                      exploited_sources=["cisa-kev"] if exploited else [],
                      exploited_at=days_ago(1) if exploited else None)
        return [(a["tier"], a["stack"]) for a in sa.apply_rules({row["id"]: row}, self.conf)]

    def test_managed_database_uses_cloud_policy_across_publisher_names(self):
        for vendor, label in (("Oracle", "Oracle Autonomous Database Serverless"),
                              ("Oracle Corporation", "Autonomous Database"),
                              ("Oracle", "Oracle Autonomous AI Database on Azure"),
                              ("Oracle", "Oracle Autonomous AI Database in Oracle AI Database@Azure")):
            with self.subTest(label=label):
                self.assertEqual(self.alerts(vendor, label, exploited=False), [])
                self.assertEqual(self.alerts(vendor, label), [("act_now", ["Oracle Autonomous Database on Azure"])])

    def test_azure_family_alone_needs_verification(self):
        for label in ("Oracle Database@Azure", "Oracle AI Database@Azure"):
            self.assertEqual(self.alerts("Oracle", label), [("verify", ["Oracle Autonomous Database on Azure"])])

    def test_unrelated_products_do_not_inherit_the_cloud_subscription(self):
        for label in ("Oracle Database Server", "Oracle Autonomous Health Framework", "MySQL Server",
                      "Oracle Autonomous Database on AWS", "Oracle Autonomous Database Dedicated",
                      "Oracle Autonomous Database Serverless Docker Image", "Oracle Base Database Service"):
            with self.subTest(label=label):
                self.assertEqual(self.alerts("Oracle", label), [])
        self.assertEqual(self.alerts("Example", "Oracle Autonomous Database"), [])


class Decisions(unittest.TestCase):
    """What the sample rules do with these products."""
    @classmethod
    def setUpClass(cls):
        cls.conf = shipped(FAMILY)

    def alerts(self, **facts):
        found = finding(**facts)
        return [(a["tier"], a["stack"]) for a in sa.apply_rules({found["id"]: found}, self.conf)]

    def test_hosted_service_alerts_when_exploited_but_not_on_disclosure_alone(self):
        for vendor, label, product in (("Microsoft", "Microsoft Exchange Online", "Microsoft 365"),
                                       ("GitHub", "GitHub Desktop", "GitHub")):
            with self.subTest(product=product):
                self.assertEqual(self.alerts(pairs=[(vendor, label)], cvss=9.8), [])
                self.assertEqual(self.alerts(pairs=[(vendor, label)], cvss=9.8, exploited_sources=["cisa-kev"],
                                             exploited_at=days_ago(1)), [("act_now", [product])])

    def test_teams_sdk_is_an_installed_package_even_when_the_label_names_teams_twice(self):
        for label in ("Microsoft Teams SDK", "Microsoft Teams SDK on Microsoft.Teams.Apps (NuGet)",
                      "Microsoft Teams SDK on @microsoft/teams (NPM)"):
            with self.subTest(label=label):
                pairs = [("Microsoft", label)]
                self.assertEqual(self.alerts(pairs=pairs, cvss=9.1), [("patch_soon", ["Microsoft (other products)"])])
                self.assertEqual(self.alerts(pairs=pairs, exploited_sources=["cisa-kev"], exploited_at=days_ago(1)),
                                 [("act_now", ["Microsoft (other products)"])])

    def test_exploited_third_party_action_asks_for_verification(self):
        pair = [("tj-actions", "changed-files GitHub Action")]
        self.assertEqual(self.alerts(pairs=pair, cvss=9.8), [])
        self.assertEqual(self.alerts(pairs=pair, exploited_sources=["cisa-kev"], exploited_at=days_ago(1)),
                         [("verify", ["GitHub"])])

    def test_installed_mimecast_software_alerts_on_a_critical_disclosure(self):
        self.assertEqual(self.alerts(pairs=[("Mimecast", "Mimecast for Outlook")], cvss=9.8),
                         [("patch_soon", ["Mimecast"])])
        self.assertEqual(self.alerts(pairs=[("Mimecast", "Mimecast for Outlook")], cvss=6.5), [])

    def test_online_service_flaw_no_longer_alerts_as_the_on_premises_server(self):
        conf = shipped(["Exchange Server", "SharePoint"])
        for label in ("Microsoft Exchange Online", "Microsoft SharePoint Online"):
            found = finding(pairs=[("Microsoft", label)], cvss=9.8)
            self.assertEqual(sa.apply_rules({found["id"]: found}, conf), [])


if __name__ == "__main__":
    unittest.main()
