"""The names and links a reader takes from the add-on catalogue, as far as they can be held offline.

The validator holds every sourcetype to a row of splunkbase-app-catalog.md and every row to a
`Reference` cell that is not empty. It reads neither the folder name an add-on is given in a heading
nor where a link leads, and both were wrong until 2027-01-02: four folder names were not the ones the
add-ons install under, and five rows cited a host that had stopped serving its pages.

Run: python -m unittest discover -s scripts/tests -p "test_*.py"
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKILLS = ("splunk-data-dictionary-builder", "splunk-enrichment-query-builder", "splunk-sentinel-query-builder")
CATALOGUE = ROOT / "splunk-enrichment-query-builder" / "references" / "splunkbase-app-catalog.md"

# The folder an app is installed in, by its number on Splunkbase: the field `appid` of
# https://splunkbase.splunk.com/api/v1/app/<number>/, read 2027-01-02. To name another add-on in a
# skill, read its number's page and add it here.
FOLDERS = {
    "Splunk_TA_windows": 742, "Splunk_TA_cisco-asa": 1620, "Splunk_TA_flowfix": 1658, "Splunk_TA_aws": 1876,
    "Splunk_TA_paloalto": 2757, "Splunk_TA_microsoft-cloudservices": 3110, "TA-MS-AAD": 3757, "TA-Zscaler_CIM": 3865,
    "DA-ESS-CbDefense": 3905, "SA-GreyNoise": 4113, "cloudflare": 4501, "Splunk_TA_microsoft_sysmon": 5709,
    "Splunk_TA_paloalto_networks": 7523, "TA_pps": 3080, "TA-pps_ondemand": 4327,
}
# The ones Splunkbase lists as archived, read on the same day.
ARCHIVED = {"Splunk_TA_flowfix", "Splunk_TA_paloalto", "TA-MS-AAD", "DA-ESS-CbDefense"}


def documents():
    """{path from the root: text} of every markdown file of the three skills, and the three at the root."""
    paths = [path for skill in SKILLS for path in sorted((ROOT / skill).rglob("*.md"))]
    paths += [ROOT / name for name in ("README.md", "CLAUDE.md", "QUERY_SKILL_PLAN.md")]
    return {path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8") for path in paths}


class AddOnCatalogueTests(unittest.TestCase):
    # A name of the shape Splunk's own rules for an add-on's folder give it, wherever it stands.
    SHAPE = re.compile(r"(?<![\w*-])(?:Splunk_TA_|TA[-_]|SA-|DA-)[A-Za-z0-9][\w-]*")
    # The name in a heading of the catalogue, whatever its shape: `### Cloudflare (`cloudflare`)`.
    HEADING = re.compile(r"(?m)^### [^\n]*\(`([^`\n]+)`")
    # Named here, and not an app of Splunkbase: kj299/Morpheus ships it.
    OWN = {"TA-morpheus-lineage"}

    def test_every_add_on_folder_named_is_the_one_splunkbase_gives(self):
        """REGRESSION: the catalogue gave Cisco ASA, Zscaler and Cloudflare folder names that no app on
        Splunkbase has, and Palo Alto Networks the folder of the archived add-on over the rows of the
        current one. A reader who looks for the add-on by that name concludes it is not installed."""
        headings = self.HEADING.findall(CATALOGUE.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(headings), 5)
        named = [(CATALOGUE.name, name) for name in headings]
        for (path, text) in documents().items():
            named += [(path, name) for name in self.SHAPE.findall(text)]
        self.assertEqual(sorted({(path, name) for (path, name) in named if name not in FOLDERS and name not in self.OWN}), [],
                         "not a folder name read on Splunkbase: see FOLDERS")

        # What a section gives as its add-on, in a heading or on a line that starts "- Add-on:", is the
        # one to look for today. An archived one is named in the text, which says what it is.
        given = [name for text in documents().values() for line in text.split("\n")
                 if line.startswith(("### ", "- Add-on:")) for name in self.SHAPE.findall(line)]
        self.assertGreaterEqual(len(given), 6)
        self.assertEqual(sorted(ARCHIVED.intersection(given)), [], "the archived add-on, given as the one to look for")

    def test_a_link_to_the_host_that_serves_no_page_says_where_the_page_was_read(self):
        """REGRESSION: docs.splunk.com sends every address to the front page of help.splunk.com (read
        2027-01-02), and five rows cited it as the page that names their sourcetype, one of them with a
        word about it. Where no other page names the sourcetype the address stays, and the row says that
        the page is gone and which copy was read."""
        links = [(path, line) for (path, text) in documents().items() for line in text.split("\n")
                 if re.search(r"\]\(https?://docs\.splunk\.com/", line)]
        self.assertGreaterEqual(len(links), 1)
        for (path, line) in links:
            self.assertIn("Internet Archive", line, path)


if __name__ == "__main__":
    unittest.main()
