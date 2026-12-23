"""Validate the public localization boundary and Android format arguments."""
import re
import unittest
import xml.etree.ElementTree as ET

from check_public_docs import ROOT, SIMPLIFIED_CHINESE, _translation


class UiResourcesTest(unittest.TestCase):
    def test_only_localized_values_allow_han(self):
        value = "\u626b\u63cf"
        line = f'<string name="tab_scan">{value}</string>'
        self.assertTrue(_translation(SIMPLIFIED_CHINESE, line))
        self.assertTrue(_translation(SIMPLIFIED_CHINESE, f'<item quantity="other">{value}</item>'))
        for path in ["app/src/main/res/values/strings.xml", "README.md", "src/View.kt"]:
            self.assertFalse(_translation(path, line))
        for invalid in [f"<!-- {value} -->", f'<string name="{value}">Scan</string>', line + f"<!-- {value} -->"]:
            self.assertFalse(_translation(SIMPLIFIED_CHINESE, invalid))

    def test_locale_has_matching_keys_and_format_arguments(self):
        def catalog(file):
            root = ET.parse(ROOT / file).getroot()
            result = {}
            for node in root:
                key = (node.tag, node.attrib["name"])
                self.assertNotIn(key, result)
                values = [node] if node.tag == "string" else list(node)
                self.assertTrue(values, key)
                for item in values:
                    self.assertTrue((item.text or "").strip(), key)
                    args = sorted(re.findall(r"%\d+\$[ds]", item.text))
                    self.assertEqual(result.setdefault(key, args), args, key)
            return result

        original = catalog("app/src/main/res/values/strings.xml")
        self.assertEqual(original, catalog(SIMPLIFIED_CHINESE))
        risk_source = ROOT / "feature/report/src/main/kotlin/com/detectany/feature/report/RiskReport.kt"
        codes = re.findall(r'^    (R\d+)\("', risk_source.read_text(), re.M)
        self.assertTrue(codes)
        for code in codes:
            self.assertIn(("string", "risk_" + code.lower()), original)


if __name__ == "__main__":
    unittest.main()
