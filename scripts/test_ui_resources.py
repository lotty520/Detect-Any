"""Validate the public localization boundary and Android format arguments."""
import re
import unittest
import xml.etree.ElementTree as ET

from check_public_docs import ROOT, SDK_SIMPLIFIED_CHINESE, SIMPLIFIED_CHINESE, _translation


class UiResourcesTest(unittest.TestCase):
    def test_localized_docs_and_exact_language_links(self):
        label = "\u7b80\u4f53\u4e2d\u6587"
        for path, target in [("README.md", "README.zh-CN.md"), ("site/detection.md", "detection.zh-CN.md")]:
            link = f"**English** | [{label}]({target})"
            self.assertTrue(_translation(path, link))
            self.assertTrue(_translation(path.replace(".md", ".zh-CN.md"), label))
            self.assertFalse(_translation(path, link + label))
            self.assertFalse(_translation(path, link.replace(target, "other.md")))
            self.assertFalse(_translation("site/index.md", link))
        self.assertFalse(_translation("site/other.zh-CN.md", label))

    def test_only_localized_values_allow_han(self):
        value = "\u626b\u63cf"
        line = f'<string name="tab_scan">{value}</string>'
        self.assertTrue(_translation(SIMPLIFIED_CHINESE, line))
        self.assertTrue(_translation(SDK_SIMPLIFIED_CHINESE, line))
        self.assertFalse(_translation("app/src/sdkScan/res/values/strings.xml", line))
        self.assertTrue(_translation(SIMPLIFIED_CHINESE, f'<item quantity="other">{value}</item>'))
        for path in ["app/src/main/res/values/strings.xml", "README.md", "src/View.kt"]:
            self.assertFalse(_translation(path, line))
        for invalid in [f"<!-- {value} -->", f'<string name="{value}">Scan</string>', line + f"<!-- {value} -->"]:
            self.assertFalse(_translation(SIMPLIFIED_CHINESE, invalid))
            self.assertFalse(_translation(SDK_SIMPLIFIED_CHINESE, invalid))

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
        sdk = catalog("app/src/sdkScan/res/values/strings.xml")
        self.assertEqual(sdk, catalog(SDK_SIMPLIFIED_CHINESE))
        for key in sdk:
            self.assertEqual(original[key], sdk[key], key)
        risk_source = ROOT / "feature/report/src/main/kotlin/com/detectany/feature/report/RiskReport.kt"
        codes = re.findall(r'^    (R\d+)\("', risk_source.read_text(), re.M)
        self.assertTrue(codes)
        for code in codes:
            self.assertIn(("string", "risk_" + code.lower()), original)


if __name__ == "__main__":
    unittest.main()
