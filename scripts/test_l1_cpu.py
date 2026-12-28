import copy
import unittest
import l1_cpu as cpu


def process(host, load, index):
    end = "\nOK (1 test)"
    if host == "api":
        rows = " ".join(f"{n},OK,100,{100 if n else 130},76,4,4,1000,1100,-1,1.2.2.1" for n in range(11))
        header = f"INSTRUMENTATION_STATUS: sdkPerf=L1 {load} {index} true 30 OK "
        clocks = ",".join(map(str, [20] + list(range(10, 21))))
        return header + rows + "\nINSTRUMENTATION_STATUS: sdkCpuUs=" + clocks + end
    stages = "20,10," * 4 + "46,10," + "20,10," * 3 + "40,20,20,10,20,10,"
    rows = " ".join(f"{n}," + stages + "3,4,2,1.2.2.1" for n in range(11))
    return f"INSTRUMENTATION_STATUS: quickCpuUs={load} {index} true " + rows + end


def matrix():
    data = []
    for host, parse, digit in (("api", cpu.parse_api, "1"), ("stages", cpu.parse_stages, "2")):
        groups = {f"L1/{load}/{i}": parse(process(host, load, i), "L1", load, i)
                  for load, i in cpu.sdk.loads()}
        for model in cpu.MODELS:
            data.append(dict(version=host, model=model, hashes=[digit * 64, "a" * 64], groups=copy.deepcopy(groups)))
    return data


class CpuTest(unittest.TestCase):
    def test_pairing_and_positions(self):
        records = matrix()
        cpu.validate(records)
        data = {(p, s): v for p, s, v in cpu.summarize(records[0], "idle")}
        self.assertEqual([(30, 20)] * 10, data["first", "factory"])
        self.assertEqual([(100, 10)] * 10, data["first", "api"])
        self.assertEqual((100, 15), data["early", "api"][4])
        self.assertEqual((100, 16), data["late", "api"][0])
        self.assertEqual(100, len(data["warm", "api"]))
        self.assertEqual("50/95", cpu.distribution(list(range(1, 101))))
        self.assertEqual((20, 10), cpu.pairs(records[-1]["groups"]["L1/busy/1"], "stages", 0)["project"])
        groups = [records[0]["groups"][f"L1/idle/{i}"] for i in range(10)]
        self.assertEqual([(0, 5, -5)] * 10, cpu.paired_changes(groups, "api", "api"))
        groups[0]["calls"][10][1] += 1000
        # The late gaps are 84, 83, 82, 81, 1080. Their median is 83, versus 87 early.
        self.assertEqual((0, 5, -4), cpu.paired_changes(groups, "api", "api")[0])

    def test_reject_duplicate_tag_negative_cpu_or_wrong_position(self):
        for host, parse in (("api", cpu.parse_api), ("stages", cpu.parse_stages)):
            text = process(host, "idle", 0)
            for invalid in (text + "\n" + text, text.replace("20,10,", "-1,10,"),
                            text.replace(" 0,", " 1,"), text.replace("OK (1 test)", "")):
                self.assertRaises(ValueError, parse, invalid, "L1", "idle", 0)

    def test_reject_incomplete_matrix_and_mixed_build(self):
        records = matrix()
        self.assertRaises(ValueError, cpu.validate, records[:-1])
        for change in (lambda r: r["hashes"].reverse(), lambda r: r["groups"].pop("L1/busy/3"),
                       lambda r: r["groups"]["L1/idle/5"].update(valid=False),
                       lambda r: r["groups"]["L1/busy/3"]["calls"].pop()):
            modified = copy.deepcopy(records)
            change(modified[1])
            self.assertRaises(ValueError, cpu.validate, modified)

    def test_worker_wall_times_overlap_and_rounding_is_bounded(self):
        row = matrix()[-1]["groups"]["L1/idle/0"]["calls"][0]
        self.assertEqual((23, 44), cpu.worker_ends(row))
        row[8] += 2
        self.assertEqual((23, 44), cpu.worker_ends(row))
        row[8] += 1
        self.assertRaises(ValueError, cpu.worker_ends, row)
        row[8] = 46
        row[20] += 1
        self.assertRaises(ValueError, cpu.worker_ends, row)
