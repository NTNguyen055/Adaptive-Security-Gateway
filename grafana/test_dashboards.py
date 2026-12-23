"""Offline provisioning and navigation checks for both dashboard profiles."""
import json
import unittest
from urllib.parse import urlsplit, parse_qs
from generate import dashboards, events, ROOT


def flatten(page):
    return [p for row in page["panels"] for p in [row, *row.get("panels", [])]]


class Dashboards(unittest.TestCase):
    def test_layout_and_navigation(self):
        for enabled in ([], ["health", "website", "events"]):
            docs = list(dashboards(enabled))
            pages = {d["uid"]: d for _, d in docs}
            self.assertEqual(set(pages), events.UIDS)
            for (_, d), count in zip(docs, [8, 8, 12, 8, 10], strict=True):
                self.assertEqual({urlsplit(l["url"]).path.split("/")[-1] for l in d["links"]},
                                 set(pages) - {d["uid"]})
                self.assertTrue(all(l["keepTime"] for l in d["links"]))
                self.assertNotRegex(json.dumps(d, ensure_ascii=False), r"[^\x00-\x7f·—]")
                ids = [p["id"] for p in flatten(d)]
                self.assertEqual(len(ids), len(set(ids)))
                cells = set()
                self.assertEqual(sorted(p["id"] for p in d["panels"] if p["type"] != "row"),
                                 list(range(1, count+1)))
                for p in flatten(d):
                    if p["type"] == "row":
                        self.assertTrue(p["collapsed"])
                    else:
                        self.assertTrue(p["description"])
                    pos = p["gridPos"]
                    self.assertLessEqual(pos["x"] + pos["w"], 24)
                    for i in range(pos["w"]):
                        for j in range(pos["h"]):
                            cell = (pos["x"]+i, pos["y"]+j)
                            self.assertNotIn(cell, cells)
                            cells.add(cell)
                    for link in p.get("links", []):
                        parts = urlsplit(link["url"])
                        dest = pages[parts.path.split("/")[-1]]
                        q = parse_qs(parts.query)
                        self.assertIn(int(q["viewPanel"][0]), [x["id"] for x in flatten(dest)])
                        for k in ("from", "to", "timezone"):
                            self.assertEqual(q[k], ["$"+"{__"+k+"}"])

    def test_optional_sources(self):
        base = [d for _, d in dashboards()]
        self.assertEqual(set(ROOT.glob("*.json")), {path for path, _ in dashboards()})
        self.assertEqual(base[0]["panels"][7]["options"]["content"], "Not configured")
        self.assertEqual(base[2]["panels"][11]["options"]["content"], "Not configured")
        self.assertFalse(base[2]["templating"]["list"])
        for d in base:
            for p in flatten(d):
                for t in p.get("targets", []):
                    self.assertIn(t["datasource"]["uid"], ("asg-prometheus", "asg-cloudwatch"))
        full = [d for _, d in dashboards(["health", "website", "events"], {"status":"No active alerts"})]
        self.assertEqual(full[0]["panels"][7]["type"], "alertlist")
        self.assertEqual(full[0]["panels"][0]["datasource"]["uid"], "asg-website")
        self.assertEqual(full[4]["panels"][0]["datasource"]["uid"], "asg-health")
        cards = full[2]["panels"]
        groups = ["bad_bot", "brute_force", "ip_blacklist", "sql_injection", "xss", "geo"]
        for p, key in zip(cards[3:9], groups, strict=True):
            q = parse_qs(urlsplit(p["links"][0]["url"]).query)
            self.assertEqual(set(q["var-reason"]), events.GROUPS[key])
        self.assertEqual(cards[11]["targets"][0]["maxLines"], 50)
        self.assertEqual(cards[11]["transformations"][1]["options"]["include"]["names"],
                         ["Time", "reason", "action", "status", "route_class"])


if __name__ == "__main__":
    unittest.main()
