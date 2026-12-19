"""Read-only QD-2167 review against actual Git histories and ordinary receipt transitions."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))
    return path


class Provisional(unittest.TestCase):
    def setUp(self):
        self.sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(self.sandbox.cleanup)
        self.root = Path(self.sandbox.name)
        self.stack = self.root / ".stack"
        self.scratch = self.stack / "scratch"
        self.state = self.stack / "state/fm1"
        self.queue = self.state / "landq"
        self.observed = {}
        self.serial = 0
        for path in ("claimed", "done"):
            (self.queue / path).mkdir(parents=True)
        (self.queue / ".batch.lock").touch()
        (self.state / "status").mkdir()
        (self.state / "status/.status.lock").touch()
        self.repo = self.root / "sample"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "sidecar")
        self.git("commit", "-qm", "initial", "--allow-empty")
        self.initial = self.git("rev-parse", "HEAD")
        self.git("branch", "sc/companion")
        rows = {}
        for t in ("parent", "paired", "member"):
            self.git("checkout", "-qb", "sc/" + t)
            self.git("commit", "-qm", t, "--allow-empty")
            pin = self.git("rev-parse", "HEAD")
            hand = self.observe(self.scratch / t / "LAND-HANDOFF.md", [t, pin, "QD-2167"])
            rows[t] = dict(track=t, pins={"sample": pin}, handoff=str(hand), handoff_sha256=digest(hand))
            if t != "member":
                rows[t].update(batch=50 if t == "parent" else 51, slot=1)
                self.enqueue(rows[t])
        self.git("checkout", "-q", "sidecar")
        self.rows = rows
        self.status = self.state / "status/member.json"
        write(self.status, dict(track="member", status="waiting", commits=[]))
        self.lane = write(self.scratch / "lanes/fm1/lanes/01-work.json",
                          dict(id="01-work", items=[dict(track=t, kind="component",
                              waitFor=["parent"] if t == "member" else []) for t in rows]))
        self.result = self.observe(self.scratch / "member/check/result.json", dict(state="finished", exit=0))
        self.review = dict(member="member", read_only=True, mode="verify", waitFor=["parent"],
                           pins=rows["member"]["pins"], handoff_sha256=rows["member"]["handoff_sha256"],
                           individual=dict(receipt=str(self.result)), observed=self.observed,
                           paired=rows["paired"], earlier={"parent": rows["parent"]}, landed={},
                           boundary={"50": ["parent"], "51": ["paired"]}, still_needed=["member"])
        self.companions = ["--companion", "sample@sc/companion@" + self.initial]

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.repo, "-c", "user.name=Fixture",
                                        "-c", "user.email=test@unit.example", *args], text=True).strip()

    def observe(self, path, data):
        write(path, data)
        self.observed[str(path)] = digest(path)
        return path

    def enqueue(self, row):
        name = row["track"]
        receipt = self.observe(self.queue / (name + ".json"),
                               dict(track=name, lane="01-work", handoff=row["handoff"]))
        self.serial += 1
        os.utime(receipt, (self.serial, self.serial))
        status = self.observe(self.state / "status" / receipt.name,
                              dict(track=name, status="queued", commits=["sample@" + row["pins"]["sample"]]))
        row.update(receipt=str(receipt), receipt_sha256=digest(receipt), status_sha256=digest(status))

    def submitted(self):
        self.enqueue(self.rows["member"])
        self.review.update(mode="queued", still_needed=[])
        self.review["boundary"]["51"].append("member")

    def receive(self, tip="sc/parent"):
        self.git("merge", "--ff-only", tip)
        (self.queue / "parent.json").rename(self.queue / "done/parent.json")
        write(self.state / "status/parent.json", dict(track="parent", status="landed", line="accepted",
                                                      commits=["sample@" + self.git("rev-parse", "HEAD")]))

    def check(self, *args, error=None, tamper=False):
        plan = write(self.root / "evidence.json", self.review)
        command = [sys.executable, "-I", "-B", str(Path(__file__).with_name("review_provisional.py")),
                   "--root", str(self.root), str(plan), "0" * 64 if tamper else digest(plan),
                   *self.companions, *args]

        def snapshot():
            return {p: (p.stat().st_mtime_ns, digest(p)) for p in self.stack.rglob("*") if p.is_file()}
        before = snapshot()
        result = subprocess.run(command, text=True, capture_output=True)
        self.assertEqual(snapshot(), before)
        if error:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(json.loads(result.stdout)["authorized"])
            return json.loads(result.stdout)

    def test_queued_verification_pending_retains_obligations(self):
        check = self.review["individual"]
        pending = dict(track="member", owner="lane-01", pins=self.review["pins"],
                       pending=["plain and hooks", "final review"], verified=False)
        archive = self.observe(self.result.parent / "pending.json", pending)
        check.update(receipt=str(archive), verification_pending=True)
        self.assertEqual(self.check()["verification_pending"], pending["pending"])
        self.submitted()
        self.check("--claim", "2", error="FIFO")
        self.receive()
        self.assertEqual(self.check("--claim", "2")["verification_pending"], pending["pending"])
        for field, value in (("pins", {}), ("track", "parent"), ("pending", []), ("verified", True), ("owner", "")):
            self.observe(archive, dict(pending, **{field: value}))
            self.check("--claim", "2", error="individual")

    def test_reservation_is_separate_from_landing(self):
        self.check()
        self.submitted()
        self.check("--claim", "2", error="FIFO")
        self.receive()
        self.check("--claim", "2")
        self.check("--claim", "1", error="split")

    def test_pending_claim_stays_in_its_own_batch(self):
        old = self.queue / "parent.json"
        dest = self.queue / "claimed/parent.json"
        old.rename(dest)
        self.observed[str(dest)] = self.observed.pop(str(old))
        self.rows["parent"]["receipt"] = str(dest)
        self.check()
        self.review["boundary"] = {"50": ["parent", "paired"]}
        self.check(error="FIFO")

    def test_no_bypass_by_omission_or_reordering(self):
        self.check(tamper=True, error="digest")
        self.review["boundary"] = {"50": ["paired"], "51": ["parent"]}
        self.check(error="FIFO")
        self.review["boundary"] = {"50": ["parent"], "51": ["paired"]}
        self.review["earlier"] = {}
        self.check(error="dependencies")

    def test_reject_stale_and_missing_inputs(self):
        self.review["still_needed"] += ["future" + str(i) for i in range(29)]
        self.check(error="capacity")
        self.review["still_needed"] = ["member"]
        self.companions = ["--companion", "sample@sc/companion@" + self.rows["member"]["pins"]["sample"]]
        self.check(error="companion")
        self.companions = []
        self.check(error="companion")

    def test_reject_unverified_work_and_holds(self):
        self.observe(self.result, dict(state="running"))
        self.check(error="individual")
        self.observe(self.result, dict(state="finished", exit=0))
        write(self.status, dict(track="member", status="blocked"))
        self.check(error="hold")

    def test_reject_receipt_and_input_drift(self):
        self.check("--atomic", "parent,paired", error="split")
        self.submitted()
        self.receive()
        target = self.queue / "done/parent.json"
        old = target.read_bytes()
        target.write_bytes(old + b" ")
        self.check("--claim", "2", error="digest")
        target.write_bytes(old)
        self.result.write_text("changed")
        self.check("--claim", "2", error="digest")

    def test_post_landing_requires_actual_ancestry(self):
        self.submitted()
        self.receive("sidecar")
        self.check("--claim", "2", error="ancestor")
        self.git("merge", "--ff-only", "sc/parent")
        self.check("--claim", "2", error="ancestor")

    def test_claim_cannot_expand_without_a_new_review(self):
        self.submitted()
        self.receive()
        self.enqueue(dict(track="tail", handoff=str(self.scratch / "tail/LAND-HANDOFF.md"),
                          pins=self.rows["member"]["pins"]))
        self.observed.pop(str(self.queue / "tail.json"))
        self.observed.pop(str(self.state / "status/tail.json"))
        self.check("--claim", "2")
        self.check("--claim", "3", error="reviewed group")
        self.check("--claim", "2", "--atomic", "member,tail", error="split")

    def test_changed_slot_or_stale_board_dependency(self):
        self.rows["parent"]["slot"] = 2
        self.check(error="changed batch")
        self.rows["parent"]["slot"] = 1
        lane = json.loads(self.lane.read_bytes())
        lane["items"][-1]["waitFor"].append("other")
        write(self.lane, lane)
        self.check(error="dependencies")

    def test_extra_or_crossed_evidence(self):
        track = self.rows["paired"]
        track["receipt"] = self.rows["parent"]["receipt"]
        track["receipt_sha256"] = self.rows["parent"]["receipt_sha256"]
        self.check(error="original receipts")
        track["receipt"] = str(self.queue / "paired.json")
        track["receipt_sha256"] = self.observed[track["receipt"]]
        path = self.state / "status/parent.json"
        data = json.loads(path.read_bytes())
        data["commits"].append("sample@not-a-pin")
        self.observe(path, data)
        self.rows["parent"]["status_sha256"] = digest(path)
        self.check(error="revision")

    def test_optional_projection_needs_separate_evidence(self):
        self.git("checkout", "-qb", "sc/extra")
        self.git("commit", "--allow-empty", "-qm", "extra")
        revision = self.git("rev-parse", "HEAD")
        tree = self.git("rev-parse", "HEAD^{tree}")
        self.git("checkout", "-q", "sidecar")
        self.enqueue(dict(track="extra", handoff=str(self.scratch / "extra/LAND-HANDOFF.md"),
                          pins={"sample": revision}))
        self.review["boundary"] = {"50": ["parent", "paired", "extra"], "51": []}
        self.review["paired"] = None
        owner = self.scratch / "member/provisional-2167/manifest.json"
        row = dict(track="extra", repo="sample", revision=revision,
                   head=self.rows["member"]["pins"]["sample"], ancestor=False)
        self.observe(owner, dict(pins=[row]))
        projection = self.scratch / "proof/sources.tsv"
        projection.parent.mkdir()
        proof = ["--via", "extra=" + str(projection)]
        self.check(error="alternative")
        self.check(*proof, error="projection")
        projection.write_text("sample " + self.initial + " " + tree + "\n")
        self.observed[str(projection)] = digest(projection)
        self.check(*proof, error="ancestor")
        projection.write_text("sample " + revision + " " + tree + "\n")
        self.observed[str(projection)] = digest(projection)
        self.check(*proof)
        row.update(track="parent", revision=self.rows["parent"]["pins"]["sample"])
        self.observe(owner, dict(pins=[row]))
        self.check("--via", "parent=" + str(projection), error="history")

    def test_unsafe_name_or_duplicate_receipt(self):
        self.review["still_needed"].append("VAULT")
        self.check(error="invalid name")
        self.review["still_needed"].pop()
        (self.queue / "claimed/parent.json").write_bytes((self.queue / "parent.json").read_bytes())
        self.check(error="FIFO")

    def handoff_only(self, supplemental=False):
        """Freeze handoff-only dependencies with an earlier parent and an ordered pair."""
        lane = json.loads(self.lane.read_bytes())
        if supplemental:
            lane["items"].pop()
            self.review.update(waitFor=[], classification="supplemental-product")
            self.observe(self.status, dict(track="member", status="committed-not-landed",
                                           commits=["sample@" + self.review["pins"]["sample"]]))
        else:
            lane["items"][-1]["waitFor"] = ["delivered"]
            self.review.update(waitFor=["delivered"], landed={"delivered": {"sample": self.initial}})
            self.observe(self.state / "status/delivered.json", dict(track="delivered", status="landed",
                         line="received", commits=["sample@" + self.initial]))
        write(self.lane, lane)
        lines = ["QD-2167"]
        for t in ("parent", "paired"):
            row = self.rows[t]
            record = t + ".json"
            if supplemental:
                lines.append(f"**{row['batch']}.{row['slot']:02d} {t}**")
                record = " ".join([row["receipt_sha256"], row["handoff_sha256"]])
            lines.append(f"| {record} | sample {row['pins']['sample']} |")
        self.freeze("\n".join(lines))

    def freeze(self, text):
        path = Path(self.rows["member"]["handoff"])
        path.write_text(text)
        self.observed[str(path)] = self.review["handoff_sha256"] = digest(path)

    def test_handoff_only_earlier_inputs_and_landed_board_waits(self):
        self.handoff_only()
        result = self.check()
        self.assertEqual(result["waits"], [])
        self.assertEqual(result["earlier_pending"], ["parent"])
        self.assertEqual(result["paired"], "paired")
        self.submitted()
        self.check()
        self.check("--claim", "2", error="FIFO")
        self.receive()
        self.check("--claim", "2")
        self.review["landed"] = {}
        self.check("--claim", "2", error="dependencies")

    def test_handoff_only_needs_exact_pins_and_retained_pair(self):
        self.handoff_only()
        text = Path(self.rows["member"]["handoff"]).read_text()
        for changed in (text.replace("parent.json", "other-parent.json"),
                        text.replace(self.rows["parent"]["pins"]["sample"], self.initial),
                        text.replace("paired.json", "claimed/paired.json"),
                        text.replace("QD-2167", "draft")):
            self.freeze(changed)
            self.check(error="handoff")
        self.freeze(text)
        self.review["paired"] = None
        self.check(error="handoff")

    def test_supplemental_product_needs_matching_review_and_active_status(self):
        self.handoff_only(supplemental=True)
        flags = ["--supplemental-product", "member"]
        self.check(error="supplemental")
        self.check("--supplemental-product", "other", error="supplemental")
        for value in ("direct", "administrative", "deferred"):
            self.review["classification"] = value
            self.check(*flags, error="supplemental")
        self.review["classification"] = "supplemental-product"
        self.check(*flags)
        text = Path(self.rows["member"]["handoff"]).read_text()
        self.freeze(text.replace(self.rows["parent"]["receipt_sha256"], "0" * 64))
        self.check(*flags, error="handoff")
        self.freeze(text)
        self.observe(self.status, dict(track="member", status="blocked"))
        self.check(*flags, error="hold")
        self.submitted()
        self.check(*flags)
        self.receive()
        self.check(*flags, "--claim", "2")

    def test_supplemental_flag_cannot_hide_an_existing_board_item(self):
        self.handoff_only()
        self.review.update(waitFor=[], classification="supplemental-product")
        self.check("--supplemental-product", "member", error="supplemental")

    def test_supplemental_source_is_the_pinned_regular_file(self):
        self.handoff_only(supplemental=True)
        flags = ["--supplemental-product", "member"]
        checkout = self.root / ".tracks/member/sample"
        self.git("worktree", "add", "-q", str(checkout), "sc/member")
        folder = checkout / "protocol/bridge"
        folder.mkdir(parents=True)
        path = folder / "auth.pb.go"
        path.write_text("fixture")
        self.git("-C", checkout, "add", "protocol/bridge/auth.pb.go")
        self.git("-C", checkout, "commit", "-qm", "generated")
        pin = self.git("rev-parse", "sc/member")
        self.review["pins"]["sample"] = pin
        self.observe(self.status, dict(track="member", status="committed-not-landed", commits=["sample@" + pin]))
        self.observed[str(path)] = digest(path)
        self.check(*flags)
        path.write_text("changed")
        self.observed[str(path)] = digest(path)
        self.check(*flags, error="source")
        path.write_text("fixture")
        self.observed[str(path)] = digest(path)
        for other in (folder / "unknown.go", self.root / ".tracks/other/sample/auth.pb.go"):
            other.parent.mkdir(parents=True, exist_ok=True)
            other.write_text("fixture")
            self.observed[str(other)] = digest(other)
            self.check(*flags, error="source")
            self.observed.pop(str(other))
        saved = folder.with_name("actual")
        folder.rename(saved)
        folder.symlink_to(saved)
        self.check(*flags, error="source")
        folder.unlink()
        saved.rename(folder)
        path.rename(saved)
        path.symlink_to(saved)
        self.check(*flags, error="source")

    def test_projected_ancestry_never_discharges_a_wait(self):
        tip = self.git("rev-parse", "sc/member")
        self.git("checkout", "-qb", "sc/unmerged", self.initial)
        self.git("commit", "--allow-empty", "-qm", "pending")
        new = self.git("rev-parse", "HEAD")
        self.git("branch", "-f", "sc/parent", new)
        self.git("checkout", "-q", "sidecar")
        self.rows["parent"]["pins"]["sample"] = new
        earlier = self.state / "status/parent.json"
        self.observe(earlier, dict(track="parent", status="queued", commits=["sample@" + new]))
        self.rows["parent"]["status_sha256"] = digest(earlier)
        owner = self.scratch / "member/provisional-2167/manifest.json"
        row = dict(track="parent", repo="sample", revision=new, head=tip, ancestor=False)
        self.observe(owner, dict(pins=[row]))
        evidence = dict(source=new, projection=new, qualified=False)
        self.review["private_comparisons"] = {"parent@sample": evidence}
        flags = ["--projection", "sample@" + new]
        result = self.check(*flags)
        self.assertFalse(result["qualified"])
        self.assertEqual(result["waits"], ["parent"])
        self.check(error="projection")
        self.check("--projection", "sample@" + self.initial, error="ancestor")
        evidence["qualified"] = True
        self.check(*flags, error="projection")
        evidence["qualified"] = False
        self.submitted()
        self.check(*flags, "--claim", "2", error="projection")

    def test_optional_history_retains_every_landed_commit(self):
        self.git("merge", "--ff-only", "sc/parent")
        old = self.rows["parent"]["pins"]["sample"]
        status = self.state / "status/history.json"
        record = dict(track="history", status="landed", line="accepted",
                      commits=["sample@" + self.initial, "sample@" + old])
        self.observe(status, record)
        head = self.review["pins"]["sample"]
        self.observe(self.scratch / "member/provisional-2167/manifest.json",
                     dict(pins=[dict(track="history", repo="sample", revision=pin, head=head, ancestor=True)
                                for pin in (self.initial, old)]))
        self.check()
        record["commits"].pop()
        self.observe(status, record)
        self.check(error="historical source")

    def test_owner_witness_must_bind_every_direct_input(self):
        self.handoff_only()
        deps = {}
        for track in ["parent", "paired"]:
            row = self.rows[track]
            deps[track] = dict(state="queued", pins=["sample@" + row["pins"]["sample"]])
            for key in ["receipt", "handoff", "status"]:
                deps[track][key] = dict(sha256=row[key + "_sha256"])
        path = self.scratch / "member/attempt/witness.json"
        hand = Path(self.rows["member"]["handoff"]).read_text()
        self.observe(path, dict(dependencies=deps))
        self.check(error="unbound handoff witness")
        self.freeze(hand + "\nattempt/witness.json " + digest(path))
        self.check()
        deps["paired"]["receipt"]["sha256"] = "a" * 64
        self.observe(path, dict(dependencies=deps))
        self.freeze(hand + "\nattempt/witness.json " + digest(path))
        self.check(error="handoff witness mismatch")


if __name__ == "__main__":
    unittest.main()
