"""Exercise ordered queue claims and real Git fast-forwards in an isolated installation."""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

source = Path(__file__).resolve().parent
parent = 'land-batch-51'
child = 'land-batch-52'
next_child = 'land-batch-53'


class ChainTest(unittest.TestCase):
    """Each test owns its checkouts, lock directory, worktrees and board."""

    def setUp(self):
        """Prepare two real receiving repos and an unchanged companion."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.stack = self.root / '.stack'
        self.fm = self.stack / 'scratch/lanes/fm1'
        self.tools = self.stack / 'tools'
        self.queue = self.stack / 'state/fm1/landq'
        for path in [self.fm, self.tools, self.queue / 'claimed', self.queue / 'done']:
            path.mkdir(parents=True)
        for name in ('board-progress', 'land-enqueue', 'done', 'landq-batch-claim', 'claim_chain.py'):
            if (source / name).exists():
                shutil.copy(source / name, self.fm / name)
        external = Path(os.environ.get('FM1_TEST_TOOLS', '../.stack/tools')).resolve()
        self.land = self.tools / 'track-land'
        shutil.copy(external / 'track-land', self.land)
        change = source / 'track-land.patch'
        if change.exists() and 'FM1_QUALIFIED' not in self.land.read_text():
            subprocess.run(['patch', '-p0', '-i', change], cwd=self.tools, check=True, capture_output=True)
        self.land.write_text(self.land.read_text().replace(
            'ROOT=/Users/builder/urnetwork-sidecar\n', 'ROOT=' + str(self.root) + '\n'))
        self.assertIn('ROOT=' + str(self.root) + '\n', self.land.read_text())
        self.command = self.fm / 'landq-batch-claim'
        self.bases = {}
        self.heads = {}
        self.number = 0
        for name in ('one', 'two', 'lib'):
            self.git(self.root, 'init', '-q', '-b', 'sidecar', name)
            self.bases[name] = self.commit(self.root / name, 'base')

    def git(self, repo, *args):
        """Keep author configuration private to the fixture command."""
        return subprocess.check_output(['git', '-C', repo, '-c', 'user.name=Fixture',
                                        '-c', 'user.email=fixture@unit.example', *args], text=True).strip()

    def commit(self, repo, message):
        """Create a deterministic ancestry edge with no project code."""
        self.git(repo, 'commit', '-qm', message, '--allow-empty')
        return self.git(repo, 'rev-parse', 'HEAD')

    def candidate(self, batch, previous=None):
        """Prepare an independently committed candidate over the prior frozen heads."""
        base = self.bases if previous is None else self.heads[previous]
        self.heads[batch] = {}
        target = self.root / '.tracks' / batch
        target.mkdir(parents=True)
        scratch = self.stack / 'scratch' / batch
        scratch.mkdir()
        for repo in ('one', 'two'):
            self.git(self.root / repo, 'worktree', 'add', '-q', '-b', 'sc/' + batch,
                     target / repo, base[repo])
            self.heads[batch][repo] = self.commit(target / repo, batch)
        (target / 'lib').symlink_to(self.root / 'lib')
        for filename, refs in [('parent', self.heads[batch]), ('receiving', base)]:
            (scratch / (filename + '.tsv')).write_text(''.join(f'{key}\t{refs[key]}\n' for key in ('one', 'two')))
        (scratch / 'companions.tsv').write_text('lib ' + self.bases['lib'] + '\n')

    def submit(self, track, batch):
        """Use the real handoff and lane commands in a known FIFO order."""
        (self.root / '.tracks' / track).mkdir()
        base = self.stack / 'scratch' / track
        base.mkdir()
        (base / 'LAND-HANDOFF.md').write_text('Checked both profiles')
        subprocess.run([self.fm / 'land-enqueue', track, '01', 'tested'], check=True, capture_output=True)
        self.number += 1
        os.utime(self.queue / (track + '.json'), (self.number, self.number))
        self.record(track, batch, 'queued')

    def record(self, track, batch, state):
        """Write a provisional or delivered receipt for the member's actual revisions."""
        commits = [key + '@' + value[:10] for key, value in self.heads[batch].items()]
        subprocess.run([self.fm / 'done', track, state, 'checked', *commits], check=True, capture_output=True)
        if state == 'landed':
            path = self.queue / 'claimed' / (track + '.json')
            path.rename(self.queue / 'done' / path.name)

    def invoke(self, *args, error=None):
        """Run the installed queue command with no polling."""
        result = subprocess.run([self.command, '--minutes', '0', '--json', *args], capture_output=True, text=True)
        if error:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

    def freeze_parent(self):
        """Adopt one classic claim and stage a second candidate."""
        self.candidate(parent)
        self.submit('base', parent)
        self.assertEqual(self.invoke()['tracks'], ['base'])
        proof = self.invoke('--freeze', parent)
        self.candidate(child, parent)
        return proof['digest']

    def test_legacy_submission_gap(self):
        """A claim between the two older commands sees a queue entry without revisions."""
        self.candidate(parent)
        (self.root / '.tracks/legacy').mkdir()
        notes = self.stack / 'scratch/legacy'
        notes.mkdir()
        (notes / 'LAND-HANDOFF.md').write_text('Checked')
        subprocess.run([self.fm / 'land-enqueue', 'legacy', '01', 'checked'], check=True, capture_output=True)
        self.invoke('--batch', parent, error='legacy.json')
        self.assertTrue((self.queue / 'legacy.json').exists())
        self.record('legacy', parent, 'queued')
        self.assertEqual(self.invoke('--batch', parent)['tracks'], ['legacy'])

    def test_immediate_claim_with_revisions(self):
        """A single submission is ready for an ordered claim and retries preserve frozen bytes."""
        shutil.copy(source / 'track-new', self.tools)
        root = self.root.resolve()
        self.git(root, 'init', '-q', '-b', 'sidecar', 'sidecar')
        self.commit(root / 'sidecar', 'base')
        worktree = root / '.tracks/member/sidecar'
        worktree.parent.mkdir(parents=True)
        self.git(root / 'sidecar', 'worktree', 'add', '-q', '-b', 'sc/member', worktree)
        revision = self.commit(worktree, 'member')
        notes = self.stack / 'scratch/member'
        notes.mkdir()
        (notes / 'LAND-HANDOFF.md').write_text('Checked')
        submit = [self.fm / 'land-enqueue', 'member', '01', 'checked', 'sidecar@' + revision]
        subprocess.run(submit, check=True, capture_output=True)
        self.assertEqual(self.invoke('--batch', parent)['tracks'], ['member'])
        subprocess.run(submit, check=True, capture_output=True)
        self.assertEqual(self.invoke('--batch', parent)['tracks'], ['member'])
        self.assertFalse((self.queue / 'member.json').exists())

    def test_chain_recovery_and_fifo(self):
        """Retry the same pair after interruption without consuming later members."""
        self.freeze_parent()
        for name in ('first', 'second', 'third'):
            self.submit(name, child)
        args = ['--parent', parent, '--child', child]
        self.assertEqual(self.invoke(*args, '--max', '2')['tracks'], ['first', 'second'])
        self.assertEqual(self.invoke(*args)['tracks'], ['first', 'second'])
        self.invoke(error='active')
        self.invoke('--parent', parent, '--child', next_child, error='tail')
        self.assertTrue((self.queue / 'third.json').is_file())
        self.invoke('--freeze', child)
        self.invoke('--guard', child, error='oldest')
        self.assertEqual(self.invoke('--parent', child, '--child', next_child)['tracks'], ['third'])

    def interrupt(self, args, position):
        """Force process loss before the first rename or after an exact number of moves."""
        command = runpy.run_path(str(self.command))['main']
        rename = Path.rename
        moved = 0

        def move(path, target):
            """The journal is durable before a single queue receipt moves."""
            nonlocal moved
            if position == 0:
                raise InterruptedError('fixture interruption')
            rename(path, target)
            moved += 1
            if position == moved:
                raise InterruptedError('fixture interruption')

        with patch.object(Path, 'rename', move), patch.object(sys, 'argv', [
                str(self.command), '--minutes', '0', '--json', *args]), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(InterruptedError, 'fixture interruption'):
                command()

    def test_interrupt_every_rename(self):
        """A durable plan covers even zero moves and a lost final response."""
        self.candidate(parent)
        for track in ('a', 'b', 'c'):
            self.submit(track, parent)
        self.interrupt(['--batch', parent, '--max', '2'], 0)
        self.assertEqual(self.invoke('--batch', parent)['tracks'], ['a', 'b'])
        self.invoke('--freeze', parent)
        self.candidate(child, parent)
        for track in ('d', 'e', 'f'):
            self.submit(track, child)
        args = ['--parent', parent, '--child', child, '--max', '3']
        for position in (0, 1, 1, 1):
            self.interrupt(args, position)
        self.assertEqual(self.invoke(*args)['tracks'], ['c', 'd', 'e'])
        self.assertEqual([p.stem for p in self.queue.glob('*.json')], ['f'])
        self.invoke('--freeze', child)

    def deliver(self, batch, digest, success=True):
        """Use the actual --merge entry point. Fixture repos contain no Go modules."""
        result = subprocess.run([self.land, '--merge', batch], capture_output=True, text=True,
                                env=dict(os.environ, FM1_QUALIFIED=digest))
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
        return result

    def test_order_partial_landing_and_receipt_recovery(self):
        """No child delivery until ancestry and all parent receipts are reconciled."""
        first = self.freeze_parent()
        self.submit('follow', child)
        self.invoke('--parent', parent, '--child', child)
        second = self.invoke('--freeze', child)['digest']
        self.deliver(child, second, False)
        self.deliver(parent, second, False)
        self.git(self.root / 'one', 'merge', '--ff-only', self.heads[parent]['one'])
        self.assertEqual(self.invoke('--guard', parent)['pending'], ['two'])
        self.invoke('--finish', parent, error='incomplete')
        self.deliver(parent, first)
        self.deliver(child, second, False)
        self.invoke('--finish', parent, error='receipt')
        self.record('base', parent, 'landed')
        self.invoke('--finish', parent)
        self.assertEqual(self.invoke('--parent', parent, '--child', child)['tracks'], ['follow'])
        self.deliver(child, second)
        self.record('follow', child, 'landed')
        self.invoke('--finish', child)
        for key, value in self.heads[child].items():
            self.assertEqual(self.git(self.root / key, 'rev-parse', 'HEAD'), value)
        self.submit('later', child)
        self.assertEqual(self.invoke()['tracks'], ['later'])

    def test_reject_partial_drop_duplicate_changed_or_unknown(self):
        """Every outstanding receipt must be in exactly its journaled location."""
        self.freeze_parent()
        self.submit('follow', child)
        pair = ['--parent', parent, '--child', child]
        self.invoke(*pair)
        path = self.queue / 'claimed/follow.json'
        saved = path.read_bytes()
        path.write_bytes(saved + b' ')
        self.invoke(*pair, error='changed receipt')
        path.write_bytes(saved)
        duplicate = self.queue / path.name
        duplicate.write_bytes(saved)
        self.invoke(*pair, error='duplicate')
        duplicate.unlink()
        stray = path.parent / 'unknown.json'
        stray.write_text('{}')
        self.invoke(*pair, error='unexpected claims')
        stray.unlink()
        path.rename(duplicate)
        self.invoke(*pair, error='misplaced')
        duplicate.rename(path)
        handoff = self.stack / 'scratch/follow/LAND-HANDOFF.md'
        handoff.write_text('changed')
        self.invoke(*pair, error='handoff')

    def test_invalid_name_or_unready_member_never_moves_a_receipt(self):
        """Partial enqueues and malformed arguments cannot downgrade to classic mode."""
        self.candidate(parent)
        self.submit('alpha', parent)
        self.submit('omega', parent)
        self.invoke('--batch', '', error='invalid batch')
        self.invoke('--batch', '../elsewhere', error='invalid batch')
        self.invoke('--batch', parent, '--max', '31', error='batch size')
        self.invoke('--parent', parent, error='together')
        (self.queue.parent / 'status/omega.json').unlink()
        self.invoke('--batch', parent, error='omega.json')
        self.assertCountEqual([p.stem for p in self.queue.glob('*.json')], ['alpha', 'omega'])
        self.assertFalse(list((self.queue / 'claimed').glob('*.json')))

    def test_full_status_hash_and_optional_generated_manifest(self):
        """Preserve both the source evidence and the full generated-input record."""
        self.candidate(parent)
        self.submit('base', parent)
        self.invoke('--batch', parent)
        generated = self.stack / 'scratch' / parent / 'generated.json'
        generated.write_text('{"inputs": ["A"]}')
        digest = self.invoke('--freeze', parent)['digest']
        generated.write_text('{"inputs": ["B"]}')
        self.invoke('--guard', parent, error='changed pins')
        generated.write_text('{"inputs": ["A"]}')
        path = self.queue.parent / 'status/base.json'
        original = path.read_bytes()
        path.write_bytes(original + b' ')
        self.invoke('--guard', parent, error='changed receipt')
        path.write_bytes(original)
        self.assertEqual(self.invoke('--guard', parent)['digest'], digest)

    def test_invalidate_unlanded_suffix_with_interrupted_release(self):
        """A changed parent invalidates only its frozen suffix and preserves queue order."""
        self.freeze_parent()
        self.submit('follow', child)
        self.invoke('--parent', parent, '--child', child)
        self.invoke('--freeze', child)
        self.submit('later', child)
        old = (self.queue / 'batches/head').read_text().strip()
        (self.stack / 'scratch' / parent / 'companions.tsv').write_text('')
        self.invoke('--guard', parent, error='changed pins')
        self.interrupt(['--invalidate', parent], 1)
        self.invoke('--freeze', child, error='invalidation')
        self.assertEqual(self.invoke('--invalidate', parent)['released'], ['base', 'follow'])
        self.assertTrue((self.queue / 'batches' / (old + '.json')).is_file())
        self.invoke('--batch', parent, error='retired')
        self.assertEqual(self.invoke('--batch', parent + 'b')['tracks'], ['base', 'follow', 'later'])

    def test_no_requeue_of_partially_delivered_candidate(self):
        """An interruption after one FF must continue forward with the same candidate."""
        digest = self.freeze_parent()
        self.git(self.root / 'one', 'merge', '--ff-only', self.heads[parent]['one'])
        self.invoke('--invalidate', parent, error='already landed')
        self.deliver(parent, digest)

    def test_guard_rejects_bad_inherited_bases(self):
        """Children have their own manifests and must include every predecessor head."""
        self.freeze_parent()
        self.submit('follow', child)
        self.invoke('--parent', parent, '--child', child)
        receiving = self.stack / 'scratch' / child / 'receiving.tsv'
        receiving.write_text(receiving.read_text().replace(self.heads[parent]['one'], self.bases['one']))
        self.invoke('--freeze', child, error='inherited')
        self.invoke('--guard', parent)

    def test_inherited_bases_survive_parent_retirement(self):
        """A child must include even untouched inherited repos after the parent finished."""
        digest = self.freeze_parent()
        del self.heads[child]['two']
        self.submit('follow', child)
        self.invoke('--parent', parent, '--child', child)
        self.deliver(parent, digest)
        self.record('base', parent, 'landed')
        self.invoke('--finish', parent)
        self.git(self.root / 'two', 'worktree', 'remove', self.root / '.tracks' / child / 'two')
        for key in ('receiving', 'parent'):
            path = self.stack / 'scratch' / child / (key + '.tsv')
            path.write_text(path.read_text().splitlines(True)[0])
        self.invoke('--freeze', child, error='inherited')

    def test_redirected_clean_companion_cannot_hide_changed_receiver(self):
        """A detached checkout at the right commit cannot replace the canonical link."""
        digest = self.freeze_parent()
        link = self.root / '.tracks' / parent / 'lib'
        link.unlink()
        alternate = self.root / 'detached'
        self.git(self.root / 'lib', 'worktree', 'add', '-q', '--detach', alternate, self.bases['lib'])
        link.symlink_to(alternate)
        self.commit(self.root / 'lib', 'drift')
        self.assertIn('companion', self.deliver(parent, digest, False).stderr)
        self.assertEqual(self.git(self.root / 'one', 'rev-parse', 'HEAD'), self.bases['one'])

    def test_under_lock_companion_drift(self):
        """Change a companion after lock discovery and before the in-lock evidence read."""
        digest = self.freeze_parent()
        marker = '  targets=$('
        self.assertIn(marker, self.land.read_text())
        self.land.write_text(self.land.read_text().replace(marker, '''
  for repo in lib one two; do
    [ "$(cat "$LOCKS/$repo/pid")" = "$$" ] || exit 90
  done
  git -C "$ROOT/lib" -c user.name=Fixture -c user.email=fixture@unit.example commit -qm drift --allow-empty || exit 91
''' + marker))
        result = self.deliver(parent, digest, False)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn('dirty lib', result.stderr)
        for name in ('one', 'two'):
            self.assertEqual(self.git(self.root / name, 'rev-parse', 'HEAD'), self.bases[name])
        self.assertFalse(list((self.stack / 'locks').iterdir()))

    def test_guarded_mode_cannot_merge_drift_or_skip_qualification(self):
        """Refuse drift before a normal --merge can change any tested branch."""
        digest = self.freeze_parent()
        self.assertIn('FM1_QUALIFIED', self.deliver(parent, '', False).stderr)
        self.commit(self.root / 'two', 'receiving change')
        self.assertIn('receiving drift', self.deliver(parent, digest, False).stderr)
        for repo, ref in self.heads[parent].items():
            self.assertEqual(self.git(self.root / '.tracks' / parent / repo, 'rev-parse', 'HEAD'), ref)
        self.assertEqual(self.git(self.root / 'one', 'rev-parse', 'HEAD'), self.bases['one'])

    def test_classic_merge_without_ordered_mode(self):
        """An ordinary unguarded batch retains the original --merge behavior."""
        self.candidate(parent)
        self.submit('base', parent)
        self.assertEqual(self.invoke()['tracks'], ['base'])
        self.deliver(parent, '')
        self.assertFalse((self.queue / 'batches').exists())

    def test_claimed_members_do_not_change_after_journal_corruption(self):
        """Do not trust a damaged journal or combine live claims on read failure."""
        self.freeze_parent()
        active = (self.queue / 'batches/head').read_text().strip()
        (self.queue / 'batches' / (active + '.json')).write_text('{}')
        self.invoke(error='damaged journal')
        self.assertTrue((self.queue / 'claimed/base.json').exists())

    def test_first_intent_survives_missing_pointer(self):
        """Lose the first pointer publication after the durable intent but before all moves."""
        self.candidate(parent)
        self.submit('base', parent)
        command = runpy.run_path(str(self.command))['main']
        replace = os.replace

        def interrupt(source, target):
            """Simulate interruption exactly at the initial publication boundary."""
            if target.name == 'head':
                raise InterruptedError('before first pointer')
            replace(source, target)

        with patch.object(os, 'replace', interrupt), patch.object(sys, 'argv', [
                str(self.command), '--minutes', '0', '--json', '--batch', parent]):
            with self.assertRaisesRegex(InterruptedError, 'first pointer'):
                command()
        self.submit('later', parent)
        self.assertEqual(self.invoke('--batch', parent)['tracks'], ['base'])
        self.assertTrue((self.queue / 'later.json').exists())

    def test_two_competing_children_cannot_share_or_skip_the_head(self):
        """Bring both claimants to the single live lock before allowing either to advance."""
        self.freeze_parent()
        self.submit('first', child)
        self.submit('second', child)
        workers = []
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        marker = '        fcntl.flock(lock, fcntl.LOCK_EX)'
        self.assertIn(marker, self.command.read_text())
        self.command.write_text(self.command.read_text().replace(
            marker, f'        import os\n        os.write({write_fd}, b"R")\n' + marker))
        with (self.queue / '.batch.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            for target in (child, next_child):
                workers.append(subprocess.Popen([self.command, '--minutes', '0', '--json', '--max', '1',
                                                 '--parent', parent, '--child', target],
                                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                pass_fds=(write_fd,), text=True))
            for _ in workers:
                self.assertEqual(os.read(read_fd, 1), b'R')
        outcomes = [worker.communicate(timeout=60) for worker in workers]
        self.assertEqual([json.loads(out)['tracks'] for out, _ in outcomes if out], [['first']])
        self.assertEqual(sum('tail' in err for _, err in outcomes), 1)
        self.assertTrue((self.queue / 'second.json').exists())

    def test_partial_receipts_and_lost_finish_reply(self):
        """A parent with some receipts moved still owns the delivery gate."""
        self.candidate(parent)
        for track in ('a', 'b'):
            self.submit(track, parent)
        self.invoke('--batch', parent)
        first = self.invoke('--freeze', parent)['digest']
        self.candidate(child, parent)
        self.submit('follow', child)
        self.invoke('--parent', parent, '--child', child)
        second = self.invoke('--freeze', child)['digest']
        self.deliver(parent, first)
        self.record('a', parent, 'landed')
        self.invoke('--finish', parent, error='receipt')
        self.deliver(child, second, False)
        self.record('b', parent, 'landed')
        self.invoke('--finish', parent)
        self.assertEqual(self.invoke('--finish', parent)['status'], 'finished')
        self.deliver(child, second)

    def test_lost_under_lock_postcheck_must_replay(self):
        """An interruption after the last FF still needs an exact locked verification."""
        first = self.freeze_parent()
        original = self.land.read_text()
        marker = '  "$claim" --guard "$track" --landed'
        self.assertIn(marker, original)
        self.land.write_text(original.replace(marker, '  exit 92\n' + marker))
        self.assertEqual(self.deliver(parent, first, False).returncode, 92)
        self.land.write_text(original)
        self.assertEqual(self.invoke('--guard', parent)['pending'], [])
        self.record('base', parent, 'landed')
        self.invoke('--finish', parent, error='guarded delivery')
        self.deliver(parent, first)
        self.invoke('--finish', parent)


if __name__ == '__main__':
    unittest.main()
