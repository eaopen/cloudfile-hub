"""Durable index acknowledgements and pinned-snapshot replay."""
import copy
import os
import stat
import unittest
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch

from cloudfile_ext.v2.search.worker import FileSlice, SearchUnavailable, doc_id, file_turn

A, B, C = (v * 40 for v in 'abc')
RID = 'a6fbc97c-1000-4000-8000-010101010101'


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.repo = NS(id=RID, head_cmmt_id=B)
        self.native = Mock()
        self.native.diff_commits.return_value = [NS(status='mov', name='old', new_name='new')]
        self.native.list_dir_by_commit_and_path.return_value = [
            NS(obj_name='new', mode=stat.S_IFREG, size=20, mtime=3)]
        self.client = Mock(index_path='/indexes/files')
        self.state = {'head': A}
        tags = patch('cloudfile_ext.v2.search.worker.tag_labels',
                     side_effect=lambda rid, refs: {p: [] for p, _ in refs})
        tags.start()
        self.addCleanup(tags.stop)

    def turn(self):
        file_turn(FileSlice(self.client, self.native), self.repo, self.state, 0, lambda: None)

    def result(self, uid, status):
        self.client.call.return_value = dict(uid=uid, status=status, indexUid='files')

    def test_legacy_directory_move_requires_matching_snapshots(self):
        self.native.diff_commits.return_value = [
            NS(status=None, name='old', new_name='new'), NS(status='newdir', name='other')]
        lookup = self.native.get_dir_id_by_commit_and_path
        lookup.side_effect = ['tree', 'tree', 'tree', 'different', None]
        worker = FileSlice(self.client, self.native)
        plan = worker.plan(self.repo, A)
        self.assertEqual(plan['deletes'], ['/old'])
        self.assertEqual(plan['pending'], [dict(path='/', offset=0, names=['new', 'other'])])
        for _ in range(2):
            with self.assertRaises(SearchUnavailable):
                worker.plan(self.repo, A)
        self.client.call.assert_not_called()

    def test_move_crashes_before_uid_save_and_after_ack(self):
        self.client.call.return_value = {'taskUid': 1}
        persisted = {}
        file_turn(FileSlice(self.client, self.native), self.repo, self.state, 0,
                  lambda: persisted.update(copy.deepcopy(self.state)))
        self.state = persisted
        self.repo.head_cmmt_id = C
        self.client.call.return_value = {'taskUid': 2}
        self.turn()
        self.assertEqual(self.client.call.call_args_list[0], self.client.call.call_args_list[1])
        self.result(2, 'processing')
        self.turn()
        self.assertEqual(self.state['head'], A)
        self.result(2, 'succeeded')
        before_ack = copy.deepcopy(self.state)
        self.turn()
        self.state = before_ack
        self.turn()
        self.client.call.return_value = {'taskUid': 3}
        self.turn()
        self.native.list_dir_by_commit_and_path.assert_called_once_with(RID, B, '/', 0, 200)
        self.result(3, 'succeeded')
        self.turn()
        self.assertEqual(self.state['head'], B)
        self.assertNotIn('delta', self.state)

    def test_failed_write_retries_same_page(self):
        self.client.call.return_value = {'taskUid': 1}
        self.turn()
        self.result(1, 'failed')
        with self.assertRaises(SearchUnavailable):
            self.turn()
        self.assertEqual(self.state['delta']['deletes'], ['/old'])
        self.assertNotIn('waiting', self.state)

    def test_oversized_snapshot_prunes_only_absent_paths(self):
        self.native.get_commit_list.return_value = []
        self.native.diff_commits.return_value = [None] * 10001
        stub = lambda name: NS(obj_name=name, mode=stat.S_IFREG, size=1, mtime=3)
        self.native.list_dir_by_commit_and_path.side_effect = [[stub('keep')], [stub('keep'), stub('gone')]]
        self.native.get_file_id_by_commit_and_path.side_effect = lambda r, h, p: 'obj' if p == '/keep' else None
        self.native.get_dir_id_by_commit_and_path.return_value = None
        self.client.call.return_value = {'taskUid': 1}
        self.turn()
        self.result(1, 'succeeded')
        self.turn()
        self.assertEqual(self.state['head'], A)
        self.client.call.return_value = {'taskUid': 2}
        self.turn()
        self.client.call.assert_called_with('POST', '/indexes/files/documents/delete-batch', [doc_id(RID, '/gone')])
        self.result(2, 'succeeded')
        self.turn()
        self.assertEqual(self.state['head'], B)

    def test_large_interval_splits_only_at_a_proven_ancestor(self):
        self.native.get_commit_list.return_value = [NS(id=C, parent_id=B), NS(id=B, parent_id=A)]
        self.repo.head_cmmt_id = C
        self.native.diff_commits.side_effect = [[None] * 10001, []]
        self.turn()
        self.assertEqual(self.state['head'], B)

    @unittest.skipUnless(os.getenv('CF_TEST_MEILI_URL'), 'requires disposable Meilisearch')
    def test_real_move_becomes_searchable_after_task_ack(self):
        import time
        from uuid import uuid4
        from cloudfile_ext.v2.search.client import ExistingMeiliIndex
        from cloudfile_ext.v2.search.worker import Indexer, confirm
        name = 'test_' + uuid4().hex
        self.client = ExistingMeiliIndex(os.environ['CF_TEST_MEILI_URL'], index=name)
        confirm(self.client, self.client.call('POST', '/indexes', dict(uid=name, primaryKey='id')))
        self.addCleanup(lambda: confirm(self.client, self.client.call('DELETE', self.client.index_path)))
        confirm(self.client, self.client.call('PATCH', self.client.index_path + '/settings', dict(
            filterableAttributes=['repo_id', 'path', 'dirs', 'number_grams'], searchableAttributes=['name', 'tags'])))
        title = 'QA12345678-分页测试.docx'
        entry = NS(obj_name=title, mode=stat.S_IFREG, size=5, mtime=3)
        writer = Indexer(self.client, self.native)
        writer.publish([writer.upsert(self.repo, '/old', entry, {})])
        self.native.diff_commits.return_value = [NS(status='mov', name='old', new_name=title)]
        self.native.list_dir_by_commit_and_path.return_value = [entry]
        deadline = time.monotonic() + 15
        while self.state['head'] != B and time.monotonic() < deadline:
            self.turn()
            time.sleep(.05)
        self.assertEqual(self.state['head'], B)
        self.assertEqual([h['path'] for h in self.client.page(RID, '/', 'QA12345678', 0, 20)], ['/' + title])
        self.assertEqual(self.client.page(RID, '/', 'old', 0, 20), [])
