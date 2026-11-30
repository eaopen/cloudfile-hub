"""Contract tests: fake metadata is not a substitute for native C/Go E2E."""
import contextlib
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch, MagicMock

from cloudfile_ext.v2 import file_protection as protection

REPO = '11111111-1111-4111-8111-111111111111'
FILE = '/design/original.prt'
FILE_ID = 'a' * 40
HEAD = 'b' * 40


class ProtectionContractTests(unittest.TestCase):
    def setUp(self):
        # All non-scope tests run with the capability row present.
        self.feature = self.enterContext(patch.object(protection, 'enabled', return_value=True))

    def test_scope_reads_each_change(self):
        self.feature.side_effect = (False, True, False)
        self.assertEqual([protection.selected(REPO) for _ in range(3)], [False, True, False])
        with self.assertRaises(ValueError):
            protection.selected('bad-id')

    def test_status_does_not_reach_table_for_off_repo(self):
        with patch.object(protection, 'selected', return_value=False), \
             patch.object(protection.connection, 'cursor', side_effect=AssertionError('unexpected SQL')):
            self.assertEqual(protection.read_batch(REPO, [FILE]), {})

    def test_rejects_non_admin_protect_and_unprotect(self):
        ordinary = SimpleNamespace(username='editor', is_active=True, is_staff=False)
        for op in (True, False):
            with self.assertRaises(PermissionError):
                protection._state_change(ordinary, {'repo_id': REPO, 'path': FILE,
                                                    'expected_file_id': FILE_ID}, op)

    def test_read_batch_returns_only_exact_protected_paths(self):
        digest = hashlib.sha256(FILE.encode()).digest()
        cursor = MagicMock()
        cursor.fetchall.return_value = [(digest, FILE, FILE_ID)]
        cursor.__enter__.return_value = cursor
        with patch.object(protection, 'selected', return_value=True), \
             patch.object(protection, '_tables', return_value=('prot', 'audit', 'branch')), \
             patch.object(protection.connection, 'cursor', return_value=cursor):
            self.assertEqual(protection.read_batch(REPO, [FILE]), {FILE: FILE_ID})
            self.assertEqual(cursor.execute.call_count, 1)
            self.assertIn('path_hash IN', cursor.execute.call_args.args[0])

    def test_concurrent_head_change_cannot_mark_file_protected(self):
        admin = SimpleNamespace(username='admin', is_active=True, is_staff=True,
                                admin_permissions=SimpleNamespace(can_manage_library=lambda: True))
        cursor = MagicMock()
        cursor.fetchone.return_value = ('c' * 40,)
        cursor.__enter__.return_value = cursor
        with patch.object(protection, 'selected', return_value=True), \
             patch.object(protection, 'Authority') as authority, \
             patch.object(protection, '_regular_file', return_value=(FILE_ID, HEAD)), \
             patch.object(protection, '_tables', return_value=('prot', 'audit', 'branch')), \
             patch.object(protection.connection, 'cursor', return_value=cursor), \
             patch.object(protection.transaction, 'atomic', return_value=contextlib.nullcontext()):
            authority.return_value.effective.return_value.can_read = True
            response = protection._state_change(
                admin, {'repo_id': REPO, 'path': FILE, 'expected_file_id': FILE_ID}, True)
            self.assertEqual(response.status_code, 409)
            self.assertEqual(cursor.execute.call_count, 1)  # No INSERT/DELETE

    def test_pending_virtual_write_blocks_old_origin_protection(self):
        cursor = MagicMock()
        cursor.fetchall.return_value = [(REPO, '/design', HEAD)]
        for candidate, allowed in [(FILE_ID, True), ('c' * 40, False), (None, False)]:
            with self.subTest(candidate=candidate), patch.object(
                    protection.seafile_api, 'get_file_id_by_commit_and_path', return_value=candidate) as read:
                self.assertEqual(protection._virtual_views_current(
                    cursor, '`native`.`Branch`', REPO, FILE, FILE_ID), allowed)
                read.assert_called_once_with(REPO, HEAD, '/original.prt')
        cursor.fetchall.return_value = [(REPO, '/design-other', HEAD)]
        with patch.object(protection.seafile_api, 'get_file_id_by_commit_and_path') as read:
            self.assertTrue(protection._virtual_views_current(
                cursor, '`native`.`Branch`', REPO, FILE, FILE_ID))
            read.assert_not_called()

    # Why: the native fence rejects the whole commit, so renaming or deleting an
    # ancestor of a protected file only surfaces a generic fileserver error.
    # These tests pin the lookup that lets the caller name the actual blocker.

    def test_directory_version_checks_every_overlapping_virtual_root(self):
        cursor = MagicMock()
        virtual = '22222222-2222-4222-8222-222222222222'
        origin_head = 'e' * 40
        for prefix, relative in [('/root', '/published'), ('/root/published', '/'),
                                 ('/root/published/empty', '/')]:
            cursor.fetchall.return_value = [(virtual, prefix, HEAD)]
            def lookup(repo, head, path):
                if repo == REPO:
                    self.assertEqual((head, path), (origin_head, prefix))
                    return FILE_ID
                self.assertEqual((repo, head, path), (virtual, HEAD, relative))
                return 'c' * 40
            with self.subTest(prefix=prefix), patch.object(
                    protection.seafile_api, 'get_dir_id_by_commit_and_path', side_effect=lookup):
                self.assertFalse(protection._virtual_views_current(
                    cursor, '`native`.`Branch`', REPO, '/root/published', FILE_ID, 'dir', origin_head))

    def test_directory_inheritance_uses_whole_segments_and_preserves_direct_records(self):
        entries = {'/design': 'd', FILE: FILE_ID}
        paths = [FILE, '/design/sub/new', '/design-draft/a', '/design']
        with patch.object(protection, '_direct_rows', return_value=entries) as read:
            scopes = protection._scopes(REPO, paths)
        self.assertEqual(scopes, {FILE: (FILE_ID, 'd'), '/design/sub/new': (None, 'd'),
                                  '/design-draft/a': (None, None), '/design': ('d', None)})
        self.assertEqual(read.call_count, 1)

    def test_read_subtree_is_scoped_to_the_directory_prefix(self):
        cursor = MagicMock()
        cursor.fetchall.return_value = [(FILE, 'file'), ('/design/sub', 'dir')]
        cursor.__enter__.return_value = cursor
        with patch.object(protection, 'selected', return_value=True), \
             patch.object(protection, '_tables', return_value=('prot', 'audit', 'branch')), \
             patch.object(protection.connection, 'cursor', return_value=cursor):
            self.assertEqual(protection.read_subtree(REPO, '/design'),
                             [(FILE, 'file'), ('/design/sub', 'dir')])
        sql, params = cursor.execute.call_args.args
        self.assertIn('LEFT(path', sql)
        self.assertEqual(params, [REPO, '/design', len('/design/'), '/design/'])

    def test_read_subtree_covers_root_scope_without_sql_for_off_repo(self):
        cursor = MagicMock()
        cursor.fetchall.return_value = [(FILE, 'file')]
        cursor.__enter__.return_value = cursor
        with patch.object(protection, 'selected', return_value=True), \
             patch.object(protection, '_tables', return_value=('prot', 'audit', 'branch')), \
             patch.object(protection.connection, 'cursor', return_value=cursor):
            self.assertEqual(protection.read_subtree(REPO, '/'), [(FILE, 'file')])
        self.assertEqual(cursor.execute.call_args.args[1][3], '/')
        with patch.object(protection, 'selected', return_value=False), \
             patch.object(protection.connection, 'cursor',
                          side_effect=AssertionError('unexpected SQL')):
            self.assertEqual(protection.read_subtree(REPO, '/design'), [])

    def test_subtree_view_returns_the_blocking_paths(self):
        request = SimpleNamespace(user=SimpleNamespace(username='reader@example.com'),
                                  query_params={'repo_id': REPO, 'path': '/design'})
        with patch.object(protection, 'selected', return_value=True), \
             patch.object(protection, 'read_subtree', return_value=[(FILE, 'file'), ('/design/hidden', 'dir')]), \
             patch.object(protection, 'Authority') as authority:
            authority.return_value.effective.side_effect = lambda repo, path, kind: SimpleNamespace(can_read=path != '/design/hidden')
            response = protection.FileProtectionSubtree().get(request)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, {'protection_supported': True,
                                         'protected': True, 'items': [FILE]})
        authority.return_value.effective.assert_any_call(REPO, '/design/hidden', 'dir')

    def test_subtree_view_hides_paths_from_readers_without_access(self):
        request = SimpleNamespace(user=SimpleNamespace(username='reader@example.com'),
                                  query_params={'repo_id': REPO, 'path': '/design'})
        with patch.object(protection, 'read_subtree') as read, \
             patch.object(protection, 'Authority') as authority:
            authority.return_value.effective.return_value.can_read = False
            response = protection.FileProtectionSubtree().get(request)
        self.assertEqual(response.status_code, 403)
        read.assert_not_called()
