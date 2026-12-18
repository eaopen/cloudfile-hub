"""Exercise native views with isolated RPCs and the normal permission parser."""
import json
import stat
from types import SimpleNamespace as NS
from unittest import TestCase
from unittest.mock import Mock, patch

from django.test import RequestFactory
from rest_framework.request import Request
from pysearpc import SearpcError
from seahub.api2 import views
from seahub.api2.endpoints import repos_batch as batch
from seahub.utils import repo
from cloudfile_extensions.permission_middleware import (
    CloudFilePermissionMiddleware, mark_permission_unavailable)


def entry(name, folder=False, owner=None):
    return NS(obj_name=name, mode=stat.S_IFDIR if folder else stat.S_IFREG,
              is_locked=bool(owner), lock_owner=owner, permission='rw')


class BatchPreflightTests(TestCase):
    def setUp(self):
        self.request = NS(user=NS(username='user'), data={}, GET={'p': '/src'}, POST={})
        self.api = Mock()
        self.api.get_repo.return_value = NS(encrypted=False, head_cmmt_id='head')
        self.api.move_file.return_value = NS(background=False)
        self.rows = [entry('file'), entry('folder', True)]
        self.api.list_dir_with_perm.return_value = self.rows
        self.api.list_dir_by_path.return_value = self.rows
        self.permissions = {}
        self.check = Mock(side_effect=lambda req, rid, path: self.permissions.get(path, 'rw'))
        for module in (repo, batch, views):
            self.enterContext(patch.object(module, 'seafile_api', self.api))
        for module in (batch, views):
            self.enterContext(patch.object(module, 'check_folder_permission', self.check))
        self.enterContext(patch('seahub.views.check_folder_permission', self.check))
        self.enterContext(patch.object(repo, 'is_pro_version', return_value=False))
        self.enterContext(patch.object(views, 'get_repo', return_value=self.api.get_repo.return_value))
        self.enterContext(patch.object(batch, 'check_filename_with_rename', side_effect=lambda r, p, n, *args: n))

    def move(self, names, view=batch.ReposSyncBatchMoveItemView):
        self.request.data = dict(src_repo_id='repo', src_parent_dir='/src', src_dirents=names,
                                 dst_repo_id='repo', dst_parent_dir='/dst')
        return view().post(self.request)

    def delete(self, names):
        self.request.data = dict(repo_id='repo', parent_dir='/src', dirents=names)
        return batch.ReposBatchDeleteItemView().delete(self.request)

    def test_acl_only_file_move_and_five_selected_folders(self):
        self.rows.extend(entry(str(n), True) for n in range(2000))
        self.api.list_dir_with_perm.side_effect = SearpcError('Access denied')
        for names in (['file'], ['1', '2', '3', '4', '5']):
            self.check.reset_mock()
            self.api.reset_mock()
            self.assertEqual(self.move(names).status_code, 200)
            self.api.list_dir_with_perm.assert_called_once()
            self.api.list_dir_by_path.assert_called_once_with('repo', '/src')
            self.api.move_file.assert_called_once()
            paths = [call.args[2] for call in self.check.call_args_list]
            self.assertCountEqual(paths, ['/src', '/dst'] + ['/src/' + n for n in names if n != 'file'])

    def test_native_and_fallback_enforce_selected_child_acl(self):
        self.permissions['/src/folder'] = 'r'
        for error in (None, SearpcError('Access denied')):
            self.api.list_dir_with_perm.side_effect = error
            for view in (batch.ReposAsyncBatchMoveItemView, batch.ReposSyncBatchMoveItemView):
                self.assertEqual(self.move(['folder'], view).status_code, 403)
            self.assertEqual(self.delete(['folder']).status_code, 403)
        self.api.move_file.assert_not_called()
        self.api.del_file.assert_not_called()

    def test_parent_and_destination_denied_before_listing(self):
        for path in ('/src', '/dst'):
            self.permissions = {path: 'r'}
            self.assertEqual(self.move(['file']).status_code, 403)
        self.api.list_dir_with_perm.assert_not_called()
        self.api.list_dir_by_path.assert_not_called()
        self.api.move_file.assert_not_called()

    def test_missing_entry_rpc_failure_and_unknown_lock_stop_write(self):
        self.assertEqual(self.delete(['missing']).status_code, 404)
        self.api.list_dir_with_perm.side_effect = SearpcError('unavailable')
        self.assertEqual(self.delete(['file']).status_code, 503)
        self.api.list_dir_by_path.assert_not_called()
        self.api.list_dir_with_perm.side_effect = SearpcError('Access denied')
        self.rows[0].is_locked = None
        self.assertEqual(self.delete(['file']).status_code, 503)
        self.api.list_dir_by_path.return_value = None
        self.assertEqual(self.delete(['file']).status_code, 503)
        self.api.del_file.assert_not_called()

    def test_lock_owner_and_status_codes(self):
        self.rows.append(entry('busy', owner='other'))
        self.assertEqual(self.move(['busy']).status_code, 403)
        self.assertEqual(self.delete(['busy']).status_code, 423)
        self.api.del_file.assert_not_called()
        self.rows[-1].lock_owner = 'user'
        self.assertEqual(self.delete(['busy']).status_code, 200)
        self.api.del_file.assert_called_once()

    def test_cross_directory_delete_checks_each_parent_before_write(self):
        self.permissions['/private'] = 'r'
        self.request.data = dict(repo_id='repo', file_names=['/src/file', '/private/file'])
        self.assertEqual(batch.RepoFoldersItemBatchDelete().delete(self.request).status_code, 403)
        self.api.list_dir_with_perm.assert_called_once()
        self.api.batch_del_files.assert_not_called()

    def test_legacy_views_check_folders_and_keep_partial_lock_filter(self):
        self.permissions['/src/folder'] = 'r'
        self.request.POST = dict(file_names='folder', dst_repo='repo', dst_dir='/dst')
        for view in (views.OpMoveView, views.OpDeleteView):
            self.assertEqual(view().post(self.request, 'repo').status_code, 403)
        self.api.move_file.assert_not_called()
        self.api.del_file.assert_not_called()
        self.rows.append(entry('busy', owner='other'))
        self.request.POST['file_names'] = 'file:busy'
        with patch.object(views, 'reloaddir_if_necessary'):
            views.OpDeleteView().post(self.request, 'repo')
        self.assertEqual(json.loads(self.api.del_file.call_args.args[2]), ['file'])

    def test_child_policy_outage_uses_existing_503_middleware(self):
        def permission(req, rid, path):
            if path == '/src/folder':
                mark_permission_unavailable(req)
                return None
            return 'rw'
        self.check.side_effect = permission
        raw = RequestFactory().post('/')
        wrapped = Request(raw)
        wrapped.user = self.request.user
        response = CloudFilePermissionMiddleware(
            lambda req: repo.preflight_dirents(wrapped, 'repo', '/src', ['folder'])[1])(raw)
        self.assertEqual(response.status_code, 503)
        self.api.move_file.assert_not_called()

    def test_directory_lookup_error_does_not_trigger_fallback(self):
        self.api.get_dir_id_by_path.side_effect = SearpcError('Access denied')
        _, error = repo.preflight_dirents(self.request, 'repo', '/src', ['file'])
        self.assertEqual(error.status_code, 503)
        self.api.list_dir_by_path.assert_not_called()

    def test_async_move_and_cross_parent_delete(self):
        self.assertEqual(self.move(['file'], batch.ReposAsyncBatchMoveItemView).status_code, 200)
        self.api.move_file.assert_called_once()
        self.api.reset_mock()
        self.request.data = dict(repo_id='repo', file_names=['/src/file', '/src/folder', '/dst/file'])
        self.assertEqual(batch.RepoFoldersItemBatchDelete().delete(self.request).status_code, 200)
        self.assertEqual(self.api.list_dir_with_perm.call_count, 2)
        self.api.batch_del_files.assert_called_once()
