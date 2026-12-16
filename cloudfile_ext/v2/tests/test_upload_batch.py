import stat
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from cloudfile_ext.v2.acl_runtime import ACLUnavailable
from cloudfile_ext.v2.upload_batch import match_uploads


def entry(name, mode=stat.S_IFREG):
    return SimpleNamespace(obj_name=name, obj_id='a' * 40, mode=mode, size=23)


class UploadBatchTests(TestCase):
    def setUp(self):
        self.auth = Mock()
        self.auth.effective.return_value = SimpleNamespace(can_write=True, can_read=True)
        self.api = self.auth.api
        self.api.get_dir_id_by_path.return_value = 'snapshot'
        self.api.list_dir_by_dir_id.return_value = [entry('其他'), entry('图纸+1')]
        self.api.get_upload_tmp_file_offset.return_value = 0

    def match(self, names, prepare=True):
        return match_uploads(self.auth, 'repo', '/工程', names, prepare)

    def test_order_and_offset(self):
        self.api.get_upload_tmp_file_offset.side_effect = [13, 0]
        self.assertEqual(self.match(['新', '图纸+1']), [
            dict(name='新', exists=False, uploadedBytes=13),
            dict(name='图纸+1', exists=True, uploadedBytes=0)])
        self.api.get_upload_tmp_file_offset.assert_called_with('repo', '/工程/图纸+1')
        self.api.get_dir_id_by_path.assert_called_once()
        self.api.list_dir_by_dir_id.assert_called_once()
        self.assertEqual(self.auth.effective.call_count, 2)

    @patch('cloudfile_ext.v2.upload_batch.WINDOW', 2)
    def test_verify_only_requested_files_across_windows(self):
        self.api.list_dir_by_dir_id.side_effect = [
            [entry('other'), entry('a')], [entry('b'), entry('folder', stat.S_IFDIR)], []]
        rows = self.match(['a', 'b', 'folder', 'missing'], False)
        self.api.list_dir_by_dir_id.assert_called_with('repo', 'snapshot', 4, 2)
        self.api.get_upload_tmp_file_offset.assert_not_called()
        self.assertEqual([row.get('size') for row in rows], [23, 23, None, None])
        self.assertEqual([row.get('id') for row in rows], ['a' * 40, 'a' * 40, None, None])
        self.assertFalse(rows[-1]['exists'])

    def test_denial_and_hidden_child_do_not_expose_metadata(self):
        allowed = self.auth.effective.return_value
        denied = SimpleNamespace(can_write=False, can_read=False)
        self.auth.effective.side_effect = [denied, allowed, denied]
        with self.assertRaises(PermissionError):
            self.match(['图纸+1'])
        self.api.get_dir_id_by_path.assert_not_called()
        with self.assertRaises(PermissionError):
            self.match(['图纸+1'])
        self.api.get_upload_tmp_file_offset.assert_not_called()

    def test_invalid_offsets_never_become_zero(self):
        for value in [None, -1, True, '0']:
            self.api.get_upload_tmp_file_offset.return_value = value
            with self.assertRaises(ACLUnavailable):
                self.match(['图纸+1'])

    def test_names_and_count_are_bounded(self):
        for names in [[], ['.'], ['..'], ['/x'], ['a/b'], ['a\\b'], ['x', 'x'],
                      [''], [str(i) for i in range(101)]]:
            with self.assertRaises(ValueError):
                self.match(names)
        self.auth.effective.assert_not_called()
        self.assertEqual(len(self.match([str(i) for i in range(100)])), 100)
